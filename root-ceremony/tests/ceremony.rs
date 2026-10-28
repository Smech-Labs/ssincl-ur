//! Whole ceremonies through cli::run, with a terminal that copies each sheet
//! back the way a careful human would.

use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use pkg_sign::PrivateKey;
use pkg_tuf::{RoleName, Root, Signer};
use sha2::{Digest, Sha256};
use root_ceremony::cli::{run, Opts};
use root_ceremony::keyfile::{self, KdfParams};
use root_ceremony::paper::{self, Sheet};
use root_ceremony::term::Term;
use root_ceremony::Error;
use zeroize::Zeroizing;

const CHEAP: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };
const PASS: &str = "correct horse battery";

fn opts() -> Opts {
    Opts { kdf: CHEAP, now: UNIX_EPOCH + Duration::from_secs(1_790_000_000) }
}

#[derive(Default)]
struct Human {
    said: String,
    answers: VecDeque<String>,
    /// Sheet lines as last shown, by "A3" style label.
    sheets: std::collections::BTreeMap<String, String>,
    /// Copy sheet lines from the screen when asked for them.
    copy: bool,
    /// Replace the answer to this sheet prompt.
    typo: Option<(String, String)>,
    interactive: bool,
    /// Times each prompt was asked, so a retry loop that never ends fails.
    asked: std::collections::BTreeMap<String, usize>,
    /// Create this file when this prompt is asked.
    plant: Option<(String, std::path::PathBuf)>,
}

impl Human {
    fn answering(answers: &[&str]) -> Human {
        Human { answers: answers.iter().map(|s| s.to_string()).collect(), ..Human::default() }
    }
}

impl Term for Human {
    fn say(&mut self, text: &str) -> Result<(), Error> {
        let mut sheet = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("ROOT KEY -- SHEET ") {
                sheet = rest.chars().next();
            } else if let (Some(s), Some((n, body))) = (sheet, line.split_once(": ")) {
                self.sheets.insert(format!("{s}{n}"), body.to_string());
            }
        }
        self.said.push_str(text);
        self.said.push('\n');
        Ok(())
    }

    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        self.said.push_str(prompt);
        self.said.push('\n');
        let label = prompt.trim_end_matches(": ").to_string();
        let n = self.asked.entry(label.clone()).or_default();
        *n += 1;
        if *n > 5 {
            return Err(Error::Usage(format!("test: {prompt:?} asked over and over")));
        }
        if let Some((at, path)) = &self.plant {
            if *at == label {
                std::fs::write(path, b"not a key").unwrap();
            }
        }
        if let Some((at, text)) = &self.typo {
            if *at == label {
                let text = text.clone();
                self.typo = None;
                return Ok(Zeroizing::new(text));
            }
        }
        if self.copy && self.sheets.contains_key(&label) {
            return Ok(Zeroizing::new(self.sheets[&label].clone()));
        }
        match self.answers.pop_front() {
            Some(a) => Ok(Zeroizing::new(a)),
            None => Err(Error::Usage(format!("test ran out of answers at {prompt:?}"))),
        }
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        self.ask(prompt)
    }

    fn clear(&mut self) -> Result<(), Error> {
        self.said.push_str("<clear>\n");
        Ok(())
    }

    fn interactive(&self) -> bool {
        self.interactive
    }
}

fn args(s: &[&str]) -> Vec<String> {
    s.iter().map(|a| a.to_string()).collect()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn keyid_in(said: &str) -> String {
    said.lines().find_map(|l| l.strip_prefix("keyid  ")).expect("a keyid line").to_string()
}

fn public_in(said: &str) -> String {
    said.lines().find_map(|l| l.strip_prefix("public ")).expect("a public line").to_string()
}

/// Runs init into two stick dirs and returns the human who did it.
fn init(sticks: &[&Path]) -> Human {
    let mut h = Human::answering(&[PASS, PASS, "", ""]);
    h.copy = true;
    let mut a = vec!["init".to_string()];
    for s in sticks {
        a.extend(["--usb".to_string(), p(s).to_string()]);
    }
    run(&a, &mut h, &opts()).unwrap();
    h
}

fn v1_root(dir: &Path, online: &Signer) -> std::path::PathBuf {
    let mut r = Root::new(1, "2027-01-01T00:00:00Z".into());
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, online).unwrap();
    }
    let path = dir.join("1.root.json");
    std::fs::write(&path, online.sign_role(r).unwrap().to_json_bytes().unwrap()).unwrap();
    path
}

#[test]
fn init_writes_both_sticks_and_both_sheets_restore_the_same_key() {
    let (s1, s2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let h = init(&[s1.path(), s2.path()]);
    let keyid = keyid_in(&h.said);
    assert!(!h.said.contains("one --usb only"), "{}", h.said);
    let f1 = std::fs::read(s1.path().join(keyfile::FILE_NAME)).unwrap();
    assert_eq!(f1, std::fs::read(s2.path().join(keyfile::FILE_NAME)).unwrap());
    assert!(h.said.matches("<clear>").count() >= 5, "{}", h.said);

    let mut c = Human::answering(&[PASS]);
    run(&args(&["check", "--key", p(&s2.path().join(keyfile::FILE_NAME))]), &mut c, &opts()).unwrap();
    assert_eq!(keyid_in(&c.said), keyid);

    let mut paper = Human { sheets: h.sheets.clone(), copy: true, ..Human::default() };
    run(&args(&["check", "--paper"]), &mut paper, &opts()).unwrap();
    assert_eq!(keyid_in(&paper.said), keyid);
}

#[test]
fn the_seed_never_reaches_a_stick_in_plaintext() {
    let s1 = tempfile::tempdir().unwrap();
    let h = init(&[s1.path()]);
    assert!(h.said.contains("note: one --usb only"));
    let text = std::fs::read_to_string(s1.path().join(keyfile::FILE_NAME)).unwrap();
    let mut paper = Human { sheets: h.sheets.clone(), copy: true, ..Human::default() };
    run(&args(&["check", "--paper"]), &mut paper, &opts()).unwrap();
    // Rebuild the seed from the sheets and look for it in the file.
    let mut seed = [0u8; 32];
    for letter in ['A', 'B'] {
        for line in 1..=8 {
            let body = &h.sheets[&format!("{letter}{line}")];
            let digits: String = body.split_whitespace().take(2).collect();
            let b = hex::decode(digits).unwrap();
            for i in 0..4 {
                seed[(line - 1) * 4 + i] ^= b[i];
            }
        }
    }
    assert!(!text.contains(&hex::encode(seed)));
    assert_eq!(
        keyfile::keyid_of(&PrivateKey::from_bytes(seed)).unwrap(),
        keyid_in(&paper.said)
    );
}

#[test]
fn init_refuses_before_generating_anything() {
    let s1 = tempfile::tempdir().unwrap();
    std::fs::write(s1.path().join(keyfile::FILE_NAME), "old").unwrap();
    let mut h = Human::answering(&[PASS, PASS]);
    let e = run(&args(&["init", "--usb", p(s1.path())]), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("never overwritten"), "{e}");
    assert_eq!(h.answers.len(), 2, "asked for a passphrase before refusing");

    let e = run(&args(&["init", "--usb", "/nonexistent/stick"]), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("not a directory"), "{e}");
    let e = run(&args(&["init"]), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("at least one --usb"), "{e}");
}

#[test]
fn init_refuses_a_bad_passphrase_from_a_script_and_reasks_a_human() {
    let s1 = tempfile::tempdir().unwrap();
    let a = args(&["init", "--usb", p(s1.path())]);
    let mut h = Human::answering(&[PASS, "something else"]);
    assert!(run(&a, &mut h, &opts()).unwrap_err().to_string().contains("differ"));
    let mut h = Human::answering(&["short", "short"]);
    assert!(run(&a, &mut h, &opts()).unwrap_err().to_string().contains("shorter than 12"));
    assert!(!s1.path().join(keyfile::FILE_NAME).exists());

    let mut h = Human::answering(&["short", "short", PASS, PASS, "", ""]);
    h.copy = true;
    h.interactive = true;
    run(&a, &mut h, &opts()).unwrap();
    assert!(h.said.contains("shorter than 12 characters; again."));
}

#[test]
fn a_passphrase_of_exactly_twelve_characters_is_enough() {
    let s1 = tempfile::tempdir().unwrap();
    let a = args(&["init", "--usb", p(s1.path())]);
    let eleven = "\u{e9}".repeat(11);
    let mut h = Human::answering(&[&eleven, &eleven]);
    assert!(run(&a, &mut h, &opts()).unwrap_err().to_string().contains("shorter than 12"));
    let twelve = "\u{e9}".repeat(12);
    let mut h = Human::answering(&[&twelve, &twelve, "", ""]);
    h.copy = true;
    run(&a, &mut h, &opts()).unwrap();
    let mut c = Human::answering(&[&twelve]);
    run(&args(&["check", "--key", p(&s1.path().join(keyfile::FILE_NAME))]), &mut c, &opts()).unwrap();
    assert_eq!(keyid_in(&c.said), keyid_in(&h.said));
}

#[test]
fn a_well_formed_line_that_was_not_shown_is_caught_at_the_table() {
    let s1 = tempfile::tempdir().unwrap();
    let a = args(&["init", "--usb", p(s1.path())]);
    let zeros = paper::render_line(Sheet::A, 2, &[0; 4]);
    let mut h = Human::answering(&[PASS, PASS, ""]);
    h.copy = true;
    h.typo = Some(("A2".into(), zeros.split_once(": ").unwrap().1.to_string()));
    let e = run(&a, &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("sheet A line 2 is not what was shown"), "{e}");
    assert!(!s1.path().join(keyfile::FILE_NAME).exists());
}

#[test]
fn a_mistyped_sheet_line_fails_a_script_and_is_asked_again_of_a_human() {
    let stick = tempfile::tempdir().unwrap();
    let h = init(&[stick.path()]);
    let keyid = keyid_in(&h.said);
    let typo = Some(("B3".to_string(), "0000 0000 00".to_string()));

    let mut script = Human { sheets: h.sheets.clone(), copy: true, typo: typo.clone(), ..Human::default() };
    let e = run(&args(&["check", "--paper"]), &mut script, &opts()).unwrap_err().to_string();
    assert!(e.contains("sheet B line 3"), "{e}");
    assert!(!script.said.contains("type it again"), "{}", script.said);

    let mut human = Human { sheets: h.sheets.clone(), copy: true, typo, interactive: true, ..Human::default() };
    run(&args(&["check", "--paper"]), &mut human, &opts()).unwrap();
    assert!(human.said.contains("sheet B line 3: checksum does not match"), "{}", human.said);
    assert!(human.said.contains("; type it again."), "{}", human.said);
    assert_eq!(keyid_in(&human.said), keyid);
}

#[test]
fn a_miscopied_sheet_line_is_caught_at_the_table() {
    let s1 = tempfile::tempdir().unwrap();
    let a = args(&["init", "--usb", p(s1.path())]);
    let mut h = Human::answering(&[PASS, PASS, ""]);
    h.copy = true;
    h.typo = Some(("A4".into(), "0000 0000 00".into()));
    let e = run(&a, &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("sheet A line 4"), "{e}");

    // A human is asked again and finishes.
    let s2 = tempfile::tempdir().unwrap();
    let mut h = Human::answering(&[PASS, PASS, "", ""]);
    h.copy = true;
    h.interactive = true;
    h.typo = Some(("B7".into(), "zz".into()));
    run(&args(&["init", "--usb", p(s2.path())]), &mut h, &opts()).unwrap();
    assert!(h.said.contains("check the copy and type it again"));
}

#[test]
fn the_v1_cutover_then_a_clerk_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    let h = init(&[stick.path()]);
    let root_keyid = keyid_in(&h.said);
    let key_file = stick.path().join(keyfile::FILE_NAME);

    let online_seed = [11u8; 32];
    let online = Signer::new(PrivateKey::from_bytes(online_seed)).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let clerk = Signer::new(PrivateKey::from_bytes([12u8; 32])).unwrap();
    let clerk_hex = clerk.key().keyval.public;

    let mut s = Human::answering(&[PASS, "yes"]);
    run(
        &args(&["sign", "--key", p(&key_file), "--root", p(&v1), "--out", p(dir.path()),
                "--clerk", &clerk_hex, "--root-key", "self"]),
        &mut s,
        &opts(),
    )
    .unwrap();
    let v2 = dir.path().join("2.root.json");
    let v1_sha = hex::encode(Sha256::digest(std::fs::read(&v1).unwrap()));
    assert!(s.said.contains(&format!("--root    sha256 {v1_sha} (compare")), "{}", s.said);
    assert!(s.said.contains("root      "), "{}", s.said);
    assert!(s.said.contains("needs a signature from version 1's root key"), "{}", s.said);
    assert!(s.said.contains("expires 2028-09-20T14:13:20Z"), "{}", s.said);

    let verify = args(&["verify", "--root", p(&v2), "--previous", p(&v1)]);
    assert!(run(&verify, &mut Human::default(), &opts()).is_err());
    // On its own the new root is already whole: its own root key signed it.
    run(&args(&["verify", "--root", p(&v2)]), &mut Human::default(), &opts()).unwrap();

    let seed_file = dir.path().join("Sandcastle-Base.seed");
    std::fs::write(&seed_file, format!("{}\n", hex::encode(online_seed))).unwrap();
    let cosign = args(&["cosign", "--seed-file", p(&seed_file), "--root", p(&v2), "--previous", p(&v1)]);
    let mut c = Human::answering(&["yes"]);
    run(&cosign, &mut c, &opts()).unwrap();
    assert!(c.said.contains("VERIFIES as the successor of version 1"), "{}", c.said);
    assert!(c.said.contains("version   1 -> 2") && c.said.contains("CHANGED"), "{}", c.said);
    run(&verify, &mut Human::default(), &opts()).unwrap();
    let e = run(&cosign, &mut Human::answering(&["yes"]), &opts()).unwrap_err().to_string();
    assert!(e.contains("already signed"), "{e}");

    let v2_root = pkg_tuf::verify_root(&std::fs::read(&v2).unwrap(), None).unwrap();
    assert_eq!(v2_root.role(RoleName::Root).unwrap().keyids, vec![root_keyid.clone()]);
    assert_eq!(v2_root.role(RoleName::Timestamp).unwrap().keyids, vec![clerk.keyid().to_string()]);

    // A shorter --expires-days is legitimate but looks like a wrong clock.
    let clerk2 = Signer::new(PrivateKey::from_bytes([13u8; 32])).unwrap();
    let mut s = Human::answering(&[PASS, "earlier", "yes"]);
    run(
        &args(&["sign", "--key", p(&key_file), "--root", p(&v2), "--out", p(dir.path()),
                "--clerk", &clerk2.key().keyval.public, "--expires-days", "365"]),
        &mut s,
        &opts(),
    )
    .unwrap();
    assert!(s.said.contains("VERIFIES as the successor of version 2"), "{}", s.said);
    assert!(s.said.contains("would expire before version 2 does"), "{}", s.said);
    assert!(s.said.contains("A clerk rotation: do not advance the anchors."), "{}", s.said);
    let v3 = dir.path().join("3.root.json");
    run(&args(&["verify", "--root", p(&v3), "--previous", p(&v2)]), &mut Human::default(), &opts()).unwrap();
}

#[test]
fn sign_refuses_the_wrong_key_an_existing_output_and_a_no() {
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    init(&[stick.path()]);
    let key_file = stick.path().join(keyfile::FILE_NAME);
    let online = Signer::new(PrivateKey::from_bytes([11u8; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let base = ["sign", "--key", p(&key_file), "--root", p(&v1), "--out", p(dir.path())];

    let e = run(&args(&base), &mut Human::answering(&[PASS, "yes"]), &opts()).unwrap_err().to_string();
    assert!(e.contains("wrong stick?"), "{e}");
    assert!(!dir.path().join("2.root.json").exists());

    let mut with_self = base.to_vec();
    with_self.extend(["--root-key", "self"]);
    let e = run(&args(&with_self), &mut Human::answering(&[PASS, "no"]), &opts()).unwrap_err().to_string();
    assert!(e.contains("not signed"), "{e}");
    assert!(!dir.path().join("2.root.json").exists());

    let e = run(&args(&with_self), &mut Human::answering(&["wrong passphrase"]), &opts()).unwrap_err();
    assert!(matches!(e, Error::Decrypt), "{e}");

    std::fs::write(dir.path().join("2.root.json"), "taken").unwrap();
    let mut h = Human::answering(&[PASS, "yes"]);
    let e = run(&args(&with_self), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(h.answers.len(), 2, "unlocked a key before refusing");
}

#[test]
fn cosign_refuses_a_key_whose_signature_counts_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let online = Signer::new(PrivateKey::from_bytes([11u8; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let r = Signer::new(PrivateKey::from_bytes([24u8; 32])).unwrap();
    let v2 = hand_root(dir.path(), 2, "2027-06-01T00:00:00Z", &[&r], &online, &[&r]);
    let seed_file = dir.path().join("stranger.seed");
    std::fs::write(&seed_file, hex::encode([99u8; 32])).unwrap();
    let e = run(
        &args(&["cosign", "--seed-file", p(&seed_file), "--root", p(&v2), "--previous", p(&v1)]),
        &mut Human::answering(&["yes"]),
        &opts(),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("would count for nothing"), "{e}");
}

#[test]
fn a_root_key_rotation_needs_old_and_new() {
    let dir = tempfile::tempdir().unwrap();
    let (old_stick, new_stick) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    init(&[old_stick.path()]);
    let new_h = init(&[new_stick.path()]);
    let new_public = public_in(&new_h.said);
    let old_file = old_stick.path().join(keyfile::FILE_NAME);
    let new_file = new_stick.path().join(keyfile::FILE_NAME);
    let online = Signer::new(PrivateKey::from_bytes([11u8; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let seed_file = dir.path().join("v1.seed");
    std::fs::write(&seed_file, hex::encode([11u8; 32])).unwrap();

    // v2 hands root to the old stick's key.
    let mut s = Human::answering(&[PASS, "yes"]);
    run(&args(&["sign", "--key", p(&old_file), "--root", p(&v1), "--out", p(dir.path()), "--root-key", "self"]),
        &mut s, &opts()).unwrap();
    assert!(!s.said.contains("clerk rotation"), "{}", s.said);
    let v2 = dir.path().join("2.root.json");
    run(&args(&["cosign", "--seed-file", p(&seed_file), "--root", p(&v2), "--previous", p(&v1)]),
        &mut Human::answering(&["yes"]), &opts()).unwrap();

    // v3 moves root to the new stick: the old key signs, the new key cosigns.
    run(&args(&["sign", "--key", p(&old_file), "--root", p(&v2), "--out", p(dir.path()), "--root-key", &new_public]),
        &mut Human::answering(&[PASS, "yes"]), &opts()).unwrap();
    let v3 = dir.path().join("3.root.json");
    let verify = args(&["verify", "--root", p(&v3), "--previous", p(&v2)]);
    let mut v = Human::default();
    assert!(run(&verify, &mut v, &opts()).is_err());
    assert!(v.said.contains("needs a signature from its own root key"), "{}", v.said);
    run(&args(&["cosign", "--key", p(&new_file), "--root", p(&v3), "--previous", p(&v2)]),
        &mut Human::answering(&[PASS, "yes"]), &opts()).unwrap();
    run(&verify, &mut Human::default(), &opts()).unwrap();
}

#[test]
fn arguments_are_checked_before_anything_runs() {
    let o = opts();
    let cases: &[(&[&str], &str)] = &[
        (&[], "no command given"),
        (&["frobnicate"], "unknown command frobnicate"),
        (&["check", "--bogus"], "unknown argument --bogus"),
        (&["check", "--key"], "--key needs a value"),
        (&["check"], "exactly one of --key, --paper or --seed-file"),
        (&["check", "--key", "x", "--paper"], "exactly one of"),
        (&["check", "--root", "x"], "check does not take --root"),
        (&["init", "--usb", "x", "--paper"], "init does not take --paper"),
        (&["verify", "--key", "x"], "verify does not take --key"),
        (&["verify"], "--root is required"),
        (&["sign", "--paper", "--root", "x"], "x: "),
        (&["sign", "--expires-days", "0"], "must be 1..=3650"),
        (&["sign", "--expires-days", "lots"], "not a number"),
        (&["cosign", "--root", "x", "--out", "y"], "cosign does not take --out"),
        (&["cosign", "--paper", "--root", "x"], "--previous is required"),
        (&["clerk-new"], "--out is required"),
        (&["clerk-new", "--out", "x", "--paper"], "clerk-new does not take --paper"),
    ];
    for (a, want) in cases {
        let e = run(&args(a), &mut Human::default(), &o).unwrap_err().to_string();
        assert!(e.contains(want), "{a:?}: {e}");
    }
    let dir = tempfile::tempdir().unwrap();
    let online = Signer::new(PrivateKey::from_bytes([11u8; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let e = run(&args(&["sign", "--paper", "--root", p(&v1), "--clerk", "abcd"]),
                &mut Human::default(), &o).unwrap_err().to_string();
    assert!(e.contains("abcd"), "a non-hex --clerk is read as a file: {e}");
    let e = run(&args(&["sign", "--paper", "--root", p(&v1), "--clerk", &"00".repeat(32)]),
                &mut Human::default(), &o).unwrap_err().to_string();
    assert!(e.contains("--clerk: not an Ed25519 public key"), "{e}");

    let mut h = Human::default();
    run(&args(&["--version"]), &mut h, &o).unwrap();
    assert!(h.said.starts_with("root-ceremony "));
    run(&args(&["--help"]), &mut h, &o).unwrap();
    assert!(h.said.contains("usage: root-ceremony init"));
}

#[test]
fn clerk_new_writes_a_dispatcher_seed_and_prints_only_the_public_key() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("Sandcastle-Base.seed.new");
    let mut h = Human::default();
    run(&args(&["clerk-new", "--out", p(&seed)]), &mut h, &opts()).unwrap();
    let text = std::fs::read_to_string(&seed).unwrap();
    assert_eq!(text.len(), 65, "{text:?}");
    assert!(text.ends_with('\n'));
    assert_eq!(std::fs::metadata(&seed).unwrap().permissions().mode() & 0o777, 0o600);
    let key = PrivateKey::from_seed_hex(text.trim()).unwrap();
    assert_eq!(public_in(&h.said), pkg_sign::encode_pubkey(&key.public_key()));
    assert_eq!(keyid_in(&h.said), keyfile::keyid_of(&key).unwrap());
    assert!(!h.said.contains(text.trim()), "the seed was printed");

    let e = run(&args(&["clerk-new", "--out", p(&seed)]), &mut Human::default(), &opts()).unwrap_err();
    assert!(e.to_string().contains("never overwritten"), "{e}");
    assert_eq!(std::fs::read_to_string(&seed).unwrap(), text);

    let mut c = Human::default();
    run(&args(&["check", "--seed-file", p(&seed)]), &mut c, &opts()).unwrap();
    assert_eq!(keyid_in(&c.said), keyid_in(&h.said));
}

#[test]
fn a_ceremony_with_clerk_pub_files_and_no_out_or_awk() {
    // The transfer-stick layout: one directory per repo, the clerk's .pub
    // beside the root, nothing to retype.
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    let h = init(&[stick.path()]);
    let key_file = stick.path().join(keyfile::FILE_NAME);
    let base = dir.path().join("Base");
    std::fs::create_dir_all(&base).unwrap();
    let online = Signer::new(PrivateKey::from_bytes([11u8; 32])).unwrap();
    let v1 = v1_root(&base, &online);

    let seed = dir.path().join("Sandcastle-Base.seed");
    let mut c = Human::default();
    run(&args(&["clerk-new", "--out", p(&seed)]), &mut c, &opts()).unwrap();
    let pub_file = dir.path().join("Sandcastle-Base.seed.pub");
    let public = std::fs::read_to_string(&pub_file).unwrap();
    assert_eq!(public.trim(), public_in(&c.said));
    std::fs::copy(&pub_file, base.join("clerk.pub")).unwrap();

    let mut s = Human::answering(&[PASS, "yes"]);
    run(
        &args(&["sign", "--key", p(&key_file), "--root", p(&v1),
                "--clerk", p(&base.join("clerk.pub")), "--root-key", "self"]),
        &mut s,
        &opts(),
    )
    .unwrap();
    let v2 = base.join("2.root.json");
    assert!(v2.exists(), "--out did not default to the root's directory");
    assert!(s.said.contains("SIGNED, WAITING"), "{}", s.said);
    assert!(!s.said.contains("DOES NOT VERIFY"), "{}", s.said);
    let root = pkg_tuf::verify_root(&std::fs::read(&v2).unwrap(), None).unwrap();
    let clerk_kid = root.role(RoleName::Timestamp).unwrap().keyids[0].clone();
    assert_eq!(root.keys[&clerk_kid].keyval.public, public.trim());
    assert_eq!(root.role(RoleName::Root).unwrap().keyids, vec![keyid_in(&h.said)]);

    // verify still fails the incomplete root, but says what it is waiting for.
    let mut v = Human::default();
    assert!(run(&args(&["verify", "--root", p(&v2), "--previous", p(&v1)]), &mut v, &opts()).is_err());
    assert!(v.said.contains("SIGNED, WAITING"), "{}", v.said);
}

#[test]
fn clerk_new_refuses_when_the_pub_file_exists() {
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("x.seed");
    std::fs::write(dir.path().join("x.seed.pub"), "old").unwrap();
    let e = run(&args(&["clerk-new", "--out", p(&seed)]), &mut Human::default(), &opts()).unwrap_err();
    assert!(e.to_string().contains("x.seed.pub already exists"), "{e}");
    assert!(!seed.exists(), "a seed was written before refusing");
}

#[test]
fn init_writes_the_key_files_0600() {
    use std::os::unix::fs::PermissionsExt;
    let stick = tempfile::tempdir().unwrap();
    init(&[stick.path()]);
    let mode = std::fs::metadata(stick.path().join(keyfile::FILE_NAME)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn verify_rejects_what_is_not_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("1.root.json");
    std::fs::write(&junk, "{}").unwrap();
    assert!(run(&args(&["verify", "--root", p(&junk)]), &mut Human::default(), &opts()).is_err());
    let missing = dir.path().join("nope.json");
    let e = run(&args(&["verify", "--root", p(&missing)]), &mut Human::default(), &opts()).unwrap_err();
    assert!(e.to_string().contains("nope.json"), "{e}");
}

/// The stick's root key as a Signer, for building predecessors by hand.
fn stick_signer(key_file: &Path) -> Signer {
    let file = keyfile::KeyFile::parse(&std::fs::read_to_string(key_file).unwrap()).unwrap();
    Signer::new(file.open(PASS.as_bytes()).unwrap()).unwrap()
}

/// A root at `version` whose root role is `root_keys`, every online role
/// `online`, signed by `signers` in order.
fn hand_root(dir: &Path, version: u64, expires: &str, root_keys: &[&Signer], online: &Signer, signers: &[&Signer]) -> std::path::PathBuf {
    let mut r = Root::new(version, expires.into());
    for k in root_keys {
        pkg_tuf::enroll(&mut r, RoleName::Root, k).unwrap();
    }
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, online).unwrap();
    }
    let mut env = signers[0].sign_role(r).unwrap();
    for s in &signers[1..] {
        env = s.cosign(env).unwrap();
    }
    let path = dir.join(format!("{version}.root.json"));
    std::fs::write(&path, env.to_json_bytes().unwrap()).unwrap();
    path
}

/// S1 of the 2026-10-08 root-ceremony review: the build host hands the
/// ceremony a copy of version 2 with its own key added to the root role,
/// signed by that key alone. It verifies on its own, and used to be signed.
#[test]
fn sign_refuses_a_predecessor_its_own_root_key_did_not_sign() {
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    init(&[stick.path()]);
    let key_file = stick.path().join(keyfile::FILE_NAME);
    let r = stick_signer(&key_file);
    let (x, clerk) = (Signer::new(PrivateKey::from_bytes([21; 32])).unwrap(), Signer::new(PrivateKey::from_bytes([22; 32])).unwrap());
    let clerk2 = Signer::new(PrivateKey::from_bytes([23; 32])).unwrap().key().keyval.public;
    let expires = "2027-06-01T00:00:00Z";
    let sign = |prev: &Path, extra: &[&str], answers: &[&str]| {
        let mut a = args(&["sign", "--key", p(&key_file), "--root", p(prev), "--out", p(dir.path()), "--clerk", &clerk2]);
        a.extend(args(extra));
        let mut h = Human::answering(answers);
        let r = run(&a, &mut h, &opts());
        (r, h.said)
    };

    let forged = hand_root(dir.path(), 2, expires, &[&r, &x], &clerk, &[&x]);
    pkg_tuf::verify_root(&std::fs::read(&forged).unwrap(), None).unwrap();
    let (res, said) = sign(&forged, &[], &[PASS]);
    let e = res.unwrap_err().to_string();
    assert!(e.contains("is not signed by it"), "{e}");
    assert!(!said.contains("Type yes"), "{said}");
    assert!(!dir.path().join("3.root.json").exists());

    // Signed by the real key, but naming a second root key: never carried
    // forward unless --root-key says what the new root role is.
    let two = hand_root(dir.path(), 2, expires, &[&r, &x], &clerk, &[&r]);
    let (res, _) = sign(&two, &[], &[PASS]);
    let e = res.unwrap_err().to_string();
    assert!(e.contains("also lists") && e.contains("--root-key"), "{e}");
    assert!(!dir.path().join("3.root.json").exists());
    let (res, said) = sign(&two, &["--root-key", "self"], &[PASS, "yes"]);
    res.unwrap();
    assert!(said.contains("sha256 "), "{said}");
    let v3 = pkg_tuf::verify_root(&std::fs::read(dir.path().join("3.root.json")).unwrap(), None).unwrap();
    assert_eq!(v3.role(RoleName::Root).unwrap().keyids, vec![r.keyid().to_string()]);

    std::fs::remove_file(dir.path().join("3.root.json")).unwrap();
    let genuine = hand_root(dir.path(), 2, expires, &[&r], &clerk, &[&r]);
    sign(&genuine, &[], &[PASS, "yes"]).0.unwrap();
}

/// S1 of the 2026-10-27 review: in a root-key handover the incoming key
/// cannot check the predecessor, so a forged one (the real root key plus a
/// rogue, the rogue's online key, signed by the rogue alone) reached the
/// outgoing key's cosign, which took it because it listed that key.
#[test]
fn a_handover_cosign_refuses_a_predecessor_its_key_did_not_sign() {
    let dir = tempfile::tempdir().unwrap();
    let (old_stick, new_stick) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    init(&[old_stick.path()]);
    init(&[new_stick.path()]);
    let (old_file, new_file) = (old_stick.path().join(keyfile::FILE_NAME), new_stick.path().join(keyfile::FILE_NAME));
    let b = stick_signer(&old_file);
    let (x, a) = (Signer::new(PrivateKey::from_bytes([31; 32])).unwrap(), Signer::new(PrivateKey::from_bytes([32; 32])).unwrap());
    let forged = hand_root(dir.path(), 2, "2027-06-01T00:00:00Z", &[&b, &x], &a, &[&x]);

    let mut h = Human::answering(&[PASS, "yes"]);
    run(&args(&["sign", "--key", p(&new_file), "--root", p(&forged), "--out", p(dir.path()), "--root-key", "self"]),
        &mut h, &opts()).unwrap();
    assert!(h.said.contains("nothing here checks that file"), "{}", h.said);
    let v3 = dir.path().join("3.root.json");
    let before = std::fs::read(&v3).unwrap();

    let mut h = Human::answering(&[PASS, "yes"]);
    let e = run(&args(&["cosign", "--key", p(&old_file), "--root", p(&v3), "--previous", p(&forged)]), &mut h, &opts())
        .unwrap_err()
        .to_string();
    assert!(e.contains("is not signed by it"), "{e}");
    assert!(!h.said.contains("Type yes"), "{}", h.said);
    assert_eq!(std::fs::read(&v3).unwrap(), before, "the successor gained a signature");

    // The genuine predecessor, signed by the outgoing key, is co-signed and
    // its hash shown.
    std::fs::remove_file(&v3).unwrap();
    let genuine = hand_root(dir.path(), 2, "2027-06-01T00:00:00Z", &[&b], &a, &[&b]);
    run(&args(&["sign", "--key", p(&new_file), "--root", p(&genuine), "--out", p(dir.path()), "--root-key", "self"]),
        &mut Human::answering(&[PASS, "yes"]), &opts()).unwrap();
    let mut h = Human::answering(&[PASS, "yes"]);
    run(&args(&["cosign", "--key", p(&old_file), "--root", p(&v3), "--previous", p(&genuine)]), &mut h, &opts()).unwrap();
    assert!(h.said.contains("--previous sha256 "), "{}", h.said);
    run(&args(&["verify", "--root", p(&v3), "--previous", p(&genuine)]), &mut Human::default(), &opts()).unwrap();
}

/// S2: one wrong .pub on the stick puts the offline key on an online role.
#[test]
fn sign_refuses_to_merge_the_root_key_and_the_clerk() {
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    init(&[stick.path()]);
    let key_file = stick.path().join(keyfile::FILE_NAME);
    let r = stick_signer(&key_file);
    let clerk = Signer::new(PrivateKey::from_bytes([22; 32])).unwrap();
    let v2 = hand_root(dir.path(), 2, "2027-06-01T00:00:00Z", &[&r], &clerk, &[&r]);
    for extra in [["--clerk", r.key().keyval.public.as_str()], ["--root-key", clerk.key().keyval.public.as_str()]] {
        let mut a = args(&["sign", "--key", p(&key_file), "--root", p(&v2), "--out", p(dir.path())]);
        a.extend(args(&extra));
        let mut h = Human::answering(&[PASS, "yes"]);
        let e = run(&a, &mut h, &opts()).unwrap_err().to_string();
        assert!(e.contains("the root and online keys stay apart"), "{extra:?}: {e}");
        assert!(!dir.path().join("3.root.json").exists());
    }
}

/// F1: the laptop has no NTP; a clock at 2000 wrote a root that expired in 2001.
#[test]
fn a_wrong_laptop_clock_is_caught_and_an_expired_root_never_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let stick = tempfile::tempdir().unwrap();
    init(&[stick.path()]);
    let key_file = stick.path().join(keyfile::FILE_NAME);
    let r = stick_signer(&key_file);
    let clerk = Signer::new(PrivateKey::from_bytes([22; 32])).unwrap();
    let v2 = hand_root(dir.path(), 2, "2027-06-01T00:00:00Z", &[&r], &clerk, &[&r]);
    let y2k = Opts { kdf: CHEAP, now: UNIX_EPOCH + Duration::from_secs(946_684_800) };
    let mut h = Human::answering(&[PASS, "yes", "yes"]);
    let a = args(&["sign", "--key", p(&key_file), "--root", p(&v2), "--out", p(dir.path())]);
    let e = run(&a, &mut h, &y2k).unwrap_err().to_string();
    assert!(e.contains("check the laptop clock"), "{e}");
    assert!(h.said.contains("The laptop clock reads 2000-01-01T00:00:00Z"), "{}", h.said);
    assert!(!dir.path().join("3.root.json").exists());

    let late = Opts { kdf: CHEAP, now: UNIX_EPOCH + Duration::from_secs(1_900_000_000) };
    let mut v = Human::default();
    let e = run(&args(&["verify", "--root", p(&v2)]), &mut v, &late).unwrap_err().to_string();
    assert!(e.contains("does not verify"), "{e}");
    assert!(v.said.contains("EXPIRED"), "{}", v.said);
    let v1 = v1_root(dir.path(), &clerk);
    let seed = dir.path().join("k.seed");
    std::fs::write(&seed, hex::encode([22u8; 32])).unwrap();
    let e = run(&args(&["cosign", "--seed-file", p(&seed), "--root", p(&v2), "--previous", p(&v1)]),
                &mut Human::default(), &late)
        .unwrap_err()
        .to_string();
    assert!(e.contains("not after the laptop clock"), "{e}");
}

/// F3: a root-key signature on a second, different successor is a fork.
#[test]
fn cosign_refuses_a_root_that_does_not_succeed_previous() {
    let dir = tempfile::tempdir().unwrap();
    let online = Signer::new(PrivateKey::from_bytes([11; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let other = tempfile::tempdir().unwrap();
    let r = Signer::new(PrivateKey::from_bytes([24; 32])).unwrap();
    let v3 = hand_root(other.path(), 3, "2027-06-01T00:00:00Z", &[&r], &online, &[&r]);
    let before = std::fs::read(&v3).unwrap();
    let seed = dir.path().join("k.seed");
    std::fs::write(&seed, hex::encode([11u8; 32])).unwrap();
    let mut h = Human::default();
    let e = run(&args(&["cosign", "--seed-file", p(&seed), "--root", p(&v3), "--previous", p(&v1)]), &mut h, &opts())
        .unwrap_err()
        .to_string();
    assert!(e.contains("not the successor of --previous version 1"), "{e}");
    assert_eq!(std::fs::read(&v3).unwrap(), before);
}

/// F2: an init stopped during the paper phase left a key on the stick with
/// no paper backup. The rerun refuses until the partial is removed by hand.
#[test]
fn an_interrupted_init_leaves_no_key_and_the_rerun_completes() {
    let stick = tempfile::tempdir().unwrap();
    let mut h = Human::answering(&[PASS, PASS, ""]);
    let e = run(&args(&["init", "--usb", p(stick.path())]), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("ran out of answers at \"A1: \""), "{e}");
    assert!(!stick.path().join(keyfile::FILE_NAME).exists());
    let partial = stick.path().join(format!("{}.partial", keyfile::FILE_NAME));
    let mut h = Human::default();
    let e = run(&args(&["init", "--usb", p(stick.path())]), &mut h, &opts()).unwrap_err().to_string();
    assert!(e.contains("init never removes a key file") && e.contains(p(&partial)), "{e}");
    assert!(h.asked.is_empty(), "asked {:?} before refusing", h.asked);
    assert!(partial.exists());
    std::fs::remove_file(&partial).unwrap();
    init(&[stick.path()]);
    assert!(stick.path().join(keyfile::FILE_NAME).exists());
    assert_eq!(std::fs::read_dir(stick.path()).unwrap().count(), 1);
}

/// F1: a stick that failed to publish after both sheets read back kept the
/// paper-backed key as a partial, and a rerun of init removed it.
#[test]
fn a_publish_that_fails_after_the_paper_names_the_partial_to_keep() {
    let (s1, s2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let partial = s2.path().join(format!("{}.partial", keyfile::FILE_NAME));
    let mut h = Human::answering(&[PASS, PASS, "", ""]);
    h.copy = true;
    h.plant = Some((format!("B{}", paper::LINES), s2.path().join(keyfile::FILE_NAME)));
    let e = run(&args(&["init", "--usb", p(s1.path()), "--usb", p(s2.path())]), &mut h, &opts())
        .unwrap_err()
        .to_string();
    assert!(e.contains("already exists") && e.contains("by hand with mv"), "{e}");
    assert!(e.contains(p(&partial)), "{e}");

    let mut paper = Human { sheets: h.sheets.clone(), copy: true, ..Human::default() };
    run(&args(&["check", "--paper"]), &mut paper, &opts()).unwrap();
    let mut c = Human::answering(&[PASS]);
    run(&args(&["check", "--key", p(&s1.path().join(keyfile::FILE_NAME))]), &mut c, &opts()).unwrap();
    assert_eq!(keyid_in(&c.said), keyid_in(&paper.said));
    let mut c = Human::answering(&[PASS]);
    run(&args(&["check", "--key", p(&partial)]), &mut c, &opts()).unwrap();
    assert_eq!(keyid_in(&c.said), keyid_in(&paper.said));

    std::fs::remove_file(s2.path().join(keyfile::FILE_NAME)).unwrap();
    let before = std::fs::read(&partial).unwrap();
    let e = run(&args(&["init", "--usb", p(s2.path())]), &mut Human::default(), &opts())
        .unwrap_err()
        .to_string();
    assert!(e.contains("init never removes a key file"), "{e}");
    assert_eq!(std::fs::read(&partial).unwrap(), before);
}

/// A cosign used to show only the new root's roles: a key added to the key
/// list, or a role the table does not name, went out under a root-key
/// signature.
#[test]
fn cosign_refuses_more_than_sign_builds_before_unlocking() {
    let dir = tempfile::tempdir().unwrap();
    let online = Signer::new(PrivateKey::from_bytes([11; 32])).unwrap();
    let v1 = v1_root(dir.path(), &online);
    let r = Signer::new(PrivateKey::from_bytes([24; 32])).unwrap();
    let clerk = Signer::new(PrivateKey::from_bytes([25; 32])).unwrap();
    let extra = Signer::new(PrivateKey::from_bytes([26; 32])).unwrap();
    let mut root = Root::new(2, "2027-06-01T00:00:00Z".into());
    pkg_tuf::enroll(&mut root, RoleName::Root, &r).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut root, role, &clerk).unwrap();
    }
    root.keys.insert(extra.keyid().to_string(), extra.key());
    let v2 = dir.path().join("2.root.json");
    std::fs::write(&v2, r.sign_role(root).unwrap().to_json_bytes().unwrap()).unwrap();
    let before = std::fs::read(&v2).unwrap();
    let mut h = Human::default();
    let e = run(&args(&["cosign", "--paper", "--root", p(&v2), "--previous", p(&v1)]), &mut h, &opts())
        .unwrap_err()
        .to_string();
    assert!(e.contains("is not what sign builds from version 1") && e.contains("the key list"), "{e}");
    assert!(h.asked.is_empty(), "asked {:?} before refusing", h.asked);
    assert_eq!(std::fs::read(&v2).unwrap(), before);
}
