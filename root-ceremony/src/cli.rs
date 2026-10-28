//! The five commands of docs/components/root-ceremony.md.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use pkg_sign::PrivateKey;
use pkg_tuf::{Key, Root, Signed, Signer};
use zeroize::Zeroizing;

use crate::keyfile::{self, KdfParams, KeyFile};
use crate::paper::{self, Sheet};
use crate::rootedit::{self, Change};
use crate::term::Term;
use crate::Error;

pub const USAGE: &str = "\
usage: root-ceremony init   --usb DIR [--usb DIR]
       root-ceremony check  (--key FILE | --paper | --seed-file FILE)
       root-ceremony sign   (--key FILE | --paper) --root FILE [--out DIR]
                            [--clerk PUBKEY|FILE] [--root-key PUBKEY|FILE|self] [--expires-days N]
       root-ceremony cosign (--key FILE | --paper | --seed-file FILE) --root FILE --previous FILE
       root-ceremony verify --root FILE [--previous FILE]
       root-ceremony clerk-new --out FILE
       root-ceremony --version";

const MIN_PASSPHRASE: usize = 12;
const DEFAULT_EXPIRES_DAYS: u32 = 730;
const MAX_EXPIRES_DAYS: u32 = 3650;

/// What a test changes: the KDF cost `init` writes, and the clock.
pub struct Opts {
    pub kdf: KdfParams,
    pub now: SystemTime,
}

#[derive(Default)]
struct Args {
    usb: Vec<PathBuf>,
    key: Option<PathBuf>,
    paper: bool,
    seed_file: Option<PathBuf>,
    root: Option<PathBuf>,
    previous: Option<PathBuf>,
    out: Option<PathBuf>,
    clerk: Option<String>,
    root_key: Option<String>,
    expires_days: Option<u32>,
}

fn usage(msg: impl std::fmt::Display) -> Error {
    Error::Usage(format!("{msg}\n{USAGE}"))
}

fn parse(args: &[String]) -> Result<Args, Error> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| usage(format!("{flag} needs a value")));
        match flag.as_str() {
            "--usb" => a.usb.push(value()?.into()),
            "--key" => a.key = Some(value()?.into()),
            "--paper" => a.paper = true,
            "--seed-file" => a.seed_file = Some(value()?.into()),
            "--root" => a.root = Some(value()?.into()),
            "--previous" => a.previous = Some(value()?.into()),
            "--out" => a.out = Some(value()?.into()),
            "--clerk" => a.clerk = Some(value()?),
            "--root-key" => a.root_key = Some(value()?),
            "--expires-days" => {
                let v = value()?;
                let days: u32 = v.parse().map_err(|_| usage(format!("--expires-days {v}: not a number")))?;
                if !(1..=MAX_EXPIRES_DAYS).contains(&days) {
                    return Err(usage(format!("--expires-days must be 1..={MAX_EXPIRES_DAYS}")));
                }
                a.expires_days = Some(days);
            }
            other => return Err(usage(format!("unknown argument {other}"))),
        }
    }
    Ok(a)
}

/// Refuses every flag `command` does not take, so a misplaced one is never ignored.
fn only(a: &Args, command: &str, allowed: &[&str]) -> Result<(), Error> {
    let given = [
        ("--usb", !a.usb.is_empty()),
        ("--key", a.key.is_some()),
        ("--paper", a.paper),
        ("--seed-file", a.seed_file.is_some()),
        ("--root", a.root.is_some()),
        ("--previous", a.previous.is_some()),
        ("--out", a.out.is_some()),
        ("--clerk", a.clerk.is_some()),
        ("--root-key", a.root_key.is_some()),
        ("--expires-days", a.expires_days.is_some()),
    ];
    match given.iter().find(|(f, set)| *set && !allowed.contains(f)) {
        Some((f, _)) => Err(usage(format!("{command} does not take {f}"))),
        None => Ok(()),
    }
}

fn required<'a>(v: &'a Option<PathBuf>, flag: &str) -> Result<&'a Path, Error> {
    v.as_deref().ok_or_else(|| usage(format!("{flag} is required")))
}

pub fn run(args: &[String], term: &mut dyn Term, opts: &Opts) -> Result<(), Error> {
    let Some((command, rest)) = args.split_first() else {
        return Err(usage("no command given"));
    };
    if command == "--version" || command == "-V" {
        return term.say(&format!("root-ceremony {}", version_stamp::VERSION));
    }
    if command == "--help" || command == "-h" {
        return term.say(USAGE);
    }
    let a = parse(rest)?;
    match command.as_str() {
        "init" => {
            only(&a, "init", &["--usb"])?;
            init(&a.usb, term, opts)
        }
        "check" => {
            only(&a, "check", &["--key", "--paper", "--seed-file"])?;
            let key = unlock(&a, term, true)?;
            term.say(&format!(
                "keyid  {}\npublic {}",
                keyfile::keyid_of(&key)?,
                pkg_sign::encode_pubkey(&key.public_key())
            ))
        }
        "sign" => {
            only(&a, "sign", &["--key", "--paper", "--root", "--out", "--clerk", "--root-key", "--expires-days"])?;
            sign(&a, term, opts)
        }
        "cosign" => {
            only(&a, "cosign", &["--key", "--paper", "--seed-file", "--root", "--previous"])?;
            cosign(&a, term, opts)
        }
        "clerk-new" => {
            only(&a, "clerk-new", &["--out"])?;
            clerk_new(required(&a.out, "--out")?, term)
        }
        "verify" => {
            only(&a, "verify", &["--root", "--previous"])?;
            let bytes = read(required(&a.root, "--root")?)?;
            let prev = load_previous(a.previous.as_deref())?;
            let r = rootedit::report(&bytes, prev.as_ref().map(|(_, r)| r), opts.now)?;
            term.say(&r.text)?;
            if r.verified { Ok(()) } else { Err(Error::Refused("root does not verify".into())) }
        }
        other => Err(usage(format!("unknown command {other}"))),
    }
}

fn init(usb: &[PathBuf], term: &mut dyn Term, opts: &Opts) -> Result<(), Error> {
    if usb.is_empty() {
        return Err(usage("init needs at least one --usb DIR"));
    }
    let targets: Vec<PathBuf> = usb.iter().map(|d| d.join(keyfile::FILE_NAME)).collect();
    // Written here first and renamed into place only once both sheets read
    // back, so a stick never holds a root key that has no paper backup.
    let partials: Vec<PathBuf> =
        usb.iter().map(|d| d.join(format!("{}.partial", keyfile::FILE_NAME))).collect();
    for (dir, file) in usb.iter().zip(&targets) {
        if !dir.is_dir() {
            return Err(Error::Refused(format!("{}: not a directory", dir.display())));
        }
        if file.exists() {
            return Err(Error::Refused(format!(
                "{} already exists; a root key is never overwritten",
                file.display()
            )));
        }
    }
    if usb.len() < 2 {
        term.say("note: one --usb only; the design keeps one stick in each of two places")?;
    }
    for partial in partials.iter().filter(|p| p.exists()) {
        term.say(&format!(
            "removing {}: left by an interrupted run; if both sheets were read back or another \
             stick holds {}, this was a copy of that key",
            partial.display(),
            keyfile::FILE_NAME
        ))?;
        std::fs::remove_file(partial).map_err(Error::io(partial))?;
    }
    let passphrase = loop {
        let p1 = term.ask_secret("Passphrase for the USB copies: ")?;
        let p2 = term.ask_secret("Same passphrase again: ")?;
        let problem = if p1.as_str() != p2.as_str() {
            "the two passphrases differ".to_string()
        } else if p1.chars().count() < MIN_PASSPHRASE {
            format!("the passphrase is shorter than {MIN_PASSPHRASE} characters")
        } else {
            break p1;
        };
        if !term.interactive() {
            return Err(Error::Refused(problem));
        }
        term.say(&format!("{problem}; again."))?;
    };

    let (_, key) = pkg_sign::generate();
    let keyid = keyfile::keyid_of(&key)?;
    term.say("Deriving the passphrase key; this takes a few seconds.")?;
    let text = keyfile::seal(&key, passphrase.as_bytes(), opts.kdf)?.to_text();
    for file in &partials {
        write_atomic(file, text.as_bytes(), false, 0o600)?;
        if read(file)? != text.as_bytes() {
            return Err(Error::Refused(format!("{}: reads back different bytes", file.display())));
        }
    }
    let reopened = KeyFile::parse(&String::from_utf8_lossy(&read(&partials[0])?))?.open(passphrase.as_bytes())?;
    if reopened.as_bytes() != key.as_bytes() {
        return Err(Error::Refused("the written key file does not decrypt to the key".into()));
    }
    term.say(&format!("Wrote and re-read {} key file(s).", targets.len()))?;

    let (a, b) = paper::split(key.as_bytes());
    for (sheet, share) in [(Sheet::A, &a), (Sheet::B, &b)] {
        term.clear()?;
        term.say(&paper::render(sheet, share, &keyid))?;
        term.ask(&format!("Copy sheet {} by hand, then press Enter. ", sheet.letter()))?;
        term.clear()?;
        term.say(&format!("Type sheet {} back from your copy, one line per prompt.", sheet.letter()))?;
        for line in 1..=paper::LINES {
            loop {
                let typed = term.ask(&format!("{}{line}: ", sheet.letter()))?;
                let problem = match paper::parse_line(sheet, line, &typed) {
                    Ok(bytes) if bytes == paper::line_bytes(share, line) => break,
                    Ok(_) => format!("sheet {} line {line} is not what was shown", sheet.letter()),
                    Err(e) => e.to_string(),
                };
                if !term.interactive() {
                    return Err(Error::Share(problem));
                }
                term.say(&format!("{problem}; check the copy and type it again."))?;
            }
        }
    }
    for (partial, file) in partials.iter().zip(&targets) {
        if let Err(e) = publish(partial, file, false) {
            return Err(stranded(e, &partials));
        }
    }
    term.clear()?;
    term.say(&format!(
        "Root key created.\nkeyid  {keyid}\npublic {}\nBoth sheets read back. Store one stick and one sheet in each place.",
        pkg_sign::encode_pubkey(&key.public_key())
    ))
}

/// Both sheets were read back, so every partial left holds the key on them:
/// a rerun of init would remove it.
fn stranded(e: Error, partials: &[PathBuf]) -> Error {
    let left: Vec<String> = partials.iter().filter(|p| p.exists()).map(|p| p.display().to_string()).collect();
    Error::Refused(format!(
        "{e}\nBoth sheets were read back, so the key is on paper. Each of these holds that same \
         key: rename it to {} by hand with mv, do not rerun init, which removes it:\n  {}",
        keyfile::FILE_NAME,
        left.join("\n  ")
    ))
}

/// The seed goes to the file only, in the dispatcher's `<repo>.seed` format.
fn clerk_new(out: &Path, term: &mut dyn Term) -> Result<(), Error> {
    let mut pub_path = out.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_path = PathBuf::from(pub_path);
    for p in [out, pub_path.as_path()] {
        if p.exists() {
            return Err(Error::Refused(format!("{} already exists; a key is never overwritten", p.display())));
        }
    }
    let (public, key) = pkg_sign::generate();
    let mut seed = Zeroizing::new(hex::encode(key.as_bytes()));
    seed.push('\n');
    write_atomic(out, seed.as_bytes(), false, 0o600)?;
    write_atomic(&pub_path, format!("{}\n", pkg_sign::encode_pubkey(&public)).as_bytes(), false, 0o644)?;
    term.say(&format!(
        "Wrote a clerk seed to {} and its public key to {}.\nkeyid  {}\npublic {}",
        out.display(),
        pub_path.display(),
        keyfile::keyid_of(&key)?,
        pkg_sign::encode_pubkey(&public)
    ))
}

fn unlock(a: &Args, term: &mut dyn Term, seed_file_ok: bool) -> Result<PrivateKey, Error> {
    let sources = usize::from(a.key.is_some()) + usize::from(a.paper) + usize::from(a.seed_file.is_some());
    if sources != 1 {
        let which = if seed_file_ok { "--key, --paper or --seed-file" } else { "--key or --paper" };
        return Err(usage(format!("give exactly one of {which}")));
    }
    if let Some(path) = &a.key {
        let file = KeyFile::parse(&String::from_utf8_lossy(&read(path)?))?;
        term.say(&format!("Key file for keyid {}.", file.keyid))?;
        let passphrase = term.ask_secret("Passphrase: ")?;
        return file.open(passphrase.as_bytes());
    }
    if let Some(path) = &a.seed_file {
        let raw = Zeroizing::new(read(path)?);
        let text = Zeroizing::new(String::from_utf8_lossy(&raw).trim().to_string());
        return Ok(PrivateKey::from_seed_hex(&text)?);
    }
    let a_share = read_sheet(term, Sheet::A)?;
    let b_share = read_sheet(term, Sheet::B)?;
    let seed = paper::join(&a_share, &b_share);
    Ok(PrivateKey::from_seed_slice(seed.as_slice())?)
}

fn read_sheet(term: &mut dyn Term, sheet: Sheet) -> Result<Zeroizing<[u8; 32]>, Error> {
    term.say(&format!("Type sheet {}, one line per prompt.", sheet.letter()))?;
    let mut share = Zeroizing::new([0u8; 32]);
    for line in 1..=paper::LINES {
        let bytes = loop {
            let typed = term.ask(&format!("{}{line}: ", sheet.letter()))?;
            match paper::parse_line(sheet, line, &typed) {
                Ok(bytes) => break bytes,
                Err(e) if term.interactive() => term.say(&format!("{e}; type it again."))?,
                Err(e) => return Err(e),
            }
        };
        share[(line - 1) * 4..line * 4].copy_from_slice(&bytes);
    }
    Ok(share)
}

fn load_root(path: &Path) -> Result<(Vec<u8>, Root), Error> {
    let bytes = read(path)?;
    let root = pkg_tuf::verify_root(&bytes, None)?;
    Ok((bytes, root))
}

fn load_previous(path: Option<&Path>) -> Result<Option<(Vec<u8>, Root)>, Error> {
    path.map(load_root).transpose()
}

/// 64 hex characters, or a file holding them (`clerk-new`'s `.pub`).
fn parse_key(flag: &str, value: &str) -> Result<Key, Error> {
    let looks_hex = value.trim().len() == 64 && value.trim().bytes().all(|b| b.is_ascii_hexdigit());
    let hex = if looks_hex {
        value.to_string()
    } else {
        String::from_utf8(read(Path::new(value))?)
            .map_err(|_| usage(format!("{flag}: {value} is not a text file holding a key")))?
    };
    let key = Key::ed25519(hex.trim().to_ascii_lowercase());
    key.check_ed25519()
        .map_err(|e| usage(format!("{flag}: not an Ed25519 public key: {e}")))?;
    Ok(key)
}

fn confirm(term: &mut dyn Term, question: &str) -> Result<(), Error> {
    let answer = term.ask(&format!("{question} Type yes to sign: "))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err(Error::Refused("not signed".into()))
    }
}

enum RootKeyArg {
    SelfKey,
    Key(Key),
}

fn sign(a: &Args, term: &mut dyn Term, opts: &Opts) -> Result<(), Error> {
    let root_path = required(&a.root, "--root")?;
    let (prev_bytes, prev) = load_root(root_path)?;
    let out_dir = match &a.out {
        Some(dir) => dir.as_path(),
        None => dir_of(root_path),
    };
    let out = out_dir.join(format!("{}.root.json", prev.version.saturating_add(1)));
    if out.exists() {
        return Err(Error::Refused(format!("{} already exists", out.display())));
    }
    // Both parsed before the passphrase, so a bad key file is reported first.
    let clerk = a.clerk.as_deref().map(|h| parse_key("--clerk", h)).transpose()?;
    let root_key_arg = match a.root_key.as_deref() {
        None => None,
        Some("self") => Some(RootKeyArg::SelfKey),
        Some(h) => Some(RootKeyArg::Key(parse_key("--root-key", h)?)),
    };
    let signer = Signer::new(unlock(a, term, false)?)?;
    let root_key = root_key_arg.map(|r| match r {
        RootKeyArg::SelfKey => signer.key(),
        RootKeyArg::Key(k) => k,
    });
    let prev_root_ids = rootedit::root_keyids(&prev)?;
    let is_root_now = prev_root_ids.iter().any(|k| k == signer.keyid());
    let becomes_root = root_key.as_ref().is_some_and(|k| pkg_tuf::keyid_for(k).is_ok_and(|id| id == signer.keyid()));
    if !is_root_now && !becomes_root {
        return Err(Error::Refused(format!(
            "key {} is not a root key of version {} and is not being made one; wrong stick?",
            signer.keyid(),
            prev.version
        )));
    }
    // The predecessor comes off the build host, which may be the reason for
    // this ceremony: one that lists this key but is not signed by it was
    // made by whoever holds the other key it lists.
    if is_root_now {
        if !rootedit::signed_by(&prev_bytes, &signer.key())? {
            return Err(Error::Refused(format!(
                "{} lists key {} as a root key but is not signed by it, as every version since the \
                 cutover is; this is not the published version {}",
                root_path.display(),
                rootedit::short(signer.keyid()),
                prev.version
            )));
        }
        let others: Vec<&str> =
            prev_root_ids.iter().filter(|k| *k != signer.keyid()).map(|k| rootedit::short(k)).collect();
        if !others.is_empty() && root_key.is_none() {
            return Err(Error::Refused(format!(
                "version {}'s root role also lists {}; pass --root-key to name version {}'s root key",
                prev.version,
                others.join(", "),
                prev.version.saturating_add(1)
            )));
        }
    }
    // A key taking over the root role cannot check the predecessor: only the
    // outgoing key's cosign can, and the online roles are copied
    // from it unless --clerk names them.
    let unchecked = !is_root_now && clerk.is_none();
    let expires = rootedit::expires_after(opts.now, a.expires_days.unwrap_or(DEFAULT_EXPIRES_DAYS));
    let next = rootedit::next_root(&prev, &Change { clerk, root_key }, expires)?;
    term.say(&format!(
        "--root    sha256 {} (compare with the one written down last time)",
        sha256_hex(&prev_bytes)
    ))?;
    term.say(&rootedit::describe_change(&prev, &next))?;
    if next.role(pkg_tuf::RoleName::Targets)?.keyids != prev.role(pkg_tuf::RoleName::Targets)?.keyids {
        term.say(
            "A clerk rotation: do not advance the anchors. pkg-repo-sandcastle and the images keep \
             shipping the root they ship now, and clients walk forward to this one. An advanced \
             anchor stops trusting every older clerk on each system that installs it \
             (docs/design/trust.md, Published manifests).",
        )?;
    }
    if unchecked {
        term.say(&format!(
            "This key is not a root key of {}, so nothing here checks that file: the online keys \
             are copied from it as is. Compare its sha256 above; the outgoing key's cosign \
             refuses a forged one.",
            root_path.display()
        ))?;
    }
    term.say(&format!("The laptop clock reads {}; compare it with a watch.", pkg_tuf::format_expires(opts.now)))?;
    let earlier = match (pkg_tuf::parse_expires(&next.expires), pkg_tuf::parse_expires(&prev.expires)) {
        (Ok(n), Ok(p)) => n < p,
        _ => true,
    };
    if earlier {
        let answer = term.ask(&format!(
            "Version {} would expire before version {} does. If the clock is right, type earlier: ",
            next.version, prev.version
        ))?;
        if answer.trim() != "earlier" {
            return Err(Error::Refused("not signed: check the laptop clock".into()));
        }
    }
    confirm(term, &format!("Sign version {} with key {}?", next.version, rootedit::short(signer.keyid())))?;
    let bytes = signer.sign_role(next)?.to_json_bytes()?;
    write_new(&out, &bytes)?;
    let report = rootedit::report(&read(&out)?, Some(&prev), opts.now)?;
    term.say(&format!("Wrote {}.\n{}", out.display(), report.text))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn cosign(a: &Args, term: &mut dyn Term, opts: &Opts) -> Result<(), Error> {
    let path = required(&a.root, "--root")?;
    let prev_path = required(&a.previous, "--previous")?;
    let env = Signed::<Root>::parse(&read(path)?)?;
    let (prev_bytes, prev) = load_root(prev_path)?;
    // A root-key signature on a second, different successor is a fork.
    if prev.version.checked_add(1) != Some(env.signed.version) {
        return Err(Error::Refused(format!(
            "{} is version {}, not the successor of --previous version {}",
            path.display(),
            env.signed.version,
            prev.version
        )));
    }
    rootedit::check_successor(&prev, &env.signed)?;
    if pkg_tuf::parse_expires(&env.signed.expires).map_or(true, |at| at <= opts.now) {
        return Err(Error::Refused(format!(
            "{} expires {}, which is not after the laptop clock {}",
            path.display(),
            env.signed.expires,
            pkg_tuf::format_expires(opts.now)
        )));
    }
    let signer = Signer::new(unlock(a, term, true)?)?;
    if env.signatures.iter().any(|s| s.keyid == signer.keyid()) {
        return Err(Error::Refused(format!("{} is already signed by {}", path.display(), signer.keyid())));
    }
    let prev_ids = rootedit::root_keyids(&prev)?;
    // The predecessor comes off the build host. This signature is what
    // makes clients take the successor, so a --previous that lists this
    // key without carrying its signature is not the published version.
    if prev_ids.iter().any(|k| k == signer.keyid()) && !rootedit::signed_by(&prev_bytes, &signer.key())? {
        return Err(Error::Refused(format!(
            "{} lists key {} as a root key but is not signed by it, as every version since the \
             cutover is; this is not the published version {}",
            prev_path.display(),
            rootedit::short(signer.keyid()),
            prev.version
        )));
    }
    let mut useful = rootedit::root_keyids(&env.signed)?;
    useful.extend(prev_ids);
    if !useful.iter().any(|k| k == signer.keyid()) {
        return Err(Error::Refused(format!(
            "key {} is not a root key of {} or of --previous; its signature would count for nothing",
            signer.keyid(),
            path.display()
        )));
    }
    term.say(&format!(
        "--previous sha256 {} (compare with the one written down last time)",
        sha256_hex(&prev_bytes)
    ))?;
    term.say(&rootedit::describe_change(&prev, &env.signed))?;
    term.say(&rootedit::report(&env.to_json_bytes()?, Some(&prev), opts.now)?.text)?;
    confirm(term, &format!("Add a signature by key {}?", rootedit::short(signer.keyid())))?;
    let bytes = signer.cosign(env)?.to_json_bytes()?;
    replace(path, &bytes)?;
    let report = rootedit::report(&read(path)?, Some(&prev), opts.now)?;
    term.say(&format!("Wrote {}.\n{}", path.display(), report.text))
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(Error::io(path))
}

/// tmp + fsync + rename + directory fsync; unless `may_exist`, an existing
/// target is refused. The tmp goes on every error path.
fn write_atomic(path: &Path, bytes: &[u8], may_exist: bool, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let tmp = PathBuf::from(name);
    let mut f = match File::options().write(true).create_new(true).mode(mode).open(&tmp) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Error::Refused(format!(
                "{} exists, left by an interrupted run; remove it and run again",
                tmp.display()
            )));
        }
        Err(e) => return Err(Error::io(&tmp)(e)),
    };
    let result = f
        .write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(Error::io(&tmp))
        .and_then(|_| {
            drop(f);
            publish(&tmp, path, may_exist)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn dir_of(path: &Path) -> &Path {
    path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Rename `from` onto `to`, refusing an existing `to` atomically unless
/// `may_exist`, then fsync the directory.
fn publish(from: &Path, to: &Path, may_exist: bool) -> Result<(), Error> {
    let dir = dir_of(to);
    if may_exist {
        std::fs::rename(from, to).map_err(Error::io(to))?;
    } else {
        rename_noreplace(from, to)?;
    }
    File::open(dir).and_then(|d| d.sync_all()).map_err(Error::io(dir))
}

/// renameat2(RENAME_NOREPLACE), which vfat and exfat sticks support too;
/// a filesystem without it falls back to check-then-rename.
#[allow(unsafe_code)]
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), Error> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| usage("a path holds a NUL"));
    let (cf, ct) = (c(from)?, c(to)?);
    // SAFETY: two NUL-terminated paths that outlive the call.
    let rc = unsafe {
        libc::renameat2(libc::AT_FDCWD, cf.as_ptr(), libc::AT_FDCWD, ct.as_ptr(), libc::RENAME_NOREPLACE)
    };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EEXIST) => Err(Error::Refused(format!("{} already exists", to.display()))),
        Some(libc::EINVAL) | Some(libc::ENOSYS) if !to.exists() => {
            std::fs::rename(from, to).map_err(Error::io(to))
        }
        Some(libc::EINVAL) | Some(libc::ENOSYS) => {
            Err(Error::Refused(format!("{} already exists", to.display())))
        }
        _ => Err(Error::io(to)(e)),
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write_atomic(path, bytes, false, 0o644)
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write_atomic(path, bytes, true, 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_refuses_an_existing_target_and_leaves_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("3.root.json");
        std::fs::write(&target, "old").unwrap();
        let e = write_atomic(&target, b"new", false, 0o644).unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        assert!(!dir.path().join("3.root.json.tmp").exists());
        write_atomic(&target, b"new", true, 0o644).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
    }

    #[test]
    fn write_atomic_names_a_stale_tmp_from_an_interrupted_run() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("3.root.json");
        std::fs::write(dir.path().join("3.root.json.tmp"), "half").unwrap();
        let e = write_atomic(&target, b"new", false, 0o644).unwrap_err().to_string();
        assert!(e.contains("3.root.json.tmp exists, left by an interrupted run"), "{e}");
        assert!(!target.exists());
    }

    /// F4: the tmp name used to replace the extension, so `x.tmp` was its own tmp.
    #[test]
    fn write_atomic_writes_a_target_that_ends_in_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("x.tmp");
        write_atomic(&target, b"seed", false, 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "seed");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_bare_file_name_lives_in_the_current_directory() {
        assert_eq!(dir_of(Path::new("2.root.json")), Path::new("."));
        assert_eq!(dir_of(Path::new("out/2.root.json")), Path::new("out"));
        assert_eq!(dir_of(Path::new("/media/stick/root.key")), Path::new("/media/stick"));
        assert_eq!(dir_of(Path::new("/")), Path::new("."));
    }

    #[test]
    fn write_atomic_reports_a_missing_directory_as_itself() {
        let dir = tempfile::tempdir().unwrap();
        let e = write_atomic(&dir.path().join("gone/3.root.json"), b"new", false, 0o644).unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e}");
        assert!(!e.to_string().contains("interrupted run"), "{e}");
    }

    /// A kernel without renameat2, as an old one or a seccomp profile has it.
    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)]
    fn without_renameat2<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|s| {
            s.spawn(|| {
                let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt, jf, k };
                let filter = [
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
                    op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, libc::SYS_renameat2 as u32),
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
                ];
                let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
                // SAFETY: the prctls bind only this thread; the filter answers the probe.
                unsafe {
                    assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
                    assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog), 0);
                    assert_eq!(libc::syscall(libc::SYS_renameat2, 0, 0, 0, 0, 0), -1);
                }
                assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENOSYS));
                f()
            })
            .join()
            .unwrap()
        })
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn without_renameat2_publish_checks_then_renames() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "raced").unwrap();
        let e = without_renameat2(|| publish(&from, &to, false)).unwrap_err();
        assert!(matches!(e, Error::Refused(_)) && e.to_string().contains("already exists"), "{e}");
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "raced");
        std::fs::remove_file(&to).unwrap();
        without_renameat2(|| publish(&from, &to, false)).unwrap();
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
        assert!(!from.exists());
    }

    #[test]
    fn publish_never_replaces_a_target_that_appeared_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "raced").unwrap();
        let e = publish(&from, &to, false).unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "raced");
    }
}
