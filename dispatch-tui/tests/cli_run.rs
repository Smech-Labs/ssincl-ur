//! The CLI verbs in-process against a fake daemon, asserting what they print and how they exit.

mod common;

use common::sha256_hex;
use dispatch_tui::cli::{self, Io};
use dispatch_tui::client::{
    Converge, InFlight, LayoutApi, MaintApi, RepoCreate, RepoPatch, RoundOutcome, Snapshot,
};
use dispatch_tui::error::Error;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct Daemon {
    json: String,
    jobs: Vec<InFlight>,
    down: bool,
    deaf: bool,
    refuse: Option<&'static str>,
    calls: RefCell<Vec<String>>,
}

impl Daemon {
    fn new(json: impl Into<String>) -> Daemon {
        Daemon {
            json: json.into(),
            jobs: Vec::new(),
            down: false,
            deaf: false,
            refuse: None,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn call(&self, verb: &'static str, line: String) -> Result<Snapshot, Error> {
        self.calls.borrow_mut().push(line);
        if self.refuse == Some(verb) {
            return Err(Error::Api {
                method: "FAKE".into(),
                path: verb.into(),
                status: 409,
                body: format!("{verb} refused\x1b[2J"),
            });
        }
        self.snapshot()
    }
}

impl LayoutApi for Daemon {
    fn snapshot(&self) -> Result<Snapshot, Error> {
        if self.down {
            return Err(Error::Mint("daemon down".into()));
        }
        Ok(serde_json::from_str(&self.json).expect("fixture parses"))
    }

    fn reload_trust(&self) -> Result<Snapshot, Error> {
        let mut snap = self.snapshot()?;
        if !self.deaf {
            for r in &mut snap.repos {
                if let Some(p) = &r.trust.signing_key_path {
                    r.trust.has_signing_key = Path::new(p).exists();
                }
            }
        }
        Ok(snap)
    }

    fn install_root(&self, repo: &str, root: &[u8]) -> Result<dispatch_tui::client::RootInstalled, Error> {
        self.call("install-root", format!("install-root {repo}"))?;
        let r = pkg_tuf::verify_root(root, None).expect("the plan sent a valid root");
        Ok(dispatch_tui::client::RootInstalled {
            repo: repo.to_string(),
            version: r.version,
            sha256: "ab".repeat(32),
            expires: r.expires,
            public: false,
        })
    }
}

impl MaintApi for Daemon {
    fn as_layout(&self) -> &dyn LayoutApi {
        self
    }
    fn in_flight(&self) -> Result<Vec<InFlight>, Error> {
        Ok(self.jobs.clone())
    }
    fn converge_status(&self) -> Result<Vec<Converge>, Error> {
        Ok(Vec::new())
    }
    fn patch_repo(&self, name: &str, _: &RepoPatch, force: bool) -> Result<Snapshot, Error> {
        self.call("patch", format!("patch {name} force={force}"))
    }
    fn delete_repo(&self, name: &str, force: bool) -> Result<Snapshot, Error> {
        self.call("delete", format!("delete {name} force={force}"))
    }
    fn create_repo(&self, new: &RepoCreate) -> Result<Snapshot, Error> {
        self.call("create", format!("create {}", new.name))
    }
    fn round(&self, registry: &str, s1: &str, s2: &str) -> Result<RoundOutcome, Error> {
        self.call("round", format!("round {registry} {s1} {s2}"))?;
        Ok(RoundOutcome::FixedPoint {
            total: 1,
            attestation: PathBuf::from("/repos/tip/attestations/01TEST.toml"),
        })
    }
    fn cancel_run(&self, run: &str) -> Result<(), Error> {
        self.call("cancel", format!("cancel {run}")).map(|_| ())
    }
}

struct Ran {
    code: ExitCode,
    out: String,
    err: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.code == ExitCode::SUCCESS
    }
}

fn run(args: &[&str], api: &Daemon, layout: &deploy_env::Layout) -> Ran {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::run(
        &args,
        api,
        layout,
        &mut Io {
            out: &mut out,
            err: &mut err,
        },
    );
    let ran = Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    };
    for s in [&ran.out, &ran.err] {
        assert!(!s.bytes().any(|b| b < 0x20 && b != b'\n'), "{s:?}");
    }
    ran
}

fn repo_json(name: &str, realizes: Option<&str>, floor: Option<&str>, key: &str) -> String {
    let f = |o: Option<&str>| o.map_or("null".to_string(), |v| format!("\"{v}\""));
    format!(
        r#"{{"name":"{name}","root":"/repos/{name}","kind":"native",
            "realizes":{},"primary":{},"scratch_floor":false,"buildroot_repo":{},
            "watch":{{"upstream":true,"cve":true,"bump":true,"malware":true}},
            "trust":{{"trust_root_path":"/t/{name}.json",{key}}}}}"#,
        f(realizes),
        realizes.is_some(),
        f(floor)
    )
}

fn snapshot(repos: &[String]) -> String {
    format!(r#"{{"registries":[],"repos":[{}]}}"#, repos.join(","))
}

fn keyed() -> &'static str {
    r#""has_signing_key":true,"trust_root_present":true"#
}

fn empty_layout() -> (tempfile::TempDir, deploy_env::Layout) {
    let d = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(d.path());
    std::fs::create_dir_all(layout.topology().parent().unwrap()).unwrap();
    std::fs::create_dir_all(layout.config_file("x").parent().unwrap()).unwrap();
    std::fs::write(layout.topology(), "").unwrap();
    (d, layout)
}

fn job(repo: &str, run: &str) -> InFlight {
    InFlight {
        job_id: format!("job-{run}"),
        run_id: run.to_string(),
        repo: repo.to_string(),
        recipe: "zstd".to_string(),
        state: "running".to_string(),
    }
}

#[test]
fn root_is_taken_from_anywhere_and_needs_a_value() {
    let mut a: Vec<String> = ["status", "--root", "/srv", "--yes"].map(String::from).to_vec();
    assert_eq!(cli::take_root(&mut a), Ok(Some(PathBuf::from("/srv"))));
    assert_eq!(a, ["status", "--yes"]);
    assert_eq!(cli::take_root(&mut a), Ok(None));
    let mut a = vec!["status".to_string(), "--root".to_string()];
    assert_eq!(cli::take_root(&mut a), Err("--root needs a path".to_string()));
}

#[test]
fn anchor_advance_checks_its_arguments_and_needs_a_repo_with_an_anchor() {
    let (_d, l) = empty_layout();
    let api = Daemon::new(snapshot(&[]));
    for (args, want) in [
        (&["anchor-advance"][..], "anchor-advance needs <repo> <version>"),
        (&["anchor-advance", "Base"][..], "anchor-advance needs <repo> <version>"),
        (&["anchor-advance", "Base", "next"][..], "'next' is not a root version"),
        (&["anchor-advance", "Base", "2", "--yes"][..], "--yes"),
        (&["anchor-advance", "Base", "v2"][..], "the sweep has no repo named Base"),
    ] {
        let r = run(args, &api, &l);
        assert!(!r.ok(), "{args:?}");
        assert!(r.err.contains(want), "{args:?}: {}", r.err);
        assert!(r.out.is_empty(), "{args:?}: {}", r.out);
    }
    assert!(api.calls().is_empty());
}

#[test]
fn version_help_and_unknown_verbs() {
    let (_d, l) = empty_layout();
    let api = Daemon::new(snapshot(&[]));
    let r = run(&["version"], &api, &l);
    assert!(r.ok() && r.out.starts_with("dispatch-tui "), "{}", r.out);
    for h in ["help", "-h", "--help"] {
        assert!(run(&[h], &api, &l).out.starts_with("usage: dispatch-tui"));
    }
    let r = run(&["frob\x1b[2J"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("unknown command 'frob?[2J'"), "{}", r.err);
    let r = run(&[], &api, &l);
    assert!(!r.ok() && r.err.starts_with("usage:"), "{}", r.err);
    for v in ["provision", "detach", "delete-repo", "cancel", "quiesce", "resume"] {
        let flag = if v == "provision" { "--force" } else { "--yes" };
        let r = run(&[v, flag], &api, &l);
        if v == "provision" {
            assert!(r.err.contains("provision does not take --force"), "{}", r.err);
            continue;
        }
        assert!(!r.ok());
        assert!(r.err.contains(&format!("{v} needs a repo name")), "{v}: {}", r.err);
    }
    assert!(api.calls().is_empty());
}

#[test]
fn status_prints_one_row_per_repo_sorted_and_fails_when_the_daemon_is_down() {
    let (_d, l) = empty_layout();
    let anchor = l.pkg_trust_root("Alpha");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::write(&anchor, r#"{"signed":{"version":3},"signatures":[]}"#).unwrap();
    let mirror = repo_json("Mirror", None, None, r#""has_signing_key":false,"trust_root_present":false"#)
        .replace(r#""kind":"native","#, r#""kind":"federated","url":"https://peer/r","#);
    let api = Daemon::new(snapshot(&[
        repo_json("Zeta", None, None, r#""has_signing_key":false,"trust_root_present":false"#),
        repo_json("Alpha", Some("base"), Some("Buildroot-8.5"), keyed()),
        mirror,
    ]));
    let r = run(&["status"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    let lines: Vec<&str> = r.out.lines().collect();
    assert!(lines[0].starts_with("REPO") && lines[0].ends_with("ANCHOR"), "{}", r.out);
    assert!(lines[1].starts_with("Alpha") && lines[1].contains("base"), "{}", r.out);
    assert!(lines[1].contains("Buildroot-8.5") && lines[1].contains("ready"), "{}", r.out);
    // A native repo reads its clients' /etc/pkg anchor, not the daemon's
    // trust_root_present, and only a mirror's missing anchor is a fault.
    assert!(lines[1].ends_with(" v3"), "{}", r.out);
    assert!(lines[2].starts_with("Mirror") && lines[2].ends_with("missing"), "{}", r.out);
    assert!(lines[3].starts_with("Zeta") && lines[3].ends_with(" none"), "{}", r.out);
    assert!(lines[3].contains(" -  "), "{}", r.out);

    let down = Daemon {
        down: true,
        ..Daemon::new(snapshot(&[]))
    };
    for verb in [&["status"][..], &["reload"], &["maint"], &["provision", "Alpha"], &["detach", "Alpha"]] {
        let r = run(verb, &down, &l);
        assert!(!r.ok(), "{verb:?}");
        assert!(r.err.starts_with("dispatch-tui: "), "{verb:?}: {}", r.err);
    }
}

fn unkeyed(dir: &Path, name: &str) -> String {
    repo_json(
        name,
        Some("buildroot"),
        Some("Buildroot-4.5"),
        &format!(
            r#""has_signing_key":false,"trust_root_present":false,"signing_key_path":"{}/{name}.seed""#,
            dir.display()
        ),
    )
}

#[test]
fn provision_writes_the_seed_and_reload_counts_the_keyed_repos() {
    let (_d, l) = empty_layout();
    let keys = tempfile::tempdir().unwrap();
    let api = Daemon::new(snapshot(&[unkeyed(keys.path(), "Buildroot-5.1")]));

    let r = run(&["reload"], &api, &l);
    assert!(r.ok());
    assert_eq!(r.out, "reload-trust ok; 0/1 repos keyed\n");

    let r = run(&["provision", "Buildroot-5.1"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.err.starts_with("provision Buildroot-5.1: write "), "{}", r.err);
    assert!(r.out.starts_with("Buildroot-5.1 keyed; pubkey "), "{}", r.out);
    assert!(keys.path().join("Buildroot-5.1.seed").exists());

    let r = run(&["reload"], &api, &l);
    assert_eq!(r.out, "reload-trust ok; 1/1 repos keyed\n");

    let r = run(&["provision", "Nowhere"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("Nowhere"), "{}", r.err);
}

#[test]
fn provision_fails_when_the_daemon_does_not_pick_the_seed_up() {
    let (_d, l) = empty_layout();
    let keys = tempfile::tempdir().unwrap();
    let api = Daemon {
        deaf: true,
        ..Daemon::new(snapshot(&[unkeyed(keys.path(), "Buildroot-5.1")]))
    };
    let r = run(&["provision", "Buildroot-5.1"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("but the daemon still reports no key for Buildroot-5.1"), "{}", r.err);
}

fn routing() -> Daemon {
    Daemon::new(snapshot(&[
        repo_json("Buildroot-8.5", None, None, keyed()),
        repo_json("Sandcastle-Base", Some("base"), Some("Buildroot-8.5"), keyed()),
        repo_json("Sandcastle-Common", Some("common"), Some("Sandcastle-Base"), keyed()),
    ]))
}

#[test]
fn maint_lists_routing_jobs_and_who_floors_on_whom() {
    let (_d, l) = empty_layout();
    let mut api = routing();
    api.jobs = vec![job("Sandcastle-Base", "r1"), job("Sandcastle-Base", "r2")];
    let r = run(&["maint"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    let lines: Vec<&str> = r.out.lines().collect();
    assert!(lines[0].starts_with("REPO") && lines[0].ends_with("FLOOR FOR"), "{}", r.out);
    assert!(lines[1].starts_with("Buildroot-8.5"), "{}", r.out);
    assert!(lines[1].ends_with("Sandcastle-Base"), "{}", r.out);
    let base = lines[2];
    assert!(base.starts_with("Sandcastle-Base") && base.contains(" yes "), "{base}");
    assert!(base.contains(" on ") && base.contains(" 2 "), "{base}");
    assert!(base.ends_with("Sandcastle-Common"), "{base}");
    assert!(lines[3].ends_with(" -"), "{}", r.out);
}

#[test]
fn a_maint_verb_prints_its_plan_and_runs_only_with_yes() {
    let (_d, l) = empty_layout();
    let api = routing();
    let r = run(&["quiesce", "Sandcastle-Common"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("nothing done. add --yes to run it."), "{}", r.out);
    assert!(api.calls().is_empty());

    let r = run(&["quiesce", "--yes", "Sandcastle-Common"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert_eq!(api.calls(), ["patch Sandcastle-Common force=false"]);
    assert!(!r.out.contains("(forced)"), "{}", r.out);

    let r = run(&["detach", "Nowhere"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("not in the topology"), "{}", r.err);
}

#[test]
fn a_gated_maint_verb_needs_force_and_says_which_runs_block_it() {
    let (_d, l) = empty_layout();
    let mut api = routing();
    api.jobs = vec![job("Sandcastle-Common", "r7")];

    let r = run(&["delete-repo", "Sandcastle-Common"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("the converge gate will refuse this: 1 job(s) in flight"), "{}", r.out);
    assert!(r.out.contains("Sandcastle-Common zstd (run r7)"), "{}", r.out);
    assert!(r.out.contains("add --force to override the gate"), "{}", r.out);

    let r = run(&["delete-repo", "Sandcastle-Common", "--yes"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("refusing to run a gated change without --force"), "{}", r.err);
    assert!(api.calls().is_empty());

    let r = run(&["delete-repo", "Sandcastle-Common", "--yes", "--force"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(!r.out.contains("add --force"), "{}", r.out);
    assert!(r.out.contains("(forced)"), "{}", r.out);
    assert_eq!(api.calls(), ["delete Sandcastle-Common force=true"]);

    let api = Daemon {
        refuse: Some("delete"),
        ..api
    };
    let r = run(&["delete-repo", "Sandcastle-Common", "--yes", "--force"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("delete refused?[2J"), "{}", r.err);
}

fn manifest(name: &str, payload: &str) -> pkg_format::Manifest {
    let sha = sha256_hex(payload.as_bytes());
    let file = common::regular(&format!("/usr/bin/{name}"), 0o755, sha.clone(), 1);
    common::manifest(name, "bin", "1.0", 1, sha, vec![file])
}

fn round(l: &deploy_env::Layout, repo: &str, at: &str, m: &pkg_format::Manifest) {
    let dir = l.repos().join(repo).join(at);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), pkg_format::write(m)).unwrap();
}

#[test]
fn compare_localizes_content_and_names_duplicates() {
    let (_d, l) = empty_layout();
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        round(&l, r, "pkgs/zstd/bin/1.0/1/x86_64", &manifest("zstd", "z"));
        round(&l, r, "pkgs/perl/bin/1.0/1/x86_64", &manifest("perl", "p"));
    }
    round(&l, "Buildroot-9.3", "pkgs/perl/bin/1.0/1/x86_64", &manifest("perl", "p2"));
    round(&l, "Buildroot-9.2", "pkgs/zzz/bin/1.0/1/x86_64", &manifest("zstd", "other"));
    let api = Daemon::new(snapshot(&[]));

    let r = run(&["compare", "9.1", "9.2", "9.3"], &api, &l);
    assert!(!r.ok());
    assert!(r.out.starts_with("generation 9   Buildroot-9.1 -> Buildroot-9.2 -> Buildroot-9.3\n"), "{}", r.out);
    assert!(r.out.contains("CHAIN 9.1 -> 9.2 unknown\n"), "{}", r.out);
    assert_eq!(r.out.matches("DUPLICATE zstd/bin 1.0-1 x86_64 in 9.2\n").count(), 1, "{}", r.out);
    assert!(r.out.contains("CONTENT perl/bin 1.0-1 x86_64 [9.2 -> 9.3]"), "{}", r.out);
    assert!(r.out.contains("  payload sha256: "), "{}", r.out);
    assert!(r.out.contains("diverged"), "{}", r.out);
    assert!(r.out.contains("triple-double does not hold"), "{}", r.out);
    assert!(r.err.contains("[1/3] Buildroot-9.1"), "{}", r.err);

    let r = run(&["compare", "9.1"], &api, &l);
    assert!(!r.ok() && r.err.contains("exactly three rounds"), "{}", r.err);
}

#[test]
fn compare_and_bless_fail_cleanly_without_a_topology() {
    let d = tempfile::tempdir().unwrap();
    let l = deploy_env::Layout::under(d.path());
    let api = Daemon::new(snapshot(&[]));
    for verb in [&["compare"][..], &["bless", "9"], &["retract", "R", "x"], &["gc", "R"]] {
        let r = run(verb, &api, &l);
        assert!(!r.ok(), "{verb:?}");
        assert!(r.err.starts_with("dispatch-tui: "), "{verb:?}: {}", r.err);
    }
}

fn converged(l: &deploy_env::Layout) {
    for n in 1..=3 {
        round(l, &format!("Buildroot-9.{n}"), "pkgs/zstd/bin/1.0/1/x86_64", &manifest("zstd", "z"));
    }
    let cfg = |f: &str, body: &str| std::fs::write(l.config_file(f), body).unwrap();
    cfg("blessed-bases.list", "Buildroot-8.5\n");
    cfg("dispatch.toml", "listen = \"x\"\nscratch_buildroot_repo = \"Buildroot-8.5\"\n");
    cfg("bump-watcher.toml", "floor = \"Buildroot-8.5\"\n");
    std::fs::write(
        l.topology(),
        format!(
            "[[stage_repos]]\nname = \"Sandcastle-Base\"\nroot = \"{}\"\nkind = \"native\"\n\
             realizes = \"base\"\nprimary = true\nbuildroot_repo = \"Buildroot-8.5\"\n",
            l.repos().join("Base").display()
        ),
    )
    .unwrap();
}

#[test]
fn bless_plans_then_applies_with_yes() {
    let (_d, l) = empty_layout();
    converged(&l);
    let api = Daemon::new(snapshot(&[]));

    let r = run(&["bless", "9"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with("generation 9: converged tip Buildroot-9.3"), "{}", r.out);
    assert!(r.out.contains("replacing blessed tip Buildroot-8.5"), "{}", r.out);
    assert!(r.out.contains("\nplan:\n  1. "), "{}", r.out);
    assert!(r.out.contains("systemctl restart dispatcher"), "{}", r.out);
    assert!(r.out.contains("dry run. Add --yes to apply."), "{}", r.out);
    assert!(api.calls().is_empty());

    let r = run(&["bless", "9", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("step(s) applied"), "{}", r.out);
    assert!(r.out.contains("now run: systemctl restart dispatcher"), "{}", r.out);
    assert!(api.calls().contains(&"round buildroot Buildroot-9.2 Buildroot-9.3".to_string()), "{:?}", api.calls());

    let r = run(&["bless", "9", "--tip", "8.3"], &api, &l);
    assert!(!r.ok() && r.err.contains("generation 8, not 9"), "{}", r.err);
    let r = run(&["bless", "7"], &api, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);
}

#[test]
fn a_failed_bless_step_fails_the_verb() {
    let (_d, l) = empty_layout();
    converged(&l);
    let api = Daemon {
        refuse: Some("round"),
        ..Daemon::new(snapshot(&[]))
    };
    let r = run(&["bless", "9", "--yes"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("round refused"), "{}", r.err);
}

#[test]
fn verify_presets_and_a_clean_empty_deployment() {
    let (_d, l) = empty_layout();
    let api = Daemon::new(snapshot(&[]));
    for preset in [&["verify"][..], &["verify", "quick"], &["verify", "pins"], &["verify", "full", "--contents"]] {
        let r = run(preset, &api, &l);
        assert!(r.ok(), "{preset:?}: {}", r.err);
        assert!(r.out.starts_with("\n0 roots, 0 manifests (0 hash-pinned), 0 payloads, 0.0B, 0 files"), "{}", r.out);
        assert!(r.out.ends_with("clean\n"), "{}", r.out);
    }
}

const REPO: &str = "Sandcastle-Base";

fn item(dir: &Path, subpkg: &str, version: &str) -> PublishItem {
    let payload = format!("{subpkg}-{version}").into_bytes();
    let sha = sha256_hex(&payload);
    let file = common::regular(&format!("/usr/share/openssl/{subpkg}"), 0o644, "11".repeat(32), 0);
    let mut m = common::manifest("openssl", subpkg, version, 1, sha.clone(), vec![file]);
    m.payload.size = payload.len() as u64;
    let payload_path = dir.join(format!("{subpkg}-{version}.pkg-data"));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: "openssl".into(),
        subpkg: subpkg.into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

/// openssl 3.5.7-1 current and 4.0.1-1 superseded, bin and lib, signed with a seed the snapshot names.
fn published() -> (tempfile::TempDir, deploy_env::Layout, PathBuf, Daemon) {
    let (d, l) = empty_layout();
    let (_, private) = pkg_sign::generate();
    let hex = hex::encode(private.to_bytes().as_slice());
    let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
    let seed = d.path().join("base.seed");
    std::fs::write(&seed, format!("{hex}\n")).unwrap();
    let root = l.repos().join(REPO);
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let items: Vec<PublishItem> = ["3.5.7", "4.0.1"]
        .iter()
        .flat_map(|v| [item(d.path(), "bin", v), item(d.path(), "lib", v)])
        .collect();
    repo.publish_layer(&items, None, Some(&signer)).unwrap();
    let pins = PinSet {
        current: [("openssl".to_string(), Nvr { version: "3.5.7".into(), release: 1 })]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    repo.publish_layer(&[], Some(&pins), Some(&signer)).unwrap();
    std::fs::write(
        l.topology(),
        format!("[[stage_repos]]\nname = \"{REPO}\"\nroot = \"{}\"\n", root.display()),
    )
    .unwrap();
    let api = Daemon::new(format!(
        r#"{{"repos":[{{"name":"{REPO}","trust":{{"trust_root_path":"/t.json",
            "has_signing_key":true,"signing_key_path":"{}"}}}}]}}"#,
        seed.display()
    ));
    (d, l, root, api)
}

#[test]
fn retract_lists_builds_then_plans_and_applies_one() {
    let (_d, l, root, api) = published();
    std::fs::remove_file(root.join("pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta")).unwrap();

    let r = run(&["retract", REPO, "openssl"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("3.5.7-1 x86_64  current, on disk"), "{}", r.out);
    assert!(r.out.contains("4.0.1-1 x86_64  superseded, 1 of 2 on disk"), "{}", r.out);
    assert!(r.out.contains("    lib            missing"), "{}", r.out);
    assert!(r.out.contains("on disk, current"), "{}", r.out);

    let r = run(&["retract", REPO, "zlib"], &api, &l);
    assert_eq!(r.out, format!("{REPO} names no build of zlib\n"));
    let r = run(&["retract", "Nowhere", "openssl"], &api, &l);
    assert!(!r.ok() && r.err.contains(&format!("Known repos: {REPO}")), "{}", r.err);
    let r = run(&["retract", REPO], &api, &l);
    assert!(!r.ok() && r.err.contains("retract needs <repo> <name>"), "{}", r.err);
    let r = run(&["retract", REPO, "openssl", "4.0.1", "x86_64"], &api, &l);
    assert!(!r.ok() && r.err.contains("'4.0.1' is not <version>-<release>"), "{}", r.err);
    let r = run(&["retract", REPO, "openssl", "9.9-1", "x86_64"], &api, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);

    let r = run(&["retract", REPO, "openssl", "4.0.1-1", "x86_64"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with(&format!("retract openssl-4.0.1-1.x86_64 from {REPO}")), "{}", r.out);
    assert!(r.out.contains("nothing done. add --yes"), "{}", r.out);
    assert!(root.join("pkgs/openssl/bin/4.0.1/1/x86_64/pkg-meta").exists());

    let r = run(&["retract", REPO, "openssl", "4.0.1-1", "x86_64", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("retracted openssl-4.0.1-1.x86_64 from"), "{}", r.out);
    assert!(!root.join("pkgs/openssl/bin/4.0.1/1/x86_64/pkg-meta").exists());

    let down = Daemon {
        down: true,
        ..Daemon::new(snapshot(&[]))
    };
    let r = run(&["retract", REPO, "openssl", "3.5.7-1", "x86_64"], &down, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);
}

#[test]
fn retract_missing_takes_only_builds_gone_from_disk() {
    let (_d, l, root, api) = published();
    let r = run(&["retract-missing"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert_eq!(r.out, "verify found no pkg-meta missing from disk\n");

    for s in ["bin", "lib"] {
        std::fs::remove_file(root.join(format!("pkgs/openssl/{s}/4.0.1/1/x86_64/pkg-meta"))).unwrap();
    }
    let r = run(&["retract-missing"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("retract openssl-4.0.1-1.x86_64 from"), "{}", r.out);
    assert!(r.out.contains("nothing done. add --yes to run 1 retraction(s)."), "{}", r.out);

    let down = Daemon {
        down: true,
        ..Daemon::new(snapshot(&[]))
    };
    let r = run(&["retract-missing"], &down, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);

    let r = run(&["retract-missing", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("retracted openssl-4.0.1-1.x86_64 from"), "{}", r.out);
    let r = run(&["retract-missing"], &api, &l);
    assert_eq!(r.out, "verify found no pkg-meta missing from disk\n");
}

#[test]
fn retract_missing_fails_when_verify_cannot_run() {
    let d = tempfile::tempdir().unwrap();
    let l = deploy_env::Layout::under(d.path());
    let r = run(&["retract-missing"], &Daemon::new(snapshot(&[])), &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);
}

#[test]
fn gc_keeps_young_orphans_and_names_its_bad_arguments() {
    let (_d, l) = empty_layout();
    let root = l.repos().join("Sandcastle-Common");
    std::fs::create_dir_all(root.join("pkgs")).unwrap();
    let blob = |age_days: u64, fill: char| {
        let p = root.join("data/ab/cd").join(format!("abcd{}", fill.to_string().repeat(60)));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, vec![0u8; 2048]).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(age_days * 86400))
            .unwrap();
        p
    };
    let old = blob(3, '0');
    let young = blob(0, '1');
    std::fs::write(
        l.topology(),
        format!("[[stage_repos]]\nname = \"Sandcastle-Common\"\nroot = \"{}\"\n", root.display()),
    )
    .unwrap();
    let api = Daemon::new(snapshot(&[]));

    let r = run(&["gc", "Sandcastle-Common"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("1 orphan(s) to delete, 2.0K; 1 younger than 24h kept"), "{}", r.out);
    let r = run(&["gc", "Sandcastle-Common", "--yes"], &api, &l);
    assert!(r.out.contains("deleted 1 blob(s), 2.0K; kept 1"), "{}", r.out);
    assert!(!old.exists() && young.exists());

    let r = run(&["gc", "Nowhere"], &api, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);
    let r = run(&["gc", "a", "b"], &api, &l);
    assert!(!r.ok() && r.err.contains("gc needs <repo>"), "{}", r.err);
}

#[test]
fn verify_reports_findings_and_fails() {
    let (_d, l, root, api) = published();
    std::fs::remove_file(root.join("pkgs/openssl/lib/3.5.7/1/x86_64/pkg-meta")).unwrap();
    let r = run(&["verify"], &api, &l);
    assert!(!r.ok());
    assert!(r.out.contains(&format!("FINDING {REPO} ")), "{}", r.out);
    assert!(r.out.ends_with("finding(s)\n"), "{}", r.out);
    assert!(r.err.contains(&format!("[1/1] {REPO}")), "{}", r.err);
}

#[test]
fn detach_and_cancel_act_on_the_named_repo() {
    let (_d, l) = empty_layout();
    let mut api = routing();
    api.jobs = vec![job("Sandcastle-Base", "r1"), job("Sandcastle-Common", "r7")];

    let r = run(&["cancel", "Sandcastle-Common", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert_eq!(api.calls(), ["cancel job-r7"]);
    assert!(r.out.contains("cancelled 1 run(s) building into Sandcastle-Common"), "{}", r.out);

    let api = routing();
    let r = run(&["detach", "Sandcastle-Common", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert_eq!(api.calls(), ["patch Sandcastle-Common force=false"]);
    assert!(r.out.contains("stops realizing registry 'common'"), "{}", r.out);
}

#[test]
fn compare_says_how_many_content_divergences_it_did_not_localize() {
    let (_d, l) = empty_layout();
    let names: Vec<String> = (0..101).map(|i| format!("p{i:03}")).collect();
    for (r, payload) in [("Buildroot-9.1", "a"), ("Buildroot-9.2", "b"), ("Buildroot-9.3", "c")] {
        for n in &names {
            round(&l, r, &format!("pkgs/{n}/bin/1.0/1/x86_64"), &manifest(n, payload));
        }
    }
    let r = run(&["compare", "9.1", "9.2", "9.3"], &Daemon::new(snapshot(&[])), &l);
    assert!(!r.ok());
    assert_eq!(r.out.matches("\nCONTENT ").count(), 200, "{}", r.out);
    assert!(r.out.contains("\n... 2 more content divergence(s) not localized\n"), "{}", r.out);
}

#[test]
fn compare_localizing_everything_claims_nothing_more() {
    let (_d, l) = empty_layout();
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        round(&l, r, "pkgs/zstd/bin/1.0/1/x86_64", &manifest("zstd", "z"));
    }
    round(&l, "Buildroot-9.3", "pkgs/zstd/bin/1.0/1/x86_64", &manifest("zstd", "z2"));
    let r = run(&["compare", "9.1", "9.2", "9.3"], &Daemon::new(snapshot(&[])), &l);
    assert!(!r.ok());
    assert!(r.out.contains("CONTENT zstd/bin"), "{}", r.out);
    assert!(!r.out.contains("not localized"), "{}", r.out);
}

#[test]
fn retract_missing_fails_when_a_missing_build_is_refused() {
    let (_d, l, root, api) = published();
    std::fs::remove_file(root.join("pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta")).unwrap();
    for args in [&["retract-missing"][..], &["retract-missing", "--yes"]] {
        let r = run(args, &api, &l);
        assert!(!r.ok(), "{args:?}: {}", r.out);
        assert!(r.out.contains("skip openssl-4.0.1-1.x86_64 in"), "{}", r.out);
    }
    assert!(root.join("pkgs/openssl/bin/4.0.1/1/x86_64/pkg-meta").exists());
}

fn root_signed_by(version: u64, root_key: &pkg_tuf::Signer, clerk: &pkg_tuf::Signer, signers: &[&pkg_tuf::Signer]) -> Vec<u8> {
    let mut r = pkg_tuf::Root::new(version, "2027-10-13T00:00:00Z".to_string());
    pkg_tuf::enroll(&mut r, pkg_tuf::RoleName::Root, root_key).unwrap();
    for role in [pkg_tuf::RoleName::Targets, pkg_tuf::RoleName::Snapshot, pkg_tuf::RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, clerk).unwrap();
    }
    let mut signed = signers[0].sign_role(r).unwrap();
    for s in &signers[1..] {
        signed = s.cosign(signed).unwrap();
    }
    signed.to_json_bytes().unwrap()
}

#[test]
fn install_root_checks_the_chain_prints_the_plan_and_sends_only_with_yes() {
    let (d, l) = empty_layout();
    let key = || pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
    let (old, offline, clerk) = (key(), key(), key());
    let meta = d.path().join("repos/Alpha/metadata");
    std::fs::create_dir_all(&meta).unwrap();
    std::fs::write(meta.join("1.root.json"), root_signed_by(1, &old, &old, &[&old])).unwrap();
    std::fs::write(
        l.topology(),
        format!("[[stage_repos]]\nname = \"Alpha\"\nroot = \"{}\"\n", d.path().join("repos/Alpha").display()),
    )
    .unwrap();
    let next = d.path().join("2.root.json");
    std::fs::write(&next, root_signed_by(2, &offline, &clerk, &[&old, &offline])).unwrap();
    let skip = d.path().join("3.root.json");
    std::fs::write(&skip, root_signed_by(3, &offline, &clerk, &[&old, &offline])).unwrap();
    let api = Daemon::new(snapshot(&[repo_json("Alpha", Some("base"), None, keyed())]));
    let next = next.to_str().unwrap();

    let r = run(&["install-root", "Alpha", next], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with("install-root Alpha: v1 -> v2"), "{}", r.out);
    assert!(r.out.contains(offline.keyid()) && r.out.contains(clerk.keyid()), "{}", r.out);
    assert!(r.out.contains("nothing done"), "{}", r.out);
    assert!(api.calls().is_empty());

    let r = run(&["install-root", "Alpha", skip.to_str().unwrap()], &api, &l);
    assert!(!r.ok() && r.err.contains("does not extend"), "{}", r.err);

    let r = run(&["install-root", "Alpha", next, "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("installed Alpha v2"), "{}", r.out);
    assert_eq!(api.calls(), ["install-root Alpha"]);
}

#[test]
fn seal_prints_its_plan_and_shreds_only_with_yes() {
    let (_d, l) = empty_layout();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("Buildroot-1.5");
    std::fs::create_dir_all(&root).unwrap();
    let (_, private) = pkg_sign::generate();
    let hex = hex::encode(private.to_bytes().as_slice());
    let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
    Repo::open(&root)
        .unwrap()
        .publish_layer(&[], Some(&PinSet::default()), Some(&signer))
        .unwrap();
    let seed = dir.path().join("Buildroot-1.5.seed");
    std::fs::write(&seed, format!("{hex}\n")).unwrap();
    let api = Daemon::new(format!(
        r#"{{"repos":[{{"name":"Buildroot-1.5","root":"{}","kind":"native",
            "trust":{{"trust_root_path":"/t.json","has_signing_key":true,
                     "signing_key_path":"{}"}}}}]}}"#,
        root.display(),
        seed.display()
    ));

    let r = run(&["seal", "Buildroot-1.5"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with("seal Buildroot-1.5 at timestamp v"), "{}", r.out);
    assert!(r.out.contains("nothing done"), "{}", r.out);
    assert!(seed.exists());

    let r = run(&["seal", "Buildroot-1.5", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.ends_with("Buildroot-1.5 sealed\n"), "{}", r.out);
    assert!(!seed.exists());

    // What the daemon reports once it has reloaded.
    let api = Daemon::new(api.json.replace(r#""has_signing_key":true"#, r#""has_signing_key":false"#));
    let r = run(&["seal", "Buildroot-1.5", "--yes"], &api, &l);
    assert!(!r.ok());
    assert!(r.err.contains("already sealed"), "{}", r.err);
}

#[test]
fn retain_plans_without_yes_and_evicts_with_it() {
    let (_d, l, root, api) = published();
    let archive = || std::fs::read_to_string(root.join(repo_server::ARCHIVE_FILE)).unwrap();
    let before = archive();

    let r = run(&["retain", REPO, "--superseded", "--keep", "0", "--budget", "1builds"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with(&format!("retain {REPO}: every superseded build; keep 0, budget 1 builds")), "{}", r.out);
    assert!(r.out.contains("evicts 1 build(s)") && r.out.contains("openssl 4.0.1-1"), "{}", r.out);
    assert!(r.out.contains("nothing done. add --yes"), "{}", r.out);
    assert_eq!(archive(), before);

    let down = Daemon {
        down: true,
        ..Daemon::new(snapshot(&[]))
    };
    let r = run(&["retain", REPO, "--superseded", "--keep", "0", "--yes"], &down, &l);
    assert!(!r.ok() && r.err.starts_with("dispatch-tui: "), "{}", r.err);
    let unseeded = Daemon::new(snapshot(&[]));
    let r = run(&["retain", REPO, "--superseded", "--keep", "0", "--yes"], &unseeded, &l);
    assert!(!r.ok() && r.err.contains("no gated seed path"), "{}", r.err);
    assert_eq!(archive(), before);

    let r = run(&["retain", REPO, "--superseded", "--keep", "0", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains(&format!("retain {REPO}: evicted 2 pkg-meta key(s) of 1 build(s).")), "{}", r.out);
    assert_ne!(archive(), before);

    let r = run(&["retain", REPO, "--superseded", "--keep", "0", "--yes"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.contains("1 build(s) already evicted") && r.out.contains("nothing to evict"), "{}", r.out);
    assert!(!r.out.contains("evicted 2"), "{}", r.out);
}

#[test]
fn retain_names_its_bad_arguments() {
    let (_d, l, _root, api) = published();
    for (args, want) in [
        (vec!["retain"], "retain needs <repo>"),
        (vec!["retain", "--superseded"], "retain needs <repo>"),
        (vec!["retain", REPO, "--superseded", "--keep", "two"], "--keep 'two' is not a number"),
        (vec!["retain", REPO, "--superseded", "--budget", "lots"], "'lots' is not a budget"),
        (vec!["retain", REPO, "--before", "yesterday"], "'yesterday' is not a date"),
        (vec!["retain", REPO, "--buildroot-below", "-1"], "--buildroot-below '-1' is not a number"),
        (vec!["retain", REPO, "--bogus"], "--bogus"),
        (vec!["retain", REPO], "name a selector"),
        (vec!["retain", "Nowhere", "--superseded"], "not in the topology"),
    ] {
        let r = run(&args, &api, &l);
        assert!(!r.ok() && r.err.contains(want), "{args:?}: {}", r.err);
    }
}

/// Base published by its first clerk with the client anchored at root 1,
/// then cut over to a root 2 that enrolls only a new clerk: zstd stays
/// current under a clerk an anchor at 2 refuses.
fn cut_over() -> (tempfile::TempDir, deploy_env::Layout, PathBuf) {
    let (d, l) = empty_layout();
    let root = l.repos().join("Base");
    std::fs::create_dir_all(&root).unwrap();
    let (_, private) = pkg_sign::generate();
    let dev = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes(*private.as_bytes())).unwrap();
    let payload = b"zstd binary".to_vec();
    let mut m = common::manifest("zstd", "bin", "1.0", 1, sha256_hex(&payload), vec![]);
    m.payload.size = payload.len() as u64;
    m.signature.public_key = pkg_sign::encode_pubkey(&private.public_key());
    m.signature.value = pkg_sign::sign(&private, &m).to_hex();
    let payload_path = d.path().join("zstd.pkg-data");
    std::fs::write(&payload_path, &payload).unwrap();
    let item = PublishItem {
        name: "zstd".into(),
        subpkg: "bin".into(),
        version: "1.0".into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha256_hex(&payload),
        manifest_bytes: pkg_format::write(&m),
        payload_path,
    };
    let pins = PinSet {
        current: [("zstd".to_string(), Nvr { version: "1.0".into(), release: 1 })].into(),
        ..Default::default()
    };
    let repo = Repo::open(&root).unwrap();
    repo.publish_layer(&[item], Some(&pins), Some(&dev)).unwrap();
    let anchor = l.pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::copy(root.join("metadata/1.root.json"), &anchor).unwrap();

    let key = || pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
    let (offline, clerk) = (key(), key());
    repo.install_root(&root_signed_by(2, &offline, &clerk, &[&offline, &dev]), &clerk).unwrap();
    std::fs::write(l.topology(), format!("[[stage_repos]]\nname = \"Base\"\nroot = \"{}\"\n", root.display())).unwrap();
    (d, l, anchor)
}

#[test]
fn anchor_advance_gates_on_orphans_and_never_writes_the_anchor() {
    let (_d, l, anchor) = cut_over();
    let before = std::fs::read(&anchor).unwrap();
    let api = Daemon::new(snapshot(&[]));

    let r = run(&["anchor-advance", "Base", "2"], &api, &l);
    assert!(!r.ok(), "{}", r.out);
    assert!(r.err.contains("not advancing Base to v2: it orphans 1 current build(s)"), "{}", r.err);
    assert_eq!(r.out, "  pkgs/zstd/bin/1.0/1/x86_64/pkg-meta\n");

    let r = run(&["anchor-advance", "Base", "v2", "--orphan"], &api, &l);
    assert!(r.ok(), "{}", r.err);
    assert!(r.out.starts_with("advance Base's anchor from v1 to v2\n"), "{}", r.out);
    assert!(r.out.contains("  pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"), "{}", r.out);

    let r = run(&["anchor-advance", "Base", "3"], &api, &l);
    assert!(!r.ok() && r.err.contains("can advance to v2..=v2, not v3"), "{}", r.err);
    assert_eq!(std::fs::read(&anchor).unwrap(), before);
    assert!(api.calls().is_empty());
}
