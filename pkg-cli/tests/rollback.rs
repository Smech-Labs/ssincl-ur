//! `pkg rollback`, `pkg pin` and `/etc/pkg/pins.d`: a one-repo chain where
//! `up` moves from 1.0 to 2.0. Transactions apply through `run_at` into a
//! scratch rootfs; plans that would land on `/` are driven through the `pkg`
//! binary with `--dry-run`. Spec: docs/design/history.md.

use std::path::{Path, PathBuf};
use std::process::Output;

use pkg_cli::cli::{RollbackArgs, UpgradeArgs};
use pkg_cli::cmd::Ctx;
use pkg_cli::common::offline_pins::{Entry, PinsFile, SCHEMA};
use pkg_format::Manifest;

mod support;
use support::{build_payload, manifest_with_one_file, pkg_bin, write_manifest_canonical, write_payload_canonical};

struct World {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    repos_d: PathBuf,
    pins_d: PathBuf,
    state: PathBuf,
    rootfs: PathBuf,
    proc_dir: PathBuf,
    files: PathBuf,
    builds: Vec<(&'static str, Manifest)>,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let at = |p: &str| {
            let d = tmp.path().join(p);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let (base, repos_d, state) = (at("base"), at("repos.d"), at("state"));
        let (rootfs, proc_dir, files) = (at("root"), at("proc"), at("files"));
        let pins_d = tmp.path().join("pins.d");
        std::fs::create_dir_all(base.join("metadata")).unwrap();
        std::fs::write(
            repos_d.join("base.toml"),
            format!("name = \"Base\"\npath = \"{}\"\n", base.display()),
        )
        .unwrap();
        let mut w = Self {
            _tmp: tmp,
            base,
            repos_d,
            pins_d,
            state,
            rootfs,
            proc_dir,
            files,
            builds: Vec::new(),
        };
        for (key, name, version) in [("up-1", "up", "1.0"), ("up-2", "up", "2.0"), ("keep-1", "keep", "1.0")] {
            let path = format!("/usr/share/{name}/marker");
            let content = format!("{name} {version}");
            let m = manifest_with_one_file(name, version, &path, content.as_bytes());
            let (m, payload) = build_payload(m, &path, content.as_bytes());
            write_manifest_canonical(&w.base, &m);
            write_payload_canonical(&w.base, &m.payload.sha256, &payload);
            w.builds.push((key, m));
        }
        std::fs::write(
            w.base.join("metadata/provisional_pins.json"),
            r#"{"pins":{"up":{"version":"2.0","release":1},"keep":{"version":"1.0","release":1}}}"#,
        )
        .unwrap();
        // #1: up 1.0 and keep; #2: up 2.0.
        w.converge(&["up-1", "keep-1"]);
        w.converge(&["up-2"]);
        w
    }

    /// A multi-installable build of `name`, published beside the others; each
    /// version owns its own file, as kernels do.
    fn publish_multi(&mut self, key: &'static str, name: &str, version: &str) {
        let path = format!("/usr/lib/{name}/{version}/marker");
        let content = format!("{name} {version}");
        let mut m = manifest_with_one_file(name, version, &path, content.as_bytes());
        m.multi_installable.enabled = true;
        let (m, payload) = build_payload(m, &path, content.as_bytes());
        write_manifest_canonical(&self.base, &m);
        write_payload_canonical(&self.base, &m.payload.sha256, &payload);
        self.builds.push((key, m));
    }

    fn m(&self, key: &str) -> &Manifest {
        &self.builds.iter().find(|(k, _)| *k == key).unwrap().1
    }

    fn ctx(&self) -> Ctx {
        let loaded = pkg_cli::common::repos::load_dir(&self.repos_d).unwrap();
        Ctx {
            repos_dir: self.repos_d.clone(),
            pins_dir: self.pins_d.clone(),
            configured: pkg_cli::common::repos::order(loaded).unwrap(),
            ..support::ctx(self.state.clone(), self.files.join("no-repo"), Vec::new(), Vec::new())
        }
    }

    fn converge(&self, keys: &[&str]) {
        let entries = keys
            .iter()
            .map(|k| {
                let m = self.m(k);
                Entry {
                    name: m.package.name.clone(),
                    subpkg: m.package.subpkg.clone(),
                    version: m.package.version.clone(),
                    release: m.package.release,
                    sha256: m.payload.sha256.clone(),
                }
            })
            .collect();
        let file = self.files.join("target.pins.toml");
        let pins = PinsFile {
            schema: SCHEMA,
            hostname: "t".into(),
            generated: "2026-10-02T00:00:00Z".into(),
            arch: "x86_64".into(),
            repos: vec!["Base".into()],
            trust_keys: Vec::new(),
            installed: entries,
        };
        std::fs::write(&file, pins.to_toml().unwrap()).unwrap();
        let args = UpgradeArgs {
            names: Vec::new(),
            to: Some(file.clone()),
            dry_run: false,
            provisional: false,
            force: false,
            keep_staged: false,
            trust: Default::default(),
        };
        pkg_cli::cmd::upgrade_to::run_at(&self.ctx(), &args, &file, &self.rootfs, &self.proc_dir)
            .unwrap_or_else(|e| panic!("converge {keys:?}: {e}"));
    }

    fn rollback(&self, to: Option<u64>, transient: bool) -> Result<(), pkg_cli::cmd::Error> {
        let args = RollbackArgs {
            to,
            transient,
            dry_run: false,
            force: false,
            trust: Default::default(),
            no_verify: false,
            pin_only: None,
        };
        pkg_cli::cmd::rollback::run_at(&self.ctx(), args, &self.rootfs, &self.proc_dir)
    }

    fn version_of(&self, name: &str) -> Option<String> {
        let state = pkg_state::open_readonly(&self.state).unwrap();
        state
            .list()
            .find(|(id, _)| id.name == name)
            .map(|(_, m)| m.package.version.clone())
    }

    fn marker(&self, name: &str) -> String {
        std::fs::read_to_string(self.rootfs.join(format!("usr/share/{name}/marker"))).unwrap()
    }

    fn history(&self) -> pkg_state::History {
        pkg_state::open_readonly(&self.state).unwrap().history().unwrap()
    }

    fn pkg(&self, args: &[&str]) -> Output {
        std::process::Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&self.repos_d)
            .arg("--pins-dir")
            .arg(&self.pins_d)
            .arg("--state-root")
            .arg(&self.state)
            .arg("--config")
            .arg(support::empty_config())
            .args(args)
            .output()
            .expect("spawn pkg")
    }

    fn json(&self, args: &[&str]) -> serde_json::Value {
        let out = self.pkg(args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        // A plan document; an apply would follow it, a dry run does not.
        serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
            panic!(
                "{args:?}: {e}\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
    }
}

fn pins_file(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
}

fn upgrades(plan: &serde_json::Value) -> Vec<String> {
    plan["upgrade"]
        .as_array()
        .map(|a| a.iter().map(|u| u["to"]["name"].as_str().unwrap_or("?").to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn rollback_undoes_the_newest_transaction_and_pins_what_moved() {
    let w = World::new();
    assert_eq!(w.version_of("up").as_deref(), Some("2.0"));
    w.rollback(None, false).expect("rollback");

    assert_eq!(w.version_of("up").as_deref(), Some("1.0"));
    assert_eq!(w.marker("up"), "up 1.0");
    let h = w.history();
    let r = h.newest().unwrap();
    assert_eq!((r.seq, r.kind.as_str(), r.rollback_to), (3, "rollback", Some(1)));
    assert_eq!(r.pins_file.as_deref(), Some("rollback-3.toml"));
    assert_eq!(r.pinned, ["up"], "keep already matches the chain");
    let pins = pins_file(&w.pins_d, "rollback-3.toml");
    assert!(pins.contains("name = \"up\"") && pins.contains("version = \"1.0\""), "{pins}");
    assert!(pins.contains("origin = \"rollback #3\""), "{pins}");
    let log = std::fs::read_to_string(w.rootfs.join(pkg_install::LOG_PATH)).unwrap();
    assert!(log.lines().last().unwrap().contains(" #3 rollback "), "{log}");
    assert!(log.contains("1 pinned"), "{log}");

    // The next upgrade leaves it alone, and says why.
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert!(!upgrades(&plan).contains(&"up".to_string()), "{plan:#}");
    assert_eq!(plan["held_by_pin"][0]["name"], "up", "{plan:#}");
    assert_eq!(plan["held_by_pin"][0]["chain"], "2.0-1");

    let check = w.json(&["--json", "check-update"]);
    assert_eq!(check["updates_available"], false, "{check:#}");
    assert_eq!(check["held_by_pin"][0]["name"], "up", "{check:#}");
}

#[test]
fn rolling_back_a_rollback_drops_its_pins() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    assert!(w.pins_d.join("rollback-3.toml").is_file());
    w.rollback(Some(2), false).expect("undo the rollback");
    assert_eq!(w.version_of("up").as_deref(), Some("2.0"));
    assert!(!w.pins_d.join("rollback-3.toml").exists(), "its pins went with it");
    let h = w.history();
    let r = h.newest().unwrap();
    assert_eq!((r.seq, r.rollback_to, r.pins_file.as_deref()), (4, Some(2), None));
    assert!(r.pinned.is_empty(), "2.0 is what the chain names");
}

#[test]
fn an_undone_pins_file_that_cannot_be_removed_only_warns() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new();
    w.rollback(None, false).unwrap();
    assert!(w.pins_d.join(".lock").is_file());
    std::fs::set_permissions(&w.pins_d, std::fs::Permissions::from_mode(0o555)).unwrap();
    let r = w.rollback(Some(2), true);
    std::fs::set_permissions(&w.pins_d, std::fs::Permissions::from_mode(0o755)).unwrap();
    r.expect("a leftover undone pins file is cleanup, not a failure");
    assert_eq!(w.version_of("up").as_deref(), Some("2.0"));
    assert!(w.pins_d.join("rollback-3.toml").is_file());
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(stderr(&out).contains("undone by rollback #4"), "{}", stderr(&out));
}

#[test]
fn a_transient_rollback_pins_nothing() {
    let w = World::new();
    w.rollback(None, true).unwrap();
    assert_eq!(w.version_of("up").as_deref(), Some("1.0"));
    let toml = |d: &Path| {
        std::fs::read_dir(d).map_or(0, |d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "toml")).count())
    };
    assert_eq!(toml(&w.pins_d), 0, "no pins file");
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert_eq!(upgrades(&plan), ["up"], "the next upgrade moves it forward again");
}

#[test]
fn rollback_to_before_a_fresh_install_removes_it_and_restores_roots() {
    let w = World::new();
    let roots_after_1 = w.history().snapshot(1).unwrap().unwrap().roots;
    w.rollback(Some(0), false).expect("back to nothing");
    assert_eq!(w.version_of("up"), None);
    assert_eq!(w.version_of("keep"), None);
    assert!(!w.rootfs.join("usr/share/keep/marker").exists());
    let state = pkg_state::open_readonly(&w.state).unwrap();
    assert!(state.roots().is_empty());
    assert!(!roots_after_1.is_empty(), "the converge did root what it installed");
}

#[test]
fn rollback_refuses_when_the_store_changed_outside_pkg() {
    let w = World::new();
    let stray = w.m("keep-1").clone();
    let mut stray = stray;
    stray.package.name = "stray".into();
    let dir = w.state.join("installed/stray/bin");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("manifest.toml"), pkg_format::canonical_bytes(&stray)).unwrap();
    let e = w.rollback(None, false).unwrap_err().to_string();
    assert!(e.contains("changed it outside pkg"), "{e}");
}

#[test]
fn rollback_names_what_history_no_longer_reaches() {
    let w = World::new();
    let e = w.rollback(Some(2), false).unwrap_err().to_string();
    assert!(e.contains("#2 is the newest"), "{e}");
    let e = w.rollback(Some(9), false).unwrap_err().to_string();
    assert!(e.contains("nothing after #9"), "{e}");
}

#[test]
fn pin_holds_unpin_releases_and_install_cannot_walk_past() {
    let w = World::new();
    w.rollback(None, true).unwrap();
    let out = w.pkg(&["pin", "up"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let pins = pins_file(&w.pins_d, "local.toml");
    assert!(pins.contains("version = \"1.0\"") && pins.contains("origin = \"pkg pin\""), "{pins}");

    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert!(upgrades(&plan).is_empty(), "{plan:#}");

    let out = w.pkg(&["install", "up=2.0", "--dry-run"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("is pinned at 1.0-1"), "{err}");

    let listed = w.json(&["--json", "pin"]);
    assert_eq!(listed["pins"][0]["name"], "up", "{listed:#}");
    assert_eq!(listed["pins"][0]["chain"], "Base has 2.0-1", "{listed:#}");

    let list = w.json(&["--json", "list"]);
    let repo_of = |name: &str| {
        list["installed"]
            .as_array()
            .or(list["packages"].as_array())
            .and_then(|a| a.iter().find(|r| r["name"] == name))
            .map(|r| r["repo"].clone())
    };
    assert_eq!(repo_of("up"), Some(serde_json::json!("pins.d")), "{list:#}");
    assert_eq!(repo_of("keep"), Some(serde_json::json!("Base")), "{list:#}");

    let out = w.pkg(&["unpin", "up"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!w.pins_d.join("local.toml").exists(), "an emptied pins file goes");
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert_eq!(upgrades(&plan), ["up"]);
}

#[test]
fn pin_refuses_a_name_that_is_not_installed() {
    let w = World::new();
    let out = w.pkg(&["pin", "nothere"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothere is not installed"));
}

#[test]
fn a_rollback_pins_file_whose_rollback_never_committed_is_ignored_and_cleared() {
    let w = World::new();
    std::fs::create_dir_all(&w.pins_d).unwrap();
    std::fs::write(
        w.pins_d.join("rollback-9.toml"),
        "[[pin]]\nname = \"up\"\nversion = \"1.0\"\nrelease = 1\n",
    )
    .unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("never committed"));
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert!(plan["held_by_pin"].as_array().unwrap().is_empty(), "{plan:#}");

    let out = w.pkg(&["pin", "keep"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!w.pins_d.join("rollback-9.toml").exists(), "the next writer removes it");
}

/// F1/F3 of the 2026-10-06 pkg-cli review: the most common rollback, "undo
/// the kernel I just installed", left the new one installed and committed.
#[test]
fn rollback_removes_a_multi_installable_variant_the_target_does_not_name() {
    let mut w = World::new();
    w.publish_multi("k-1", "k", "1.0");
    w.publish_multi("k-2", "k", "2.0");
    w.converge(&["up-2", "keep-1", "k-1"]);
    w.converge(&["up-2", "keep-1", "k-1", "k-2"]);
    let versions = |w: &World| -> Vec<String> {
        let state = pkg_state::open_readonly(&w.state).unwrap();
        let mut v: Vec<String> =
            state.list().filter(|(id, _)| id.name == "k").map(|(_, m)| m.package.version.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(versions(&w), ["1.0", "2.0"]);

    w.rollback(None, false).expect("rollback");
    assert_eq!(versions(&w), ["1.0"], "the variant installed after #3 is gone");
    let h = w.history();
    let live = h.newest().unwrap().state_after.clone();
    assert_eq!(live, h.snapshot(3).unwrap().unwrap().state, "converged onto #3 exactly");
    assert!(!w.rootfs.join("usr/lib/k/2.0/marker").exists());
    assert!(!pins_file(&w.pins_d, "rollback-5.toml").contains("name = \"k\""), "no pin for a multi-installable name");
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// F2: a rollback interrupted between its commit and removing the pins it
/// undid (the trigger run, seconds to minutes) left those pins in force.
#[test]
fn undone_rollback_pins_stay_undone_when_their_file_survives() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    let undone = pins_file(&w.pins_d, "rollback-3.toml");
    w.rollback(Some(2), false).unwrap();
    std::fs::write(w.pins_d.join("rollback-3.toml"), &undone).unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(stderr(&out).contains("undone by rollback #4"), "{}", stderr(&out));
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert!(upgrades(&plan).is_empty(), "the undone pin moved up back: {plan:#}");
    assert!(plan["held_by_pin"].as_array().unwrap().is_empty(), "{plan:#}");

    // A rollback that pins the same name again: two files, no "pinned twice".
    w.rollback(Some(3), false).unwrap();
    assert!(w.pins_d.join("rollback-5.toml").is_file());
    std::fs::write(w.pins_d.join("rollback-3.toml"), &undone).unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("pinned twice"), "{}", stderr(&out));
}

/// F4: a committed rollback whose pins file a crash left empty was read as
/// "no pins", silently undoing the rollback.
#[test]
fn an_empty_rollback_pins_file_is_reported_and_writes_leave_no_tmp() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    let names: Vec<String> = std::fs::read_dir(&w.pins_d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".tmp")), "{names:?}");
    std::fs::write(w.pins_d.join("rollback-3.toml"), "").unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(stderr(&out).contains("pins were lost in a crash"), "{}", stderr(&out));
}

/// F5: two writers of pins.d at once lost one update.
#[test]
fn concurrent_pins_of_different_names_both_survive() {
    let w = World::new();
    w.rollback(None, true).unwrap();
    for _ in 0..5 {
        let _ = std::fs::remove_file(w.pins_d.join("local.toml"));
        std::thread::scope(|s| {
            let a = s.spawn(|| w.pkg(&["pin", "up"]));
            let b = s.spawn(|| w.pkg(&["pin", "keep"]));
            for out in [a.join().unwrap(), b.join().unwrap()] {
                assert!(out.status.success(), "{}", stderr(&out));
            }
        });
        let pins = pins_file(&w.pins_d, "local.toml");
        assert!(pins.contains("name = \"up\"") && pins.contains("name = \"keep\""), "{pins}");
    }
}

/// F5: a rollback writes its pins before its commit; a `pkg pin` in that
/// window used to delete them as "never committed".
#[test]
fn a_pin_waits_for_the_pins_lock_before_dropping_stale_files() {
    let w = World::new();
    let lock = pkg_cli::common::local_pins::lock(&w.pins_d).unwrap();
    std::fs::write(w.pins_d.join("rollback-3.toml"), "[[pin]]\nname = \"up\"\nversion = \"1.0\"\nrelease = 1\n")
        .unwrap();
    let mut child = std::process::Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(&w.repos_d)
        .arg("--pins-dir")
        .arg(&w.pins_d)
        .arg("--state-root")
        .arg(&w.state)
        .arg("--config")
        .arg(support::empty_config())
        .args(["pin", "keep"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "pin did not wait for the lock");
    assert!(w.pins_d.join("rollback-3.toml").is_file(), "removed while the lock was held");
    drop(lock);
    assert!(child.wait().unwrap().success());
    assert!(!w.pins_d.join("rollback-3.toml").exists(), "still never committed, so removed now");
}

/// T1: the in-force rule beyond "never committed", and unpin on a
/// rollback's own file.
#[test]
fn pins_d_files_are_judged_and_rewritten_by_their_rules() {
    let w = World::new();
    std::fs::create_dir_all(&w.pins_d).unwrap();
    // #1 is the converge, not a rollback.
    std::fs::write(w.pins_d.join("rollback-1.toml"), "[[pin]]\nname = \"up\"\nversion = \"1.0\"\nrelease = 1\n")
        .unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(stderr(&out).contains("is not the rollback that wrote it"), "{}", stderr(&out));
    std::fs::remove_file(w.pins_d.join("rollback-1.toml")).unwrap();

    std::fs::write(w.pins_d.join("hand.toml"), "[[pin]]\nname = \"keep\"\nversion = \"1.0\"\nrelease = 1\n").unwrap();
    let out = w.pkg(&["pin", "keep"]);
    assert!(!out.status.success() && stderr(&out).contains("hand.toml"), "{}", stderr(&out));
    std::fs::write(w.pins_d.join("other.toml"), "[[pin]]\nname = \"keep\"\nversion = \"1.0\"\nrelease = 1\n").unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    let e = stderr(&out);
    assert!(!out.status.success() && e.contains("pinned twice") && e.contains("hand.toml") && e.contains("other.toml"), "{e}");
    std::fs::remove_file(w.pins_d.join("other.toml")).unwrap();

    w.rollback(None, false).unwrap();
    assert!(pins_file(&w.pins_d, "rollback-3.toml").contains("name = \"up\""));
    let out = w.pkg(&["unpin", "up"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!w.pins_d.join("rollback-3.toml").exists(), "emptied, so removed");
    let out = w.pkg(&["unpin", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!w.pins_d.join("hand.toml").exists(), "--all empties every file");
}

#[test]
fn a_rollback_back_to_a_rollback_leaves_its_pins_in_force() {
    let mut w = World::new();
    w.publish_multi("extra-1", "extra", "1.0");
    w.rollback(None, false).unwrap();
    assert!(pins_file(&w.pins_d, "rollback-3.toml").contains("name = \"up\""));
    w.converge(&["up-1", "keep-1", "extra-1"]);
    w.rollback(Some(3), false).unwrap();
    assert_eq!(w.history().record(5).unwrap().rollback_to, Some(3));
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("ignoring"), "{}", stderr(&out));
    let plan = w.json(&["--json", "upgrade", "--dry-run"]);
    assert!(upgrades(&plan).is_empty(), "{plan:#}");
}

#[test]
fn a_transient_rollback_owns_no_pins_file() {
    let w = World::new();
    w.rollback(None, true).unwrap();
    assert_eq!(w.history().record(3).unwrap().kind, "rollback");
    std::fs::create_dir_all(&w.pins_d).unwrap();
    std::fs::write(w.pins_d.join("rollback-3.toml"), "[[pin]]\nname = \"up\"\nversion = \"1.0\"\nrelease = 1\n")
        .unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    assert!(stderr(&out).contains("transaction #3 is not the rollback that wrote it"), "{}", stderr(&out));
}

/// T2: a pin outlives the repos: the pinned build gone from every repo
/// holds the name with a warning, never removes it.
#[test]
fn a_pin_no_repo_serves_holds_the_name_and_says_so() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    let up1 = w.m("up-1");
    std::fs::remove_dir_all(w.base.join("pkgs/up/bin/1.0")).unwrap();
    std::fs::remove_file(
        w.base.join("data").join(&up1.payload.sha256[..2]).join(&up1.payload.sha256[2..4]).join(&up1.payload.sha256),
    )
    .unwrap();
    let out = w.pkg(&["--json", "upgrade", "--dry-run"]);
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", stderr(&out)));
    assert!(upgrades(&plan).is_empty(), "{plan:#}");
    assert_eq!(plan["held_by_pin"][0]["name"], "up", "{plan:#}");
    assert!(!plan["remove"].as_array().is_some_and(|r| !r.is_empty()), "{plan:#}");
}

/// T7 (review 2026-10-27): the human table, and the warning when the store
/// was changed outside pkg after the newest transaction.
#[test]
fn history_prints_a_table_and_warns_of_drift_on_stderr() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    let out = w.pkg(&["history"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let table = String::from_utf8_lossy(&out.stdout);
    assert!(table.contains("rollback"), "{table}");
    assert!(!stderr(&out).contains("changed outside pkg"), "{}", stderr(&out));

    let installed = w.state.join("installed").join("keep");
    assert!(installed.is_dir(), "store layout moved: {}", installed.display());
    std::fs::remove_dir_all(&installed).unwrap();
    let out = w.pkg(&["history"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("is not what #3 left; it was changed outside pkg since"), "{}", stderr(&out));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("changed outside pkg"));
    assert_eq!(w.json(&["--json", "history"])["drift_since"], 3);

    let fresh = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(pkg_bin())
        .args(["--state-root", fresh.path().to_str().unwrap(), "--config"])
        .arg(support::empty_config())
        .arg("history")
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "no transactions recorded");
}

/// T3: `pkg history` and `pkg history info` against a real store.
#[test]
fn history_lists_filters_and_names_the_range() {
    let w = World::new();
    w.rollback(None, false).unwrap();
    let all = w.json(&["--json", "history"]);
    let seqs: Vec<u64> = all["records"].as_array().unwrap().iter().map(|r| r["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [3, 2, 1], "newest first");
    assert_eq!(all["drift_since"], serde_json::Value::Null);
    let one = w.json(&["--json", "history", "-n", "1", "--package", "keep"]);
    let seqs: Vec<u64> = one["records"].as_array().unwrap().iter().map(|r| r["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1], "only #1 touched keep");
    let info = w.json(&["--json", "history", "info", "3"]);
    assert_eq!(info["record"]["kind"], "rollback", "{info:#}");
    let out = w.pkg(&["history", "info", "99"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("#1 to #3"), "{}", stderr(&out));
}
