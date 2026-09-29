//! `pkg check-update` end-to-end against the real binary.
//!
//! The contract under test is the one a timer or monitoring check depends on:
//! the exit code, the three outcome classes, and that the cheap tier agrees
//! with `--exact` about whether anything moved.

use std::process::Output;

use pkg_format::Manifest;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn at_release(name: &str, version: &str, release: u32) -> Manifest {
    let mut m = fixture_manifest(name, version);
    m.package.release = release;
    m.payload.sha256 = support::placeholder_digest(name, &format!("{version}-{release}"));
    m
}

struct Repo {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    state_root: std::path::PathBuf,
    repos_dir: std::path::PathBuf,
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let state_root = tmp.path().join("state");
        // Hermetic: an empty drop-in dir, so a configured /etc/pkg/repos.d on
        // the build host can never leak into the chain under test.
        let repos_dir = tmp.path().join("repos.d");
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::create_dir_all(&state_root).unwrap();
        std::fs::create_dir_all(&repos_dir).unwrap();
        Self { _tmp: tmp, root, state_root, repos_dir }
    }

    fn publish(&self, m: &Manifest) {
        write_manifest_canonical(&self.root, m);
    }

    fn install(&self, m: &Manifest) {
        let mut state = pkg_state::open(&self.state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m.clone()).unwrap();
        tx.commit().unwrap();
    }

    fn provisional(&self, pins: &[(&str, &str, u32)]) {
        let entries: Vec<String> = pins
            .iter()
            .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
            .collect();
        std::fs::write(
            self.root.join("metadata/provisional_pins.json"),
            format!("{{\"pins\":{{{}}}}}", entries.join(",")),
        )
        .unwrap();
    }

    fn blessed(&self, pins: &[(&str, &str, u32)]) {
        let entries: Vec<String> = pins
            .iter()
            .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
            .collect();
        std::fs::write(
            self.root.join("metadata/pins.json"),
            format!("{{\"pins\":{{{}}}}}", entries.join(",")),
        )
        .unwrap();
    }

    fn check(&self, extra: &[&str]) -> Output {
        let mut args: Vec<String> = vec![
            "--repo".into(),
            self.root.to_str().unwrap().into(),
            "--state-root".into(),
            self.state_root.to_str().unwrap().into(),
            "--repos-dir".into(),
            self.repos_dir.to_str().unwrap().into(),
            "check-update".into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        std::process::Command::new(pkg_bin())
            .args(&refs)
            .output()
            .expect("spawn pkg")
    }
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Nothing has moved: exit 0, and the operator is told so plainly.
#[test]
fn all_at_pin_exits_zero() {
    let repo = Repo::new();
    let m = at_release("grep", "3.12", 11);
    repo.publish(&m);
    repo.install(&m);
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = repo.check(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout_of(&out));
    assert!(stdout_of(&out).contains("no updates available"), "{}", stdout_of(&out));
}

/// The dnf convention: updates available is exit 100, not a failure.
#[test]
fn a_moved_pin_exits_100_and_names_both_sides() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = repo.check(&[]);
    assert_eq!(out.status.code(), Some(100), "{}", stdout_of(&out));
    let s = stdout_of(&out);
    assert!(s.contains("grep"), "{s}");
    assert!(s.contains("3.11-1") && s.contains("3.12-11"), "both sides named: {s}");
}

/// A pin BELOW what is installed is still "an update is available": the
/// producer moved the pointer, and convergence follows it in either
/// direction. Filtering this out would hide a deliberate revert.
#[test]
fn a_pin_below_installed_is_reported_too() {
    let repo = Repo::new();
    repo.publish(&at_release("openssl", "3.5.6", 14));
    repo.publish(&at_release("openssl", "4.0.1", 1));
    repo.install(&at_release("openssl", "4.0.1", 1));
    repo.provisional(&[("openssl", "3.5.6", 14)]);

    let out = repo.check(&[]);
    assert_eq!(out.status.code(), Some(100), "{}", stdout_of(&out));
    assert!(stdout_of(&out).contains("3.5.6-14"), "{}", stdout_of(&out));
}

/// A release bump alone is a move: two builds of one version are different
/// artifacts and only the release tells them apart.
#[test]
fn a_release_bump_alone_is_an_update() {
    let repo = Repo::new();
    repo.publish(&at_release("expect", "5.45.4", 6));
    repo.publish(&at_release("expect", "5.45.4", 8));
    repo.install(&at_release("expect", "5.45.4", 6));
    repo.provisional(&[("expect", "5.45.4", 8)]);

    assert_eq!(repo.check(&[]).status.code(), Some(100));
}

/// A name no repo pins is held and reported -- never silently dropped, and
/// never counted as an available update.
#[test]
fn an_unpinned_package_is_held_not_available() {
    let repo = Repo::new();
    let orphan = at_release("orphan", "1.0", 1);
    repo.publish(&orphan);
    repo.install(&orphan);
    repo.provisional(&[("other", "1.0", 1)]);

    let out = repo.check(&[]);
    assert_eq!(out.status.code(), Some(0), "held is not an update: {}", stdout_of(&out));
    let s = stdout_of(&out);
    assert!(s.contains("held"), "the held class is reported: {s}");
    assert!(s.contains("orphan"), "and names the package: {s}");
}

#[test]
fn json_carries_the_classes_and_the_tier() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    let held = at_release("orphan", "1.0", 1);
    repo.publish(&held);
    repo.install(&held);
    repo.provisional(&[("grep", "3.12", 11)]);

    // --json is declared global, so it is accepted after the subcommand.
    let out = repo.check(&["--json"]);
    assert_eq!(out.status.code(), Some(100), "{}", stdout_of(&out));
    let doc: serde_json::Value = serde_json::from_str(stdout_of(&out).trim()).expect("json");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["tier"], "pins");
    assert_eq!(doc["updates_available"], true);
    assert_eq!(doc["available"][0]["name"], "grep");
    assert_eq!(doc["available"][0]["installed"], "3.11-1");
    assert_eq!(doc["available"][0]["available"], "3.12-11");
    assert_eq!(doc["held"][0]["name"], "orphan");
}

/// A name whose bin lags its lib is not current, whichever the state lists
/// last.
#[test]
fn a_subpkg_behind_its_sibling_is_an_update() {
    let repo = Repo::new();
    let bin = at_release("tool", "1.0", 1);
    let mut lib = at_release("tool", "1.0", 2);
    lib.package.subpkg = "lib".into();
    repo.publish(&bin);
    repo.publish(&lib);
    repo.install(&bin);
    repo.install(&lib);
    repo.provisional(&[("tool", "1.0", 2)]);

    let out = repo.check(&[]);
    assert_eq!(out.status.code(), Some(100), "{}", stdout_of(&out));
    assert!(stdout_of(&out).contains("tool 1.0-1 -> 1.0-2"), "{}", stdout_of(&out));
}

/// --provisional compares against the staged pins even where blessed ones
/// exist, on the cheap tier as on --exact.
#[test]
fn provisional_reads_the_staged_pins_over_the_blessed_ones() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 10));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 10));
    repo.blessed(&[("grep", "3.11", 10)]);
    repo.provisional(&[("grep", "3.12", 11)]);

    assert_eq!(repo.check(&[]).status.code(), Some(0));
    for extra in [&["--provisional"][..], &["--provisional", "--exact"][..]] {
        let out = repo.check(extra);
        assert_eq!(out.status.code(), Some(100), "{extra:?}: {}", stdout_of(&out));
        assert!(stdout_of(&out).contains("3.12-11"), "{extra:?}: {}", stdout_of(&out));
    }
}

/// The authoritative tier must reach the same verdict as the cheap one on a
/// plain version move. If these ever disagree here, the cheap tier is lying.
#[test]
fn exact_tier_agrees_with_the_pin_diff() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    repo.provisional(&[("grep", "3.12", 11)]);

    let cheap = repo.check(&[]);
    let exact = repo.check(&["--exact"]);
    assert_eq!(cheap.status.code(), Some(100));
    assert_eq!(exact.status.code(), Some(100), "{}", stdout_of(&exact));
    assert!(stdout_of(&exact).contains("grep"), "{}", stdout_of(&exact));
}

#[test]
fn exact_tier_agrees_that_nothing_moved() {
    let repo = Repo::new();
    let m = at_release("grep", "3.12", 11);
    repo.publish(&m);
    repo.install(&m);
    repo.provisional(&[("grep", "3.12", 11)]);

    assert_eq!(repo.check(&["--exact"]).status.code(), Some(0));
}

/// Scoping to a name limits the answer to that name.
#[test]
fn a_named_scope_ignores_other_movement() {
    let repo = Repo::new();
    for (n, v, r) in [("grep", "3.11", 1), ("sed", "4.8", 1)] {
        let m = at_release(n, v, r);
        repo.publish(&m);
        repo.install(&m);
    }
    repo.publish(&at_release("grep", "3.12", 11));
    repo.provisional(&[("grep", "3.12", 11), ("sed", "4.8", 1)]);

    assert_eq!(repo.check(&["sed"]).status.code(), Some(0), "sed is at pin");
    assert_eq!(repo.check(&["grep"]).status.code(), Some(100), "grep moved");
}

/// Asking about something not installed is a mistake worth surfacing, not an
/// empty "no updates" that reads as reassurance.
#[test]
fn an_uninstalled_name_is_an_error_not_a_silent_pass() {
    let repo = Repo::new();
    let m = at_release("grep", "3.12", 11);
    repo.publish(&m);
    repo.install(&m);
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = repo.check(&["nosuchpkg"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("nosuchpkg"), "{err}");
}

/// check-update must not write anything: it is the command a timer runs, and
/// an unprivileged user must be able to run it against a root-owned state.
#[test]
fn check_update_does_not_mutate_state() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    repo.provisional(&[("grep", "3.12", 11)]);

    let before = tree_snapshot(&repo.state_root);
    repo.check(&[]);
    repo.check(&["--exact"]);
    assert_eq!(before, tree_snapshot(&repo.state_root), "state root untouched");
}

fn tree_snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(md) = e.metadata() {
                out.push((p, md.len()));
            }
        }
    }
    out.sort();
    out
}
