// Every apply leaves a history record and a /var/log/pkg.log line with the
// same number. Spec: docs/design/history.md.

mod common;

use std::path::Path;

use common::{MapStore, build_payload, sha256_hex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{ApplyOptions, BeforeCommit, Error, Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex};
use pkg_state::{RootsEdit, TxnContext};

fn manifest(name: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let path = format!("/usr/bin/{name}");
    let m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: path.clone(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    build_payload(m, &path, content)
}

struct Fixture {
    state: tempfile::TempDir,
    rootfs: tempfile::TempDir,
    proc_dir: tempfile::TempDir,
    repo: RepoIndex,
    store: MapStore,
}

impl Fixture {
    fn new(names: &[&str]) -> Self {
        let store = MapStore::new();
        let mut manifests = Vec::new();
        for n in names {
            let (m, bytes) = manifest(n, n.as_bytes());
            store.insert(m.payload.sha256.clone(), bytes);
            manifests.push(m);
        }
        Self {
            state: tempfile::tempdir().unwrap(),
            rootfs: tempfile::tempdir().unwrap(),
            proc_dir: tempfile::tempdir().unwrap(),
            repo: RepoIndex::from_manifests(manifests),
            store,
        }
    }

    fn apply(&self, goal: Goal, opts: ApplyOptions) -> Result<pkg_install::TxResult, Box<Error>> {
        let mut engine = pkg_install::Engine::open_with(
            self.state.path(),
            &self.repo,
            &self.store,
            self.rootfs.path().to_path_buf(),
            self.proc_dir.path().to_path_buf(),
        )
        .unwrap();
        let plan = engine.plan(&[goal]).unwrap();
        engine.apply_with(plan, opts).map_err(Box::new)
    }

    fn install(&self, name: &str, opts: ApplyOptions) -> Result<pkg_install::TxResult, Box<Error>> {
        self.apply(
            Goal::Install(PackageSpec::any(PackageId::new(name, "bin"))),
            opts,
        )
    }

    fn remove(&self, name: &str) -> pkg_install::TxResult {
        self.apply(Goal::Remove(PackageId::new(name, "bin")), ApplyOptions::default())
            .unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.rootfs.path().join(pkg_install::LOG_PATH)).unwrap_or_default()
    }

    fn history(&self) -> pkg_state::History {
        pkg_state::open_readonly(self.state.path())
            .unwrap()
            .history()
            .unwrap()
    }
}

fn seqs(log: &str) -> Vec<String> {
    log.lines()
        .map(|l| l.split_whitespace().nth(1).unwrap().to_string())
        .collect()
}

fn context(kind: &str, command: &str) -> TxnContext {
    TxnContext {
        command: Some(command.into()),
        user: Some("root".into()),
        sudo_user: Some("sofar".into()),
        ..TxnContext::new(kind)
    }
}

#[test]
fn an_apply_records_its_context_and_roots_and_logs_the_same_number() {
    let fx = Fixture::new(&["hello"]);
    let r = fx
        .install(
            "hello",
            ApplyOptions {
                context: context("install", "pkg install hello"),
                roots: RootsEdit {
                    add_packages: vec!["hello".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r.seq, Some(1));
    assert_eq!(r.log_failure, None);

    let roots = pkg_state::open_readonly(fx.state.path()).unwrap();
    assert!(roots.roots().contains_package("hello"), "roots committed with it");
    let h = fx.history();
    let rec = h.record(1).unwrap();
    assert_eq!(rec.kind, "install");
    assert_eq!(rec.roots.added, ["hello"]);

    let log = fx.log();
    assert_eq!(log.lines().count(), 1);
    assert!(
        log.ends_with(" #1 install sofar: 1 installed, 1 root added -- pkg install hello\n"),
        "{log}"
    );
    let mode = std::fs::metadata(fx.rootfs.path().join(pkg_install::LOG_PATH))
        .unwrap()
        .permissions();
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777, 0o644);

    fx.remove("hello");
    assert_eq!(seqs(&fx.log()), ["#1", "#2"]);
    assert!(fx.log().lines().nth(1).unwrap().contains(" #2 apply: 1 removed"));
}

#[test]
fn a_record_the_log_missed_is_backfilled_in_order() {
    let fx = Fixture::new(&["a", "b"]);
    fx.install("a", ApplyOptions::default()).unwrap();
    // A commit that never reached the log: a crash between commit and append.
    pkg_state::open(fx.state.path())
        .unwrap()
        .update_roots(|r| r.add_package("a"))
        .unwrap();
    let r = fx.install("b", ApplyOptions::default()).unwrap();
    assert_eq!(r.seq, Some(3));
    assert_eq!(seqs(&fx.log()), ["#1", "#2", "#3"]);
    assert!(fx.log().contains(" #2 roots: 1 root added\n"));
}

#[test]
fn a_missing_log_starts_fresh_instead_of_replaying_history() {
    let fx = Fixture::new(&["a", "b"]);
    fx.install("a", ApplyOptions::default()).unwrap();
    std::fs::remove_file(fx.rootfs.path().join(pkg_install::LOG_PATH)).unwrap();
    fx.install("b", ApplyOptions::default()).unwrap();
    assert_eq!(seqs(&fx.log()), ["#2"]);
}

#[test]
fn a_log_ahead_of_the_store_still_gets_the_new_line() {
    let fx = Fixture::new(&["a"]);
    let log = fx.rootfs.path().join(pkg_install::LOG_PATH);
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "2026-01-01T00:00:00Z #90 install: 1 installed\n").unwrap();
    fx.install("a", ApplyOptions::default()).unwrap();
    assert_eq!(seqs(&fx.log()), ["#90", "#1"]);
}

#[test]
fn a_log_already_at_the_new_number_still_gets_the_new_line() {
    let fx = Fixture::new(&["a"]);
    let log = fx.rootfs.path().join(pkg_install::LOG_PATH);
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "2026-01-01T00:00:00Z #1 install: 1 installed\n").unwrap();
    fx.install("a", ApplyOptions::default()).unwrap();
    assert_eq!(seqs(&fx.log()), ["#1", "#1"]);
}

#[test]
fn an_unwritable_log_is_a_warning_and_the_transaction_stands() {
    let fx = Fixture::new(&["a"]);
    std::fs::create_dir_all(fx.rootfs.path().join(pkg_install::LOG_PATH)).unwrap();
    let r = fx.install("a", ApplyOptions::default()).unwrap();
    assert_eq!(r.seq, Some(1));
    assert!(r.log_failure.is_some());
    assert!(fx.history().record(1).is_some());
}

#[test]
fn before_commit_sees_the_number_and_its_error_abandons_the_commit() {
    let fx = Fixture::new(&["a"]);
    let seen = std::rc::Rc::new(std::cell::Cell::new(0));
    let s = seen.clone();
    let err = fx
        .install(
            "a",
            ApplyOptions {
                before_commit: Some(BeforeCommit(Box::new(move |n, _| {
                    s.set(n);
                    Err("pins file refused".into())
                }))),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(*err, Error::BeforeCommit(ref m) if m == "pins file refused"));
    assert_eq!(seen.get(), 1);
    assert!(fx.history().newest().is_none());
    assert!(fx.log().is_empty());
    assert_eq!(pkg_state::open(fx.state.path()).unwrap().list().count(), 0);

    let s = seen.clone();
    let r = fx
        .install(
            "a",
            ApplyOptions {
                before_commit: Some(BeforeCommit(Box::new(move |n, ctx| {
                    s.set(n);
                    ctx.pins_file = Some(format!("rollback-{n}.toml"));
                    Ok(())
                }))),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!((seen.get(), r.seq), (1, Some(1)), "the abandoned number is reused");
    assert_eq!(
        fx.history().record(1).unwrap().pins_file.as_deref(),
        Some("rollback-1.toml"),
        "what the hook amends is what the record carries"
    );
}

#[test]
fn an_apply_that_changes_nothing_has_no_number_and_no_line() {
    let fx = Fixture::new(&["a"]);
    fx.install("a", ApplyOptions::default()).unwrap();
    let r = fx.install("a", ApplyOptions::default()).unwrap();
    assert_eq!(r.seq, None);
    assert_eq!(seqs(&fx.log()), ["#1"]);
    assert!(Path::new(&fx.rootfs.path().join(pkg_install::LOG_PATH)).is_file());
}
