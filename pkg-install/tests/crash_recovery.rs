// Crash-recovery harness for Engine::apply. Spawns the
// pkg-install-crash-helper binary, waits for it to reach a chosen
// fail point (signaled by a "ready" marker file), SIGKILLs it, then
// reopens the engine state and asserts the on-disk view is exactly
// pre-state or post-state -- never partial.
//
// Crash hooks live inside Engine::apply_with at three points:
//   after-extract-before-commit  -- payload bytes on rootfs, no
//                                   metadata transaction yet
//   after-commit-before-unlink   -- metadata committed, file
//                                   unlinks for removes haven't run
//   after-unlink-before-triggers -- everything but trigger dispatch
//                                   has happened
//
// pkg-state's own in-commit hook (PKG_STATE_CRASH_AT) is not driven
// from here: those scenarios live in pkg-state/tests/crash_recovery.
// We trust pkg-state's recovery and verify pkg-install's own
// transition points.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_state::PackageId;

const HELPER_BIN: &str = env!("CARGO_BIN_EXE_smech-pkg-install-crash-helper");

fn wait_for_marker(path: &Path, timeout: Duration) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < timeout,
            "helper did not write ready marker at {:?} within {:?}",
            path,
            timeout
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

fn manifest(name: &str, file_path: &str, content: &[u8]) -> Manifest {
    Manifest {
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
            path: file_path.into(),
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
    }
}

fn pre_install(state_root: &Path, rootfs: &Path, abs_path: &str, content: &[u8], m: Manifest) {
    let dest = rootfs.join(abs_path.trim_start_matches('/'));
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&dest, content).unwrap();
    let mut state = pkg_state::open(state_root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

struct Layout {
    workdir: tempfile::TempDir,
}

impl Layout {
    fn new() -> Self {
        Self {
            workdir: tempfile::tempdir().expect("tempdir"),
        }
    }
    fn state_root(&self) -> std::path::PathBuf {
        let p = self.workdir.path().join("state");
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn rootfs(&self) -> std::path::PathBuf {
        let p = self.workdir.path().join("rootfs");
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn proc_dir(&self) -> std::path::PathBuf {
        let p = self.workdir.path().join("proc");
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn store_dir(&self) -> std::path::PathBuf {
        self.workdir.path().join("store")
    }
    fn ready(&self) -> std::path::PathBuf {
        self.workdir.path().join("ready")
    }
}

#[test]
fn sigkill_with_uncommitted_add_leaves_pre_state() {
    // install-and-park: helper opens state, txn.add, parks BEFORE
    // commit. SIGKILL leaves an orphan txn dir under
    // installed.staging/ that pkg-state's recovery cleans up on
    // reopen. State must be empty.
    let layout = Layout::new();
    let state_root = layout.state_root();

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(layout.rootfs())
        .arg(layout.proc_dir())
        .arg(layout.store_dir())
        .arg(layout.ready())
        .arg("install-and-park")
        .spawn()
        .expect("spawn helper");
    wait_for_marker(&layout.ready(), Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(
        s.list().count(),
        0,
        "uncommitted add must leave state at pre-state"
    );
    let staging = state_root.join("installed.staging");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "recovery must clean up the orphan txn dir"
    );
}

#[test]
fn sigkill_after_extract_before_commit_leaves_files_no_metadata() {
    // install-via-apply with PKG_INSTALL_CRASH_AT =
    // after-extract-before-commit. pkg-payload has already laid the
    // file at rootfs/usr/bin/crash-test (its per-file rename is
    // committed), but Engine::apply has not yet opened a pkg-state
    // Transaction. SIGKILL here:
    //   - state must reopen empty (no transaction was started)
    //   - the extracted file is on rootfs (best-effort: this is the
    //     known orphan-file case the install model accepts)
    let layout = Layout::new();
    let state_root = layout.state_root();
    let rootfs = layout.rootfs();

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&rootfs)
        .arg(layout.proc_dir())
        .arg(layout.store_dir())
        .arg(layout.ready())
        .arg("install-via-apply")
        .env("PKG_INSTALL_CRASH_AT", "after-extract-before-commit")
        .env("PKG_INSTALL_CRASH_READY", layout.ready())
        .spawn()
        .expect("spawn helper");
    wait_for_marker(&layout.ready(), Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert_eq!(s.list().count(), 0, "no transaction was committed");

    let extracted = rootfs.join("usr/bin/crash-test");
    assert!(
        extracted.exists(),
        "payload extraction is committed per-file before the metadata transaction; \
         crash here is expected to leave the file on rootfs (best-effort orphan)"
    );
}

#[test]
fn sigkill_after_commit_before_unlink_keeps_post_state_with_orphan_files() {
    // install-and-remove-via-apply with PKG_INSTALL_CRASH_AT =
    // after-commit-before-unlink. The pkg-state commit succeeded,
    // so:
    //   - state reflects the new install + the removal
    //   - rootfs has the new file (extracted pre-commit)
    //   - rootfs ALSO has the old file (unlink walk never ran;
    //     this is the design's "best-effort unlink" property)
    let layout = Layout::new();
    let state_root = layout.state_root();
    let rootfs = layout.rootfs();

    pre_install(
        &state_root,
        &rootfs,
        "/usr/bin/legacy",
        b"old bytes",
        manifest("legacy", "/usr/bin/legacy", b"old bytes"),
    );

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&rootfs)
        .arg(layout.proc_dir())
        .arg(layout.store_dir())
        .arg(layout.ready())
        .arg("install-and-remove-via-apply")
        .env("PKG_INSTALL_CRASH_AT", "after-commit-before-unlink")
        .env("PKG_INSTALL_CRASH_READY", layout.ready())
        .spawn()
        .expect("spawn helper");
    wait_for_marker(&layout.ready(), Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert!(
        s.get(&PackageId::new("crash-test", "bin")).is_some(),
        "install committed before crash"
    );
    assert!(
        s.get(&PackageId::new("legacy", "bin")).is_none(),
        "remove committed before crash"
    );

    assert!(
        rootfs.join("usr/bin/crash-test").exists(),
        "new bytes extracted pre-commit"
    );
    assert!(
        rootfs.join("usr/bin/legacy").exists(),
        "unlink walk did not run -- old file lingers as best-effort orphan"
    );
}

#[test]
fn sigkill_after_unlink_before_triggers_keeps_full_post_state() {
    // install-and-remove-via-apply with PKG_INSTALL_CRASH_AT =
    // after-unlink-before-triggers. By this point: metadata
    // committed, files unlinked, only the trigger dispatch missed.
    // Triggers are advisory anyway -- this should look like a
    // perfectly successful transaction except triggers_run was
    // never observed.
    let layout = Layout::new();
    let state_root = layout.state_root();
    let rootfs = layout.rootfs();

    pre_install(
        &state_root,
        &rootfs,
        "/usr/bin/legacy",
        b"old bytes",
        manifest("legacy", "/usr/bin/legacy", b"old bytes"),
    );

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&rootfs)
        .arg(layout.proc_dir())
        .arg(layout.store_dir())
        .arg(layout.ready())
        .arg("install-and-remove-via-apply")
        .env("PKG_INSTALL_CRASH_AT", "after-unlink-before-triggers")
        .env("PKG_INSTALL_CRASH_READY", layout.ready())
        .spawn()
        .expect("spawn helper");
    wait_for_marker(&layout.ready(), Duration::from_secs(10));
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();

    let s = pkg_state::open(&state_root).expect("reopen after crash");
    assert!(s.get(&PackageId::new("crash-test", "bin")).is_some());
    assert!(s.get(&PackageId::new("legacy", "bin")).is_none());

    assert!(rootfs.join("usr/bin/crash-test").exists());
    assert!(
        !rootfs.join("usr/bin/legacy").exists(),
        "unlink walk ran before crash -- old file gone"
    );
}
