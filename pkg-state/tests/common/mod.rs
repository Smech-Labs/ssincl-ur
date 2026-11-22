#![allow(dead_code)]

use std::collections::BTreeMap;

use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest, MultiInstallable,
    PackageHeader, PayloadRef, RegularFile, Signature, SymlinkEntry,
};

const HEX64_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HEX64_B: &str = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
const HEX64_PK: &str = "0011223344556677889900112233445566778899001122334455667788990011";
const HEX128_SIG: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

pub fn manifest(name: &str, subpkg: &str, files: Vec<FileEntry>) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: HEX64_A.into(),
            size: 1024,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides: BTreeMap::new(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![LicenseFileEntry {
                path: "/usr/share/licenses/foo/LICENSE".into(),
                spdx: "MIT".into(),
            }],
        },
        files,
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: HEX64_PK.into(),
            value: HEX128_SIG.into(),
        },
    }
}

pub fn multi_installable_manifest(
    name: &str,
    subpkg: &str,
    version: &str,
    release: u32,
    files: Vec<FileEntry>,
) -> Manifest {
    let mut m = manifest(name, subpkg, files);
    m.package.version = version.into();
    m.package.release = release;
    m.multi_installable.enabled = true;
    m
}

pub fn regular(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode: 0o644,
        sha256: HEX64_B.into(),
        size: 100,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

pub fn symlink(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.into(),
        target: target.into(),
        uid: 0,
        gid: 0,
    })
}

pub fn dir(path: &str) -> FileEntry {
    FileEntry::Directory(DirectoryEntry {
        path: path.into(),
        mode: 0o755,
        uid: 0,
        gid: 0,
    })
}

pub const HELPER_BIN: &str = env!("CARGO_BIN_EXE_smech-pkg-state-crash-helper");

/// Spin until the crash helper signals it has reached its fail point.
pub fn wait_for_marker(path: &std::path::Path, timeout: std::time::Duration) {
    let start = std::time::Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < timeout,
            "helper did not write ready marker at {path:?} within {timeout:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Assert the staging area holds no leftover transaction directories.
pub fn assert_staging_empty(state_root: &std::path::Path, why: &str) {
    let staging = state_root.join("installed.staging");
    assert!(staging.read_dir().unwrap().next().is_none(), "{why}");
}

/// A crash-helper scenario: a temp state root plus the marker path the
/// helper signals through. Owns the TempDir, so it must outlive the test.
pub struct Scenario {
    _workdir: tempfile::TempDir,
    pub state_root: std::path::PathBuf,
    pub ready: std::path::PathBuf,
}

pub fn scenario() -> Scenario {
    let workdir = tempfile::tempdir().expect("tempdir");
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();
    Scenario {
        _workdir: workdir,
        state_root,
        ready,
    }
}

impl Scenario {
    /// Spawn the helper in `mode`, optionally parking it at an in-commit
    /// fail point, and return once it signals it has got there.
    pub fn spawn_parked(&self, mode: &str, crash_at: Option<&str>) -> std::process::Child {
        self.spawn_parked_with(mode, crash_at, &[])
    }

    /// Run the helper to completion with injected failures at `fail_at`
    /// (comma-separated fail points) and return its exit status.
    pub fn run_failing(&self, mode: &str, fail_at: &str) -> std::process::ExitStatus {
        std::process::Command::new(HELPER_BIN)
            .arg(&self.state_root)
            .arg(&self.ready)
            .arg(mode)
            .env("PKG_STATE_FAIL_AT", fail_at)
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run helper")
    }

    /// As `spawn_parked`, with extra positional args after the mode.
    pub fn spawn_parked_with(
        &self,
        mode: &str,
        crash_at: Option<&str>,
        extra: &[&str],
    ) -> std::process::Child {
        let mut cmd = std::process::Command::new(HELPER_BIN);
        cmd.arg(&self.state_root).arg(&self.ready).arg(mode);
        cmd.args(extra);
        if let Some(point) = crash_at {
            cmd.env("PKG_STATE_CRASH_AT", point)
                .env("PKG_STATE_CRASH_READY", &self.ready);
        }
        let child = cmd.spawn().expect("spawn helper");
        wait_for_marker(&self.ready, std::time::Duration::from_secs(10));
        child
    }
}
