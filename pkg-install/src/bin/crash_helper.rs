// Test-only helper. Driven by tests/crash_recovery.rs to simulate a
// process crashing at a chosen point inside Engine::apply_with.
//
// Args:
//   1. state-root path
//   2. rootfs path (where payload bytes get extracted)
//   3. proc-dir path
//   4. store-dir path -- a directory containing files named
//      <sha256>.pkg-data; the FilesystemStore impl reads them by hash
//   5. ready-marker path (used by the in-apply hook via
//      PKG_INSTALL_CRASH_READY env var; the helper writes to it for
//      modes that park before commit)
//   6. mode: one of
//        install-and-park            -- begin txn, txn.add, write
//                                       marker, park (no commit; tests
//                                       pre-commit pkg-state recovery)
//        install-via-apply           -- run apply() with a Goal::Install;
//                                       expects the in-apply hook to
//                                       park at PKG_INSTALL_CRASH_AT
//        install-and-remove-via-apply -- run apply() with both an
//                                       install and a remove; expects
//                                       PKG_INSTALL_CRASH_AT to park
//
// One install package: `crash-test/main`, ships /usr/bin/crash-test.
// One pre-installed (for remove modes): `legacy/main` shipping
// /usr/bin/legacy. The pre-install setup is the test's job; the
// helper just drives apply().
//
// The helper does not call libc::_exit; the parent SIGKILLs it via
// std::process::Child::kill once it observes the ready marker.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::PayloadStore;
use pkg_resolve::{PackageId, PackageSpec, RepoIndex};

const HEX64_PK: &str = "0011223344556677889900112233445566778899001122334455667788990011";
const HEX128_SIG: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

struct FilesystemStore {
    dir: PathBuf,
}

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let path = self.dir.join(format!("{}.pkg-data", sha256));
        Ok(Box::new(std::fs::File::open(path)?))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    hex::encode(digest)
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
            public_key: HEX64_PK.into(),
            value: HEX128_SIG.into(),
        },
    }
}

fn build_install_repo(rootfs: &PathBuf, store_dir: &PathBuf) -> RepoIndex {
    // Build the crash-test package's payload, drop it in the store
    // dir keyed by its sha256, return a RepoIndex containing the
    // finalized manifest.
    let content = b"#!/bin/sh\necho crash-test\n";
    let mut m = manifest("crash-test", "/usr/bin/crash-test", content);

    // Stage one file under a tmp staging tree, write the payload.
    let staging = rootfs.join(".crash-helper-staging");
    let staged_file = staging.join("usr/bin/crash-test");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(staged_file.parent().unwrap()).expect("create staging");
    std::fs::write(&staged_file, content).expect("stage file");

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(&staging, &m, &mut buf).expect("write_payload");
    m.payload.size = buf.len() as u64;
    m.payload.sha256 = sha256_hex(&buf);

    std::fs::create_dir_all(store_dir).expect("mkdir store");
    std::fs::write(store_dir.join(format!("{}.pkg-data", m.payload.sha256)), &buf)
        .expect("write payload bytes");

    let _ = std::fs::remove_dir_all(&staging);

    let mut idx = RepoIndex::new();
    idx.insert(m);
    idx
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state_root = PathBuf::from(args.get(1).expect("missing state-root arg"));
    let rootfs = PathBuf::from(args.get(2).expect("missing rootfs arg"));
    let proc_dir = PathBuf::from(args.get(3).expect("missing proc-dir arg"));
    let store_dir = PathBuf::from(args.get(4).expect("missing store-dir arg"));
    let ready_marker = PathBuf::from(args.get(5).expect("missing ready-marker arg"));
    let mode: &str = args.get(6).expect("missing mode arg");

    let store = FilesystemStore { dir: store_dir.clone() };

    match mode {
        "install-and-park" => {
            // No apply: open state, begin a manual transaction, txn.add
            // the crash-test manifest, write marker, park. Tests that
            // SIGKILL with adds staged but not committed leaves the
            // state at pre-state on reopen.
            let _repo_unused = build_install_repo(&rootfs, &store_dir);
            let mut state = pkg_state::open(&state_root).expect("open state");
            let mut txn = state.begin_transaction().expect("begin txn");
            let m = manifest("crash-test", "/usr/bin/crash-test", b"placeholder");
            txn.add(m).expect("add");
            std::fs::write(&ready_marker, b"ready").expect("write ready marker");
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        "install-via-apply" => {
            // The in-apply hook (PKG_INSTALL_CRASH_AT) is what parks.
            let repo = build_install_repo(&rootfs, &store_dir);
            let mut engine = pkg_install::Engine::open_with(
                &state_root,
                &repo,
                &store,
                rootfs.clone(),
                proc_dir,
            )
            .expect("open engine");
            let plan = engine
                .plan(&[pkg_resolve::Goal::Install(PackageSpec::any(PackageId::new(
                    "crash-test",
                    "bin",
                )))])
                .expect("plan");
            let _ = engine.apply(plan); // hook never returns; ignore Ok / Err
        }
        "install-and-remove-via-apply" => {
            // The test pre-installs `legacy/main` before invoking; we
            // plan + apply both the install of crash-test and the
            // remove of legacy. Hook parks at the configured point.
            let repo = build_install_repo(&rootfs, &store_dir);
            let mut engine = pkg_install::Engine::open_with(
                &state_root,
                &repo,
                &store,
                rootfs.clone(),
                proc_dir,
            )
            .expect("open engine");
            let plan = engine
                .plan(&[
                    pkg_resolve::Goal::Install(PackageSpec::any(PackageId::new(
                        "crash-test",
                        "bin",
                    ))),
                    pkg_resolve::Goal::Remove(PackageId::new("legacy", "bin")),
                ])
                .expect("plan");
            let _ = engine.apply(plan);
        }
        other => panic!("unknown mode: {other}"),
    }
}
