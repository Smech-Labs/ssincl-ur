// Test-only helper. Driven by tests/crash_recovery.rs to simulate a
// process crashing at a chosen point inside a Transaction.
//
// Args:
//   1. state-root path
//   2. ready-marker path (created just before the helper parks, or used
//      by the in-commit hook via PKG_STATE_CRASH_READY env var)
//   3. mode: one of
//        park-after-add       -- stage an add, write marker, park
//        remove-then-commit   -- remove "preinstalled:main", commit;
//                                expects PKG_STATE_CRASH_AT env to
//                                trigger the in-commit hook to park
//        add-then-commit      -- add "crash-test:main", commit; expects
//                                PKG_STATE_CRASH_AT env to trigger
//        swap-then-commit     -- remove "preinstalled:bin" AND add
//                                "crash-test:bin" in one transaction, so
//                                both halves of the commit's rename order
//                                are in play
//        upgrade-then-commit  -- remove "preinstalled:bin" AND add it
//                                back at 2.0.0, still single-instance:
//                                one id on both sides of the commit
//        rooted-add-then-commit -- add "crash-test:bin" and make
//                                "crash-test" a root in one transaction
//        mode-change-then-commit -- remove single-instance
//                                "preinstalled:bin" AND add it back as a
//                                multi-installable 2.0.0-1, in one
//                                transaction
//   4. subpkg (optional, add-then-commit only; default "bin")
//
// The helper does not call libc::_exit; the parent SIGKILLs it via
// std::process::Child::kill once it observes the ready marker. This
// keeps the helper unsafe-free.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use pkg_format::{
    Deps, Drops, FileEntry, License, LicenseFileEntry, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature,
};
use pkg_state::PackageId;

const HEX64_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HEX64_B: &str = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
const HEX64_PK: &str = "0011223344556677889900112233445566778899001122334455667788990011";
const HEX128_SIG: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

fn manifest(name: &str, subpkg: &str) -> Manifest {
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
        files: vec![FileEntry::Regular(RegularFile {
            path: "/usr/bin/crash-test".into(),
            mode: 0o755,
            sha256: HEX64_B.into(),
            size: 100,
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state_root = PathBuf::from(args.get(1).expect("missing state-root arg"));
    let ready_marker = PathBuf::from(args.get(2).expect("missing ready-marker arg"));
    let mode: &str = args.get(3).expect("missing mode arg");
    let subpkg: &str = args.get(4).map(String::as_str).unwrap_or("bin");

    let mut state = pkg_state::open(&state_root).expect("open state");
    let mut txn = state.begin_transaction().expect("begin txn");

    match mode {
        "park-after-add" => {
            txn.add(manifest("crash-test", "bin")).expect("add");
            std::fs::write(&ready_marker, b"ready").expect("write ready marker");
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        "remove-then-commit" => {
            txn.remove(&PackageId::new("preinstalled", "bin"))
                .expect("remove");
            txn.commit().expect("commit");
        }
        "add-then-commit" => {
            txn.add(manifest("crash-test", subpkg)).expect("add");
            txn.commit().expect("commit");
        }
        "swap-then-commit" => {
            txn.remove(&PackageId::new("preinstalled", "bin"))
                .expect("remove");
            txn.add(manifest("crash-test", "bin")).expect("add");
            txn.commit().expect("commit");
        }
        "upgrade-then-commit" => {
            txn.remove(&PackageId::new("preinstalled", "bin"))
                .expect("remove");
            let mut m = manifest("preinstalled", "bin");
            m.package.version = "2.0.0".into();
            txn.add(m).expect("add");
            txn.commit().expect("commit");
        }
        "mode-change-then-commit" => {
            txn.remove(&PackageId::new("preinstalled", "bin"))
                .expect("remove");
            let mut m = manifest("preinstalled", "bin");
            m.package.version = "2.0.0".into();
            m.multi_installable.enabled = true;
            txn.add(m).expect("add");
            txn.commit().expect("commit");
        }
        "rooted-add-then-commit" => {
            txn.add(manifest("crash-test", "bin")).expect("add");
            txn.roots_mut().add_package("crash-test");
            txn.commit().expect("commit");
        }
        other => panic!("unknown mode: {other}"),
    }
}
