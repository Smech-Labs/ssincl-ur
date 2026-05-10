// Test-only helper. Driven by tests/crash_recovery.rs to simulate a
// process crashing at a chosen point inside a Transaction.
//
// Args:
//   1. state-root path
//   2. ready-marker path (created just before the helper parks)
//   3. fail-point name: one of
//        before-commit  -- begin txn, stage one add, write marker, park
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

const HEX64_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HEX64_B: &str = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
const HEX64_PK: &str = "0011223344556677889900112233445566778899001122334455667788990011";
const HEX128_SIG: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

fn manifest(name: &str, subpkg: &str) -> Manifest {
    Manifest {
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
    let fail_point: &str = args.get(3).expect("missing fail-point arg");

    let mut state = pkg_state::open(&state_root).expect("open state");
    let mut txn = state.begin_transaction().expect("begin txn");
    txn.add(manifest("crash-test", "main")).expect("add");

    if fail_point == "before-commit" {
        std::fs::write(&ready_marker, b"ready").expect("write ready marker");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    txn.commit().expect("commit");
}
