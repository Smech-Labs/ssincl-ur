use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_tar::{BundleReader, Closure, Error, Sha256, TufSnapshot, read_bundle, write_bundle};

fn dummy_manifest() -> Manifest {
    Manifest {
        package: PackageHeader {
            name: "hello".into(),
            subpkg: "main".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "sha256".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: "usr/bin/hello".into(),
            mode: 0o755,
            sha256: "11".repeat(32),
            size: 4,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn empty_snapshot() -> TufSnapshot {
    TufSnapshot {
        targets: vec![],
        snapshot: vec![],
        timestamp: vec![],
    }
}

#[test]
fn closure_constructs_with_manifest_and_blob() {
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    data_blobs.insert([0x11; 32], b"helo".to_vec());
    let closure = Closure {
        manifests: vec![dummy_manifest()],
        data_blobs,
    };
    assert_eq!(closure.manifests.len(), 1);
    assert_eq!(closure.data_blobs.len(), 1);
    assert_eq!(closure.data_blobs.get(&[0x11; 32]).unwrap(), b"helo");
}

#[test]
fn tuf_snapshot_holds_three_role_envelopes() {
    let snap = TufSnapshot {
        targets: b"targets".to_vec(),
        snapshot: b"snapshot".to_vec(),
        timestamp: b"timestamp".to_vec(),
    };
    assert_eq!(snap.targets, b"targets");
    assert_eq!(snap.snapshot, b"snapshot");
    assert_eq!(snap.timestamp, b"timestamp");
}

#[test]
fn sha256_is_32_bytes() {
    let k: Sha256 = [0u8; 32];
    assert_eq!(k.len(), 32);
}

#[test]
fn read_bundle_returns_not_implemented() {
    let buf: &[u8] = b"";
    match read_bundle(Cursor::new(buf)) {
        Err(Error::NotImplemented(name)) => assert_eq!(name, "read_bundle"),
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("scaffold read_bundle must not return Ok"),
    }
}

#[test]
fn write_bundle_returns_not_implemented() {
    let closure = Closure {
        manifests: vec![],
        data_blobs: HashMap::new(),
    };
    let snap = empty_snapshot();
    let mut out: Vec<u8> = Vec::new();
    let err = write_bundle(&closure, &snap, &mut out).unwrap_err();
    match err {
        Error::NotImplemented(name) => assert_eq!(name, "write_bundle"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(out.is_empty(), "scaffold writer must not emit bytes");
}

#[test]
fn bundle_reader_method_signatures_locked() {
    // Pin the BundleReader API surface from the spec via fn-pointer
    // coercions. read_bundle is NotImplemented during scaffold so we
    // can't construct a real reader yet; once it lands, the signature
    // pins below remain a cheap regression guard.
    let _manifests: for<'a> fn(&'a BundleReader<Cursor<Vec<u8>>>) -> &'a [Manifest] =
        BundleReader::<Cursor<Vec<u8>>>::manifests;
    let _extract: fn(&mut BundleReader<Cursor<Vec<u8>>>, &Path) -> Result<(), Error> =
        BundleReader::<Cursor<Vec<u8>>>::extract_to_repo;
}
