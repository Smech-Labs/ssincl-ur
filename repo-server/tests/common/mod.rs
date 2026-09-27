//! Fixtures the integration suites share. Each suite uses a subset.
#![allow(dead_code)]

use std::path::Path;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::{Nvr, PinSet, PublishItem};
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn fresh_signer() -> pkg_tuf::Signer {
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

/// One release-1 x86_64 MIT manifest with a single empty marker file.
pub fn manifest(name: &str, subpkg: &str, version: &str, payload_sha: &str, payload_size: u64) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: payload_sha.into(),
            size: payload_size,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/marker"),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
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

/// A publishable item for `m`, its payload written under `dir/payloads`, so
/// dropping the test's TempDir removes it.
pub fn item_for(dir: &Path, m: &Manifest, payload: &[u8]) -> PublishItem {
    let payloads = dir.join("payloads");
    std::fs::create_dir_all(&payloads).unwrap();
    let payload_path = payloads.join(format!("{}.pkg-data", sha256_hex(payload)));
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: m.package.name.clone(),
        subpkg: m.package.subpkg.clone(),
        version: m.package.version.clone(),
        release: m.package.release.into(),
        arch: m.package.arch.clone(),
        claimed_sha256: m.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(m),
        payload_path,
    }
}

pub fn build_item(dir: &Path, name: &str, subpkg: &str, version: &str, payload: &[u8]) -> PublishItem {
    let m = manifest(name, subpkg, version, &sha256_hex(payload), payload.len() as u64);
    item_for(dir, &m, payload)
}

/// Release-1 pins, `(name, version)`.
pub fn pins(entries: &[(&str, &str)]) -> PinSet {
    PinSet {
        current: entries
            .iter()
            .map(|(n, v)| {
                (
                    (*n).to_string(),
                    Nvr {
                        version: (*v).to_string(),
                        release: 1,
                    },
                )
            })
            .collect(),
        ..Default::default()
    }
}
