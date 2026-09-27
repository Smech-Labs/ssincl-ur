#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::Mutex;

use pkg_format::{
    Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, ProvideAttrs,
    Signature,
};

use pkg_install::PayloadStore;

/// In-memory PayloadStore: sha256 -> bytes. Cursor wrapping keeps it
/// streaming-shaped so it satisfies the trait the same way a
/// File-backed store would.
#[derive(Default)]
pub struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, sha256: impl Into<String>, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha256.into(), bytes);
    }
}

impl PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let bytes = self
            .by_sha
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no payload for sha256={}", sha256),
                )
            })?;
        Ok(Box::new(Cursor::new(bytes)))
    }
}

#[allow(dead_code)]
pub fn payload_digest(name: &str, sub: &str, version: &str) -> String {
    let mut out: String = format!("{name}/{sub}@{version}")
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    out.truncate(64);
    while out.len() < 64 {
        out.push('0');
    }
    out
}

pub fn manifest(name: &str, sub: &str, version: &str, payload_size: u64) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: sub.into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            // Distinct per build: identity is the payload digest, so a shared
            // placeholder makes every fixture the same artifact and lookups
            // resolve to whichever one happens to be first.
            sha256: payload_digest(name, sub, version),
            size: payload_size,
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
            files: vec![],
        },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn provide(mut m: Manifest, key: &str) -> Manifest {
    m.deps.provides.insert(pkg_format::Capability::package(key), ProvideAttrs::default());
    m
}

pub fn requires(mut m: Manifest, key: &str, constraint: &str) -> Manifest {
    m.deps.requires.insert(pkg_format::Capability::package(key), constraint.into());
    m
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// A real .pkg-data payload holding one file, and the manifest with its
/// payload digest and size filled in to match.
pub fn build_payload(
    mut manifest: Manifest,
    abs_path: &str,
    content: &[u8],
) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();
    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}
