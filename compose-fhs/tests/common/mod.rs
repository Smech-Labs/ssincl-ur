#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::Mutex;

use compose_fhs::PayloadStore;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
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

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn lib_manifest(abs_path: &str, content: &[u8]) -> Manifest {
    named_manifest("foo", "1.0.0", &[(abs_path, content)])
}

pub fn named_manifest(name: &str, version: &str, files: &[(&str, &[u8])]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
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
        files: files
            .iter()
            .map(|(path, content)| {
                FileEntry::Regular(RegularFile {
                    path: (*path).into(),
                    mode: 0o644,
                    sha256: sha256_hex(content),
                    size: content.len() as u64,
                    uid: 0,
                    gid: 0,
                    build_id: None,
                })
            })
            .collect(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn build_payload(mut manifest: Manifest, files: &[(&str, &[u8])]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    for (path, bytes) in files {
        let staged = staging.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, bytes).unwrap();
    }

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}
