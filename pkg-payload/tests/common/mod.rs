#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;

use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature, SymlinkEntry,
};
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn empty_signature() -> Signature {
    Signature {
        algorithm: "ed25519".into(),
        public_key: "00".repeat(32),
        value: "00".repeat(64),
    }
}

pub fn empty_deps() -> Deps {
    Deps {
        requires: BTreeMap::new(),
        provides: BTreeMap::new(),
        conflicts: BTreeMap::new(),
    }
}

pub fn empty_license() -> License {
    License { spdx: "MIT".into(), files: vec![] }
}

pub fn make_manifest(files: Vec<FileEntry>) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "demo".into(),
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
        deps: empty_deps(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: empty_license(),
        files,
        signature: empty_signature(),
    }
}

pub fn regular(path: &str, mode: u32, content: &[u8]) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

pub fn symlink(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry { path: path.into(), target: target.into(), uid: 0, gid: 0 })
}

pub fn directory(path: &str, mode: u32) -> FileEntry {
    FileEntry::Directory(DirectoryEntry { path: path.into(), mode, uid: 0, gid: 0 })
}

pub fn populate_staging(staging: &Path, files: &[(&str, &[u8])]) {
    for (path, content) in files {
        let rel = path.trim_start_matches('/');
        let p = staging.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content).unwrap();
    }
}

pub fn finalize_outer(manifest: &mut Manifest, payload: &[u8]) {
    manifest.payload.size = payload.len() as u64;
    manifest.payload.sha256 = sha256_hex(payload);
}
