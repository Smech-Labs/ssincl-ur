#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, RegularFile, Signature, SymlinkEntry,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(String),
    Link(String),
}

pub type Tree = BTreeMap<String, Node>;

pub fn file(tag: &str, path: &str) -> Node {
    Node::File(format!("{tag} {path}\n"))
}

pub fn manifest_for(name: &str, version: &str, tree: &Tree) -> Manifest {
    let mut m = manifest(name, "bin", version, 0);
    m.files = tree
        .iter()
        .map(|(path, node)| match node {
            Node::Dir => FileEntry::Directory(DirectoryEntry {
                path: path.clone(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            Node::File(text) => FileEntry::Regular(RegularFile {
                path: path.clone(),
                mode: 0o644,
                sha256: sha256_hex(text.as_bytes()),
                size: text.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            Node::Link(target) => FileEntry::Symlink(SymlinkEntry {
                path: path.clone(),
                target: target.clone(),
                uid: 0,
                gid: 0,
            }),
        })
        .collect();
    m
}

pub fn lay(root: &Path, tree: &Tree) {
    for (path, node) in tree {
        let dest = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        match node {
            Node::Dir => std::fs::create_dir_all(&dest).unwrap(),
            Node::File(text) => {
                std::fs::write(&dest, text).unwrap();
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            Node::Link(target) => std::os::unix::fs::symlink(target, &dest).unwrap(),
        }
    }
}

pub fn read_tree(root: &Path) -> Tree {
    fn walk(root: &Path, dir: &Path, out: &mut Tree) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let key = format!("/{}", path.strip_prefix(root).unwrap().display());
            let ft = entry.file_type().unwrap();
            if ft.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                out.insert(key, Node::Link(target.display().to_string()));
            } else if ft.is_dir() {
                out.insert(key, Node::Dir);
                walk(root, &path, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.insert(
                    key,
                    Node::File(String::from_utf8_lossy(&bytes).into_owned()),
                );
            }
        }
    }
    let mut out = Tree::new();
    walk(root, root, &mut out);
    without_log(out)
}

// Every apply writes /var/log/pkg.log; it is not package content. The
// directories it created go too, unless something else lives in them.
fn without_log(mut tree: Tree) -> Tree {
    let log = format!("/{}", pkg_install::LOG_PATH);
    tree.remove(&log);
    let mut dir = Path::new(&log).parent();
    while let Some(d) = dir.filter(|d| *d != Path::new("/")) {
        let key = d.display().to_string();
        let prefix = format!("{key}/");
        if tree.keys().any(|k| k.starts_with(&prefix)) {
            break;
        }
        tree.remove(&key);
        dir = d.parent();
    }
    tree
}

/// Drop the unlisted directories that some listed path sits under (/usr,
/// /etc, /usr/lib/<name>): nothing owns them, so nothing removes them.
pub fn without_scaffold(tree: Tree, listed: &BTreeSet<&str>) -> Tree {
    tree.into_iter()
        .filter(|(path, node)| {
            let scaffold = *node == Node::Dir
                && !listed.contains(path.as_str())
                && listed.iter().any(|l| l.starts_with(&format!("{path}/")));
            !scaffold
        })
        .collect()
}

/// The payload for `manifest`, laid out from `tree`, with the manifest's
/// payload digest and size filled in to match.
pub fn build_tree_payload(mut manifest: Manifest, tree: &Tree) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    lay(staging.path(), tree);
    let mut buf = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}
