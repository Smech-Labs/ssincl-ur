use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::index::PathIndex;
use crate::transaction::{Transaction, fsync_dir};
use crate::{Error, INDEX_DIR, INSTALLED_DIR, MANIFEST_FILE, PackageId, STAGING_DIR};

pub struct State {
    root: PathBuf,
    manifests: BTreeMap<PackageId, Manifest>,
    index: PathIndex,
}

impl State {
    pub fn open(root: &Path) -> Result<Self, Error> {
        ensure_dir(&root.join(INSTALLED_DIR))?;
        ensure_dir(&root.join(STAGING_DIR))?;
        ensure_dir(&root.join(INDEX_DIR))?;
        check_same_filesystem(&root.join(INSTALLED_DIR), &root.join(STAGING_DIR))?;

        recover_orphan_txns(&root.join(STAGING_DIR), &root.join(INSTALLED_DIR))?;

        let manifests = load_all(&root.join(INSTALLED_DIR))?;
        let index = PathIndex::build(&manifests);
        Ok(Self {
            root: root.to_path_buf(),
            manifests,
            index,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn list(&self) -> impl Iterator<Item = (&PackageId, &Manifest)> {
        self.manifests.iter()
    }

    pub fn get(&self, id: &PackageId) -> Option<&Manifest> {
        self.manifests.get(id)
    }

    pub fn owner_of(&self, path: &Path) -> Option<&PackageId> {
        self.index.owner_of(path)
    }

    pub fn begin_transaction(&mut self) -> Result<Transaction<'_>, Error> {
        Transaction::begin(self)
    }

    pub(crate) fn installed_dir(&self) -> PathBuf {
        self.root.join(INSTALLED_DIR)
    }

    pub(crate) fn staging_dir(&self) -> PathBuf {
        self.root.join(STAGING_DIR)
    }

    pub(crate) fn apply_committed(
        &mut self,
        added: Vec<(PackageId, Manifest)>,
        removed: Vec<PackageId>,
    ) {
        for id in &removed {
            self.manifests.remove(id);
        }
        for (id, m) in added {
            self.manifests.insert(id, m);
        }
        self.index = PathIndex::build(&self.manifests);
    }
}

fn ensure_dir(path: &Path) -> Result<(), Error> {
    fs::create_dir_all(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

fn check_same_filesystem(a: &Path, b: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let am = fs::metadata(a).map_err(|e| Error::Io {
        path: a.to_path_buf(),
        source: e,
    })?;
    let bm = fs::metadata(b).map_err(|e| Error::Io {
        path: b.to_path_buf(),
        source: e,
    })?;
    if am.dev() != bm.dev() {
        return Err(Error::CrossFilesystem {
            staging: b.to_path_buf(),
            target: a.to_path_buf(),
        });
    }
    Ok(())
}

fn load_all(installed: &Path) -> Result<BTreeMap<PackageId, Manifest>, Error> {
    let mut out = BTreeMap::new();
    let entries = match fs::read_dir(installed) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => {
            return Err(Error::Io {
                path: installed.to_path_buf(),
                source: e,
            });
        }
    };
    for name_entry in entries {
        let name_entry = name_entry.map_err(|e| Error::Io {
            path: installed.to_path_buf(),
            source: e,
        })?;
        let name_path = name_entry.path();
        if !name_path.is_dir() {
            continue;
        }
        walk_subpkgs(&name_path, &name_path, &mut out)?;
    }
    Ok(out)
}

// Scan the staging directory for orphan transaction directories (process
// killed mid-commit, txn-X/ left behind) and restore each to a coherent
// state. Currently rolls back: restores backed-up package directories
// from the txn's backup/ tree, removing any partial adds present at the
// same installed/ paths. Does NOT yet detect "commit fully completed
// but cleanup didn't run" -- distinguishing that from "commit incomplete"
// requires an applied marker, which is a followup. Pure-add rollback
// (removing installed/ entries that have no backup) also requires the
// followup work since the walk only finds backups.
fn recover_orphan_txns(staging: &Path, installed: &Path) -> Result<(), Error> {
    let entries = match fs::read_dir(staging) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Io {
                path: staging.to_path_buf(),
                source: e,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::Io {
            path: staging.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("txn-") {
            continue;
        }
        roll_back_orphan(&path, installed)?;
    }
    Ok(())
}

fn roll_back_orphan(txn_dir: &Path, installed: &Path) -> Result<(), Error> {
    let backup_root = txn_dir.join("backup");
    if backup_root.is_dir() {
        let mut pkg_dirs: Vec<PathBuf> = Vec::new();
        collect_pkg_dirs(&backup_root, &mut pkg_dirs)?;
        for src in pkg_dirs {
            let rel = src.strip_prefix(&backup_root).expect("src under backup");
            let dst = installed.join(rel);
            if dst.exists() {
                fs::remove_dir_all(&dst).map_err(|e| Error::Io {
                    path: dst.clone(),
                    source: e,
                })?;
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| Error::Io {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
            }
            fs::rename(&src, &dst).map_err(|e| Error::Io {
                path: src.clone(),
                source: e,
            })?;
            if let Some(parent) = dst.parent() {
                fsync_dir(parent)?;
            }
        }
    }
    fs::remove_dir_all(txn_dir).map_err(|e| Error::Io {
        path: txn_dir.to_path_buf(),
        source: e,
    })?;
    Ok(())
}

fn collect_pkg_dirs(cursor: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    if cursor.join(MANIFEST_FILE).is_file() {
        out.push(cursor.to_path_buf());
        return Ok(());
    }
    for entry in fs::read_dir(cursor).map_err(|e| Error::Io {
        path: cursor.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| Error::Io {
            path: cursor.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_pkg_dirs(&path, out)?;
        }
    }
    Ok(())
}

fn walk_subpkgs(
    name_root: &Path,
    cursor: &Path,
    out: &mut BTreeMap<PackageId, Manifest>,
) -> Result<(), Error> {
    let manifest_path = cursor.join(MANIFEST_FILE);
    if manifest_path.is_file() {
        let bytes = fs::read(&manifest_path).map_err(|e| Error::Io {
            path: manifest_path.clone(),
            source: e,
        })?;
        let manifest = pkg_format::parse(&bytes).map_err(|e| Error::Parse {
            path: manifest_path.clone(),
            source: e,
        })?;
        let id = PackageId::from_manifest(&manifest);
        out.insert(id, manifest);
        return Ok(());
    }
    for entry in fs::read_dir(cursor).map_err(|e| Error::Io {
        path: cursor.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| Error::Io {
            path: cursor.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if path.is_dir() {
            walk_subpkgs(name_root, &path, out)?;
        }
    }
    Ok(())
}
