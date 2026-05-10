use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::index::PathIndex;
use crate::journal::{APPLIED_MARKER, PLAN_FILE, Plan};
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
// killed mid-commit, txn-X/ left behind) and resolve each to a coherent
// state. Three-way decision per orphan:
//   * applied marker present  -> commit fully durable; just clean up
//   * plan.toml present        -> commit incomplete; roll back per plan
//   * neither                  -> commit never started; discard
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
        recover_one(&path, installed)?;
    }
    Ok(())
}

fn recover_one(txn_dir: &Path, installed: &Path) -> Result<(), Error> {
    if txn_dir.join(APPLIED_MARKER).exists() {
        return remove_txn_dir(txn_dir);
    }
    let plan_path = txn_dir.join(PLAN_FILE);
    if !plan_path.is_file() {
        return remove_txn_dir(txn_dir);
    }
    let plan = Plan::read(&plan_path)?;
    roll_back_per_plan(txn_dir, installed, &plan)?;
    remove_txn_dir(txn_dir)
}

fn roll_back_per_plan(txn_dir: &Path, installed: &Path, plan: &Plan) -> Result<(), Error> {
    // Adds may have completed (rename moved staged -> installed) or not.
    // For each planned add, remove the installed/<name>/<subpkg>/ if it
    // exists -- whether it's a partial add this txn or it was already
    // there and an unrelated add overwrote it (impossible given rename
    // semantics in this design), the rollback semantics are "undo this
    // txn's adds." If installed/ doesn't have it, no-op.
    for entry in &plan.adds {
        let id = entry.id();
        let target = installed.join(id.relative_path());
        if target.exists() {
            fs::remove_dir_all(&target).map_err(|e| Error::Io {
                path: target.clone(),
                source: e,
            })?;
            if let Some(parent) = target.parent() {
                fsync_dir(parent)?;
            }
        }
    }
    // Removes that completed left an entry under backup/<name>/<subpkg>/.
    // Restore each, removing whatever's at installed/<name>/<subpkg>/
    // (the rollback above may already have cleared it, or it may be
    // empty because the rename-out succeeded but the rename-in did not).
    let backup_root = txn_dir.join("backup");
    for entry in &plan.removes {
        let id = entry.id();
        let rel = id.relative_path();
        let backup = backup_root.join(&rel);
        if !backup.is_dir() {
            continue;
        }
        let target = installed.join(&rel);
        if target.exists() {
            fs::remove_dir_all(&target).map_err(|e| Error::Io {
                path: target.clone(),
                source: e,
            })?;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        fs::rename(&backup, &target).map_err(|e| Error::Io {
            path: backup.clone(),
            source: e,
        })?;
        if let Some(parent) = target.parent() {
            fsync_dir(parent)?;
        }
    }
    Ok(())
}

fn remove_txn_dir(txn_dir: &Path) -> Result<(), Error> {
    fs::remove_dir_all(txn_dir).map_err(|e| Error::Io {
        path: txn_dir.to_path_buf(),
        source: e,
    })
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
        // Don't return: a multi-installable package's variants live in
        // sibling subdirectories one level deeper, e.g.
        //   kernel/main/manifest.toml         (single-instance, this entry)
        //   kernel/main/6.1.0-1/manifest.toml (variant, deeper)
        // are both valid simultaneously and the walker must find both.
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
