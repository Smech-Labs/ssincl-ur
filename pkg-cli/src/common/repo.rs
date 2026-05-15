use std::path::Path;

use pkg_format::Manifest;
use pkg_resolve::RepoIndex;

use crate::cmd::Error;

pub fn load(repo_dir: &Path) -> Result<RepoIndex, Error> {
    let mut idx = RepoIndex::new();
    if !repo_dir.exists() {
        return Ok(idx);
    }
    for entry in std::fs::read_dir(repo_dir).map_err(|e| Error::Io {
        path: repo_dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| Error::Io {
            path: repo_dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "toml" && ext != "pkg-meta" {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| Error::Io {
            path: path.clone(),
            source: e,
        })?;
        let manifest: Manifest = pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
            path: path.clone(),
            source: Box::new(e),
        })?;
        idx.insert(manifest);
    }
    Ok(idx)
}

pub fn read_manifest(path: &Path) -> Result<Manifest, Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
        path: path.to_path_buf(),
        source: Box::new(e),
    })
}
