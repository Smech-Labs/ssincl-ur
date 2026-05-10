use std::path::{Component, Path, PathBuf};

use crate::Error;

pub fn manifest_to_relative(manifest_path: &str) -> Result<&str, Error> {
    if !manifest_path.starts_with('/') || manifest_path.len() < 2 {
        return Err(Error::InvalidManifestPath(manifest_path.to_string()));
    }
    let rel = &manifest_path[1..];
    for comp in Path::new(rel).components() {
        match comp {
            Component::ParentDir => return Err(Error::PathTraversal(manifest_path.to_string())),
            Component::Prefix(_) | Component::RootDir => {
                return Err(Error::InvalidManifestPath(manifest_path.to_string()));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(rel)
}

pub fn build_dest_path(dest: &Path, manifest_path: &str) -> Result<PathBuf, Error> {
    Ok(dest.join(manifest_to_relative(manifest_path)?))
}

pub fn normalize_tar_path(raw: &Path) -> Result<String, Error> {
    let mut out = String::new();
    let mut first = true;
    for comp in raw.components() {
        match comp {
            Component::ParentDir | Component::Prefix(_) | Component::RootDir => {
                return Err(Error::InvalidTarPath(raw.display().to_string()));
            }
            Component::CurDir => {}
            Component::Normal(s) => {
                if !first {
                    out.push('/');
                }
                first = false;
                let s = s.to_str().ok_or_else(|| Error::InvalidTarPath(raw.display().to_string()))?;
                out.push_str(s);
            }
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidTarPath(raw.display().to_string()));
    }
    Ok(out)
}

pub fn tmp_sibling(final_path: &Path, counter: u64) -> PathBuf {
    let mut s = std::ffi::OsString::from(final_path.as_os_str());
    s.push(format!(".pkg-payload-tmp.{}", counter));
    PathBuf::from(s)
}
