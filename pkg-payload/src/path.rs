use std::path::{Component, Path, PathBuf};

use crate::Error;

pub fn manifest_to_relative(manifest_path: &str) -> Result<&str, Error> {
    if !manifest_path.starts_with('/') {
        return Err(Error::InvalidManifestPath(manifest_path.to_string()));
    }
    // "/" is the canonical root-directory entry. Some upstream RPMs
    // (notably Fedora's `filesystem`) declare ownership of `/` so
    // that other packages can rely on it existing with a specific
    // mode. The relative form is empty -- the destination root IS
    // the materialization of `/`, so no tar entry is written or
    // read for it. Writers must skip empty-rel entries; readers
    // must pre-mark them as seen to keep strict tar/manifest
    // correspondence intact.
    if manifest_path == "/" {
        return Ok("");
    }
    let rel = &manifest_path[1..];

    // Reject any non-canonical form by rebuilding the canonical
    // representation from `components()` and comparing to the input.
    // Path::components silently swallows mid-path `./` and `//` (so a
    // direct CurDir-arm match wouldn't catch them) -- but those forms
    // still leave the literal characters in the original string, which
    // desyncs the by_path lookup (raw manifest path) from the tar-side
    // normalize_tar_path output. pkg-payload's CLAUDE.md mandates
    // "Strict tar / manifest correspondence... no silent
    // reconciliation," so the writer refuses the ambiguity at the
    // entry point rather than paper it over downstream. This catches
    // `/foo/./bar`, `/foo//bar`, leading `./`, trailing `/`, etc.
    let mut canonical = String::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::ParentDir => return Err(Error::PathTraversal(manifest_path.to_string())),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {
                return Err(Error::InvalidManifestPath(manifest_path.to_string()));
            }
            Component::Normal(s) => {
                let s = s
                    .to_str()
                    .ok_or_else(|| Error::InvalidManifestPath(manifest_path.to_string()))?;
                if !canonical.is_empty() {
                    canonical.push('/');
                }
                canonical.push_str(s);
            }
        }
    }
    if canonical != rel {
        return Err(Error::InvalidManifestPath(manifest_path.to_string()));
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
