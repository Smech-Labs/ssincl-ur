use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

use crate::Error;
use crate::error::io_at;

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

/// Symlink-safe replacement for `std::fs::create_dir_all`, confined to
/// `dest`. Creates `dir` (which must be `dest` or a descendant) and any
/// missing ancestors by walking one component at a time from `dest`,
/// refusing to traverse any existing component that is a symlink or a
/// non-directory. `dest` itself is assumed to exist (the caller creates
/// it before extraction begins).
///
/// In shared-dest extraction (`pkg-sysroot` layering many packages into
/// one tree) a symlink committed by an earlier package -- whose target
/// may be absolute or contain `..`, since symlink targets are written
/// verbatim, not validated -- must never be followed when a later
/// package creates directories, or `create_dir_all`/the file open would
/// resolve the symlink and stage files outside `dest`. Walking with
/// `symlink_metadata` (no traversal) closes that vector. The earlier
/// package's symlink is static on disk during the later extract (one
/// sequential process), so there is no concurrent-rename TOCTOU here.
pub fn create_dir_all_beneath(dest: &Path, dir: &Path) -> Result<(), Error> {
    let rel = dir
        .strip_prefix(dest)
        .map_err(|_| Error::UnsafePathComponent { path: dir.to_path_buf() })?;
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(name) = comp else {
            // build_dest_path already yields only Normal components;
            // anything else here is a fail-closed guard.
            return Err(Error::UnsafePathComponent { path: cur.join(comp.as_os_str()) });
        };
        cur.push(name);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if !md.file_type().is_dir() {
                    return Err(Error::UnsafePathComponent { path: cur });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Fixed, not umask-derived: an undeclared parent gets no
                // later chmod, so this is its final mode.
                let made = std::fs::DirBuilder::new().mode(0o755).create(&cur);
                settle_created_dir(&cur, made)?;
            }
            Err(e) => return Err(io_at("stat", &cur)(e)),
        }
    }
    Ok(())
}

/// pkg-sysroot extracts into one dest from many threads, so a sibling
/// can create `cur` between our stat and our mkdir. Its EEXIST is success
/// only if what now sits there is a real directory, never a symlink.
fn settle_created_dir(cur: &Path, made: std::io::Result<()>) -> Result<(), Error> {
    match made {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if std::fs::symlink_metadata(cur).map_err(io_at("stat", cur))?.file_type().is_dir() {
                Ok(())
            } else {
                Err(Error::UnsafePathComponent { path: cur.to_path_buf() })
            }
        }
        Err(e) => Err(io_at("mkdir", cur)(e)),
    }
}

/// Staging-tmp name for `final_path`. `tag` is a per-payload
/// discriminator (the reader derives it from the manifest's payload
/// sha256): two packages of one assembly that ship the same path get
/// distinct staging names, so concurrent extractions into a shared
/// dest never collide mid-flight. `counter` is the entry's position
/// in its tar, keeping names unique within one payload. Both parts
/// are deterministic per (payload, entry), so a stale tmp from a
/// crashed extraction still collides on retry and surfaces as
/// `StalePayloadTmp` rather than being silently joined.
pub fn tmp_sibling(final_path: &Path, tag: &str, counter: u64) -> PathBuf {
    let mut s = std::ffi::OsString::from(final_path.as_os_str());
    s.push(format!(".pkg-payload-tmp.{}.{}", tag, counter));
    PathBuf::from(s)
}

/// Where the commit phase parks a destination it is about to
/// overwrite, so a failed commit can put it back. Derived from the
/// entry's staging tmp, which is already unique per (payload, entry),
/// so two payloads racing on one destination cannot collide here
/// either. A sibling of the destination by construction, so the
/// move-aside is a same-directory rename.
pub fn backup_sibling(tmp: &Path) -> PathBuf {
    let mut s = std::ffi::OsString::from(tmp.as_os_str());
    s.push(".bak");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_dir_all_beneath_creates_nested_dirs() {
        let dest = tempfile::tempdir().unwrap();
        let target = dest.path().join("usr/lib64/foo");
        create_dir_all_beneath(dest.path(), &target).unwrap();
        assert!(target.is_dir());
        // Idempotent: re-running over existing real dirs is fine.
        create_dir_all_beneath(dest.path(), &target).unwrap();
    }

    #[test]
    fn create_dir_all_beneath_refuses_symlink_component() {
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dest.path().join("link")).unwrap();
        let target = dest.path().join("link/sub");
        let err = create_dir_all_beneath(dest.path(), &target).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{err:?}");
        // Did not mkdir through the symlink.
        assert!(!outside.path().join("sub").exists());
    }

    #[test]
    fn create_dir_all_beneath_refuses_non_directory_component() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join("file"), b"x").unwrap();
        let target = dest.path().join("file/sub");
        let err = create_dir_all_beneath(dest.path(), &target).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{err:?}");
    }

    #[test]
    fn create_dir_all_beneath_tolerates_concurrent_creation() {
        let dest = tempfile::tempdir().unwrap();
        let dest_path = dest.path().to_path_buf();
        let target = dest_path.join("usr/share/perl5/vendor_perl/Term");
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    start.wait();
                    create_dir_all_beneath(&dest_path, &target).unwrap();
                });
            }
        });
        assert!(target.is_dir());
    }

    fn eexist() -> std::io::Result<()> {
        Err(std::io::ErrorKind::AlreadyExists.into())
    }

    #[test]
    fn settle_accepts_a_directory_a_sibling_created() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir(dest.path().join("d")).unwrap();
        settle_created_dir(&dest.path().join("d"), eexist()).unwrap();
    }

    #[test]
    fn settle_refuses_a_file_raced_into_place() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join("d"), b"x").unwrap();
        let err = settle_created_dir(&dest.path().join("d"), eexist()).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{err:?}");
    }

    #[test]
    fn settle_refuses_a_symlink_to_a_directory_raced_into_place() {
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dest.path().join("d")).unwrap();
        let err = settle_created_dir(&dest.path().join("d"), eexist()).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{err:?}");
    }

    #[test]
    fn settle_passes_other_mkdir_errors_through() {
        let denied = Err(std::io::ErrorKind::PermissionDenied.into());
        let err = settle_created_dir(Path::new("/nonexistent"), denied).unwrap_err();
        assert!(
            matches!(err, Error::IoAt { op: "mkdir", ref path, ref source }
                if path == Path::new("/nonexistent")
                    && source.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
    }

    #[test]
    fn create_dir_all_beneath_rejects_path_outside_dest() {
        let dest = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let err = create_dir_all_beneath(dest.path(), other.path()).unwrap_err();
        assert!(matches!(err, Error::UnsafePathComponent { .. }), "{err:?}");
    }

    #[test]
    fn tmp_sibling_distinct_across_payload_tags() {
        // Two payloads staging the same final path must never share
        // a tmp name (concurrent same-dest extractions), while the
        // same (payload, entry) must reproduce its name (stale-tmp
        // detection on retry).
        let p = Path::new("/sysroot/usr/bin/x");
        assert_ne!(tmp_sibling(p, "aaaaaaaaaaaa", 1), tmp_sibling(p, "bbbbbbbbbbbb", 1));
        assert_ne!(tmp_sibling(p, "aaaaaaaaaaaa", 1), tmp_sibling(p, "aaaaaaaaaaaa", 2));
        assert_eq!(tmp_sibling(p, "aaaaaaaaaaaa", 1), tmp_sibling(p, "aaaaaaaaaaaa", 1));
    }
}
