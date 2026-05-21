//! `repo-layout` -- canonical-layout path primitives and
//! atomic-write helper.
//!
//! Single source of path computations for the layout in
//! `docs/design/repo.md`:
//!
//! ```text
//! <root>/
//!   metadata/                                # TUF
//!   pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta
//!   data/<sha[:2]>/<sha[2:4]>/<sha>
//! ```
//!
//! Pure functions: no I/O on the path helpers, no policy
//! anywhere. The only function that touches disk is
//! [`atomic_write`], which is the standard tmp+fsync+rename
//! pattern every layout writer in the workspace uses.
//!
//! Reverse-deps:
//!
//! - `dispatcher` (writer side, stage repos)
//! - `repo-server` (writer side, stage + release; future)
//! - `pkg-cli` (reader side: FilesystemStore + repo::load)
//! - `pkg-fetch-blob` (reader side: HTTP URL builder)
//!
//! See [`docs/components/repo-layout.md`](https://example.invalid)
//! for the design rationale.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

/// Compute `<root>/data/<sha[:2]>/<sha[2:4]>/<sha>`.
///
/// `sha256` is treated as a raw 64-char lowercase hex string; no
/// validation happens here -- the caller (typically a pkg-format
/// parser, an HTTP URL builder, or a publisher) is responsible
/// for handing in a well-formed sha. A short or mixed-case input
/// produces a malformed path; callers that need validation can
/// layer their own check above this.
pub fn data_path(root: &Path, sha256: &str) -> PathBuf {
    root.join("data")
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256)
}

/// Compute `<root>/pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
///
/// Independent of any specific `ArtifactRef` shape -- callers
/// pass the five components the path needs. Stays agnostic of
/// who owns the `ArtifactRef` type (dispatcher's
/// `autobuilder_api::ArtifactRef`, pkg-format's manifest header,
/// pkg-resolve's `PackageId`+version).
pub fn pkgs_path(
    root: &Path,
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> PathBuf {
    root.join("pkgs")
        .join(name)
        .join(subpkg)
        .join(version)
        .join(release.to_string())
        .join(arch)
        .join("pkg-meta")
}

/// Compute the URL-path / `targets.json`-key form of the same
/// pkg-meta. Forward slashes; no leading slash; suitable both for
/// HTTP fetch URLs (after a `<base>/` prefix) and for the key
/// space of TUF `targets.json`.
///
/// The shape is identical to [`pkgs_path`] minus the root prefix,
/// rendered with forward slashes regardless of host platform.
pub fn pkgs_target_key(
    name: &str,
    subpkg: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> String {
    format!(
        "pkgs/{name}/{subpkg}/{version}/{release}/{arch}/pkg-meta"
    )
}

/// Compute the URL-path form of [`data_path`]. Same shape; useful
/// for HTTP URL builders that need a relative key under a base
/// URL.
pub fn data_target_key(sha256: &str) -> String {
    format!(
        "data/{}/{}/{}",
        &sha256[..2],
        &sha256[2..4],
        sha256
    )
}

/// `<path>.tmp` sibling for staged writes. Bare-name appends
/// rather than `with_extension` so a path like
/// `metadata/timestamp.json` lands at `timestamp.json.tmp`, not
/// `timestamp.tmp`.
pub fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Atomic write of `bytes` to `path`:
///
/// 1. Ensure `path.parent()` exists (`create_dir_all`).
/// 2. Write to `<path>.tmp.<pid>`, `fsync` the file.
/// 3. `rename(2)` the tmp file onto `path`. The rename is the
///    visibility commit point; readers either see the prior
///    bytes or the new bytes, never half-written state.
///
/// The PID suffix matters in two scenarios: an operator running
/// a maintenance tool against the same directory as a daemon
/// publish, or two processes that happen to share the same
/// target path. Single-process callers get the same safety for
/// free; the cost is a slightly less predictable tmp filename.
///
/// On any failure mid-write, the tmp file is removed and the
/// original `path` is left untouched.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path has no parent: {}", path.display()),
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let write_result = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

/// Render `full` relative to `root` for use in human-readable
/// error messages. Falls back to the absolute path when `full` is
/// not under `root` (which is itself a sign of a caller bug).
pub fn relative_to_root(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| full.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SHA: &str = "0011223344556677889900112233445566778899001122334455667788990011";

    #[test]
    fn data_path_uses_two_level_shard_prefix() {
        let p = data_path(Path::new("/srv/repo"), SHA);
        assert_eq!(
            p,
            PathBuf::from(format!("/srv/repo/data/00/11/{}", SHA))
        );
    }

    #[test]
    fn data_target_key_matches_data_path_minus_root() {
        let key = data_target_key(SHA);
        let path = data_path(Path::new("/srv/repo"), SHA);
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn pkgs_path_full_shape() {
        let p = pkgs_path(
            Path::new("/srv/repo"),
            "gcc",
            "libs",
            "14.2.0",
            3,
            "x86_64",
        );
        assert_eq!(
            p,
            PathBuf::from("/srv/repo/pkgs/gcc/libs/14.2.0/3/x86_64/pkg-meta")
        );
    }

    #[test]
    fn pkgs_target_key_matches_pkgs_path_minus_root() {
        let key = pkgs_target_key("gcc", "libs", "14.2.0", 3, "x86_64");
        let path = pkgs_path(
            Path::new("/srv/repo"),
            "gcc",
            "libs",
            "14.2.0",
            3,
            "x86_64",
        );
        let suffix = path
            .strip_prefix(Path::new("/srv/repo"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(suffix, key);
    }

    #[test]
    fn tmp_path_appends_dot_tmp_to_bare_name() {
        // `with_extension` would clobber existing extensions;
        // ensure tmp_path appends rather than replaces.
        assert_eq!(
            tmp_path(Path::new("/m/timestamp.json")),
            PathBuf::from("/m/timestamp.json.tmp")
        );
        assert_eq!(
            tmp_path(Path::new("/x/pkg-meta")),
            PathBuf::from("/x/pkg-meta.tmp")
        );
    }

    #[test]
    fn atomic_write_creates_parent_and_renames() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("nested/deep/file");
        atomic_write(&target, b"payload").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"payload");
        // No tmp sibling lingers (neither the bare-suffix nor the
        // pid-suffixed form atomic_write uses internally).
        assert!(!tmp_path(&target).exists());
        let pid_tmp = {
            let mut s = target.as_os_str().to_owned();
            s.push(format!(".tmp.{}", std::process::id()));
            PathBuf::from(s)
        };
        assert!(!pid_tmp.exists());
    }

    #[test]
    fn atomic_write_overwrites_existing_file_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("a");
        std::fs::write(&target, b"before").unwrap();
        atomic_write(&target, b"after").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"after");
    }

    #[test]
    fn relative_to_root_strips_when_under() {
        let s = relative_to_root(Path::new("/srv/repo"), Path::new("/srv/repo/data/aa/bb/cc"));
        assert_eq!(s, "data/aa/bb/cc");
    }

    #[test]
    fn relative_to_root_falls_back_when_not_under() {
        let s = relative_to_root(Path::new("/srv/repo"), Path::new("/other/path"));
        assert_eq!(s, "/other/path");
    }
}
