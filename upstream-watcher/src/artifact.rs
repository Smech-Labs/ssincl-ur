//! Artifact download + sha256.
//!
//! Computes the sha256 that [`crate::bump::bump_recipe`] stamps on
//! the primary source, by streaming the new artifact through the
//! hasher -- a tarball is never buffered in memory, and a byte cap
//! aborts a runaway (or hostile) response. Separate from
//! [`crate::fetcher::Fetcher`] on purpose: that trait carries a
//! `String` body sized for JSON API responses; this one hands back
//! a reader.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::error::Error;

/// Default artifact byte cap: generous for source tarballs (gcc is
/// well under 200 MiB) while still bounding a runaway download.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub trait ByteSource: Send + Sync {
    /// Open `url` for reading. Non-2xx statuses come back as
    /// [`Error::HttpStatus`]; transport errors as [`Error::Http`].
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error>;
}

pub struct UreqByteSource {
    agent: ureq::Agent,
}

impl UreqByteSource {
    pub fn new() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .user_agent(concat!("upstream-watcher/", env!("CARGO_PKG_VERSION")))
                .build(),
        }
    }
}

impl Default for UreqByteSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteSource for UreqByteSource {
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
        match self.agent.get(url).call() {
            Ok(resp) => Ok(Box::new(resp.into_reader())),
            // Unlike Fetcher::get there is no 404-as-data case for
            // an artifact download: any non-2xx is a hard error.
            Err(ureq::Error::Status(status, _)) => Err(Error::HttpStatus {
                url: url.to_string(),
                status,
            }),
            Err(source) => Err(Error::Http {
                url: url.to_string(),
                source: Box::new(source),
            }),
        }
    }
}

/// Download `url` through `source` and return the lowercase-hex
/// sha256 of its bytes. Aborts with [`Error::BadResponse`] once more
/// than `max_bytes` have been read.
pub fn fetch_sha256(url: &str, source: &dyn ByteSource, max_bytes: u64) -> Result<String, Error> {
    let mut reader = source.open(url)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|source| Error::Http {
            url: url.to_string(),
            source: Box::new(source),
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(Error::BadResponse {
                url: url.to_string(),
                message: format!("artifact exceeds {max_bytes} byte cap"),
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Download `url` through `source` into `dest`, returning the
/// lowercase-hex sha256 of its bytes -- the tee the rust_plan lane needs
/// (it must both keep the archive to unpack AND record its exact digest
/// as the root's `[[source]] sha256`). Aborts, and removes the partial
/// file, once more than `max_bytes` have been read.
pub fn fetch_to_file(
    url: &str,
    source: &dyn ByteSource,
    dest: &Path,
    max_bytes: u64,
) -> Result<String, Error> {
    let mut reader = source.open(url)?;
    let mut file = std::fs::File::create(dest).map_err(|source| Error::Write {
        path: dest.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|source| Error::Http {
            url: url.to_string(),
            source: Box::new(source),
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            let _ = std::fs::remove_file(dest);
            return Err(Error::BadResponse {
                url: url.to_string(),
                message: format!("artifact exceeds {max_bytes} byte cap"),
            });
        }
        file.write_all(&buf[..n]).map_err(|source| Error::Write {
            path: dest.to_path_buf(),
            source,
        })?;
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Unpack `archive` into `dest` by shelling system `tar`, which
/// auto-detects gz/xz/bz2/zst (and the gzip `.crate` shape) uniformly --
/// no compression crate to add or keep reproducible. `dest` is created if
/// absent.
pub fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dest).map_err(|source| Error::Write {
        path: dest.to_path_buf(),
        source,
    })?;
    let out = Command::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| Error::Unpack {
            path: archive.to_path_buf(),
            message: format!("spawn tar: {e}"),
        })?;
    if !out.status.success() {
        return Err(Error::Unpack {
            path: archive.to_path_buf(),
            message: format!(
                "tar exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}

/// The crate root inside an unpacked release tree: `dir` itself when it
/// holds a `Cargo.toml`, else the sole immediate subdirectory that does
/// (release tarballs ship a single top-level dir). `None` when no
/// `Cargo.toml` is found -- the caller skips-and-flags such a release
/// (rust_plan needs a real manifest).
pub fn find_cargo_root(dir: &Path) -> Option<PathBuf> {
    if dir.join("Cargo.toml").is_file() {
        return Some(dir.to_path_buf());
    }
    let mut candidate = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.join("Cargo.toml").is_file() {
            if candidate.is_some() {
                // More than one manifest-bearing subdir: ambiguous, bail.
                return None;
            }
            candidate = Some(p);
        }
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn default_max_artifact_bytes_is_4_gib() {
        // Pins the 4 * 1024 * 1024 * 1024 product; any `* -> +` shrinks
        // the cap drastically.
        assert_eq!(DEFAULT_MAX_ARTIFACT_BYTES, 4_294_967_296);
    }

    struct MemSource(Vec<u8>);

    impl ByteSource for MemSource {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            Ok(Box::new(io::Cursor::new(self.0.clone())))
        }
    }

    struct FailingOpen;

    impl ByteSource for FailingOpen {
        fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
            Err(Error::HttpStatus {
                url: url.to_string(),
                status: 404,
            })
        }
    }

    struct FailingRead;

    impl ByteSource for FailingRead {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("connection reset"))
                }
            }
            Ok(Box::new(Broken))
        }
    }

    #[test]
    fn hashes_known_bytes() {
        let s = MemSource(b"hello world".to_vec());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn hashes_empty_body() {
        let s = MemSource(Vec::new());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hashes_bodies_larger_than_one_read_buffer() {
        let body = vec![0xabu8; 200 * 1024];
        let expected = hex::encode(Sha256::digest(&body));
        let s = MemSource(body);
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            expected
        );
    }

    #[test]
    fn enforces_byte_cap() {
        let s = MemSource(vec![0u8; 1000]);
        let err = fetch_sha256("u", &s, 999).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("999 byte cap"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn body_exactly_at_cap_passes() {
        let s = MemSource(vec![0u8; 1000]);
        fetch_sha256("u", &s, 1000).unwrap();
    }

    #[test]
    fn surfaces_open_failure() {
        let err = fetch_sha256("u", &FailingOpen, 10).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn surfaces_mid_stream_read_failure() {
        let err = fetch_sha256("u", &FailingRead, 10).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
    }

    #[test]
    fn fetch_to_file_writes_bytes_and_returns_matching_sha() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let s = MemSource(b"hello world".to_vec());
        let sha = fetch_to_file("u", &s, &dest, DEFAULT_MAX_ARTIFACT_BYTES).unwrap();
        assert_eq!(
            sha,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello world");
    }

    #[test]
    fn fetch_to_file_caps_and_removes_the_partial() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let s = MemSource(vec![0u8; 1000]);
        let err = fetch_to_file("u", &s, &dest, 999).unwrap_err();
        assert!(matches!(err, Error::BadResponse { .. }), "{err:?}");
        assert!(!dest.exists(), "partial download must be removed");
    }

    #[test]
    fn find_cargo_root_handles_flat_and_single_subdir_layouts() {
        // Flat: Cargo.toml directly in dir.
        let flat = tempfile::tempdir().unwrap();
        std::fs::write(flat.path().join("Cargo.toml"), "x").unwrap();
        assert_eq!(find_cargo_root(flat.path()), Some(flat.path().to_path_buf()));

        // Single top-level dir (the usual release tarball shape).
        let nested = tempfile::tempdir().unwrap();
        let inner = nested.path().join("app-1.0");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("Cargo.toml"), "x").unwrap();
        assert_eq!(find_cargo_root(nested.path()), Some(inner));

        // No manifest anywhere.
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(find_cargo_root(empty.path()), None);
    }

    #[test]
    fn unpack_archive_extracts_a_tarball() {
        // Build a small tarball with the system tar, then unpack it.
        let src = tempfile::tempdir().unwrap();
        let inner = src.path().join("app-1.0");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("Cargo.toml"), "[package]\nname=\"app\"\n").unwrap();
        std::fs::write(inner.join("Cargo.lock"), "# lock\n").unwrap();
        let tarball = src.path().join("app.tar.gz");
        let status = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tarball)
            .arg("-C")
            .arg(src.path())
            .arg("app-1.0")
            .status()
            .unwrap();
        assert!(status.success());

        let dest = tempfile::tempdir().unwrap();
        unpack_archive(&tarball, dest.path()).unwrap();
        let root = find_cargo_root(dest.path()).unwrap();
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("Cargo.lock").is_file());
    }

    #[test]
    fn unpack_archive_reports_a_bad_tarball() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("not-a-tar.bin");
        std::fs::write(&bogus, b"definitely not a tar archive").unwrap();
        let dest = dir.path().join("out");
        let err = unpack_archive(&bogus, &dest).unwrap_err();
        assert!(matches!(err, Error::Unpack { .. }), "{err:?}");
    }
}
