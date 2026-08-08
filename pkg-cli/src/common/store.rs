//! Payload stores: where `apply` pulls blob bytes from.
//!
//! ### What's not in here (yet): a persistent blob cache
//!
//! Every store here is pass-through. Bytes stream from HTTP (or a local
//! directory) straight into extraction and are never retained, so a payload
//! fetched for a dry run that the operator then confirms is fetched again,
//! and an interrupted upgrade re-downloads everything it had already pulled.
//!
//! This is what a `pkg stage-update` would need: pre-download the payloads an
//! upgrade would install, so the upgrade itself is fast and offline. The hook
//! is already there -- `pkg_install::Plan::fetches` enumerates exactly the
//! payload digests and sizes a plan would pull, and nothing materializes
//! them. A staging store would be a `PayloadStore` that reads a local
//! content-addressed directory and falls through to the remote on a miss,
//! which composes with the existing stores rather than replacing them.
//!
//! Deliberately kept separate from a `check-update` query (see
//! `crate::cmd::upgrade`). Asking whether updates exist is cheap, read-only,
//! and unprivileged; downloading them is none of those. Conflating the two
//! into one verb would mean a timer that quietly consumes disk and bandwidth
//! on a metered link. `check-update` asks, `stage-update` downloads.
//!
//! What makes this bigger than it looks is that a cache needs a disk budget
//! and an eviction policy, and staged blobs are pinned by a plan that may
//! never be applied -- the repo can move on, leaving staged bytes for an
//! N-V-R nothing points at any more. Those need answers before this is worth
//! building; the pass-through stores are correct until then, just wasteful.

use std::io::{ErrorKind, Read};
use std::path::PathBuf;

use pkg_install::PayloadStore;

use crate::common::verbose;

/// Every blob the apply pulls, at `-vvv`. This is the only place the CLI sees
/// payload traffic -- pkg-install does the extracting -- so it is where the
/// per-blob half of the waterfall has to live.
fn blob(sha256: &str, from: &str) {
    verbose::log(3, format!("blob {} <- {from}", &sha256[..sha256.len().min(12)]));
}

/// PayloadStore reading from a local directory in either of the
/// layouts pkg-cli supports.
///
/// - **Canonical** (per `docs/design/repo.md`): blobs live at
///   `<dir>/data/<sha[:2]>/<sha[2:4]>/<sha>` with no suffix. This
///   is what dispatcher's `FilesystemPublisher` writes.
///
/// - **Flat dev layout**: blobs live at `<dir>/<sha>.pkg-data`.
///   Used by existing pkg-cli tests and ad-hoc local fixtures.
///
/// `open(sha)` tries the canonical path first, then the flat
/// fallback. The error reported when neither exists names the
/// canonical path -- that is the documented layout an operator
/// should be pointing at.
pub struct FilesystemStore {
    pub dir: PathBuf,
}

impl FilesystemStore {
    fn canonical_path(&self, sha256: &str) -> std::io::Result<PathBuf> {
        repo_layout::data_path(&self.dir, sha256)
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))
    }

    fn flat_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{}.pkg-data", sha256))
    }
}

/// PayloadStore fanning a blob fetch across several remote repos.
///
/// One [`pkg_fetch_blob::HttpStore`] per configured `--repo-url`; `open`
/// tries each in turn and returns the first success. A blob lives in
/// exactly one of the composed stage repos, so a `NotFound` (or any other
/// error) from one repo just advances to the next; the last error is
/// surfaced only when every repo fails.
pub struct MultiHttpStore {
    pub stores: Vec<pkg_fetch_blob::HttpStore>,
}

impl PayloadStore for MultiHttpStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let mut last_err = None;
        for (i, store) in self.stores.iter().enumerate() {
            match store.open(sha256) {
                Ok(r) => {
                    blob(sha256, &format!("repo-url #{i}"));
                    return Ok(r);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                format!("payload {} not found: no repo-url configured", sha256),
            )
        }))
    }
}

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let canonical = self.canonical_path(sha256)?;
        match std::fs::File::open(&canonical) {
            Ok(f) => {
                blob(sha256, "canonical");
                Ok(Box::new(f))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let flat = self.flat_path(sha256);
                match std::fs::File::open(&flat) {
                    Ok(f) => {
                        blob(sha256, "flat");
                        Ok(Box::new(f))
                    }
                    Err(e2) if e2.kind() == ErrorKind::NotFound => Err(std::io::Error::new(
                        ErrorKind::NotFound,
                        format!("payload {} not found at {}", sha256, canonical.display()),
                    )),
                    Err(other) => Err(other),
                }
            }
            Err(other) => Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "1122334455667788990011223344556677889900112233445566778899001122";

    #[test]
    fn opens_canonical_layout_first() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = tmp
            .path()
            .join("data")
            .join(&SHA[..2])
            .join(&SHA[2..4]);
        std::fs::create_dir_all(&canonical).unwrap();
        std::fs::write(canonical.join(SHA), b"canonical-bytes").unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"canonical-bytes");
    }

    #[test]
    fn falls_back_to_flat_layout_when_canonical_missing() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(format!("{}.pkg-data", SHA)),
            b"flat-bytes",
        )
        .unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"flat-bytes");
    }

    #[test]
    fn canonical_wins_when_both_present() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = tmp
            .path()
            .join("data")
            .join(&SHA[..2])
            .join(&SHA[2..4]);
        std::fs::create_dir_all(&canonical).unwrap();
        std::fs::write(canonical.join(SHA), b"canonical").unwrap();
        std::fs::write(
            tmp.path().join(format!("{}.pkg-data", SHA)),
            b"flat",
        )
        .unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let mut r = store.open(SHA).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"canonical");
    }

    #[test]
    fn missing_blob_reports_canonical_path_in_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = match store.open(SHA) {
            Ok(_) => panic!("expected NotFound, got Ok"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let msg = err.to_string();
        assert!(msg.contains("data/11/22"), "msg: {}", msg);
        assert!(msg.contains(SHA), "msg: {}", msg);
    }

    #[test]
    fn non_notfound_error_on_canonical_open_is_not_masked_by_flat_fallback() {
        // The flat fallback only fires on a genuine NotFound at the
        // canonical path. A different IO error there (here ENOTDIR,
        // because data/11/22 is a file, not a directory) must propagate
        // -- otherwise a real storage fault is silently papered over by a
        // present flat blob. Pin that open() errors rather than returning
        // the flat bytes.
        let tmp = tempfile::tempdir().unwrap();
        let data_11 = tmp.path().join("data").join(&SHA[..2]);
        std::fs::create_dir_all(&data_11).unwrap();
        std::fs::write(data_11.join(&SHA[2..4]), b"i am a file, not a dir").unwrap();
        std::fs::write(tmp.path().join(format!("{}.pkg-data", SHA)), b"flat").unwrap();

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = store
            .open(SHA)
            .err()
            .expect("non-NotFound canonical error must propagate");
        assert_ne!(err.kind(), ErrorKind::NotFound, "{err}");
    }

    #[test]
    fn non_notfound_error_on_flat_open_is_not_reported_as_notfound() {
        use std::os::unix::fs::PermissionsExt;
        // Canonical absent (NotFound) + flat present but unreadable: open()
        // must surface the real error (permission denied), not the
        // synthetic "not found". A widened guard would relabel it NotFound.
        let tmp = tempfile::tempdir().unwrap();
        let flat = tmp.path().join(format!("{}.pkg-data", SHA));
        std::fs::write(&flat, b"secret").unwrap();
        std::fs::set_permissions(&flat, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root ignores the 0 mode; skip rather than assert a guarantee the
        // filesystem won't enforce.
        if std::fs::File::open(&flat).is_ok() {
            return;
        }

        let store = FilesystemStore { dir: tmp.path().to_path_buf() };
        let err = store
            .open(SHA)
            .err()
            .expect("non-NotFound flat error must propagate");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
    }
}
