use std::io::{ErrorKind, Read};
use std::path::PathBuf;

use pkg_install::PayloadStore;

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

impl PayloadStore for FilesystemStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let canonical = self.canonical_path(sha256)?;
        match std::fs::File::open(&canonical) {
            Ok(f) => Ok(Box::new(f)),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let flat = self.flat_path(sha256);
                match std::fs::File::open(&flat) {
                    Ok(f) => Ok(Box::new(f)),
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
}
