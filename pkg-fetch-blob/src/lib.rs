//! `pkg-fetch-blob` -- HTTP transport for content-addressed
//! `.pkg-data` blobs.
//!
//! Implements [`pkg_install::PayloadStore`] against a remote repo
//! laid out per `docs/design/repo.md`:
//!
//! ```text
//! <base>/data/<sha[:2]>/<sha[2:4]>/<sha>
//! ```
//!
//! Bytes are streamed through a sha256 verifier on the way back to
//! the caller's [`std::io::Read`]; if the response body does not
//! hash to the requested `sha256`, the verifier yields an
//! [`std::io::ErrorKind::InvalidData`] on the read that consumes the
//! last byte. The pkg-payload reader on the consumer side also
//! hashes-as-it-extracts; this layer's verifier is the network-side
//! tripwire that catches a tampered or truncated body before it
//! flows into pkg-payload's tar reader.
//!
//! ### Position in architecture
//!
//! Tier 2. Used by:
//!
//! - **`pkg-cli`** -- pointing `pkg install` at a remote repo.
//! - **`test-vm`** (future) -- exercising the full publish -> fetch
//!   -> install loop with a real HTTP server.
//!
//! No reverse dependencies inside this crate. It only knows URLs,
//! sha256 hashes, and the [`pkg_install::PayloadStore`] trait
//! contract.
//!
//! ### Relationship to `pkg-fetch`
//!
//! `pkg-fetch` is the **source-tarball** fetcher: arbitrary upstream
//! URLs, multiple verification modes (operator-paste sha256, sibling
//! `SHA256SUMS`, detached GPG sig). Its trust model is one-key-per-
//! recipe.
//!
//! `pkg-fetch-blob` is the **release-blob** fetcher: a single base
//! URL, one verification mode (the sha256 the caller already has via
//! the manifest's [`pkg_format::PayloadRef`]). Its trust model is
//! "the manifest already passed signature check; the blob just has
//! to hash to what the manifest said." The two crates intentionally
//! stay separate -- different trust shapes, different consumers,
//! different audit boundaries.

#![forbid(unsafe_code)]

pub mod error;
pub mod tuf_client;

pub use tuf_client::{TufClient, TufView};

use std::io::{Read, Write};
use std::time::Duration;

pub use error::Error;
use pkg_install::PayloadStore;
use sha2::{Digest, Sha256};

/// Read-side cap on a single blob fetch. 4 GiB. Real `.pkg-data`
/// payloads are typically well under 100 MiB; this cap exists as a
/// runaway-server / tar-bomb guard.
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Per-request HTTP read timeout. Matches `pkg-fetch`'s default so
/// the two fetchers' timing budgets stay consistent.
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 60;

/// HTTP-backed [`PayloadStore`].
///
/// Construct with a base URL pointing at the root of a canonical
/// repo (the directory containing `data/` and `pkgs/`). `open(sha)`
/// returns a [`Read`] whose bytes have been verified by sha256 by
/// the time EOF is observed.
#[derive(Debug, Clone)]
pub struct HttpStore {
    base_url: String,
    max_bytes: u64,
    read_timeout_secs: u64,
}

impl HttpStore {
    /// Build a store rooted at `base_url`. The URL must use the
    /// `http` or `https` scheme. A trailing `/` is normalised away
    /// so callers can pass either form.
    pub fn new(base_url: impl Into<String>) -> Result<Self, Error> {
        let mut url: String = base_url.into();
        validate_base_url(&url)?;
        while url.ends_with('/') {
            url.pop();
        }
        Ok(Self {
            base_url: url,
            max_bytes: DEFAULT_MAX_BYTES,
            read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
        })
    }

    /// Cap on a single blob's body size.
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Per-request read timeout in seconds.
    pub fn with_read_timeout_secs(mut self, secs: u64) -> Self {
        self.read_timeout_secs = secs;
        self
    }

    /// Resolve the canonical URL a `sha256` maps to under this
    /// store's `base_url`. Useful for tests and for surfacing the
    /// expected URL in error messages.
    pub fn blob_url(&self, sha256: &str) -> Result<String, Error> {
        validate_sha256(sha256)?;
        Ok(format!(
            "{}/{}",
            self.base_url,
            repo_layout::data_target_key(sha256)
        ))
    }
}

impl PayloadStore for HttpStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let url = self.blob_url(sha256).map_err(|e| e.into_io())?;
        let agent = ureq::AgentBuilder::new()
            .timeout_read(Duration::from_secs(self.read_timeout_secs))
            .build();
        let resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => {
                return Err(Error::NotFound {
                    sha256: sha256.to_string(),
                    url,
                }
                .into_io());
            }
            Err(ureq::Error::Status(code, _)) => {
                return Err(Error::Http {
                    url,
                    message: format!("status {code}"),
                }
                .into_io());
            }
            Err(other) => {
                return Err(Error::Http {
                    url,
                    message: other.to_string(),
                }
                .into_io());
            }
        };
        Ok(Box::new(VerifyingReader::new(
            resp.into_reader(),
            sha256.to_string(),
            url,
            self.max_bytes,
        )))
    }
}

/// Streaming wrapper that hashes every byte handed to the caller and
/// surfaces a mismatch on the read that observes EOF.
///
/// We deliberately do NOT fail on the first divergent byte (the
/// caller would see a truncated stream and might commit it
/// partially). Instead we wait until the body is fully consumed,
/// then check. The buffered consumer (`pkg_payload`'s tar reader)
/// will fail on the *next* read after we surface the error.
pub struct VerifyingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    expected: String,
    url: String,
    bytes_read: u64,
    max_bytes: u64,
    finalized: bool,
}

impl<R: Read> VerifyingReader<R> {
    /// Wrap `inner` so reads stream through a sha256 hasher; on EOF
    /// the accumulated hash must equal `expected` (lowercase 64-hex)
    /// or the final read surfaces [`std::io::ErrorKind::InvalidData`].
    /// `url` is used only in error messages. `max_bytes` caps the
    /// total bytes read.
    pub fn new(inner: R, expected: String, url: String, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            expected,
            url,
            bytes_read: 0,
            max_bytes,
            finalized: false,
        }
    }
}

impl<R: Read> Read for VerifyingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.finalized {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            self.finalized = true;
            let actual = hex::encode(self.hasher.clone().finalize());
            if actual != self.expected {
                return Err(Error::Sha256Mismatch {
                    url: std::mem::take(&mut self.url),
                    expected: std::mem::take(&mut self.expected),
                    actual,
                }
                .into_io());
            }
            return Ok(0);
        }
        let new_total = self
            .bytes_read
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "size overflow"))?;
        if new_total > self.max_bytes {
            return Err(Error::BodyTooLarge {
                url: std::mem::take(&mut self.url),
                limit: self.max_bytes,
            }
            .into_io());
        }
        self.bytes_read = new_total;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Helper used by tests / callers to fetch a single blob into a
/// destination path with verification on EOF. The bytes only land at
/// `dest` once the stream EOFs with the expected sha; on any error
/// (transport, mismatch, IO) the destination is left untouched.
///
/// Note: this is a convenience wrapper; the [`PayloadStore`] impl
/// itself does not write to disk -- pkg-payload pulls the bytes
/// straight through into the rootfs.
pub fn fetch_to<P: AsRef<std::path::Path>>(
    store: &HttpStore,
    sha256: &str,
    dest: P,
) -> Result<u64, Error> {
    let dest = dest.as_ref();
    let mut reader = store
        .open(sha256)
        .map_err(|e| Error::Io { url: dest.display().to_string(), source: e })?;
    let tmp_path = dest.with_extension("blob-tmp");
    if let Some(parent) = tmp_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            url: parent.display().to_string(),
            source,
        })?;
    }
    let _ = std::fs::remove_file(&tmp_path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|source| Error::Io {
            url: tmp_path.display().to_string(),
            source,
        })?;
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    let copy_result = (|| -> std::io::Result<u64> {
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            file.write_all(&buf[..n])?;
        }
        file.sync_all()?;
        Ok(total)
    })();
    drop(reader);
    drop(file);
    match copy_result {
        Ok(_) => {
            std::fs::rename(&tmp_path, dest).map_err(|source| Error::Io {
                url: dest.display().to_string(),
                source,
            })?;
            Ok(total)
        }
        Err(source) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(Error::Io {
                url: dest.display().to_string(),
                source,
            })
        }
    }
}

fn validate_base_url(url: &str) -> Result<(), Error> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(())
    } else {
        Err(Error::InvalidBaseUrl(
            url.to_string(),
            "base_url must use http:// or https://",
        ))
    }
}

fn validate_sha256(sha256: &str) -> Result<(), Error> {
    if sha256.len() != 64 {
        return Err(Error::InvalidSha256(
            sha256.to_string(),
            "sha256 must be 64 hex chars",
        ));
    }
    if !sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return Err(Error::InvalidSha256(
            sha256.to_string(),
            "sha256 must be lowercase hex",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "1122334455667788990011223344556677889900112233445566778899001122";

    #[test]
    fn blob_url_is_canonical_layout() {
        let store = HttpStore::new("https://example.com").unwrap();
        assert_eq!(
            store.blob_url(SHA).unwrap(),
            format!(
                "https://example.com/data/11/22/{}",
                SHA
            )
        );
    }

    #[test]
    fn base_url_trailing_slash_is_normalised() {
        let store = HttpStore::new("https://example.com/").unwrap();
        assert_eq!(
            store.blob_url(SHA).unwrap(),
            format!("https://example.com/data/11/22/{}", SHA)
        );
    }

    #[test]
    fn rejects_non_http_base_url() {
        assert!(matches!(
            HttpStore::new("ftp://example.com"),
            Err(Error::InvalidBaseUrl(..))
        ));
        assert!(matches!(
            HttpStore::new("file:///tmp/repo"),
            Err(Error::InvalidBaseUrl(..))
        ));
    }

    #[test]
    fn rejects_bad_sha256() {
        let store = HttpStore::new("https://example.com").unwrap();
        assert!(matches!(
            store.blob_url("short"),
            Err(Error::InvalidSha256(..))
        ));
        assert!(matches!(
            store.blob_url("11223344556677889900112233445566778899001122334455667788990011ZZ"),
            Err(Error::InvalidSha256(..))
        ));
        // Uppercase rejected: stage-repo / canonical layout uses
        // lowercase hex everywhere.
        assert!(matches!(
            store.blob_url("ABCDEF1122334455667788990011223344556677889900112233445566778899"),
            Err(Error::InvalidSha256(..))
        ));
    }

    #[test]
    fn verifying_reader_passes_through_good_bytes() {
        let payload = b"hello pkg-fetch-blob world\n";
        let sha = hex::encode(Sha256::digest(payload));
        let mut r =
            VerifyingReader::new(&payload[..], sha, "test://".into(), DEFAULT_MAX_BYTES);
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn verifying_reader_surfaces_mismatch_on_eof() {
        let payload = b"hello pkg-fetch-blob world\n";
        let wrong = "00".repeat(32);
        let mut r =
            VerifyingReader::new(&payload[..], wrong, "test://".into(), DEFAULT_MAX_BYTES);
        let mut got = Vec::new();
        let err = r.read_to_end(&mut got).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("sha256 mismatch"), "{err}");
    }

    #[test]
    fn verifying_reader_caps_body_size() {
        let payload = vec![0u8; 1024];
        let sha = hex::encode(Sha256::digest(&payload));
        let mut r = VerifyingReader::new(&payload[..], sha, "test://".into(), 256);
        let mut got = Vec::new();
        let err = r.read_to_end(&mut got).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("max_bytes"), "{err}");
    }
}
