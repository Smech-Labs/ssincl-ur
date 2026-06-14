//! HTTP TUF client for repos written by `repo-server`.
//!
//! The operator supplies the initial trust root (`1.root.json`)
//! out-of-band (with the installer, on a USB stick, baked into a
//! release image -- not over the same URL the metadata lives at).
//! The client then fetches `timestamp.json`, `snapshot.json`, and
//! `targets.json` from `<base>/metadata/`, runs them through
//! [`pkg_tuf::verify_chain`], and exposes the resulting
//! [`pkg_tuf::Targets`] view.
//!
//! Individual targets (typically `pkgs/<n>/<s>/<v>/<r>/<a>/pkg-meta`
//! entries) are fetched on demand via [`TufClient::open_target`],
//! which streams the body through a sha256 verifier keyed off the
//! target's hash in `targets.json`. A tampered or truncated body
//! surfaces on the EOF read, matching [`crate::VerifyingReader`]'s
//! contract.
//!
//! ### What's not in here (yet)
//!
//! - **Freshness / expiry checks.** [`pkg_tuf::check_not_expired`]
//!   exists for this; wire it in at the caller when wall-clock
//!   trust matters. The chain check only validates self-consistency.
//! - **Rollback resistance.** [`pkg_tuf::check_no_rollback`] takes
//!   a previously-trusted state. Persisting that state is the
//!   caller's job (pkg-cli could checkpoint per `--state-root`).
//! - **Root rotation.** `1.root.json` is consumed verbatim; the
//!   client does not fetch `N.root.json` over HTTP and verify the
//!   rotation chain. Add when keys actually rotate.

use std::io::Read;
use std::time::Duration;

use crate::error::Error;
use crate::{DEFAULT_MAX_BYTES, DEFAULT_READ_TIMEOUT_SECS, VerifyingReader};
use pkg_tuf::{Root, TargetFile, Targets, Verified};

/// Hard cap on a single metadata file. Real-world `timestamp.json`
/// is well under a kilobyte; `targets.json` for a full distro fits
/// in single-digit MiB. 16 MiB is a generous tar-bomb / DoS guard.
pub const DEFAULT_METADATA_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// HTTP TUF client rooted at `base_url`. Stateless except for the
/// already-verified [`Root`]; every [`TufClient::refresh`] call
/// re-fetches and re-verifies the chain from scratch.
#[derive(Debug, Clone)]
pub struct TufClient {
    base_url: String,
    root: Root,
    metadata_max_bytes: u64,
    target_max_bytes: u64,
    read_timeout_secs: u64,
}

/// A verified snapshot of the repo's metadata. Returned by
/// [`TufClient::refresh`]; passed back in on every target fetch so
/// targets always come from the same point-in-time view.
#[derive(Debug, Clone)]
pub struct TufView {
    pub verified: Verified,
}

impl TufView {
    /// Look up a target entry by TUF path-key (e.g.
    /// `"pkgs/<n>/<s>/<v>/<r>/<a>/pkg-meta"`).
    pub fn target(&self, key: &str) -> Option<&TargetFile> {
        self.verified.targets.targets.get(key)
    }

    /// Iterate every target key in the verified `targets.json`.
    pub fn target_keys(&self) -> impl Iterator<Item = &String> {
        self.verified.targets.targets.keys()
    }

    /// Iterate target keys that look like canonical pkg-meta
    /// paths (`pkgs/<...>/pkg-meta`). Lets the caller fold the
    /// view into a manifest index without scanning non-pkg-meta
    /// targets (no other shape exists today, but the filter
    /// future-proofs the call site against extensions).
    pub fn pkg_meta_keys(&self) -> impl Iterator<Item = &String> {
        self.verified
            .targets
            .targets
            .keys()
            .filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta"))
    }

    /// The verified `Targets` body. Use when the caller wants
    /// the raw type for downstream work.
    pub fn targets(&self) -> &Targets {
        &self.verified.targets
    }
}

impl TufClient {
    /// Build a client around an already-trusted [`Root`].
    ///
    /// The trust root is the operator's pre-existing trust
    /// anchor. Use [`TufClient::with_root_bytes`] to consume raw
    /// `1.root.json` bytes (which the constructor parses + self-
    /// verifies) when that is more convenient.
    pub fn new(base_url: impl Into<String>, root: Root) -> Result<Self, Error> {
        let mut url: String = base_url.into();
        validate_base_url(&url)?;
        while url.ends_with('/') {
            url.pop();
        }
        Ok(Self {
            base_url: url,
            root,
            metadata_max_bytes: DEFAULT_METADATA_MAX_BYTES,
            target_max_bytes: DEFAULT_MAX_BYTES,
            read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
        })
    }

    /// Parse + self-verify `root_bytes` as a TUF `Root` envelope,
    /// then build a client around it. The bytes are typically a
    /// `1.root.json` the operator obtained out-of-band.
    pub fn with_root_bytes(base_url: impl Into<String>, root_bytes: &[u8]) -> Result<Self, Error> {
        let root = pkg_tuf::verify_root(root_bytes, None)
            .map_err(|e| Error::InvalidRoot(e.to_string()))?;
        Self::new(base_url, root)
    }

    /// Cap on metadata fetch size. Default
    /// [`DEFAULT_METADATA_MAX_BYTES`].
    pub fn with_metadata_max_bytes(mut self, max_bytes: u64) -> Self {
        self.metadata_max_bytes = max_bytes;
        self
    }

    /// Cap on target fetch size. Default
    /// [`crate::DEFAULT_MAX_BYTES`].
    pub fn with_target_max_bytes(mut self, max_bytes: u64) -> Self {
        self.target_max_bytes = max_bytes;
        self
    }

    /// Per-request read timeout in seconds.
    pub fn with_read_timeout_secs(mut self, secs: u64) -> Self {
        self.read_timeout_secs = secs;
        self
    }

    /// The trust root the client was constructed with.
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// The base URL with any trailing slash stripped.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetch `timestamp.json`, `snapshot.json`, `targets.json`
    /// from `<base>/metadata/`; verify the chain against the
    /// trust root; return a snapshot view.
    pub fn refresh(&self) -> Result<TufView, Error> {
        let timestamp_bytes = self.fetch_metadata("timestamp.json")?;
        let snapshot_bytes = self.fetch_metadata("snapshot.json")?;
        let targets_bytes = self.fetch_metadata("targets.json")?;
        let verified = pkg_tuf::verify_chain(
            &self.root,
            &timestamp_bytes,
            &snapshot_bytes,
            &targets_bytes,
        )
        .map_err(|e| Error::TufChain(e.to_string()))?;
        Ok(TufView { verified })
    }

    /// Fetch a target by its TUF path-key. The returned reader
    /// streams the body through a sha256 verifier keyed off the
    /// target's hash in `view.verified.targets`; a tampered or
    /// truncated body surfaces on the EOF read with
    /// [`std::io::ErrorKind::InvalidData`].
    pub fn open_target(&self, view: &TufView, key: &str) -> Result<Box<dyn Read + Send>, Error> {
        let target = view.target(key).ok_or_else(|| Error::TargetMissing {
            key: key.to_string(),
        })?;
        let expected_sha = target
            .hashes
            .get("sha256")
            .ok_or_else(|| Error::TargetNoSha256 {
                key: key.to_string(),
            })?
            .clone();
        let url = format!("{}/{}", self.base_url, key);
        let reader = http_get_streaming(&url, self.read_timeout_secs)?;
        let cap = target.length;
        if cap > self.target_max_bytes {
            return Err(Error::BodyTooLarge {
                url,
                limit: self.target_max_bytes,
            });
        }
        // VerifyingReader's `max_bytes` is a hard cap; we use the
        // target's length so a body longer than promised surfaces
        // as BodyTooLarge.
        Ok(Box::new(VerifyingReader::new(
            reader,
            expected_sha,
            url,
            cap,
        )))
    }

    /// Convenience: [`Self::open_target`] + `read_to_end` into a
    /// `Vec<u8>`. Also enforces the target's declared `length`
    /// (a body shorter than the claim surfaces as
    /// [`Error::TargetLengthMismatch`]).
    pub fn fetch_target_bytes(&self, view: &TufView, key: &str) -> Result<Vec<u8>, Error> {
        let target = view.target(key).ok_or_else(|| Error::TargetMissing {
            key: key.to_string(),
        })?;
        let expected_len = target.length;
        let mut reader = self.open_target(view, key)?;
        let mut buf = Vec::with_capacity(expected_len as usize);
        reader.read_to_end(&mut buf).map_err(|source| Error::Io {
            url: format!("{}/{}", self.base_url, key),
            source,
        })?;
        if (buf.len() as u64) != expected_len {
            return Err(Error::TargetLengthMismatch {
                key: key.to_string(),
                expected: expected_len,
                actual: buf.len() as u64,
            });
        }
        Ok(buf)
    }

    fn fetch_metadata(&self, name: &str) -> Result<Vec<u8>, Error> {
        let url = format!("{}/metadata/{}", self.base_url, name);
        let mut reader = http_get_streaming(&url, self.read_timeout_secs)?;
        let mut buf = Vec::new();
        let mut total: u64 = 0;
        let mut tmp = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut tmp).map_err(|source| Error::Io {
                url: url.clone(),
                source,
            })?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| Error::BodyTooLarge {
                    url: url.clone(),
                    limit: self.metadata_max_bytes,
                })?;
            if total > self.metadata_max_bytes {
                return Err(Error::BodyTooLarge {
                    url,
                    limit: self.metadata_max_bytes,
                });
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok(buf)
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

/// Issue a streaming HTTP GET against `url`. 404 maps to
/// [`Error::NotFound`] with sha = "" (no sha-addressable identity
/// for a metadata fetch); other non-200 maps to [`Error::Http`].
fn http_get_streaming(url: &str, read_timeout_secs: u64) -> Result<Box<dyn Read + Send>, Error> {
    let agent = ureq::AgentBuilder::new()
        .timeout_read(Duration::from_secs(read_timeout_secs))
        .build();
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => {
            return Err(Error::NotFound {
                sha256: String::new(),
                url: url.to_string(),
            });
        }
        Err(ureq::Error::Status(code, _)) => {
            return Err(Error::Http {
                url: url.to_string(),
                message: format!("status {code}"),
            });
        }
        Err(other) => {
            return Err(Error::Http {
                url: url.to_string(),
                message: other.to_string(),
            });
        }
    };
    Ok(Box::new(resp.into_reader()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_tuf::{Root, Snapshot, TargetFile, Targets, Timestamp, Verified};
    use std::collections::BTreeMap;

    fn view_with_keys(keys: &[&str]) -> TufView {
        let exp = "2099-01-01T00:00:00Z".to_string();
        let mut targets = Targets::new(1, exp.clone());
        for k in keys {
            targets.targets.insert(
                (*k).to_string(),
                TargetFile {
                    length: 0,
                    hashes: BTreeMap::new(),
                    custom: None,
                },
            );
        }
        TufView {
            verified: Verified {
                root: Root::new(1, exp.clone()),
                timestamp: Timestamp::new(1, exp.clone()),
                snapshot: Snapshot::new(1, exp),
                targets,
            },
        }
    }

    #[test]
    fn metadata_max_default_is_exactly_sixteen_mib() {
        assert_eq!(DEFAULT_METADATA_MAX_BYTES, 16u64 * 1024 * 1024);
        assert_eq!(DEFAULT_METADATA_MAX_BYTES, 16_777_216);
    }

    #[test]
    fn pkg_meta_keys_requires_both_prefix_and_suffix() {
        let view = view_with_keys(&[
            "pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta", // matches both predicates
            "pkgs/foo/bin/1.0.0/1/x86_64/data",     // prefix only
            "metadata/snapshot/pkg-meta",           // suffix only
        ]);
        let got: Vec<&String> = view.pkg_meta_keys().collect();
        assert_eq!(got.len(), 1, "only pkgs/.../pkg-meta qualifies: {got:?}");
        assert!(got[0].starts_with("pkgs/") && got[0].ends_with("/pkg-meta"));
        // target_keys is the unfiltered view -- it sees all three.
        assert_eq!(view.target_keys().count(), 3);
        assert!(view.target("pkgs/foo/bin/1.0.0/1/x86_64/data").is_some());
    }

    #[test]
    fn base_url_strips_trailing_slash_and_is_returned_verbatim() {
        let exp = "2099-01-01T00:00:00Z".to_string();
        let client = TufClient::new("https://example.com/repo/", Root::new(1, exp)).unwrap();
        assert_eq!(client.base_url(), "https://example.com/repo");
    }

    #[test]
    fn new_rejects_a_non_http_base_url() {
        let exp = "2099-01-01T00:00:00Z".to_string();
        assert!(matches!(
            TufClient::new("ftp://example.com", Root::new(1, exp)),
            Err(Error::InvalidBaseUrl(..))
        ));
    }
}
