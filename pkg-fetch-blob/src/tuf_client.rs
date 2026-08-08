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
//! - **A persistent metadata cache.** Nothing survives between
//!   invocations. Every [`TufClient::refresh`] re-fetches and
//!   re-verifies the whole chain, and every `open_target` re-fetches
//!   its pkg-meta, so a client asking the same question twice pays
//!   twice. `pkg upgrade` against Common currently costs the metadata
//!   chain plus one GET per pkg-meta target -- ~5,500 requests and
//!   tens of MB -- on every run.
//!
//!   This is the substrate a cheap "are there updates?" query needs.
//!   `metadata/timestamp.json` is 475 bytes, signed, and carries a
//!   monotonic `signed.version` bumped on every roll (Base is at 1390,
//!   Common 3658 as of this writing). Persist the last-seen version
//!   and one small signed GET answers "did anything change?" without
//!   touching a single manifest -- and answers it under the same trust
//!   chain, so the cheap path is not an unverified shortcut. Only when
//!   the version moves does anything else need fetching.
//!
//!   Proposed shape: a cache keyed per repo under a caller-supplied
//!   directory (`/var/cache/pkg/<repo>/metadata/`), holding the
//!   verified role files plus `pins.json`/`sets.json`, with
//!   `If-None-Match`/`If-Modified-Since` on revalidation.
//!   `docs/design/repo.md` already specifies the server half of that
//!   contract (short TTL plus `must-revalidate` with an ETag); only
//!   the client half is missing. Caching verified metadata is also
//!   what gives rollback resistance somewhere to keep its
//!   previously-trusted state, so the two wants above are one change.
//!
//!   The cache must stay a cache: it holds bytes that were verified
//!   when written, and every read still runs the chain check. A cached
//!   `timestamp.json` that has since expired is stale, not trusted.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use crate::error::Error;
use crate::meta_cache::{CachedTarget, MetadataCache};
use crate::{
    DEFAULT_MAX_BYTES, DEFAULT_READ_TIMEOUT_SECS, DEFAULT_RETRIES, DEFAULT_RETRY_BACKOFF,
    VerifyingReader, get_with_retry,
};
use pkg_tuf::{Root, TargetFile, Targets, Verified};

/// Hard cap on a single metadata file. Real-world `timestamp.json`
/// is well under a kilobyte; `targets.json` for a full distro fits
/// in single-digit MiB. 16 MiB is a generous tar-bomb / DoS guard.
pub const DEFAULT_METADATA_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// TUF target key of the cold full-history index (see
/// `docs/design/repo.md`): a hash-pinned target inside `targets.json`.
pub const ARCHIVE_TARGET_KEY: &str = "metadata/archive.json";

/// The parsed `archive.json` history index: the full `pkgs/.../pkg-meta`
/// target map ever published, verified against its hash-pinned entry in the
/// signed `targets.json`. Look up a non-current N-V-R here, then fetch it with
/// [`TufClient::fetch_archived_bytes`] / [`TufClient::open_archived_target`],
/// which verify the body against the archive entry's own hash.
#[derive(Debug, Clone)]
pub struct ArchiveView {
    pub targets: BTreeMap<String, TargetFile>,
}

impl ArchiveView {
    pub fn target(&self, key: &str) -> Option<&TargetFile> {
        self.targets.get(key)
    }

    pub fn pkg_meta_keys(&self) -> impl Iterator<Item = &String> {
        self.targets
            .keys()
            .filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta"))
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.targets.keys()
    }
}

/// Where a set of bytes came from. Reported so a caller can say what an
/// invocation actually cost instead of guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    /// Served from [`MetadataCache`]; the repo had not moved.
    Cache,
    /// Fetched over the network and cached.
    Network,
}

/// The result of [`TufClient::fetch_target_cached`].
#[derive(Debug, Clone)]
pub struct CachedFetch {
    pub bytes: Vec<u8>,
    pub source: TargetSource,
    /// The version of the `timestamp.json` this call verified, cached or not.
    pub timestamp_version: u64,
}

/// The sha256 a verified timestamp pins `snapshot.json` at. `None` for a repo
/// whose timestamp carries no hash for it -- legal in TUF, and simply means
/// there is nothing cheap to compare against.
pub fn snapshot_sha256(timestamp: &pkg_tuf::Timestamp) -> Option<String> {
    timestamp
        .meta
        .get("snapshot.json")?
        .hashes
        .as_ref()?
        .get("sha256")
        .cloned()
}

/// HTTP TUF client rooted at `base_url`. Stateless except for the
/// already-verified [`Root`]; every [`TufClient::refresh`] call
/// re-fetches and re-verifies the chain from scratch. See
/// [`TufClient::fetch_target_cached`] for the path that does not.
#[derive(Debug, Clone)]
pub struct TufClient {
    base_url: String,
    root: Root,
    metadata_max_bytes: u64,
    target_max_bytes: u64,
    read_timeout_secs: u64,
    retries: u32,
    retry_backoff: Duration,
}

/// A verified snapshot of the repo's metadata. Returned by
/// [`TufClient::refresh`]; passed back in on every target fetch so
/// targets always come from the same point-in-time view.
#[derive(Debug, Clone)]
pub struct TufView {
    pub verified: Verified,
}

impl TufView {
    pub fn target(&self, key: &str) -> Option<&TargetFile> {
        self.verified.targets.targets.get(key)
    }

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
            retries: DEFAULT_RETRIES,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
        })
    }

    pub fn with_root_bytes(base_url: impl Into<String>, root_bytes: &[u8]) -> Result<Self, Error> {
        let root = pkg_tuf::verify_root(root_bytes, None)
            .map_err(|e| Error::InvalidRoot(e.to_string()))?;
        Self::new(base_url, root)
    }

    pub fn with_metadata_max_bytes(mut self, max_bytes: u64) -> Self {
        self.metadata_max_bytes = max_bytes;
        self
    }

    pub fn with_target_max_bytes(mut self, max_bytes: u64) -> Self {
        self.target_max_bytes = max_bytes;
        self
    }

    pub fn with_read_timeout_secs(mut self, secs: u64) -> Self {
        self.read_timeout_secs = secs;
        self
    }

    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    pub fn with_retry_backoff(mut self, backoff: Duration) -> Self {
        self.retry_backoff = backoff;
        self
    }

    pub fn root(&self) -> &Root {
        &self.root
    }

    /// The base URL with any trailing slash stripped.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn refresh(&self) -> Result<TufView, Error> {
        let timestamp_bytes = self.fetch_metadata("timestamp.json")?;
        self.refresh_from_timestamp(&timestamp_bytes)
    }

    /// [`Self::refresh`] with `timestamp.json` already in hand, so a caller
    /// that fetched it to check freshness does not pay for it twice.
    fn refresh_from_timestamp(&self, timestamp_bytes: &[u8]) -> Result<TufView, Error> {
        let snapshot_bytes = self.fetch_metadata("snapshot.json")?;
        let targets_bytes = self.fetch_metadata("targets.json")?;
        let verified = pkg_tuf::verify_chain(
            &self.root,
            timestamp_bytes,
            &snapshot_bytes,
            &targets_bytes,
        )
        .map_err(|e| Error::TufChain(e.to_string()))?;
        Ok(TufView { verified })
    }

    /// Fetch and signature-verify `timestamp.json` alone -- 475 bytes against
    /// the live repos. This is the whole freshness question: its `version` is
    /// monotonic per repo and the snapshot hash it pins determines every byte
    /// downstream, so one small signed GET answers "has anything changed?".
    ///
    /// Returns the raw bytes alongside the parsed role so a caller that needs
    /// the full chain can hand them straight to the rest of the verify.
    pub fn fetch_timestamp(&self) -> Result<(Vec<u8>, pkg_tuf::Timestamp), Error> {
        let bytes = self.fetch_metadata("timestamp.json")?;
        let envelope: pkg_tuf::Signed<pkg_tuf::Timestamp> =
            pkg_tuf::Signed::parse(&bytes).map_err(|e| Error::TufChain(e.to_string()))?;
        pkg_tuf::verify_role::<pkg_tuf::Timestamp>(&self.root, &envelope)
            .map_err(|e| Error::TufChain(e.to_string()))?;
        Ok((bytes, envelope.signed))
    }

    /// Fetch a metadata target, reusing cached bytes when the repo has not
    /// moved. Returns `None` when the repo publishes no such target (an older
    /// repo with no pin file), in which case any stale entry is dropped.
    ///
    /// Cheap path: verify `timestamp.json`, compare the snapshot hash it pins
    /// against the one recorded with the cached entry, and on a match return
    /// the cached bytes. One GET. Otherwise the full chain is fetched, the
    /// target with it, and the cache rewritten.
    pub fn fetch_target_cached(
        &self,
        cache: &MetadataCache,
        key: &str,
    ) -> Result<Option<CachedFetch>, Error> {
        let (timestamp_bytes, timestamp) = self.fetch_timestamp()?;
        let cached = cache.load(&self.base_url, key);

        // Rollback resistance, which only exists because something is now
        // remembered between runs: a repo's timestamp version never decreases,
        // so a server serving an older one is replaying, not answering.
        if let Some(c) = &cached {
            if timestamp.version < c.timestamp_version {
                return Err(Error::TufChain(format!(
                    "timestamp rollback for {}: trusted version {}, server offered {}",
                    self.base_url, c.timestamp_version, timestamp.version
                )));
            }
        }

        let snapshot_sha = snapshot_sha256(&timestamp);
        if let (Some(c), Some(sha)) = (&cached, &snapshot_sha) {
            if &c.snapshot_sha256 == sha {
                return Ok(Some(CachedFetch {
                    bytes: c.bytes.clone(),
                    source: TargetSource::Cache,
                    timestamp_version: timestamp.version,
                }));
            }
        }

        let view = self.refresh_from_timestamp(&timestamp_bytes)?;
        let Some(target) = view.target(key) else {
            // The repo stopped publishing it. Serving the old bytes back
            // forever would be worse than having no answer.
            cache.forget(&self.base_url, key);
            return Ok(None);
        };
        let target_sha = target
            .hashes
            .get("sha256")
            .ok_or_else(|| Error::TargetNoSha256 {
                key: key.to_string(),
            })?
            .clone();
        let bytes = self.fetch_target_bytes(&view, key)?;
        // Without a snapshot hash there is nothing to compare next time, so
        // skip the write rather than store an entry that can never hit.
        if let Some(sha) = snapshot_sha {
            cache.store(&CachedTarget {
                base_url: self.base_url.clone(),
                target_key: key.to_string(),
                timestamp_version: timestamp.version,
                snapshot_sha256: sha,
                target_sha256: target_sha,
                bytes: bytes.clone(),
            })?;
        }
        Ok(Some(CachedFetch {
            bytes,
            source: TargetSource::Network,
            timestamp_version: timestamp.version,
        }))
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
        self.open_target_verified(key, target)
    }

    /// Stream + sha/length-verify a target against an EXPLICIT [`TargetFile`],
    /// rather than one looked up in the signed `targets.json`. This is how
    /// `archive.json` entries are fetched: their `TargetFile` comes from the
    /// (hash-pinned) archive index, so the body is verified against the archive
    /// entry's hash -- the second `verify_target` the four-role model needs, no
    /// delegation required.
    fn open_target_verified(
        &self,
        key: &str,
        target: &TargetFile,
    ) -> Result<Box<dyn Read + Send>, Error> {
        let expected_sha = target
            .hashes
            .get("sha256")
            .ok_or_else(|| Error::TargetNoSha256 {
                key: key.to_string(),
            })?
            .clone();
        let url = format!("{}/{}", self.base_url, encode_target_key_for_url(key));
        let reader =
            http_get_streaming(&url, self.read_timeout_secs, self.retries, self.retry_backoff)?;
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

    /// Fetch + verify `archive.json` and parse its embedded target map. It is a
    /// hash-pinned target inside the verified `targets.json`, so integrity +
    /// freshness ride the chain; a client uses this to resolve non-current
    /// (history-spanning) N-V-Rs -- rollback, provenance, install-specific-old.
    pub fn fetch_archive(&self, view: &TufView) -> Result<ArchiveView, Error> {
        let bytes = self.fetch_target_bytes(view, ARCHIVE_TARGET_KEY)?;
        let doc: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| Error::ArchiveMalformed(e.to_string()))?;
        let obj = doc
            .get("targets")
            .and_then(|t| t.as_object())
            .ok_or_else(|| Error::ArchiveMalformed("no targets object".to_string()))?;
        let mut targets = BTreeMap::new();
        for (k, v) in obj {
            let tf: TargetFile = serde_json::from_value(v.clone())
                .map_err(|e| Error::ArchiveMalformed(format!("target {k}: {e}")))?;
            targets.insert(k.clone(), tf);
        }
        Ok(ArchiveView { targets })
    }

    /// Open a historical target resolved from [`ArchiveView`], streaming +
    /// verified against the archive entry's hash.
    pub fn open_archived_target(
        &self,
        archive: &ArchiveView,
        key: &str,
    ) -> Result<Box<dyn Read + Send>, Error> {
        let target = archive.target(key).ok_or_else(|| Error::ArchiveTargetMissing {
            key: key.to_string(),
        })?;
        self.open_target_verified(key, target)
    }

    /// [`Self::open_archived_target`] + `read_to_end`, enforcing the archive
    /// entry's declared `length`.
    pub fn fetch_archived_bytes(&self, archive: &ArchiveView, key: &str) -> Result<Vec<u8>, Error> {
        let target = archive.target(key).ok_or_else(|| Error::ArchiveTargetMissing {
            key: key.to_string(),
        })?;
        let expected_len = target.length;
        let mut reader = self.open_target_verified(key, target)?;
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
        let mut reader =
            http_get_streaming(&url, self.read_timeout_secs, self.retries, self.retry_backoff)?;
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

/// Percent-encode a TUF target key for use as an HTTP URL path.
///
/// Target keys carry the subpkg path as produced by
/// `repo_layout::encode_subpkg_path`, whose `\xNN` escapes embed a
/// LITERAL backslash (`en@boldquot` -> `en\x40boldquot`). Backslash is
/// not an RFC 3986 path character, and a WHATWG URL parser (the one
/// behind `ureq`) rewrites `\` to `/`, corrupting the request path and
/// 404ing packages that carry such a subpkg (locales like `en@boldquot`,
/// `sr@latin`). We percent-encode every byte outside the unreserved set,
/// preserving the `/` separators, so the request path matches what the
/// repo server stores (`.../en%5Cx40boldquot/...`).
fn encode_target_key_for_url(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(key.len());
    for &b in key.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

/// Fetch a repo's `metadata/1.root.json` verbatim, for an operator who is
/// deciding whether to pin it as a trust anchor.
///
/// **This is not authentication and cannot be.** The bytes arrive from the
/// very server they would authenticate, so on their own they establish
/// nothing -- a MITM (these base URLs are routinely plain `http://`) hands
/// back its own root and every later check verifies happily against it.
/// `docs/design/trust.md` is explicit that the client "fetches root.json
/// (already trusted)" and that "no step trusts a server's claim about
/// anything"; `docs/design/federation.md` puts the handoff in a human's
/// hands, "who fetches the upstream root through a trusted channel and
/// hashes it".
///
/// So a caller MUST compare the sha256 of these bytes against a fingerprint
/// obtained through a channel independent of this fetch, and pin only on a
/// match. What this exists for is to remove the tedium and the transcription
/// errors from that comparison -- not to skip it. Callers that pin whatever
/// comes back have reimplemented trust-on-first-use with no user in the loop.
///
/// Returns the raw bytes; parsing and self-verification are
/// [`pkg_tuf::verify_root`]'s job (note that self-verification proves
/// internal consistency, never identity). Capped at
/// [`DEFAULT_METADATA_MAX_BYTES`].
pub fn fetch_trust_root(base_url: &str) -> Result<Vec<u8>, Error> {
    validate_base_url(base_url)?;
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/metadata/1.root.json");
    let mut reader = http_get_streaming(
        &url,
        DEFAULT_READ_TIMEOUT_SECS,
        DEFAULT_RETRIES,
        DEFAULT_RETRY_BACKOFF,
    )?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut tmp).map_err(|source| Error::Io {
            url: url.clone(),
            source,
        })?;
        if n == 0 {
            break;
        }
        if buf.len() as u64 + n as u64 > DEFAULT_METADATA_MAX_BYTES {
            return Err(Error::BodyTooLarge {
                url,
                limit: DEFAULT_METADATA_MAX_BYTES,
            });
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

/// Issue a streaming HTTP GET against `url`. 404 maps to
/// [`Error::NotFound`] with sha = "" (no sha-addressable identity
/// for a metadata fetch); other non-200 maps to [`Error::Http`].
fn http_get_streaming(
    url: &str,
    read_timeout_secs: u64,
    retries: u32,
    retry_backoff: Duration,
) -> Result<Box<dyn Read + Send>, Error> {
    // NB: no timeout_read -- it throttles ureq body reads to ~KB/s. The
    // shared agent uses a connect timeout + an overall deadline instead.
    let agent = crate::build_agent(read_timeout_secs);
    let resp = match get_with_retry(&agent, url, retries, retry_backoff) {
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
    Ok(Box::new(std::io::BufReader::with_capacity(
        1 << 20,
        resp.into_reader(),
    )))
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
    fn encode_target_key_percent_encodes_backslash_preserving_slashes() {
        // Plain keys are unchanged (all-unreserved + slashes).
        assert_eq!(
            encode_target_key_for_url("pkgs/bash/bin/5.2/1/x86_64/pkg-meta"),
            "pkgs/bash/bin/5.2/1/x86_64/pkg-meta"
        );
        // A locale subpkg's `\x40` escape (literal backslash) becomes
        // `%5Cx40`, matching what the repo server serves; `/` separators
        // survive so the path structure is intact.
        assert_eq!(
            encode_target_key_for_url("pkgs/acl/lang/en\\x40boldquot/2.4.0/3/noarch/pkg-meta"),
            "pkgs/acl/lang/en%5Cx40boldquot/2.4.0/3/noarch/pkg-meta"
        );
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
