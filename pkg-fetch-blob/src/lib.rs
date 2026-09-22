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
pub mod meta_cache;
pub mod tuf_client;

pub use meta_cache::{CACHE_SCHEMA, CachedTarget, MetadataCache};
pub use tuf_client::{
    ARCHIVE_TARGET_KEY, ArchiveView, CURRENT_TARGET_KEY, CachedFetch, TargetMapView, TargetSource,
    TrustedVersions, TufClient, parse_target_map,
    TufView, fetch_trust_root, snapshot_sha256,
};

use std::io::{BufReader, Read, Write};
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

/// Retries (beyond the first attempt) on a transient GET failure.
///
/// Three retries, four attempts, matching `pkg-fetch`'s
/// `DEFAULT_FETCH_ATTEMPTS` so the two fetchers give up at the same
/// point. The count was never the whole story: it is only meaningful
/// beside [`DEFAULT_RETRY_BACKOFF`], and the delay is what was wrong.
pub const DEFAULT_RETRIES: u32 = 3;

/// Base delay before the first retry; each later attempt waits twice
/// the last, capped at eight times this. With [`DEFAULT_RETRIES`] that
/// is 1s, 2s, 4s.
///
/// It was a flat 200ms, making the whole budget 400ms. Measured against
/// a repo resolve inside a qemu user-networking guest: a compose walks
/// Common's 20,119 pkg-meta targets, the guest's TIME_WAIT table
/// saturates at its `tcp_max_tw_buckets` of 8192, and slirp begins
/// answering connects with ICMP unreachable, which arrives here as a
/// transient `ureq::Error::Transport`. That condition lasts tens of
/// seconds, so all three attempts inside 400ms failed and a
/// 20k-request resolve died on one arbitrary manifest. An ordinary
/// shell connect from the same guest succeeded throughout, so the repo
/// was never down and no number of instant retries would have helped.
///
/// Retrying is safe here for the reason it is in `pkg-fetch`: every
/// body is verified against a sha256 out of signed metadata, so another
/// attempt can only complete a fetch, never widen what is accepted.
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// Whole-request deadline backstop for a single GET (connect + body).
/// Generous so it never trips a legitimate large-blob transfer at even a
/// few MB/s, but bounds a truly-stalled connection so a fetch cannot hang
/// a worker/daemon thread forever. This is a wall-clock DEADLINE, not a
/// per-read timeout: `AgentBuilder::timeout_read` throttles body reads to
/// ~KB/s (a ureq pathology), so it is deliberately NOT used -- the overall
/// `timeout()` gives stall protection at full line rate instead.
pub const DEFAULT_OVERALL_TIMEOUT_SECS: u64 = 1800;

/// Build a ureq agent for one GET: a connect timeout plus the whole-request
/// deadline above. Shared by the blob store and the TUF metadata client so
/// both stay off the throughput-throttling `timeout_read` path.
pub(crate) fn build_agent(connect_timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(connect_timeout_secs))
        .timeout(Duration::from_secs(DEFAULT_OVERALL_TIMEOUT_SECS))
        .build()
}

/// Whether a failed GET is worth retrying: transport-level failures
/// (connection reset, DNS, timeout) and the retryable status codes
/// (429 plus any 5xx). A 404 or other 4xx is terminal -- retrying
/// cannot change the answer.
pub(crate) fn is_transient(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::Transport(_) => true,
        ureq::Error::Status(code, _) => *code == 429 || (500..=599).contains(code),
    }
}

/// Issue `agent.get(url).call()`, retrying transient failures up to
/// `retries` times, waiting [`retry_delay`] from `backoff` before each
/// (so `backoff` is the first wait, not every wait). The retry loop
/// wraps only connection establishment (before any body byte is
/// handed to the caller), so it never re-drives a partially-consumed
/// stream. Terminal errors (404, 4xx, or an exhausted retry budget)
/// return the last `ureq::Error` so the call site's existing
/// status-code mapping stays unchanged.
// Returns the raw `ureq::Error` by value so both call sites keep their
// existing inline `Error::Status`/`Transport` matching; boxing it would
// only push a deref onto every caller.
#[allow(clippy::result_large_err)]
pub(crate) fn get_with_retry(
    agent: &ureq::Agent,
    url: &str,
    retries: u32,
    backoff: Duration,
) -> Result<ureq::Response, ureq::Error> {
    let mut attempt: u32 = 0;
    loop {
        match agent.get(url).call() {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                if attempt < retries && is_transient(&e) {
                    attempt += 1;
                    let delay = retry_delay(backoff, attempt);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    continue;
                }
                return Err(e);
            }
        }
    }
}

/// Delay before retry `attempt` (1-based): `base`, doubling each time,
/// capped at eight times `base`.
///
/// Growing rather than flat because the conditions worth waiting out do
/// not clear on a fixed schedule. A one-off connection reset is gone by
/// the first wait, while a saturated socket table or a loaded server
/// needs seconds; a flat delay sized for the first is useless against
/// the second. The cap stops a caller that asked for many retries from
/// shifting into an absurd wait, the same guard `pkg-fetch`'s
/// `retry_delay` applies.
///
/// A zero base stays zero at every attempt, which is how the
/// attempt-counting tests run without waiting.
pub(crate) fn retry_delay(base: Duration, attempt: u32) -> Duration {
    base * 2u32.pow(attempt.saturating_sub(1).min(3))
}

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
    retries: u32,
    retry_backoff: Duration,
    /// Shared across every blob this store fetches, for the reason given on
    /// [`TufClient`]'s agent: the agent owns the connection pool, so one per
    /// GET means a handshake per GET and no keep-alive at all. A closure is
    /// many small payloads more often than a few big ones.
    agent: std::sync::OnceLock<ureq::Agent>,
}

impl HttpStore {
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
            retries: DEFAULT_RETRIES,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            agent: std::sync::OnceLock::new(),
        })
    }

    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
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

    pub fn blob_url(&self, sha256: &str) -> Result<String, Error> {
        let key = repo_layout::data_target_key(sha256).map_err(|_| {
            Error::InvalidSha256(sha256.to_string(), "sha256 must be 64 lowercase hex chars")
        })?;
        Ok(format!("{}/{}", self.base_url, key))
    }

    /// Open a content-addressed blob from any sibling store, verifying that the
    /// body hashes to `sha256` on EOF -- the SAME single trust mode as
    /// [`open`](HttpStore::open), just a different sibling of `data/`.
    ///
    /// The record blob (`provenance/`), the recipe bundle (`recipes/`), and the
    /// upstream source archives (`sources/`) are all self-verifying by content
    /// address exactly like a payload; only the URL prefix differs. This is not
    /// a new trust mode (which the crate forbids) -- the sha is address and
    /// integrity for all four stores. Callers verify the sha they pass here
    /// against something the manifest/record signature already anchors.
    pub fn open_content(
        &self,
        store: ContentStore,
        sha256: &str,
    ) -> std::io::Result<Box<dyn Read + '_>> {
        let key = store.target_key(sha256).map_err(|e| e.into_io())?;
        let url = format!("{}/{}", self.base_url, key);
        self.open_url(url, sha256)
    }

    /// Shared fetch + verify: GET `url` with retry, map status errors, and wrap
    /// the body in a [`VerifyingReader`] that checks it hashes to `sha256`.
    fn open_url(&self, url: String, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let agent = self
            .agent
            .get_or_init(|| build_agent(self.read_timeout_secs));
        let resp = match get_with_retry(&agent, &url, self.retries, self.retry_backoff) {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => {
                return Err(Error::NotFound { sha256: sha256.to_string(), url }.into_io());
            }
            Err(ureq::Error::Status(code, _)) => {
                return Err(Error::Http { url, message: format!("status {code}") }.into_io());
            }
            Err(other) => {
                return Err(Error::Http { url, message: other.to_string() }.into_io());
            }
        };
        Ok(Box::new(VerifyingReader::new(
            BufReader::with_capacity(1 << 20, resp.into_reader()),
            sha256.to_string(),
            url,
            self.max_bytes,
        )))
    }
}

/// A content-addressed sibling store under a repo root. Each shares the
/// `<store>/<sha[:2]>/<sha[2:4]>/<sha>` shard and the same "sha is address and
/// integrity" trust model; only the URL prefix differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentStore {
    Data,
    Sources,
    Recipes,
    Provenance,
}

impl ContentStore {
    fn target_key(self, sha256: &str) -> Result<String, Error> {
        let bad = || Error::InvalidSha256(sha256.to_string(), "sha256 must be 64 lowercase hex chars");
        match self {
            ContentStore::Data => repo_layout::data_target_key(sha256),
            ContentStore::Sources => repo_layout::sources_target_key(sha256),
            ContentStore::Recipes => repo_layout::recipes_target_key(sha256),
            ContentStore::Provenance => repo_layout::provenance_target_key(sha256),
        }
        .map_err(|_| bad())
    }
}

impl PayloadStore for HttpStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let url = self.blob_url(sha256).map_err(|e| e.into_io())?;
        self.open_url(url, sha256)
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
/// The write goes through `repo_layout::atomic_write_streamed`: the
/// [`VerifyingReader`]'s EOF hash check fires inside the streaming
/// closure, so a mismatch is an Err that removes the tmp file before
/// any rename. The helper's pid-suffixed tmp also means two
/// concurrent fetches of the same `dest` no longer collide on a
/// shared scratch path (the old fixed `.blob-tmp` sibling did).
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
    let mut reader = store.open(sha256).map_err(|e| Error::Io {
        url: dest.display().to_string(),
        source: e,
    })?;
    let mut total: u64 = 0;
    repo_layout::atomic_write_streamed(dest, |file| {
        let mut buf = [0u8; 64 * 1024];
        loop {
            // The final read (n == 0) is where VerifyingReader
            // checks the accumulated sha256; a mismatch surfaces
            // here as InvalidData and aborts before the rename.
            let n = reader.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            total += n as u64;
            file.write_all(&buf[..n])?;
        }
    })
    .map_err(|source| Error::Io {
        url: dest.display().to_string(),
        source,
    })?;
    Ok(total)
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

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "1122334455667788990011223344556677889900112233445566778899001122";

    #[test]
    fn default_max_bytes_is_exactly_four_gib() {
        // Pins the documented 4 GiB cap so the constant's arithmetic
        // (4 * 1024 * 1024 * 1024) cannot drift to a different operator.
        assert_eq!(DEFAULT_MAX_BYTES, 4u64 * 1024 * 1024 * 1024);
        assert_eq!(DEFAULT_MAX_BYTES, 4_294_967_296);
    }

    #[test]
    fn retry_delay_doubles_and_is_capped() {
        let base = Duration::from_secs(1);
        assert_eq!(retry_delay(base, 1), Duration::from_secs(1));
        assert_eq!(retry_delay(base, 2), Duration::from_secs(2));
        assert_eq!(retry_delay(base, 3), Duration::from_secs(4));
        // Eight times the base and no further, so a large retry count
        // cannot shift into an absurd wait.
        assert_eq!(retry_delay(base, 4), Duration::from_secs(8));
        assert_eq!(retry_delay(base, 99), Duration::from_secs(8));
    }

    #[test]
    fn a_zero_base_never_sleeps() {
        // What the attempt-counting tests in tests/http_store.rs rest
        // on: with_retry_backoff(Duration::ZERO) has to stay instant at
        // every attempt, the cap included.
        for attempt in [1, 2, 3, 4, 99] {
            assert!(retry_delay(Duration::ZERO, attempt).is_zero(), "{attempt}");
        }
    }

    #[test]
    fn the_retry_budget_spans_seconds_not_milliseconds() {
        // The failure this budget exists for lasts tens of seconds, and
        // the previous budget was three attempts inside 400ms. Pinned as
        // a pair: either constant alone says nothing about the budget.
        let total: Duration = (1..=DEFAULT_RETRIES)
            .map(|a| retry_delay(DEFAULT_RETRY_BACKOFF, a))
            .sum();
        assert_eq!(DEFAULT_RETRIES, 3, "four attempts, as pkg-fetch takes");
        assert_eq!(total, Duration::from_secs(7), "1s + 2s + 4s");
    }

    #[test]
    fn blob_url_is_canonical_layout() {
        let store = HttpStore::new("https://example.com").unwrap();
        assert_eq!(
            store.blob_url(SHA).unwrap(),
            format!("https://example.com/data/11/22/{}", SHA)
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
        let mut r = VerifyingReader::new(&payload[..], sha, "test://".into(), DEFAULT_MAX_BYTES);
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn verifying_reader_surfaces_mismatch_on_eof() {
        let payload = b"hello pkg-fetch-blob world\n";
        let wrong = "00".repeat(32);
        let mut r = VerifyingReader::new(&payload[..], wrong, "test://".into(), DEFAULT_MAX_BYTES);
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
