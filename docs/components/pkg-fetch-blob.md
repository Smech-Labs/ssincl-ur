# pkg-fetch-blob

**Layer:** Network + verification utility (Tier 2)
**Status:** MVP; `api_stable = false`. See [`STATUS.toml`](../../pkg-fetch-blob/STATUS.toml).

## Purpose

Client-side HTTP transport for a repo laid out per
[`docs/design/repo.md`](../design/repo.md):

- **`HttpStore`** implements `pkg_install::PayloadStore`: it streams a
  content-addressed blob from `<base>/data/<sha[:2]>/<sha[2:4]>/<sha>`
  through a sha256 verifier. The same single trust mode serves the
  sibling stores `sources/`, `recipes/` and `provenance/`.
- **`TufClient`** fetches and verifies the repo's TUF metadata
  (`metadata/timestamp.json`, `snapshot.json`, `targets.json`) against an
  operator-supplied root via `pkg_tuf::verify_chain`, then fetches
  targets (pkg-meta, `archive.json`, `current.json`) verified against
  their signed hashes.

Sister crate to [`pkg-fetch`](pkg-fetch.md), which fetches upstream
source tarballs with several verification modes. This crate has exactly
one: the body must hash to a sha256 the caller already holds from signed
metadata. The two stay separate because their trust shapes differ.

## Position in architecture

- **Depends on:** `pkg-tuf` (role verification), `pkg-install` (the
  `PayloadStore` trait), `repo-layout` (target keys, atomic writes),
  `ureq`, `url`, `sha2`, `hex`, `serde_json`, `thiserror`. No unsafe code.
- **Depended on by:** `pkg-cli` (remote installs and updates),
  `dispatcher` (federation trust-root pinning, base-repo sync and
  build-floor fetches).

## Public API surface

```rust
pub struct HttpStore;
impl HttpStore {
    pub fn new(base_url: impl Into<String>) -> Result<Self, Error>;   // http(s) only
    pub fn with_max_bytes(self, u64) -> Self;
    pub fn with_retries(self, u32) -> Self;
    pub fn with_retry_backoff(self, Duration) -> Self;
    pub fn blob_url(&self, sha256: &str) -> Result<String, Error>;
    pub fn open_content(&self, store: ContentStore, sha256: &str)
        -> io::Result<Box<dyn Read + '_>>;
}
impl PayloadStore for HttpStore { fn open(&self, sha256) -> ... }  // ContentStore::Data
pub enum ContentStore { Data, Sources, Recipes, Provenance }
pub fn fetch_to(store: &HttpStore, sha256: &str, dest: impl AsRef<Path>) -> Result<u64, Error>;

pub struct TufClient;
impl TufClient {
    pub fn new(base_url, root: Root) -> Result<Self, Error>;
    pub fn with_root_bytes(base_url, root_bytes: &[u8]) -> Result<Self, Error>;
    pub fn with_metadata_cache(self, MetadataCache) -> Self;
    pub fn with_trusted_versions(self, TrustedVersions) -> Self;
    pub fn with_fail_fast(self) -> Self;
    // with_metadata_max_bytes, with_target_max_bytes, with_retries, with_retry_backoff
    pub fn refresh(&self) -> Result<TufView, Error>;
    pub fn fetch_timestamp(&self) -> Result<(Vec<u8>, Timestamp), Error>;
    pub fn fetch_target_cached(&self, cache: &MetadataCache, key: &str)
        -> Result<Option<CachedFetch>, Error>;
    pub fn open_target(&self, view: &TufView, key: &str) -> Result<Box<dyn Read + Send>, Error>;
    pub fn fetch_target_bytes(&self, view, key) -> Result<Vec<u8>, Error>;
    pub fn fetch_optional_target(&self, view, key) -> Result<Option<Vec<u8>>, Error>;
    pub fn fetch_target_entry(&self, key, target: &TargetFile) -> Result<Vec<u8>, Error>;
    pub fn fetch_archive(&self, view) -> Result<ArchiveView, Error>;
    pub fn fetch_current(&self, view) -> Result<Option<TargetMapView>, Error>;
    // open_mapped_target, fetch_mapped_bytes, fetch_archived_bytes
    pub fn observed_versions(&self) -> TrustedVersions;
    pub fn effective_floor(&self) -> Option<TrustedVersions>;
    pub fn trusted_root(&self) -> &Root;
    pub fn base_url(&self) -> &str;
}
pub struct TufView { pub verified: Verified }      // target(), pkg_meta_keys()
pub struct TrustedVersions { pub root, pub timestamp, pub snapshot, pub targets: u64 }
pub struct TargetMapView; pub type ArchiveView = TargetMapView;
pub fn parse_target_map(bytes: &[u8], file: &'static str) -> Result<TargetMapView, Error>;
pub enum TargetSource { Cache, Network }
pub struct CachedFetch { pub bytes, pub source, pub timestamp_version }
pub struct MetadataCache; pub struct CachedTarget;   // meta_cache, CACHE_SCHEMA = 2

pub struct ProxyConfig { pub proxy: Option<String>, pub no_proxy: Vec<String> }
pub fn configure_proxy(config: ProxyConfig) -> Result<(), Error>;
pub fn http_agent(url: &str) -> Result<ureq::Agent, Error>;    // proxied, crate timeouts

pub fn fetch_trust_root(base_url: &str) -> Result<Vec<u8>, Error>;
pub fn fetch_root_chain(base_url: &str) -> Result<Vec<Vec<u8>>, Error>;
pub fn walk_root_chain(base_url: &str, start: Vec<u8>) -> Result<Vec<Vec<u8>>, Error>;

pub const DEFAULT_MAX_BYTES: u64;              // 4 GiB per blob/target
pub const DEFAULT_METADATA_MAX_BYTES: u64;     // 16 MiB per metadata file
pub const DEFAULT_RETRIES: u32;                // 3 (four attempts)
pub const DEFAULT_RETRY_BACKOFF: Duration;     // 1s, doubling: 1s/2s/4s
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64;   // 60
pub const DEFAULT_OVERALL_TIMEOUT_SECS: u64;   // 1800, whole-request deadline
pub const ARCHIVE_TARGET_KEY: &str;            // "metadata/archive.json"
pub use pkg_tuf::CURRENT_TARGET_KEY;
```

`Error` variants: `InvalidBaseUrl`, `InvalidProxy`, `ProxyAuthNeedsHttps`, `InvalidSha256`, `Http`, `NotFound`,
`Sha256Mismatch`, `BodyTooLarge`, `Io`, `InvalidRoot`, `TufChain`,
`TargetMissing`, `MappedTargetMissing`, `TargetMapMalformed`,
`TargetNoSha256`, `TargetLengthMismatch`; `into_io()` maps one onto
`std::io::Error` for the `PayloadStore` path.

## Key invariants

- **One trust mode.** A blob is accepted only if its body hashes to the
  requested sha256, which must be 64 lowercase hex characters. The
  verifier reports a mismatch (`InvalidData`) on the read that observes
  EOF, and every later read reports it again; a body past `max_bytes` is
  refused. The streaming reader never buffers a whole body.
- **Retry before the body only.** Transport errors, 429 and 5xx are
  retried up to `retries` times with doubling backoff (capped at eight
  times the base); 404 and other 4xx are terminal. A partially consumed
  stream is never re-driven. One pooled `ureq` agent per store or client;
  no per-read timeout, only the connect timeout and the overall deadline.
- **`with_fail_fast` stops retrying a repo that never answered.** Until
  any request on the client gets an HTTP response (a 404 counts), a
  transport error is final and every later request fails with it at once.
  The retry budget is for a conversation that degrades mid-run; spent on
  a repo with no route, it cost a one-shot command 7s of backoff per
  request. Opt-in: a long-lived client must not stay offline for good.
- **Proxy route resolved per base URL, environment first.** Each setting
  is decided on its own: `https_proxy`/`HTTPS_PROXY` (https base) or
  `http_proxy`/`HTTP_PROXY` (http base), then `all_proxy`/`ALL_PROXY`,
  then the process-wide `configure_proxy` value; `no_proxy`/`NO_PROXY`,
  when set, replaces the configured `no_proxy` list. An empty variable is
  unset. `no_proxy` entries are `*`, a domain (suffix match on a label
  boundary, leading dot optional), an IP or a CIDR range; a host name is
  never resolved to match an address entry. Only `http://` proxies (or a
  bare `host:port`) are accepted: anything else is `InvalidProxy`, never
  a silent direct connection. Resolved when a `HttpStore` or `TufClient`
  is built, and by each free function, so `configure_proxy` must run
  first. A transport error through a proxy names it, credentials
  stripped. The proxy is transport only: verification is unchanged.
  Proxy credentials go only in the CONNECT for an https base: ureq 2
  never sends them for an http one, and keeps any header we add across
  a redirect to https, into the tunnel. So an http base routed through
  a proxy with credentials is `ProxyAuthNeedsHttps` at resolution.
- **Network tracing through the `log` facade.** `debug!` lines under
  target `pkg_fetch_blob`: the route each base URL resolved to (and
  where a proxy came from), each retry with its error and delay, and a
  fail-fast client giving up. Never credentials. No logger is installed
  here; `pkg-cli` forwards them, with ureq's connection lines, at `-vvv`.
- **`fetch_to` is atomic per process.** It writes through
  `repo_layout::atomic_write_streamed`, so a hash mismatch removes the
  tmp file before any rename. The tmp name is pid-suffixed only: two
  threads fetching one `dest` share it.

## What a TUF refresh guarantees

- **Root rotation is followed.** `refresh` walks `N+1.root.json` forward
  from the pinned root (at most 1024 hops) before verifying any other
  role; each hop must be self-signed and signed by the root before it.
  The walk is in memory: `trusted_root` is where it led, the pinned
  anchor is not rewritten.
- **Expiry is enforced** on all four roles against the wall clock, with
  no skew tolerance.
- **Rollback is refused when the caller keeps state.** Given
  `with_trusted_versions`, a role version below the floor is a
  `TufChain` error (equal is allowed). A followed rotation that replaced
  a role's keys drops that role's floor (and the floors it pins);
  callers persist `effective_floor` / `observed_versions`, never the old
  floor. A client given nothing cannot detect a replay.
- **Consistent snapshots.** When the root sets `consistent_snapshot`,
  roles are read from `<V>.snapshot.json` / `<V>.targets.json` and
  `metadata/` targets from their hash-named copy; a 404 falls back to the
  legacy fixed name, verified against the same chain. A chain failure is
  retried once from a fresh timestamp.
- **One snapshot per client.** The verified timestamp and view are pinned
  on first success, so every read a client serves describes one instant;
  a failure is never pinned. To see a repo roll, build a new client.
- **Metadata cache.** `MetadataCache` keeps `snapshot.json`,
  `targets.json` and cached metadata targets on disk, keyed by
  (base URL, target key). A hit needs the snapshot hash a freshly
  verified timestamp pins to match the recorded one, and is trusted only
  after the verified chain vouches for the bytes. An entry from an older
  timestamp under the same signers is a replay and refused; under
  different signers it is dropped. Every unreadable entry is a miss,
  never an error.
- **Optional targets.** `fetch_optional_target` returns `None` only when
  the verified view does not list the key; a listed target that fails to
  fetch is an error. `fetch_current` returns `None` for a repo that pins
  no `current.json`, and the caller falls back to `targets.json`.
- **Target keys are percent-encoded** for the URL path, so the literal
  backslash in a `\xNN`-encoded subpkg segment is not rewritten to `/`.

## Trust roots

`fetch_trust_root` returns a repo's `metadata/1.root.json` verbatim, and
`fetch_root_chain` / `walk_root_chain` every root from version 1 (or a
held anchor) to the newest, with the same hop rules as a refresh. This
is **not authentication**: the bytes come from the server they would
authenticate. A caller must compare a fingerprint obtained through an
independent channel before pinning; pinning whatever comes back is
trust-on-first-use with no user in the loop. See
[`docs/design/trust.md`](../design/trust.md).

## Testing

In-process `tiny_http` servers in `tests/http_store.rs` (happy path,
tamper, truncation, 404/500, oversize, retry and backoff, `fetch_to`
atomicity) and `tests/tuf_client.rs` (chain verify, rotation, expiry,
rollback floors, consistent snapshots, the metadata cache, archive and
current maps), signed with `pkg-sign` / `repo-server` as dev-dependencies.
