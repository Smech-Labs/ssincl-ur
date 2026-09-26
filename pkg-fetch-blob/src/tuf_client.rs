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
//! ### What a refresh guarantees
//!
//! - **Root rotation is followed.** [`TufClient::refresh`] walks
//!   `N+1.root.json` forward from the pinned version before verifying
//!   any other role, adopting each hop only if it is both self-signed
//!   and signed by the root before it. The pinned anchor is kept
//!   separately from where the chain led, so what the operator chose
//!   stays answerable. The walk is in-memory: persisting the newer
//!   root over the pinned file is a decision for the caller, not
//!   something a fetch should do behind an operator's back.
//! - **Expiry is enforced.** Every refresh checks all four verified
//!   roles against the wall clock and refuses metadata that has
//!   expired -- the only bound on how stale a replayed snapshot can
//!   be. Producer-side TTLs are what make it bite: a role expiring in
//!   2099 passes trivially, so shortening them is the other half, and
//!   an operational decision rather than a code one.
//! - **Rollback resistance is enforced when the caller keeps state.**
//!   [`TufClient::with_trusted_versions`] takes what a previous run
//!   settled on and refuses a set whose versions went backwards;
//!   [`TufClient::observed_versions`] hands back what to store. A
//!   client given nothing cannot detect a replay, so persisting is
//!   what turns the check on -- see pkg-cli's `--state-root`.
//!
//! ### What's not in here (yet)
//!
//! - **One snapshot per client.** [`TufClient::fetch_timestamp`]
//!   memoizes, so every read a client serves comes from the same
//!   point in time and a repo rolling mid-run cannot have its
//!   snapshots mixed. Consistency, not freshness: a long-lived client
//!   goes on serving the snapshot it pinned, which is exactly why the
//!   expiry note above matters. Callers holding one for longer than a
//!   command should build a new one.
//! - **Conditional GET.** [`TufClient::fetch_target_cached`] avoids
//!   re-fetching by comparing the snapshot hash a verified
//!   `timestamp.json` pins (see [`crate::meta_cache`]), which is
//!   cheaper than a revalidation round trip and needs nothing of the
//!   server. `If-None-Match` / `If-Modified-Since` would additionally
//!   save the timestamp GET itself; `docs/design/repo.md` already
//!   specifies the server half (short TTL plus `must-revalidate` with
//!   an ETag). Worth doing only if 475 bytes per repo per check ever
//!   matters.
//!
//! - **Caching on the plain paths.** [`TufClient::refresh`] and
//!   `open_target` are still uncached, so a full index build re-fetches
//!   every pkg-meta. Only the metadata-target path
//!   ([`TufClient::fetch_target_cached`], used for pin files) reuses
//!   anything today. Caching manifests too is the change that would
//!   make `pkg upgrade --dry-run` cheap, not just `pkg check-update`.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::OnceLock;
use std::time::Duration;

use crate::error::Error;
use crate::meta_cache::{CachedTarget, MetadataCache};
use crate::{
    get_with_retry, VerifyingReader, DEFAULT_MAX_BYTES, DEFAULT_READ_TIMEOUT_SECS, DEFAULT_RETRIES,
    DEFAULT_RETRY_BACKOFF,
};
use pkg_tuf::{Root, TargetFile, Targets, Verified};

/// The role versions a client last trusted for one repo, as persisted between
/// runs.
///
/// Versions rather than whole role bodies: a rollback check compares one
/// integer per role, and keeping the bodies would mean storing (and keeping
/// verified) several megabytes of `targets.json` to answer a question about a
/// single number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrustedVersions {
    pub root: u64,
    pub timestamp: u64,
    pub snapshot: u64,
    pub targets: u64,
}

/// One role's version must not go backwards from what a previous run trusted.
///
/// Equal is allowed, and has to be: the common case is a client polling a repo
/// that has not rolled since, and refusing that would break every second
/// command.
/// Drop the floors a key change between `old` and `new` invalidates.
fn rebase_floor(floor: TrustedVersions, old: &Root, new: &Root) -> TrustedVersions {
    use pkg_tuf::RoleName::{Snapshot, Targets, Timestamp};
    let changed = |role| pkg_tuf::role_keys_changed(old, new, role);
    let mut f = floor;
    if changed(Timestamp) {
        f.timestamp = 0;
        f.snapshot = 0;
    }
    if changed(Snapshot) {
        f.snapshot = 0;
        f.targets = 0;
    }
    if changed(Targets) {
        f.targets = 0;
    }
    f
}

/// The timestamp role's threshold and sorted keyids, as a cache entry records
/// them.
fn timestamp_signers(root: &Root) -> String {
    let Some(e) = root.roles.get(pkg_tuf::RoleName::Timestamp.as_str()) else {
        return String::new();
    };
    let mut ids = e.keyids.clone();
    ids.sort();
    format!("{}:{}", e.threshold, ids.join(","))
}

fn forward_only(role: &str, was: u64, now: u64) -> Result<(), Error> {
    if now < was {
        return Err(Error::TufChain(format!(
            "{role}.json went backwards: this client already trusted version \
             {was}, the repo is now serving {now}. That is a rollback -- an \
             older, validly signed set replayed in place of the current one."
        )));
    }
    Ok(())
}

/// Ceiling on how far a rotation walk will follow the chain in one run.
///
/// The walk's length is dictated by a remote server, so it needs a bound that
/// does not depend on the server being honest. A repo rotating its root more
/// than this between two client runs has a bigger problem than this limit.
const MAX_ROOT_ROTATIONS: u64 = 1024;

/// Hard cap on a single metadata file. Real-world `timestamp.json`
/// is well under a kilobyte; `targets.json` for a full distro fits
/// in single-digit MiB. 16 MiB is a generous tar-bomb / DoS guard.
pub const DEFAULT_METADATA_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// TUF target key of the cold full-history index (see
/// `docs/design/repo.md`): a hash-pinned target inside `targets.json`.
pub const ARCHIVE_TARGET_KEY: &str = "metadata/archive.json";

/// TUF target key of the bounded CURRENT set (see `docs/design/repo.md`,
/// "`current.json`"): the same demotion as the archive, applied to the set on
/// the update hot path so `targets.json` stops carrying 20,139 `pkg-meta`
/// hashes a pin resolution never reads.
///
/// A repo that has not rolled under a producer which writes it simply does not
/// pin it; [`TufClient::fetch_current`] answers `None` and the caller falls
/// back to the `pkgs/` entries in `targets.json`. Both are pinned by the same
/// signed role, so the fallback gives up the saving and never integrity.
pub use pkg_tuf::CURRENT_TARGET_KEY;

/// Parse a target map's bytes. `file` names which map, for errors.
///
/// Separate from the fetch so a caller that already has the bytes -- from a
/// content-addressed cache rather than the network -- does not have to go
/// back to the wire to get a [`TargetMapView`]. `current.json` is 4.2 MiB
/// against Common and changes only when the repo rolls, so re-fetching it per
/// command is the cost this exists to avoid.
pub fn parse_target_map(bytes: &[u8], file: &'static str) -> Result<TargetMapView, Error> {
    // One parser, in the crate that owns the types: archive.json and
    // current.json are one shape, and so is every reader's idea of it.
    let targets = pkg_tuf::parse_target_map(bytes).map_err(|e| Error::TargetMapMalformed {
        file,
        message: e.to_string(),
    })?;
    Ok(TargetMapView { targets })
}

/// A `pkgs/.../pkg-meta` target map demoted out of `targets.json` behind a
/// single hash-pinned entry, verified against that entry before it is parsed.
///
/// One type because `archive.json` and `current.json` are one shape and differ
/// only in which set they carry -- all history, or the bounded current set.
/// Look a key up here, then fetch it with [`TufClient::fetch_mapped_bytes`] /
/// [`TufClient::open_mapped_target`], which verify the body against this map's
/// own entry rather than against `targets.json`.
#[derive(Debug, Clone)]
pub struct TargetMapView {
    pub targets: BTreeMap<String, TargetFile>,
}

/// The history half of [`TargetMapView`], named for how it reads at the call
/// sites that resolve a non-current N-V-R.
pub type ArchiveView = TargetMapView;

impl TargetMapView {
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
    /// The HTTP agent every request on this client goes through.
    ///
    /// A `ureq::Agent` IS the connection pool, so building one per GET means a
    /// fresh DNS lookup, TCP handshake and TLS handshake for every metadata
    /// file -- about twenty of them in one upgrade, none reused. That is
    /// invisible on a fast link and dominates everything on a slow one: a
    /// 4 KB pin file cost 30s on a real client, the same as a 350 KB refresh,
    /// because the cost was per REQUEST and not per byte.
    ///
    /// Built on first use rather than at construction so the `with_*` builder
    /// methods still take effect.
    agent: OnceLock<ureq::Agent>,
    /// Where `snapshot.json` and `targets.json` are kept between runs, when
    /// the caller wants them kept. See [`TufClient::with_metadata_cache`].
    role_cache: Option<MetadataCache>,
    /// The verified `timestamp.json`, fetched at most once per client.
    ///
    /// TUF wants one update cycle to work against ONE snapshot. Re-fetching
    /// the timestamp per read does not make a run fresher, it makes it
    /// incoherent: a repo that rolls mid-run can hand out several snapshots,
    /// and a caller reading pins and sets in the same breath would mix them
    /// with nothing detecting it. Pinning it here means every read a client
    /// serves comes from the same point in time.
    ///
    /// Scoped to the client instance, never process-global keyed on the URL:
    /// the trust root is half of a client's identity, and two clients pointed
    /// at one URL under different roots must never share a snapshot.
    ///
    /// This is NOT a freshness mechanism and does not stand in for one. See
    /// the expiry note in the module docs.
    timestamp: OnceLock<(Vec<u8>, pkg_tuf::Timestamp)>,
    /// What this client last trusted for this repo, when the caller kept it.
    /// `None` means no previous run to compare against -- a first contact,
    /// which cannot be a rollback of anything.
    trusted_versions: Option<TrustedVersions>,
    /// The root the rotation walk arrived at, when it has run and moved.
    ///
    /// [`Self::root`] stays exactly what the operator pinned; this is where
    /// the chain led. Keeping them apart matters: the pinned bytes are the
    /// trust decision a human made, and every later root is trusted only
    /// BECAUSE it descends from that one by a signature chain. Conflating
    /// them would make "what did you pin?" unanswerable after the first
    /// rotation.
    rotated_root: OnceLock<Root>,
    /// `trusted_versions` rebased onto [`Self::rotated_root`]: a role whose
    /// keys the walk saw replaced loses its floor (TUF 5.3.11). Set with it.
    floor: OnceLock<Option<TrustedVersions>>,
    /// The verified chain that timestamp pins, likewise fetched at most once.
    ///
    /// Pinning the timestamp without pinning what it points at is worse than
    /// pinning nothing: a repo that rolls mid-run then serves a snapshot the
    /// held timestamp does not describe, and the chain check fails outright --
    /// `declares version 2 but snapshot.json body has version 4`. The unit of
    /// consistency is the whole view, so it is cached as one.
    view: OnceLock<TufView>,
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
            agent: OnceLock::new(),
            role_cache: None,
            trusted_versions: None,
            rotated_root: OnceLock::new(),
            floor: OnceLock::new(),
            timestamp: OnceLock::new(),
            view: OnceLock::new(),
        })
    }

    pub fn with_root_bytes(base_url: impl Into<String>, root_bytes: &[u8]) -> Result<Self, Error> {
        let root = pkg_tuf::verify_root(root_bytes, None)
            .map_err(|e| Error::InvalidRoot(e.to_string()))?;
        Self::new(base_url, root)
    }

    /// Keep `snapshot.json` and `targets.json` in `cache` between runs, so a
    /// repo that has not rolled costs the rotation probe and a 475-byte
    /// timestamp fetch instead of re-downloading the whole target list. Opt-in: a caller with nowhere to
    /// put them, or one that wants every byte off the wire, just does not
    /// call this.
    pub fn with_metadata_cache(mut self, cache: MetadataCache) -> Self {
        self.role_cache = Some(cache);
        self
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

    /// The client's verified view, fetched at most once. A second call returns
    /// what the first pinned rather than re-walking the chain, so every read a
    /// client serves describes the same instant. A caller that wants to see a
    /// repo roll builds a new client, which is what a new command does anyway.
    pub fn refresh(&self) -> Result<TufView, Error> {
        if let Some(view) = self.view.get() {
            return Ok(view.clone());
        }
        // Root first, per the TUF client workflow: every other role is
        // verified against the root, so verifying them against a superseded
        // one would accept metadata signed by keys that have since been
        // revoked -- which is the entire point of revoking them.
        self.update_root()?;
        let verified = match self.timestamp.get() {
            // An earlier read pinned this client's instant; the view has to
            // describe that same one, so there is nothing to retry against.
            Some((bytes, ts)) => self.chain_from_timestamp(bytes, ts)?,
            None => self.chain_from_fresh_timestamp()?,
        };
        self.check_freshness(&verified)?;
        self.check_no_rollback(&verified)?;
        // Only a fully verified view is ever pinned, so a failed refresh is
        // not remembered and a later call retries.
        let _ = self.view.set(TufView { verified });
        Ok(self.view.get().expect("just set").clone())
    }

    /// Fetch a timestamp and the chain it pins, and pin the timestamp once the
    /// chain verifies. A chain failure is retried once from a new timestamp:
    /// against a repo still serving the legacy fixed names, a roll landing
    /// between the timestamp and the roles it pins is indistinguishable from
    /// a broken chain until the timestamp is asked again. The retry never
    /// accepts bytes that fail verification; it only fetches them again.
    fn chain_from_fresh_timestamp(&self) -> Result<Verified, Error> {
        let (mut bytes, mut ts) = self.fetch_verified_timestamp()?;
        let verified = match self.chain_from_timestamp(&bytes, &ts) {
            Ok(v) => v,
            Err(Error::TufChain(_)) => {
                (bytes, ts) = self.fetch_verified_timestamp()?;
                self.chain_from_timestamp(&bytes, &ts)?
            }
            Err(e) => return Err(e),
        };
        if self.timestamp.set((bytes.clone(), ts)).is_err() {
            // A racing read pinned a different instant first; follow it.
            let (pinned, pinned_ts) = self.timestamp.get().expect("set failed, so set");
            if *pinned != bytes {
                return self.chain_from_timestamp(pinned, pinned_ts);
            }
        }
        Ok(verified)
    }

    /// Fetch the snapshot and targets `timestamp` pins and verify the chain.
    ///
    /// Under consistent snapshots (`docs/design/repo.md`) the roles are read
    /// from `<V>.snapshot.json` / `<V>.targets.json`, which a later roll never
    /// rewrites. The targets version comes from the snapshot before it is
    /// verified; that only chooses a URL, and a snapshot lying about it fails
    /// the chain check below like any other lie.
    fn chain_from_timestamp(
        &self,
        timestamp_bytes: &[u8],
        timestamp: &pkg_tuf::Timestamp,
    ) -> Result<Verified, Error> {
        let consistent = self.trusted_root().consistent_snapshot;
        let snapshot_name = timestamp
            .meta
            .get("snapshot.json")
            .filter(|_| consistent)
            .map(|m| format!("{}.snapshot.json", m.version));
        let (snapshot_bytes, snapshot_fetched) =
            self.role_bytes("snapshot.json", snapshot_name.as_deref(), timestamp)?;
        let targets_name = pkg_tuf::Signed::<pkg_tuf::Snapshot>::parse(&snapshot_bytes)
            .ok()
            .filter(|_| consistent)
            .and_then(|s| s.signed.meta.get("targets.json").map(|m| m.version))
            .map(|v| format!("{v}.targets.json"));
        let (targets_bytes, targets_fetched) =
            self.role_bytes("targets.json", targets_name.as_deref(), timestamp)?;
        let verified = pkg_tuf::verify_chain(
            self.trusted_root(),
            timestamp_bytes,
            &snapshot_bytes,
            &targets_bytes,
        )
        .map_err(|e| Error::TufChain(e.to_string()))?;
        if snapshot_fetched {
            self.cache_role("snapshot.json", &snapshot_bytes, timestamp);
        }
        if targets_fetched {
            self.cache_role("targets.json", &targets_bytes, timestamp);
        }
        Ok(verified)
    }

    /// Refuse a set whose versions went backwards from what this client last
    /// trusted for this repo.
    ///
    /// Equal is allowed, and has to be: the common case is a client polling a
    /// repo that has not rolled since, and refusing that would break every
    /// second command. TUF treats an equal-version refetch as a no-op when
    /// the bytes match, and the hash chain already binds the bytes.
    ///
    /// The root floor is not here: [`Self::update_root`] enforces it before
    /// any role is verified, on every path.
    fn check_no_rollback(&self, verified: &pkg_tuf::Verified) -> Result<(), Error> {
        let Some(trusted) = self.effective_floor() else {
            return Ok(());
        };
        forward_only("timestamp", trusted.timestamp, verified.timestamp.version)?;
        forward_only("snapshot", trusted.snapshot, verified.snapshot.version)?;
        forward_only("targets", trusted.targets, verified.targets.version)?;
        Ok(())
    }

    /// Refuse metadata that has expired.
    ///
    /// A signature says the producer meant these bytes; it says nothing about
    /// WHEN. Without this a repo that stopped publishing -- because its
    /// signing key was pulled, or because an attacker is replaying a captured
    /// snapshot -- keeps serving its last good metadata forever and every
    /// client keeps accepting it. Expiry is the only thing that bounds how
    /// stale a replay can be.
    ///
    /// All four roles, not just timestamp. Timestamp is the one with a short
    /// TTL and so the one that normally trips first, but a chain is only as
    /// fresh as its least fresh link, and a root that expired is a repo
    /// nobody has re-signed in a very long time.
    ///
    /// Fail closed, with no tolerance for clock skew, on two grounds. A clock
    /// far enough ahead to expire live metadata has already broken TLS, so
    /// such a machine cannot reach the repo at all and this adds no new
    /// failure. And a clock far behind cannot occur on a booted system:
    /// systemd clamps it forward to its compiled epoch floor, which is the
    /// mechanism behind the 2026-07 incident where every DNSSEC and TLS check
    /// failed `signature-expired` (see SYSTEMD-EPOCH-CLOCK-BUG.md). Adding a
    /// tolerance here would weaken the bound without addressing either case.
    fn check_freshness(&self, verified: &pkg_tuf::Verified) -> Result<(), Error> {
        let now = std::time::SystemTime::now();
        let expired = |e: pkg_tuf::Error| Error::TufChain(e.to_string());
        pkg_tuf::check_not_expired(&verified.root, now).map_err(expired)?;
        pkg_tuf::check_not_expired(&verified.timestamp, now).map_err(expired)?;
        pkg_tuf::check_not_expired(&verified.snapshot, now).map_err(expired)?;
        pkg_tuf::check_not_expired(&verified.targets, now).map_err(expired)?;
        Ok(())
    }

    /// Supply what a previous run trusted, so this one can refuse a downgrade.
    ///
    /// Without it a signature is all a client has, and an attacker who can
    /// serve bytes -- a mirror, a cache, anyone on the path of a plain-HTTP
    /// fetch -- can replay an OLDER validly signed set indefinitely. Every
    /// signature checks out and every hash agrees, because it was all genuine
    /// once. The client simply never moves, which is enough to hold a machine
    /// on a package set with a known hole in it.
    ///
    /// Expiry bounds that attack in time but does not stop it: a replay stays
    /// accepted for the whole TTL. Only a comparison against what this client
    /// already saw can tell a fresh publish from an old one.
    pub fn with_trusted_versions(mut self, versions: TrustedVersions) -> Self {
        self.trusted_versions = Some(versions);
        self
    }

    /// The versions this client verified, for the caller to persist as the
    /// next run's floor.
    ///
    /// A client that only called [`Self::fetch_timestamp`] never builds a
    /// view, but it did verify a timestamp, and that is the role a replay has
    /// to move backwards. Reporting it with the
    /// other three left at zero lets a caller raise the floor per role and
    /// keep what it already had for the rest; a machine whose cache stays warm
    /// would otherwise never advance past its last full refresh.
    ///
    /// All zeroes means nothing was verified at all, and must not be persisted
    /// over an existing floor.
    pub fn observed_versions(&self) -> TrustedVersions {
        match self.view.get() {
            Some(v) => TrustedVersions {
                root: self.trusted_root().version,
                timestamp: v.verified.timestamp.version,
                snapshot: v.verified.snapshot.version,
                targets: v.verified.targets.version,
            },
            None => match self.timestamp.get() {
                Some((_, ts)) => TrustedVersions {
                    root: self.trusted_root().version,
                    timestamp: ts.version,
                    ..TrustedVersions::default()
                },
                None => TrustedVersions::default(),
            },
        }
    }

    /// The root every other role is verified against: where the rotation walk
    /// led, else the pinned anchor.
    pub fn trusted_root(&self) -> &Root {
        self.rotated_root.get().unwrap_or(&self.root)
    }

    /// The root version currently trusted. `1` until a rotation is followed.
    pub fn trusted_root_version(&self) -> u64 {
        self.trusted_root().version
    }

    /// The floor this client compares against: the caller's
    /// [`TrustedVersions`], minus any role whose keys a followed rotation
    /// replaced. Persist this, not the old floor, or a stolen key's
    /// high-version metadata keeps every later honest version below it.
    pub fn effective_floor(&self) -> Option<TrustedVersions> {
        match self.floor.get() {
            Some(f) => *f,
            None => self.trusted_versions,
        }
    }

    /// A cached entry this client may use, or `None` to treat it as a miss.
    ///
    /// Rollback resistance that exists only because something is remembered
    /// between runs: under the same signers a repo's timestamp version never
    /// decreases, so an older one is a replay. Under different signers the
    /// entry's version says nothing -- a rotation replaced the keys, or the
    /// repo was recreated -- and keeping it would refuse every honest version
    /// below a count that no longer applies, so it is dropped.
    fn usable_entry(
        &self,
        cache: &MetadataCache,
        key: &str,
        timestamp: &pkg_tuf::Timestamp,
    ) -> Result<Option<CachedTarget>, Error> {
        let Some(c) = cache.load(&self.base_url, key) else {
            return Ok(None);
        };
        if c.timestamp_signers != timestamp_signers(self.trusted_root()) {
            cache.forget(&self.base_url, key);
            return Ok(None);
        }
        if timestamp.version < c.timestamp_version {
            return Err(Error::TufChain(format!(
                "timestamp rollback for {}: trusted version {}, server offered {}",
                self.base_url, c.timestamp_version, timestamp.version
            )));
        }
        Ok(Some(c))
    }

    /// Walk `N+1.root.json`, `N+2.root.json`, ... from the pinned version,
    /// verifying each against the one before it, and adopt the last that
    /// verifies.
    ///
    /// Each hop is checked two ways by [`pkg_tuf::verify_root`]: the new root
    /// must be self-signed at its own threshold, AND signed by the PREVIOUS
    /// root's keys at the previous threshold. That second check is what makes
    /// the chain a chain -- it is the only thing linking an outgoing key to
    /// its replacement, and it is why the walk must be sequential. Jumping
    /// straight to the newest would skip the hop that carries that signature,
    /// so a client could be handed any self-consistent root at all.
    ///
    /// Stops at the first version that is absent, which is the normal end of
    /// the chain: a repo publishes `1.root.json` and nothing else until it
    /// rotates. A hop that is present but does not verify is an error, not an
    /// end -- a broken link is a repo problem or an attack, never a reason to
    /// carry on with the older root.
    ///
    /// Idempotent per client: the walk runs at most once.
    fn update_root(&self) -> Result<(), Error> {
        if self.rotated_root.get().is_some() {
            return Ok(());
        }
        let mut trusted: Option<Root> = None;
        let mut walked: Vec<Root> = Vec::new();
        let mut version = self.root.version;
        loop {
            let next = version
                .checked_add(1)
                .ok_or_else(|| Error::TufChain("root version overflow".to_string()))?;
            // A repo that has rotated this many times has a bigger problem
            // than this loop, but an unbounded walk driven by a remote server
            // is not something to leave open.
            if next.saturating_sub(self.root.version) > MAX_ROOT_ROTATIONS {
                return Err(Error::TufChain(format!(
                    "root chain from version {} exceeds {MAX_ROOT_ROTATIONS} rotations; \
                     refusing to keep walking",
                    self.root.version
                )));
            }
            let bytes = match self.fetch_metadata(&format!("{next}.root.json")) {
                Ok(b) => b,
                Err(Error::NotFound { .. }) => break,
                Err(e) => return Err(e),
            };
            let previous = trusted.as_ref().unwrap_or(&self.root);
            let root = pkg_tuf::verify_root(&bytes, Some(previous)).map_err(|e| {
                Error::TufChain(format!("{next}.root.json does not continue the chain: {e}"))
            })?;
            if root.version != next {
                return Err(Error::TufChain(format!(
                    "{next}.root.json declares version {}; a root file must be \
                     named for the version it carries",
                    root.version
                )));
            }
            walked.push(root.clone());
            trusted = Some(root);
            version = next;
        }
        // Set even when the walk found nothing, so it runs once per client.
        // An unrotated repo answers 404 at the first hop and leaves `trusted`
        // None; without this the walk would repeat for every metadata read a
        // command makes, rather than once.
        let newest = trusted.unwrap_or_else(|| self.root.clone());
        let floor = self.trusted_versions.map(|t| {
            let recorded_under = std::iter::once(&self.root)
                .chain(&walked)
                .find(|r| r.version == t.root);
            match recorded_under {
                Some(old) => rebase_floor(t, old, &newest),
                // Recorded under a root older than the pinned anchor: no way
                // to compare keys, so keep the floor rather than guess.
                None => t,
            }
        });
        // Here and not in refresh(): every path that verifies a timestamp
        // walks through this, and a server that 404s the next hop leaves the
        // client on a root whose revoked keys still sign.
        if let Some(f) = floor {
            forward_only("root", f.root, newest.version)?;
        }
        pkg_tuf::check_not_expired(&newest, std::time::SystemTime::now())
            .map_err(|e| Error::TufChain(e.to_string()))?;
        let _ = self.floor.set(floor);
        let _ = self.rotated_root.set(newest);
        Ok(())
    }

    /// One role document, from the cache when the timestamp pins the same
    /// snapshot it was stored under.
    ///
    /// The whole chain hangs off one 475-byte signed fetch: `timestamp.json`
    /// names `snapshot.json`'s hash, and that fixes every byte below it. When
    /// the hash has not moved, neither has `targets.json` -- 4.0 MiB against
    /// Common and linear in the number of published manifests, re-downloaded
    /// on every command because nothing here remembered it. A repo that has
    /// not rolled now costs the rotation probe and the timestamp, nothing
    /// else.
    ///
    /// A saving, not a shortcut. The bytes still go through
    /// [`pkg_tuf::verify_chain`] exactly as a fetched copy does, and
    /// [`MetadataCache::load`] re-hashes them before handing them over, so a
    /// truncated or edited entry is a miss rather than an answer.
    ///
    /// Returns whether the bytes came off the wire; the caller stores those
    /// with [`Self::cache_role`] only once the chain has verified. Storing
    /// first would let a snapshot fetched across a roll be remembered under
    /// the newer timestamp's hash and answer every run until the repo rolls
    /// again.
    fn role_bytes(
        &self,
        name: &str,
        versioned: Option<&str>,
        timestamp: &pkg_tuf::Timestamp,
    ) -> Result<(Vec<u8>, bool), Error> {
        if let (Some(cache), Some(snapshot_sha)) =
            (self.role_cache.as_ref(), snapshot_sha256(timestamp))
        {
            if let Some(c) = self.usable_entry(cache, &format!("role:{name}"), timestamp)? {
                if c.snapshot_sha256 == snapshot_sha {
                    return Ok((c.bytes, false));
                }
            }
        }
        let bytes = match versioned {
            // A 404 on the write-once name is a repo that predates consistent
            // snapshots. The legacy bytes are verified against the same chain,
            // so falling back costs the race protection, never integrity.
            Some(v) => match self.fetch_metadata(v) {
                Err(Error::NotFound { .. }) => self.fetch_metadata(name)?,
                other => other?,
            },
            None => self.fetch_metadata(name)?,
        };
        Ok((bytes, true))
    }

    /// Remember a verified role document. Best-effort: an unwritable cache is
    /// a slower client, not a broken one.
    fn cache_role(&self, name: &str, bytes: &[u8], timestamp: &pkg_tuf::Timestamp) {
        let (Some(cache), Some(snapshot_sha)) =
            (self.role_cache.as_ref(), snapshot_sha256(timestamp))
        else {
            return;
        };
        let _ = cache.store(&CachedTarget {
            base_url: self.base_url.clone(),
            target_key: format!("role:{name}"),
            timestamp_version: timestamp.version,
            timestamp_signers: timestamp_signers(self.trusted_root()),
            snapshot_sha256: snapshot_sha,
            target_sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes)),
            bytes: bytes.to_vec(),
        });
    }

    /// Fetch and signature-verify `timestamp.json` alone -- 475 bytes against
    /// the live repos. This is the whole freshness question: its `version` is
    /// monotonic per repo and the snapshot hash it pins determines every byte
    /// downstream, so one small signed GET answers "has anything changed?".
    ///
    /// Returns the raw bytes alongside the parsed role so a caller that needs
    /// the full chain can hand them straight to the rest of the verify.
    /// Fetched at most once per client: see [`TufClient::timestamp`]. Only a
    /// verified timestamp is ever pinned, so a failure is never remembered and
    /// a later call retries.
    pub fn fetch_timestamp(&self) -> Result<(Vec<u8>, pkg_tuf::Timestamp), Error> {
        if let Some((bytes, ts)) = self.timestamp.get() {
            return Ok((bytes.clone(), ts.clone()));
        }
        // Against the root the chain leads to, not the pinned anchor. A
        // rotation exists to retire keys, so verifying a timestamp against a
        // superseded root would go on accepting signatures from the key the
        // rotation revoked. Memoized, so the paths that already updated the
        // root pay nothing for asking again.
        let (bytes, ts) = self.fetch_verified_timestamp()?;
        // A racing thread may have won; its value is equally verified and
        // equally this client's snapshot, so take whichever landed.
        let _ = self.timestamp.set((bytes, ts));
        let (bytes, ts) = self.timestamp.get().expect("just set");
        Ok((bytes.clone(), ts.clone()))
    }

    /// Fetch and verify `timestamp.json` without pinning it.
    fn fetch_verified_timestamp(&self) -> Result<(Vec<u8>, pkg_tuf::Timestamp), Error> {
        self.update_root()?;
        let bytes = self.fetch_metadata("timestamp.json")?;
        let envelope: pkg_tuf::Signed<pkg_tuf::Timestamp> =
            pkg_tuf::Signed::parse(&bytes).map_err(|e| Error::TufChain(e.to_string()))?;
        pkg_tuf::verify_role::<pkg_tuf::Timestamp>(self.trusted_root(), &envelope)
            .map_err(|e| Error::TufChain(e.to_string()))?;
        Ok((bytes, envelope.signed))
    }

    /// Fetch a metadata target, reusing cached bytes when the repo has not
    /// moved. Returns `None` when the repo publishes no such target (an older
    /// repo with no pin file), in which case any stale entry is dropped.
    ///
    /// Cheap path: verify `timestamp.json`, compare the snapshot hash it pins
    /// against the one recorded with the cached entry, and on a match verify
    /// the chain and return the cached bytes if `targets.json` vouches for
    /// them. With a role cache ([`Self::with_metadata_cache`]) that is two
    /// small GETs: the `N+1.root.json` probe that would catch a rotation, and
    /// the timestamp. Without one, a hit still fetches snapshot and targets.
    /// Otherwise the target is fetched too and the cache rewritten.
    pub fn fetch_target_cached(
        &self,
        cache: &MetadataCache,
        key: &str,
    ) -> Result<Option<CachedFetch>, Error> {
        let (_, timestamp) = self.fetch_timestamp()?;
        // Every exit below goes through refresh(), which checks expiry and the
        // floor on all four roles. A hit that skipped it would trust the cache
        // directory over the signed chain.
        let cached = self.usable_entry(cache, key, &timestamp)?;

        let snapshot_sha = snapshot_sha256(&timestamp);
        if let (Some(c), Some(sha)) = (&cached, &snapshot_sha) {
            if &c.snapshot_sha256 == sha {
                // The entry's own hash sits in the same unsigned directory as
                // its bytes, and the snapshot hash it was matched on is
                // public. Only the signed targets.json can vouch for the
                // bytes; with a role cache that costs no network.
                let view = self.refresh()?;
                if view
                    .target(key)
                    .is_some_and(|t| t.hashes.get("sha256") == Some(&c.target_sha256))
                {
                    return Ok(Some(CachedFetch {
                        bytes: c.bytes.clone(),
                        source: TargetSource::Cache,
                        timestamp_version: timestamp.version,
                    }));
                }
                cache.forget(&self.base_url, key);
            }
        }

        // Through refresh(), so a cache miss populates the client's pinned view
        // and a miss for a second key reuses it rather than re-walking the
        // chain. It reuses the timestamp fetched above for the same reason.
        let view = self.refresh()?;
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
            // Best-effort, like cache_role: the bytes are verified, and an
            // unwritable cache is a slower client, not a failed fetch.
            let _ = cache.store(&CachedTarget {
                base_url: self.base_url.clone(),
                target_key: key.to_string(),
                timestamp_version: timestamp.version,
                timestamp_signers: timestamp_signers(self.trusted_root()),
                snapshot_sha256: sha,
                target_sha256: target_sha,
                bytes: bytes.clone(),
            });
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
        let legacy = format!("{}/{}", self.base_url, encode_target_key_for_url(key));
        let get = |url: &str| {
            http_get_streaming(self.agent(), url, self.retries, self.retry_backoff)
        };
        // A `metadata/` target is rewritten in place under its key, so under
        // consistent snapshots it is read from its hash-named copy, which a
        // later roll never touches. `pkgs/` and `data/` are write-once already.
        let hashed = key
            .strip_prefix("metadata/")
            .filter(|base| self.trusted_root().consistent_snapshot && !base.contains('/'))
            .map(|base| {
                let name = format!("{expected_sha}.{base}");
                format!("{}/metadata/{}", self.base_url, encode_target_key_for_url(&name))
            });
        let (url, reader) = match hashed {
            // A 404 is a repo that predates consistent snapshots; the legacy
            // body is verified against the same hash below.
            Some(url) => match get(&url) {
                Ok(r) => (url, r),
                Err(Error::NotFound { .. }) => (legacy.clone(), get(&legacy)?),
                Err(e) => return Err(e),
            },
            None => (legacy.clone(), get(&legacy)?),
        };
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
        self.fetch_target_map(view, ARCHIVE_TARGET_KEY)
    }

    /// Fetch + verify `current.json` and parse its embedded target map, or
    /// `None` when this repo does not pin one.
    ///
    /// `None` is the ordinary answer for a repo whose producer predates the
    /// current/`current.json` split, not an error: the same entries are still
    /// in `targets.json` during the transition, so the caller resolves them
    /// there instead. See [`CURRENT_TARGET_KEY`].
    pub fn fetch_current(&self, view: &TufView) -> Result<Option<TargetMapView>, Error> {
        if view.target(CURRENT_TARGET_KEY).is_none() {
            return Ok(None);
        }
        self.fetch_target_map(view, CURRENT_TARGET_KEY).map(Some)
    }

    /// Fetch a hash-pinned target map and parse it. The bytes are verified
    /// against the entry in the signed `targets.json` by
    /// [`Self::fetch_target_bytes`] before anything here looks at them.
    fn fetch_target_map(&self, view: &TufView, key: &'static str) -> Result<TargetMapView, Error> {
        let bytes = self.fetch_target_bytes(view, key)?;
        parse_target_map(&bytes, key)
    }

    /// Open a historical target resolved from [`ArchiveView`], streaming +
    /// verified against the archive entry's hash.
    pub fn open_archived_target(
        &self,
        archive: &ArchiveView,
        key: &str,
    ) -> Result<Box<dyn Read + Send>, Error> {
        self.open_mapped_target(archive, ARCHIVE_TARGET_KEY, key)
    }

    /// Open a target resolved from a [`TargetMapView`], streaming and verified
    /// against that map's entry. `file` names the map only so a failure says
    /// which one was missing the key.
    pub fn open_mapped_target(
        &self,
        map: &TargetMapView,
        file: &'static str,
        key: &str,
    ) -> Result<Box<dyn Read + Send>, Error> {
        let target = map.target(key).ok_or(Error::MappedTargetMissing {
            key: key.to_string(),
            file,
        })?;
        self.open_target_verified(key, target)
    }

    /// [`Self::open_archived_target`] + `read_to_end`, enforcing the archive
    /// entry's declared `length`.
    pub fn fetch_archived_bytes(&self, archive: &ArchiveView, key: &str) -> Result<Vec<u8>, Error> {
        self.fetch_mapped_bytes(archive, ARCHIVE_TARGET_KEY, key)
    }

    /// [`Self::open_mapped_target`] + `read_to_end`, enforcing the map entry's
    /// declared `length`.
    pub fn fetch_mapped_bytes(
        &self,
        map: &TargetMapView,
        file: &'static str,
        key: &str,
    ) -> Result<Vec<u8>, Error> {
        let target = map.target(key).ok_or(Error::MappedTargetMissing {
            key: key.to_string(),
            file,
        })?;
        self.fetch_target_entry(key, target)
    }

    /// Verified bytes for a target entry the caller has already resolved.
    ///
    /// Separate from [`Self::fetch_target_bytes`], which resolves the key
    /// through the view: once the current set lives in `current.json`,
    /// `targets.json` names no pkg-meta, so re-resolving a key the caller
    /// found elsewhere fails as missing.
    pub fn fetch_target_entry(&self, key: &str, target: &TargetFile) -> Result<Vec<u8>, Error> {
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

    /// The pooled agent for this client. See [`TufClient::agent`].
    fn agent(&self) -> &ureq::Agent {
        self.agent
            .get_or_init(|| crate::build_agent(self.read_timeout_secs))
    }

    fn fetch_metadata(&self, name: &str) -> Result<Vec<u8>, Error> {
        let url = format!("{}/metadata/{}", self.base_url, name);
        let mut reader =
            http_get_streaming(self.agent(), &url, self.retries, self.retry_backoff)?;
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
    let agent = crate::build_agent(DEFAULT_READ_TIMEOUT_SECS);
    let mut reader = http_get_streaming(&agent, &url, DEFAULT_RETRIES, DEFAULT_RETRY_BACKOFF)?;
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
    agent: &ureq::Agent,
    url: &str,
    retries: u32,
    retry_backoff: Duration,
) -> Result<Box<dyn Read + Send>, Error> {
    // NB: no timeout_read -- it throttles ureq body reads to ~KB/s. The
    // shared agent uses a connect timeout + an overall deadline instead.
    let resp = match get_with_retry(agent, url, retries, retry_backoff) {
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

    // The sha256 is the only thing binding a streamed target to the signed
    // metadata. A target without one must be refused, never streamed on a
    // weaker check, even when it carries another algorithm.
    #[test]
    fn a_target_without_a_sha256_is_refused_before_any_fetch() {
        let key = "pkgs/foo/bin/1.0.0/1/x86_64/pkg-meta";
        let exp = "2099-01-01T00:00:00Z".to_string();
        let client = TufClient::new("http://127.0.0.1:1", Root::new(1, exp)).unwrap();
        let view = view_with_keys(&[key]);
        assert!(matches!(
            client.open_target(&view, key),
            Err(Error::TargetNoSha256 { .. })
        ));
        let sha512_only = TargetFile {
            length: 3,
            hashes: BTreeMap::from([("sha512".to_string(), "00".repeat(64))]),
            custom: None,
        };
        assert!(matches!(
            client.fetch_target_entry(key, &sha512_only),
            Err(Error::TargetNoSha256 { .. })
        ));
    }
}
