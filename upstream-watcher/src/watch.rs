use std::time::{Duration, Instant};

use crate::anitya;
use crate::artifact::{self, ByteSource, UreqByteSource};
use crate::branch::{self, BranchEvidence};
use crate::bump;
use crate::config::{SourceKind, WatchConfig};
use crate::db::{Db, DbStore};
use crate::index;
use crate::error::Error;
use crate::fetcher::{Fetcher, UreqFetcher};
use crate::github;
use crate::handoff::{self, CandidateSubmission, DesignerHandoff, RustPlanSubmission, SubmitReceipt};
use crate::reconcile::{RootSet, ServiceDefaults, WatchRoots, reconcile, watch_entry_in};
use crate::state::{FileStore, LastSeenStore};
use crate::status;
use crate::version::NewVersion;
use crate::entry::{Published, WatchEntry, track_matches};

/// What one submit iteration did for one upstream.
#[derive(Debug)]
pub enum Outcome {
    /// Upstream unchanged since last_seen, or nothing observable.
    Unchanged,
    /// A newer version was observed but it falls off the entry's
    /// version track (e.g. a development release when the recipe
    /// follows a stable series); skipped without bumping or
    /// advancing last_seen, so an on-track release still lands.
    OffTrack { observed: String, track: String },
    /// recipe.toml already carries the observed version (bumped by
    /// hand, or via another node); last_seen advanced to quiet
    /// future polls.
    AlreadyCurrent { observed: String },
    /// The observed version is strictly OLDER than the recipe's --
    /// bumping would move it backwards. Refused: nothing staged, no
    /// handoff, last_seen NOT advanced, so the row stays visible and
    /// re-checks every poll rather than going quiet on a bad reading.
    Downgrade { observed: String, current: String },
    /// A bump candidate was staged and handed to the designer;
    /// last_seen advanced. `flag` carries branch-anomaly evidence
    /// when the bump crossed a series boundary (submit-but-annotate).
    Submitted {
        observed: String,
        receipt: SubmitReceipt,
        flag: Option<BranchEvidence>,
    },
    /// An interior Rust crate (`rust-*`): its version is derived from a
    /// consumer root's Cargo.lock via rust_plan, so a reputation bump is
    /// suppressed. last_seen is left untouched. Reached only by the
    /// defense-in-depth guard (the scheduler never polls these rows).
    RustManaged { name: String },
    /// A Rust root's new release was regenerated into a crate closure via
    /// rust_plan; last_seen advanced. `submitted < planned` signals a
    /// version-collision the designer rejected (a crate another root pins
    /// at a different version) -- surfaced, not overwritten.
    Planned {
        observed: String,
        planned: usize,
        submitted: usize,
    },
    /// A Rust root release could not be planned (no Cargo.lock in the
    /// tarball); skipped and flagged, last_seen advanced so it does not
    /// refetch every poll.
    PlanSkipped { observed: String, reason: String },
}

/// One scheduler iteration's result for one upstream.
#[derive(Debug)]
pub struct Report {
    pub name: String,
    pub result: Result<Outcome, Error>,
}

/// What one [`Scheduler::sync`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
}

/// A change-detection signature over every [`WatchEntry`] field a poll
/// or submit reads. Two entries with the same signature poll identically, so `sync` leaves an
/// unchanged slot's backoff and next-due alone.
fn entry_sig(e: &WatchEntry) -> String {
    format!(
        "{:?}|{}|{}|{:?}|{}|{}|{:?}|{:?}|{}|{:?}|{}",
        e.config.source_kind,
        e.config.upstream_url,
        e.track.as_ref().map(|t| t.to_string()).unwrap_or_default(),
        e.published,
        e.closure,
        e.config.poll_interval.as_secs(),
        e.pack,
        e.unpack,
        e.rust_root,
        e.rust_member,
        e.config.recipe_dir.display(),
    )
}

/// Run one full submit iteration for `entry`: poll -> plan ->
/// fetch and hash -> stage working copy -> bump -> designer
/// handoff -> advance last_seen. Real network and a real
/// designer-mcp spawn; `progress` receives human-readable step
/// lines as they happen.
pub fn submit_once(
    entry: &WatchEntry,
    handoff: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    submit_once_with(
        entry,
        &UreqFetcher::new(),
        &UreqByteSource::new(),
        handoff,
        progress,
    )
}

/// [`submit_once`] with injected transport seams (tests).
///
/// State is advanced only after a successful handoff -- any failure
/// leaves last_seen untouched, so the next poll retries the whole
/// iteration (the designer's same-NVR dedup absorbs a handoff that
/// succeeded but whose receipt was lost).
pub fn submit_once_with(
    entry: &WatchEntry,
    fetcher: &dyn Fetcher,
    bytes: &dyn ByteSource,
    handoff_to: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    submit_once_store(
        entry,
        &FileStore::new(&entry.config.state_root),
        fetcher,
        bytes,
        handoff_to,
        progress,
    )
}

/// [`submit_once_with`] against an explicit last-seen store -- the seam
/// the DB-backed watch service polls through (`db::DbStore`), while the
/// one-shot CLI keeps the file-backed default above.
pub fn submit_once_store(
    entry: &WatchEntry,
    store: &dyn LastSeenStore,
    fetcher: &dyn Fetcher,
    bytes: &dyn ByteSource,
    handoff_to: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    let Some(observed) =
        poll_once_unpacked(&entry.config, entry.unpack.as_deref(), entry.track.as_ref(), &entry.published, fetcher, store)?
    else {
        return Ok(Outcome::Unchanged);
    };
    submit_observed_store(entry, observed, store, fetcher, bytes, handoff_to, None, progress)
}

/// Bump `entry`'s recipe to an explicit `version` rather than polling for
/// the latest -- the `--to-version` path (cve-watcher hands the exact
/// CVE-fixed version). Refuses to downgrade (`AlreadyCurrent`); the track
/// guard still applies. Advances the same DB state the service reads.
pub fn bump_to_version_store(
    entry: &WatchEntry,
    version: &str,
    store: &dyn LastSeenStore,
    fetcher: &dyn Fetcher,
    bytes: &dyn ByteSource,
    handoff_to: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    let config = &entry.config;
    let current = bump::current_version(&config.recipe_dir)?;
    if crate::version::is_downgrade_or_same(version, &current) {
        progress(&format!(
            "at target: recipe already at {current} (>= {version}); nothing to do"
        ));
        return Ok(Outcome::AlreadyCurrent {
            observed: version.to_string(),
        });
    }
    let observed = NewVersion {
        raw: version.to_string(),
        artifact_url: String::new(),
    };
    submit_observed_store(entry, observed, store, fetcher, bytes, handoff_to, None, progress)
}

/// The bump pipeline for an already-decided `observed` version: track
/// check -> plan -> fetch + hash -> stage -> designer handoff ->
/// advance last_seen. Shared by the poll-driven [`submit_once_with`]
/// and the forced-version [`bump_to_version_store`].
#[allow(clippy::too_many_arguments)]
fn submit_observed_store(
    entry: &WatchEntry,
    observed: NewVersion,
    store: &dyn LastSeenStore,
    fetcher: &dyn Fetcher,
    bytes: &dyn ByteSource,
    handoff_to: &dyn DesignerHandoff,
    // When Some(r), stamp release r on the staged candidate instead of
    // the bump's default 1 -- a regenerate re-emits at base_release + 1
    // to clear the designer's N-V-R dedup.
    release_override: Option<u32>,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    let config = &entry.config;
    // The state/work key, derived exactly like poll_once derives it.
    // Equal to entry.name for every DB-built entry; the
    // designer's own recipe-name check catches a mismatched
    // hand-built one.
    let name = upstream_name(config)?;
    // Defense in depth: an interior crate (`rust-*`) is root-derived via
    // rust_plan, never reputation-bumped. The scheduler already skips these
    // (they are rust-managed, not watched), but the one-shot `bump` CLI and
    // the cve-watcher forced-version path also reach here -- short-circuit
    // before any fetch/handoff and without advancing last_seen.
    if name.starts_with("rust-") {
        progress("rust-managed: interior crate; version derived from consumer roots, not bumped");
        return Ok(Outcome::RustManaged {
            name: name.to_string(),
        });
    }
    progress(&format!(
        "observed: {} ({})",
        observed.raw, observed.artifact_url
    ));
    if let Some(track) = &entry.track
        && !entry.on_track(&observed.raw)?
    {
        progress(&format!(
            "off track: {} does not match {track}; skipped",
            observed.raw
        ));
        return Ok(Outcome::OffTrack {
            observed: observed.raw,
            track: track.to_string(),
        });
    }
    // A version below the recipe's own is never a bump (loose regex, yanked
    // release, rolled-back tag); a track does not excuse going backwards.
    let current = bump::current_version(&config.recipe_dir)?;
    if crate::version::is_downgrade(&observed.raw, &current) {
        progress(&format!(
            "DOWNGRADE: observed {} is older than the recipe's {current}; refused",
            observed.raw
        ));
        return Ok(Outcome::Downgrade {
            observed: observed.raw,
            current,
        });
    }
    let recipe = bump::recipe_path(&config.recipe_dir);
    let text = bump::read_recipe_text(&config.recipe_dir).map_err(|source| Error::Read {
        path: recipe.clone(),
        source,
    })?;
    let Some(mut plan) = bump::plan_with_pack(&text, &recipe, &observed.raw, entry.pack.as_deref())?
    else {
        store.set_last_seen(name, &observed.raw)?;
        return Ok(Outcome::AlreadyCurrent {
            observed: observed.raw,
        });
    };
    progress(&format!(
        "bump:     {} -> {} (release {} -> 1)",
        plan.old_version, plan.new_version, plan.old_release
    ));
    // A Rust root regenerates its whole crate closure from the new
    // release's Cargo.lock via rust_plan, rather than filing a
    // version-bump candidate of its own recipe.
    if entry.rust_root {
        return submit_rust_plan(entry, &observed, &plan, name, store, bytes, handoff_to, progress);
    }
    // Branch-anomaly assessment -- only for entries without a
    // resolving track (a configured track IS the decision). Lazy:
    // history is fetched only now, on an actual planned bump.
    let flag = if entry.track.is_some() {
        None
    } else {
        assess_branch(config, &plan, fetcher, progress)
    };
    if let Some(ev) = &flag {
        progress(&format!("FLAG:     {}", ev.summary_line()));
        progress(&format!("          series: {}", summarize_series(ev)));
    }
    let sha = fetch_artifact(&mut plan, &observed, bytes, fetcher, progress)?;
    progress(&format!("sha256:   {sha}"));

    let work = config.state_root.join("work").join(name);
    handoff::stage_candidate(&config.recipe_dir, &work)?;
    bump::apply_plan(&work, &plan, &sha)?;
    let release = release_override.unwrap_or(1);
    if release != 1 {
        bump::set_release(&work, release)?;
    }
    let work_abs = std::path::absolute(&work).map_err(|source| Error::Write {
        path: work.clone(),
        source,
    })?;

    // Carry a flagged bump's branch evidence to the designer on the
    // candidate's provenance, so the reviewer sees it where they
    // decide. A recognized `branch-flag:` line dispatch-web renders as
    // a callout; absent a flag the provenance is unchanged.
    let upstream = match &flag {
        Some(ev) => format!("{}\nbranch-flag: {}", entry.upstream_note, ev.summary_line()),
        None => entry.upstream_note.clone(),
    };
    let receipt = handoff_to.submit(&CandidateSubmission {
        closure: entry.closure.clone(),
        name: name.to_string(),
        recipe_dir: work_abs,
        upstream,
        origin: entry.origin.clone(),
        cause: entry.cause.clone(),
    })?;
    store.set_last_seen(name, &observed.raw)?;
    // Record the fork point so a later poll can detect this candidate
    // going stale against a canonical recipe that moved under it, and
    // knows the release to bump past. Best-effort: the hand-off already
    // succeeded, so a record failure must not unwind the submission --
    // it only forgoes staleness tracking for this candidate.
    if let Ok(hash) = bump::recipe_body_hash(&config.recipe_dir) {
        let _ = store.record_candidate_base(name, &hash, release);
    }
    Ok(Outcome::Submitted {
        observed: observed.raw,
        receipt,
        flag,
    })
}

/// Fetch + hash the planned artifact. On a 404 of the derived url, try the
/// backend-reported archive url, then the sibling archive in the release
/// directory (upstream changed compression); a failed repair surfaces the
/// original 404.
fn fetch_artifact(
    plan: &mut bump::BumpPlan,
    observed: &NewVersion,
    bytes: &dyn ByteSource,
    fetcher: &dyn Fetcher,
    progress: &mut dyn FnMut(&str),
) -> Result<String, Error> {
    progress(&format!("fetch:    {}", plan.new_url));
    let err = match artifact::fetch_sha256(&plan.new_url, bytes, artifact::DEFAULT_MAX_ARTIFACT_BYTES)
    {
        Ok(sha) => return Ok(sha),
        Err(e) => e,
    };
    if !matches!(err, Error::HttpStatus { status: 404, .. }) {
        return Err(err);
    }
    let observed_url = observed.artifact_url.trim();
    if observed_url != plan.new_url
        && index::ARCHIVE_SUFFIXES.iter().any(|s| observed_url.ends_with(s))
    {
        progress(&format!("fetch:    404; retrying observed {observed_url}"));
        let sha = artifact::fetch_sha256(observed_url, bytes, artifact::DEFAULT_MAX_ARTIFACT_BYTES)?;
        plan.new_url = observed_url.to_string();
        return Ok(sha);
    }
    // Best-effort: a listing that cannot be read leaves the original
    // 404 as the reported outcome.
    let Ok(Some(sibling)) = index::sibling_archive(&plan.new_url, fetcher) else {
        return Err(err);
    };
    progress(&format!("fetch:    404; directory index offers {sibling}"));
    match artifact::fetch_sha256(&sibling, bytes, artifact::DEFAULT_MAX_ARTIFACT_BYTES) {
        Ok(sha) => {
            plan.new_url = sibling;
            Ok(sha)
        }
        Err(_) => Err(err),
    }
}

/// Regenerate a Rust root's crate closure from the new release's
/// `Cargo.lock` via the designer `rust_plan` tool: fetch + hash the
/// release archive, unpack it, locate the crate root, and hand the tree
/// off. State advances only after a successful handoff (same discipline as
/// the candidate lane). A release that ships no `Cargo.lock` is skipped and
/// flagged -- the watcher never synthesizes one (that resolves
/// newest-semver, the drift this whole lane exists to avoid).
#[allow(clippy::too_many_arguments)]
fn submit_rust_plan(
    entry: &WatchEntry,
    observed: &NewVersion,
    plan: &bump::BumpPlan,
    name: &str,
    store: &dyn LastSeenStore,
    bytes: &dyn ByteSource,
    handoff_to: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Outcome, Error> {
    let config = &entry.config;
    let Some(registry) = crate::reconcile::registry_of(&config.recipe_dir.display().to_string())
    else {
        return Err(Error::Handoff {
            message: format!(
                "cannot derive registry for rust root {name} from {}",
                config.recipe_dir.display()
            ),
        });
    };
    let work = config.state_root.join("work").join(name);
    if work.exists() {
        let _ = std::fs::remove_dir_all(&work);
    }
    std::fs::create_dir_all(&work).map_err(|source| Error::Write {
        path: work.clone(),
        source,
    })?;
    let tarball = work.join("source.tar");
    progress(&format!("fetch:    {}", plan.new_url));
    let sha = artifact::fetch_to_file(
        &plan.new_url,
        bytes,
        &tarball,
        artifact::DEFAULT_MAX_ARTIFACT_BYTES,
    )?;
    progress(&format!("sha256:   {sha}"));
    let unpacked = work.join("src");
    artifact::unpack_archive(&tarball, &unpacked)?;
    let Some(ws_root) = artifact::find_cargo_root(&unpacked) else {
        return Err(Error::Unpack {
            path: unpacked,
            message: "no Cargo.toml in unpacked release".into(),
        });
    };
    // A lockless root cannot be planned deterministically -- skip and flag,
    // advancing last_seen so a permanently-lockless upstream is not refetched
    // every poll. The next distinct release re-triggers naturally. Checked at
    // the workspace root, which is where the one lock lives even when the
    // member selected below is what gets planned.
    if !ws_root.join("Cargo.lock").is_file() {
        progress("plan skipped: release ships no Cargo.lock (not synthesizing one)");
        store.set_last_seen(name, &observed.raw)?;
        return Ok(Outcome::PlanSkipped {
            observed: observed.raw.clone(),
            reason: "release tarball ships no Cargo.lock".into(),
        });
    }
    let app_dir = artifact::select_cargo_member(&ws_root, name, entry.rust_member.as_deref())?;
    if app_dir != ws_root {
        progress(&format!(
            "member:   {} (workspace root has no root package)",
            app_dir.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let app_dir = std::path::absolute(&app_dir).map_err(|source| Error::Write {
        path: app_dir.clone(),
        source,
    })?;
    // A plan gets its own closure, never the registry's bump closure --
    // see `rust_plan_closure` for why sharing one breaks the flush.
    let plan_closure = crate::reconcile::rust_plan_closure(name, &plan.new_version, &registry);
    progress(&format!(
        "rust_plan {} -> closure {plan_closure} (registry {registry})",
        app_dir.display(),
    ));
    let receipt = handoff_to.rust_plan(&RustPlanSubmission {
        closure: plan_closure.clone(),
        registry,
        app_dir,
        app_url: plan.new_url.clone(),
        app_sha256: sha,
        upstream: entry.upstream_note.clone(),
        release: 1,
        arch: "x86_64".into(),
        app_version: plan.new_version.clone(),
    })?;
    // Do not leave a freshly created closure paused: build the filed
    // targets without a manual resume step.
    handoff_to.resume_closure(&plan_closure)?;
    store.set_last_seen(name, &observed.raw)?;
    progress(&format!(
        "planned:  {} crate(s), {} filed",
        receipt.planned, receipt.submitted
    ));
    Ok(Outcome::Planned {
        observed: observed.raw.clone(),
        planned: receipt.planned,
        submitted: receipt.submitted,
    })
}

/// Fetch the upstream version history (lazily, only on a planned
/// bump) and assess whether the transition crosses a series
/// boundary. A history-fetch failure or a backend without history
/// degrades to `None` (no flag), never a hard error -- the
/// submission proceeds either way (submit-but-annotate).
fn assess_branch(
    config: &WatchConfig,
    plan: &bump::BumpPlan,
    fetcher: &dyn Fetcher,
    progress: &mut dyn FnMut(&str),
) -> Option<BranchEvidence> {
    let history = match poll_history(&config.source_kind, &config.upstream_url, fetcher) {
        Ok(h) => h,
        Err(e) => {
            progress(&format!("history:  unavailable ({e}); branch check skipped"));
            return None;
        }
    };
    branch::assess(&plan.old_version, &plan.new_version, &history)
}

/// Assess a planned `old -> new` transition for `config` against the
/// live upstream history (real fetch). Read-only -- used by the
/// `poll` dry run to show a branch flag without submitting. A
/// history-fetch failure degrades to `None`.
pub fn assess_bump(config: &WatchConfig, old_version: &str, new_version: &str) -> Option<BranchEvidence> {
    assess_bump_with(config, old_version, new_version, &UreqFetcher::new())
}

fn assess_bump_with(
    config: &WatchConfig,
    old_version: &str,
    new_version: &str,
    fetcher: &dyn Fetcher,
) -> Option<BranchEvidence> {
    let history =
        poll_history(&config.source_kind, &config.upstream_url, fetcher).unwrap_or_default();
    branch::assess(old_version, new_version, &history)
}

/// The newest of `versions` by the numeric comparator the index backend
/// polls with -- NOT lexical order, and NOT the order the backend
/// happened to list them in. Returns the winner verbatim.
///
/// A directory listing arrives in page order, so "the first one" is
/// meaningless; ranking has to go through the same comparator or a
/// caller reports the wrong version as current.
pub fn latest_of<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    crate::version::Version::latest_of(versions)
}

/// Every version this config's backend currently reports, newest-first
/// where the backend orders them. Read-only and state-free: no last-seen
/// comparison, no track filter, no bump, no handoff.
///
/// This is the curation primitive -- it answers "what does the backend
/// actually say", which is the question a row erroring on schedule needs
/// answered before anyone touches its config. An empty list from a
/// backend that returned 200 is the signature of a wrong addressing
/// param (an anitya package nobody maps, an index regex matching
/// nothing), as distinct from a transport error.
pub fn observe(config: &WatchConfig) -> Result<Vec<String>, Error> {
    observe_with(config, &UreqFetcher::new())
}

/// [`observe`] through an explicit [`Fetcher`], so recorded responses can
/// drive the history parsers offline.
pub fn observe_with(config: &WatchConfig, fetcher: &dyn Fetcher) -> Result<Vec<String>, Error> {
    poll_history(&config.source_kind, &config.upstream_url, fetcher)
}

fn poll_history(
    source_kind: &SourceKind,
    upstream_url: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    match source_kind {
        SourceKind::ReleaseMonitoringOrg { package, .. } => {
            anitya::history(upstream_url, package, fetcher)
        }
        SourceKind::FtpIndex { url, version_regex } => index::history(url, version_regex, fetcher),
        SourceKind::GithubReleases { repo } => github::history(upstream_url, repo, fetcher),
        SourceKind::CratesIo { crate_name } => {
            crate::cratesio::history(upstream_url, crate_name, fetcher)
        }
        SourceKind::MetaCpan { distribution } => {
            crate::metacpan::history(upstream_url, distribution, fetcher)
        }
        // The parked backends never reach a planned bump; no history
        // -> no flag (degraded, not an error).
        SourceKind::GitlabReleases { .. } | SourceKind::Rss { .. } => Ok(Vec::new()),
    }
}

fn summarize_series(ev: &BranchEvidence) -> String {
    ev.series_summary
        .iter()
        .take(5)
        .map(|s| format!("{}->{} (x{})", s.series, s.latest, s.count))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Failures double the wait, capped at 2^3 = 8x the poll interval:
/// transient 429/5xx (and anything else) back off instead of
/// hammering a struggling upstream, but a dead upstream still gets
/// re-checked on a bounded cadence and stays visible in the logs.
const MAX_BACKOFF_DOUBLINGS: u32 = 3;

fn backoff(interval: Duration, failures: u32) -> Duration {
    interval * 2u32.pow(failures.min(MAX_BACKOFF_DOUBLINGS))
}

#[derive(Debug)]
struct Slot {
    entry: WatchEntry,
    due: Instant,
    failures: u32,
}

/// Per-upstream poll scheduler: every entry carries its own next-due
/// instant and failure-backoff state. Errors are isolated -- one
/// upstream failing never stops the others.
#[derive(Debug)]
pub struct Scheduler {
    slots: Vec<Slot>,
}

impl Scheduler {
    /// A scheduler with nothing to poll. Distinct from `new(vec![])`,
    /// which refuses: the caller that idles must say so explicitly.
    pub fn empty() -> Self {
        Self { slots: Vec::new() }
    }

    /// All entries start due at `start` (first pass polls everything).
    pub fn new(entries: Vec<WatchEntry>, start: Instant) -> Result<Self, Error> {
        if entries.is_empty() {
            return Err(Error::NoWatches);
        }
        Ok(Self {
            slots: entries
                .into_iter()
                .map(|entry| Slot {
                    entry,
                    due: start,
                    failures: 0,
                })
                .collect(),
        })
    }

    #[cfg(test)]
    fn has(&self, name: &str) -> bool {
        self.slots.iter().any(|s| s.entry.name == name)
    }

    /// Reconcile the live slots against the desired entry set (rebuilt
    /// from the DB each reconcile tick): drop slots no longer watched
    /// (disabled / unwatchable / now-malformed), add newly watched ones,
    /// and replace a slot whose curation changed -- re-polling it soon
    /// (due = now, backoff reset) so a curator `assign`/`disable` takes
    /// effect without a restart. Unchanged slots keep next-due + backoff.
    pub fn sync(&mut self, desired: Vec<WatchEntry>, now: Instant) -> SyncReport {
        let mut report = SyncReport::default();
        let want: std::collections::BTreeSet<&str> =
            desired.iter().map(|e| e.name.as_str()).collect();
        let before = self.slots.len();
        self.slots.retain(|s| want.contains(s.entry.name.as_str()));
        report.removed = before - self.slots.len();
        for e in desired {
            match self.slots.iter().position(|s| s.entry.name == e.name) {
                Some(i) => {
                    if entry_sig(&self.slots[i].entry) != entry_sig(&e) {
                        self.slots[i].entry = e;
                        self.slots[i].due = now;
                        self.slots[i].failures = 0;
                        report.updated += 1;
                    }
                }
                None => {
                    self.slots.push(Slot {
                        entry: e,
                        due: now,
                        failures: 0,
                    });
                    report.added += 1;
                }
            }
        }
        report
    }

    /// The earliest instant any upstream wants polling again.
    /// The earliest due time, or `None` when there is nothing to poll --
    /// which an idling watcher on an empty registry legitimately is. It
    /// used to `expect` non-emptiness, which held only while the empty
    /// case was refused outright.
    pub fn next_due(&self) -> Option<Instant> {
        self.slots.iter().map(|s| s.due).min()
    }

    /// Run a submit iteration for every due upstream. Real network.
    pub fn run_due(
        &mut self,
        now: Instant,
        store: &dyn LastSeenStore,
        handoff: &dyn DesignerHandoff,
        emit: &mut dyn FnMut(&str),
    ) -> Vec<Report> {
        self.run_due_with(
            now,
            store,
            &UreqFetcher::new(),
            &UreqByteSource::new(),
            handoff,
            emit,
        )
    }

    /// [`Scheduler::run_due`] with injected transport seams (tests).
    pub fn run_due_with(
        &mut self,
        now: Instant,
        store: &dyn LastSeenStore,
        fetcher: &dyn Fetcher,
        bytes: &dyn ByteSource,
        handoff: &dyn DesignerHandoff,
        emit: &mut dyn FnMut(&str),
    ) -> Vec<Report> {
        let mut reports = Vec::new();
        for slot in &mut self.slots {
            if slot.due > now {
                continue;
            }
            let name = slot.entry.name.clone();
            let prior = store.prior_status(&name);
            let result = {
                let mut progress = |line: &str| emit(&format!("{name}: {line}"));
                let regenerated = match regenerate_reason(&slot.entry, &prior) {
                    Some(reason) => regenerate(
                        &slot.entry, &prior, reason, store, fetcher, bytes, handoff, &mut progress,
                    ),
                    None => Ok(None),
                };
                match regenerated {
                    // A regenerate that did not apply is not an answer
                    // about the upstream; fall through and actually poll.
                    Ok(None) => {
                        submit_once_store(&slot.entry, store, fetcher, bytes, handoff, &mut progress)
                    }
                    Ok(Some(outcome)) => Ok(outcome),
                    Err(e) => Err(e),
                }
            };
            match &result {
                Ok(outcome) => {
                    slot.failures = 0;
                    slot.due = now + slot.entry.config.poll_interval;
                    // Unchanged is the steady-state common case for every
                    // upstream every tick; emitting it floods the journal.
                    // The poll is still recorded against the watch store.
                    if !matches!(outcome, Outcome::Unchanged) {
                        emit(&format!("{name}: {}", describe(outcome)));
                    }
                }
                Err(e) => {
                    slot.failures += 1;
                    let wait = backoff(slot.entry.config.poll_interval, slot.failures);
                    slot.due = now + wait;
                    emit(&format!("{name}: error: {e}; backing off {}s", wait.as_secs()));
                }
            }
            let stamp = status::now_unix();
            let last_seen = store.last_seen(&name).ok().flatten();
            let behind = behind_state(&slot.entry, &result, last_seen.as_deref(), &prior, stamp);
            let (outcome, detail, flagged) = outcome_fields(&result);
            let w = crate::state::StatusWrite {
                last_poll: stamp,
                outcome: &outcome,
                detail: &detail,
                flagged,
                consecutive_failures: slot.failures,
                available: behind.available.as_deref(),
                behind_since: behind.since,
                target: behind.target.as_deref(),
            };
            if let Err(e) = store.write_status(&name, &w) {
                emit(&format!("{name}: status write failed: {e}"));
            }
            reports.push(Report { name, result });
        }
        reports
    }
}

/// Why the next action should be a regenerate rather than a normal
/// poll, or `None` to poll as usual. Fires only when a candidate is in
/// flight (a recorded fork point) and either the curator asked for it or
/// the canonical recipe body has moved under the candidate.
fn regenerate_reason(
    entry: &WatchEntry,
    prior: &crate::state::PriorStatus,
) -> Option<&'static str> {
    // A manual request is honored whenever there is a target to act on,
    // even for a candidate filed before staleness tracking existed (no
    // recorded fork point) -- the regenerate gate re-checks the target.
    if prior.regenerate_requested && prior.target.is_some() {
        return Some("manual request");
    }
    // Auto staleness needs a recorded fork point to compare against.
    let base = prior.base_recipe_hash.as_deref()?;
    let current = bump::recipe_body_hash(&entry.config.recipe_dir).ok()?;
    (current != base).then_some("stale base recipe")
}

/// Re-emit the in-flight candidate: re-fork the current canonical recipe,
/// bump to the in-flight version at `base_release + 1`, and resubmit, so
/// the designer rebuilds against the moved canonical body. Gated on the
/// designer target still being in review (`proposed`/`blocked`); a
/// promoted / building / abandoned / unknown target is left untouched. A
/// manual request is cleared whether or not the regenerate fires.
#[allow(clippy::too_many_arguments)]
fn regenerate(
    entry: &WatchEntry,
    prior: &crate::state::PriorStatus,
    reason: &str,
    store: &dyn LastSeenStore,
    fetcher: &dyn Fetcher,
    bytes: &dyn ByteSource,
    handoff: &dyn DesignerHandoff,
    progress: &mut dyn FnMut(&str),
) -> Result<Option<Outcome>, Error> {
    let name = upstream_name(&entry.config)?;
    let manual = prior.regenerate_requested;
    let clear_manual = |store: &dyn LastSeenStore| {
        if manual {
            let _ = store.clear_regenerate_requested(name);
        }
    };
    // The version in flight is what the watcher last advanced to.
    let Some(version) = store.last_seen(name)? else {
        clear_manual(store);
        return Ok(None);
    };
    // Only re-emit over a target still in review; never resurrect a
    // promoted/terminal one or yank a building one. Read the live
    // in-flight release from the target so the re-emit lands above it
    // even for a candidate with no recorded base_release.
    let info = match prior.target.as_deref() {
        Some(tid) => handoff.target_info(tid)?,
        None => None,
    };
    let in_review = matches!(
        info.as_ref().map(|i| i.state.as_str()),
        Some("proposed") | Some("blocked")
    );
    if !in_review {
        // The candidate this fork point describes has left review, so the
        // recorded hash will diverge from the canonical body forever.
        // Forget it and poll normally -- returning Unchanged here parked
        // the row permanently: it took this branch every tick, never
        // reached the upstream, and never advanced last_seen again.
        progress(&format!(
            "regenerate not applicable ({reason}): target {} not in review; \
             dropping the stale fork point and polling",
            prior.target.as_deref().unwrap_or("none"),
        ));
        clear_manual(store);
        let _ = store.clear_candidate_base(name);
        return Ok(None);
    }
    // Prefer the live designer release; fall back to the recorded base.
    let in_flight = info
        .as_ref()
        .and_then(|i| i.release)
        .or(prior.base_release)
        .unwrap_or(1);
    let next_release = in_flight.saturating_add(1);
    progress(&format!(
        "regenerate ({reason}): re-emit {version} at release {next_release}"
    ));
    let observed = NewVersion {
        raw: version,
        artifact_url: String::new(),
    };
    let result = submit_observed_store(
        entry,
        observed,
        store,
        fetcher,
        bytes,
        handoff,
        Some(next_release),
        progress,
    );
    // The request has been acted on; a transient submit failure re-
    // detects staleness on the next poll if the body is still ahead.
    clear_manual(store);
    result.map(Some)
}

/// The (outcome, detail, flagged) projection of a just-finished poll.
fn outcome_fields(result: &Result<Outcome, Error>) -> (String, String, bool) {
    match result {
        Ok(o) => {
            let kind = match o {
                Outcome::Unchanged => "unchanged",
                Outcome::OffTrack { .. } => "off-track",
                Outcome::AlreadyCurrent { .. } => "already-current",
                Outcome::Downgrade { .. } => "downgrade",
                Outcome::Submitted { .. } => "submitted",
                Outcome::RustManaged { .. } => "rust-managed",
                Outcome::Planned { .. } => "planned",
                Outcome::PlanSkipped { .. } => "plan-skipped",
            };
            // A flagged bump crossed a series boundary; a rust_plan that
            // filed fewer crates than it planned hit a version collision; a
            // skipped plan wants a look.
            let flagged = matches!(o, Outcome::Submitted { flag: Some(_), .. })
                || matches!(o, Outcome::Planned { planned, submitted, .. } if submitted < planned)
                || matches!(o, Outcome::PlanSkipped { .. })
                || matches!(o, Outcome::Downgrade { .. });
            (kind.to_string(), describe(o), flagged)
        }
        Err(e) => ("error".to_string(), e.to_string(), false),
    }
}

/// The recipe-lags-upstream signal for one poll: the waiting version,
/// when the lag began, and the designer target to act on it.
#[derive(Default)]
struct Behind {
    available: Option<String>,
    since: Option<u64>,
    target: Option<String>,
}

/// Whether the canonical recipe still lags `last_seen` (a submitted but
/// unpromoted bump), and since when. `since` and `target` carry over from
/// `prior` while the lagging version is unchanged.
fn behind_state(
    entry: &WatchEntry,
    result: &Result<Outcome, Error>,
    last_seen: Option<&str>,
    prior: &crate::state::PriorStatus,
    now: u64,
) -> Behind {
    // A rust root does not lag in the recipe-version sense: rust_plan
    // regenerates its crate closure (and files the root target) rather than
    // bumping the root's own recipe, so comparing that recipe's version to
    // last_seen would read as perpetually behind. Promotion catches it up.
    if entry.rust_root {
        return Behind::default();
    }
    let Ok(current) = bump::current_version(&entry.config.recipe_dir) else {
        return Behind::default();
    };
    let Some(last_seen) = last_seen else {
        return Behind::default();
    };
    if !crate::version::is_behind(&current, last_seen) {
        return Behind::default();
    }
    let same_lag = prior.available.as_deref() == Some(last_seen);
    let since = if same_lag {
        prior.behind_since.unwrap_or(now)
    } else {
        now
    };
    // Capture the target the moment a bump is submitted; otherwise keep
    // the one carried in the prior record for this same lagging version.
    let target = match result {
        Ok(Outcome::Submitted { receipt, .. }) => Some(receipt.target_id.clone()),
        _ if same_lag => prior.target.clone(),
        _ => None,
    };
    Behind {
        available: Some(last_seen.to_string()),
        since: Some(since),
        target,
    }
}

fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Unchanged => "unchanged".into(),
        Outcome::OffTrack { observed, track } => {
            format!("{observed} off track {track}; skipped")
        }
        Outcome::AlreadyCurrent { observed } => {
            format!("recipe already at {observed}; last_seen advanced")
        }
        Outcome::Downgrade { observed, current } => {
            format!("observed {observed} is older than the recipe's {current}; refused")
        }
        Outcome::Submitted {
            observed,
            receipt,
            flag,
        } => format!(
            "{observed} -> target {} ({}){}; last_seen advanced",
            receipt.target_id,
            if receipt.deduped {
                "deduped"
            } else if receipt.reopened {
                "reopened"
            } else {
                "new"
            },
            match flag {
                Some(ev) => format!(" [FLAGGED {}]", ev.anomaly.as_str()),
                None => String::new(),
            }
        ),
        Outcome::RustManaged { name } => {
            format!("{name} is rust-managed; version derived from consumer roots, not bumped")
        }
        Outcome::Planned {
            observed,
            planned,
            submitted,
        } => {
            let collision = if submitted < planned {
                format!("; {} crate(s) collided (version pinned elsewhere)", planned - submitted)
            } else {
                String::new()
            };
            format!("{observed} -> rust_plan filed {submitted}/{planned} crate(s){collision}; last_seen advanced")
        }
        Outcome::PlanSkipped { observed, reason } => {
            format!("{observed} plan skipped: {reason}; last_seen advanced")
        }
    }
}

/// The service loop: reconcile the registries into the watch DB every
/// `reconcile_every` and poll every watched row through [`DbStore`].
/// Nothing to watch idles rather than exits, so the unit never crash-loops.
pub fn watch_db(
    db: &Db,
    roots: &WatchRoots,
    defaults: &ServiceDefaults,
    reconcile_every: Duration,
    handoff: &dyn DesignerHandoff,
    emit: &mut dyn FnMut(&str),
) -> Result<(), Error> {
    let store = DbStore::new(db);
    let mut tick = TickState::new(defaults);
    let mut clock = ReconcileClock::new(reconcile_every, Instant::now());
    loop {
        if clock.due(Instant::now()) {
            reconcile_tick(db, roots, &mut tick, reconcile_every, emit);
            clock.arm(Instant::now());
        }
        tick.scheduler.run_due(Instant::now(), &store, handoff, emit);
        std::thread::sleep(clock.sleep_for(tick.scheduler.next_due(), Instant::now()));
    }
}

/// When [`watch_db`] next reconciles, and how long it may sleep before
/// either that or the next poll falls due.
struct ReconcileClock {
    every: Duration,
    next: Instant,
}

impl ReconcileClock {
    fn new(every: Duration, start: Instant) -> Self {
        ReconcileClock { every, next: start }
    }

    fn due(&self, now: Instant) -> bool {
        now >= self.next
    }

    fn arm(&mut self, now: Instant) {
        self.next = now + self.every;
    }

    fn sleep_for(&self, poll_due: Option<Instant>, now: Instant) -> Duration {
        poll_due
            .map_or(self.next, |d| d.min(self.next))
            .saturating_duration_since(now)
    }
}

/// What [`watch_db`] carries from one reconcile tick to the next.
struct TickState {
    defaults: ServiceDefaults,
    explicit_closure: String,
    explicit_closures: std::collections::BTreeMap<String, String>,
    current: Option<RootSet>,
    scheduler: Scheduler,
    last_status: String,
}

impl TickState {
    fn new(defaults: &ServiceDefaults) -> Self {
        TickState {
            defaults: defaults.clone(),
            explicit_closure: defaults.closure.clone(),
            explicit_closures: defaults.registry_closures.clone(),
            current: None,
            scheduler: Scheduler::empty(),
            last_status: String::new(),
        }
    }
}

/// One reconcile tick: re-resolve the roots, reconcile them into the DB
/// and sync the scheduler. Every failure is reported and retried next
/// tick; an idle reason is emitted once, not every tick.
fn reconcile_tick(
    db: &Db,
    roots: &WatchRoots,
    t: &mut TickState,
    reconcile_every: Duration,
    emit: &mut dyn FnMut(&str),
) {
    let store = DbStore::new(db);
    if let Some(set) = roots.resolve() {
        t.current = Some(set);
    }
    let set = t.current.clone().unwrap_or_default();
    let status = if set.roots.is_empty() {
        t.scheduler = Scheduler::empty();
        format!(
            "no registry has watch_upstream on -- idle, re-reading every {}s",
            reconcile_every.as_secs()
        )
    } else {
        t.defaults.registry_closures = t.explicit_closures.clone();
        for (reg, closure) in &set.registry_closures {
            t.defaults.registry_closures.entry(reg.clone()).or_insert_with(|| closure.clone());
        }
        t.defaults.closure = if t.explicit_closure.is_empty() {
            set.first_closure.clone().unwrap_or_default()
        } else {
            t.explicit_closure.clone()
        };
        match db.now_iso().and_then(|now| reconcile(db, &set.roots, &now)) {
            Ok(rep) => match watched_entries(db, &t.defaults) {
                Ok((desired, rejected)) => {
                    record_rejected(&store, &rejected, emit);
                    let sync = t.scheduler.sync(desired, Instant::now());
                    let counts = [
                        sync.added,
                        sync.updated,
                        sync.removed,
                        rep.repointed.len(),
                        rep.retired.len(),
                        rep.restored.len(),
                    ];
                    if counts.iter().any(|&n| n > 0) {
                        emit(&format!(
                            "reconcile: {} scanned, {} new, {} repointed, {} retired, {} restored; scheduler +{} ~{} -{}",
                            rep.scanned, rep.inserted.len(), rep.repointed.len(), rep.retired.len(), rep.restored.len(),
                            sync.added, sync.updated, sync.removed
                        ));
                    }
                    if t.scheduler.next_due().is_none() {
                        "no upstreams to watch yet; reconciling until one appears".to_string()
                    } else {
                        String::new()
                    }
                }
                Err(e) => format!("reconcile: rebuild entries failed: {e}"),
            },
            Err(e) => format!("reconcile failed: {e}"),
        }
    };
    if status != t.last_status {
        if !status.is_empty() {
            emit(&status);
        }
        t.last_status = status;
    }
}

/// Build runtime entries for every watched row. A malformed row comes
/// back in `rejected` so the caller records an error against it instead
/// of leaving it frozen on a stale outcome.
fn watched_entries(
    db: &Db,
    defaults: &ServiceDefaults,
) -> Result<(Vec<WatchEntry>, Vec<Rejected>), Error> {
    let mut entries = Vec::new();
    let mut rejected = Vec::new();
    for row in db.list_watched()? {
        match watch_entry_in(db, &row, defaults) {
            Ok(e) => entries.push(e),
            Err(e) => rejected.push(Rejected {
                name: row.name,
                reason: e.to_string(),
            }),
        }
    }
    Ok((entries, rejected))
}

/// A watched row that cannot be turned into a poll spec.
struct Rejected {
    name: String,
    reason: String,
}

/// Record every unpollable row as an error against the row, so a
/// misconfigured upstream reads as red on the status page rather than
/// as a stale success. Fresh `last_poll` each pass keeps the row from
/// also looking abandoned.
fn record_rejected(
    store: &dyn LastSeenStore,
    rejected: &[Rejected],
    emit: &mut dyn FnMut(&str),
) {
    for r in rejected {
        emit(&format!("{}: not pollable: {}", r.name, r.reason));
        let detail = format!("misconfigured: {}", r.reason);
        let w = crate::state::StatusWrite {
            last_poll: status::now_unix(),
            outcome: "error",
            detail: &detail,
            flagged: false,
            consecutive_failures: 1,
            available: None,
            behind_since: None,
            target: None,
        };
        if let Err(e) = store.write_status(&r.name, &w) {
            emit(&format!("{}: status write failed: {e}", r.name));
        }
    }
}

/// Poll the configured upstream once, read-only. `Ok(Some(_))` iff the
/// observed version differs (string-wise) from the recorded last-seen.
pub fn poll_once(config: &WatchConfig) -> Result<Option<NewVersion>, Error> {
    let fetcher = UreqFetcher::new();
    poll_once_with(config, &fetcher)
}

/// Variant of [`poll_once`] that takes an explicit [`Fetcher`].
/// Used internally by `poll_once` (with [`UreqFetcher`]) and by
/// tests (with a mock fetcher) so the network never touches a
/// `cargo test` run.
pub fn poll_once_with(
    config: &WatchConfig,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    poll_once_store(config, fetcher, &FileStore::new(&config.state_root))
}

fn poll_once_store(
    config: &WatchConfig,
    fetcher: &dyn Fetcher,
    store: &dyn LastSeenStore,
) -> Result<Option<NewVersion>, Error> {
    poll_once_unpacked(config, None, None, &Published::new(), fetcher, store)
}

/// [`poll_once_store`] with the entry's `unpack` snippet, applied before
/// the last-seen comparison so every later stage works in dotted terms.
fn poll_once_unpacked(
    config: &WatchConfig,
    unpack: Option<&str>,
    track: Option<&version_line::Track>,
    published: &Published,
    fetcher: &dyn Fetcher,
    store: &dyn LastSeenStore,
) -> Result<Option<NewVersion>, Error> {
    let name = upstream_name(config)?;
    let prior = store.last_seen(name)?;
    let observed = match (&config.source_kind, track) {
        // A listing is the whole history: rank only what the track keeps, so
        // an off-track newest cannot hide an on-track release.
        (SourceKind::FtpIndex { url, version_regex }, Some(track)) => {
            let all = crate::index::candidates(url, version_regex, fetcher)?
                .into_iter()
                .map(|v| unpacked(unpack, v))
                .collect::<Result<Vec<_>, _>>()?;
            newest_on_track(all, track, published)?
        }
        // A single-latest backend whose newest is off track (a pkgversion pin
        // held behind upstream's next major): rank its history instead, so a
        // patch release on the held series is still proposed.
        (_, Some(track)) => {
            let latest = poll_source(&config.source_kind, &config.upstream_url, &config.recipe_dir, fetcher)?
                .map(|v| unpacked(unpack, v))
                .transpose()?;
            match latest {
                Some(v) if !track_matches(track, published, &v.raw)? => {
                    let history = poll_history(&config.source_kind, &config.upstream_url, fetcher)?
                        .into_iter()
                        .map(|raw| unpacked(unpack, NewVersion { raw, artifact_url: String::new() }))
                        .collect::<Result<Vec<_>, _>>()?;
                    Some(newest_kept(&history, track, published)?.unwrap_or(v))
                }
                other => other,
            }
        }
        _ => poll_source(&config.source_kind, &config.upstream_url, &config.recipe_dir, fetcher)?
            .map(|v| unpacked(unpack, v))
            .transpose()?,
    };
    Ok(filter_new(prior.as_deref(), observed))
}

fn unpacked(unpack: Option<&str>, mut v: NewVersion) -> Result<NewVersion, Error> {
    if let Some(snippet) = unpack.filter(|_| is_packed(&v.raw)) {
        v.raw = version_line::eval_transform(snippet, &v.raw).map_err(|message| Error::Track {
            message: format!("version unpack {snippet:?} on {}: {message}", v.raw),
        })?;
    }
    Ok(v)
}

/// The newest candidate the track keeps; with none on track, the overall
/// newest, so the post-poll check still reports it OffTrack.
fn newest_on_track(
    all: Vec<NewVersion>,
    track: &version_line::Track,
    published: &Published,
) -> Result<Option<NewVersion>, Error> {
    if let Some(kept) = newest_kept(&all, track, published)? {
        return Ok(Some(kept));
    }
    let pick = latest_of(all.iter().map(|v| v.raw.as_str()));
    Ok(pick.and_then(|p| all.iter().find(|v| v.raw == p).cloned()))
}

/// The newest candidate the track keeps, if any.
fn newest_kept(
    all: &[NewVersion],
    track: &version_line::Track,
    published: &Published,
) -> Result<Option<NewVersion>, Error> {
    let mut kept = Vec::new();
    for v in all {
        if track_matches(track, published, &v.raw)? {
            kept.push(v.raw.as_str());
        }
    }
    Ok(latest_of(kept).and_then(|p| all.iter().find(|v| v.raw == p).cloned()))
}

/// A packed version is one undivided numeric run (`2602`); a dotted one
/// passes through, since a backend may already report it dotted (sqlite).
fn is_packed(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit())
}

/// The recipe's primary `[[source]]` url, for backends that need to
/// disambiguate against the host we already download from. Best-effort:
/// an unreadable or source-less recipe just yields no hint.
fn recipe_source_url(recipe_dir: &std::path::Path) -> Option<String> {
    let path = bump::recipe_path(recipe_dir);
    let text = bump::read_recipe_text(recipe_dir).ok()?;
    bump::primary_source_url(&text, &path).ok().flatten()
}

/// The state-file key for this watch: the recipe dir's terminal
/// directory name, which by registry convention is the recipe name.
fn upstream_name(config: &WatchConfig) -> Result<&str, Error> {
    config
        .recipe_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::RecipeDirName {
            path: config.recipe_dir.clone(),
        })
}

fn poll_source(
    source_kind: &SourceKind,
    upstream_url: &str,
    recipe_dir: &std::path::Path,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    match source_kind {
        SourceKind::GithubReleases { repo } => github::poll(upstream_url, repo, fetcher),
        SourceKind::ReleaseMonitoringOrg { distro, package } => {
            let source = recipe_source_url(recipe_dir);
            let host = source.as_deref().and_then(anitya::host_of);
            anitya::poll(upstream_url, distro, package, host, fetcher)
        }
        SourceKind::FtpIndex { url, version_regex } => {
            crate::index::poll(url, version_regex, fetcher)
        }
        SourceKind::CratesIo { crate_name } => {
            crate::cratesio::poll(upstream_url, crate_name, fetcher)
        }
        SourceKind::MetaCpan { distribution } => {
            crate::metacpan::poll(upstream_url, distribution, fetcher)
        }
        SourceKind::GitlabReleases { .. } | SourceKind::Rss { .. } => Err(Error::NotImplemented),
    }
}

fn filter_new(prior: Option<&str>, observed: Option<NewVersion>) -> Option<NewVersion> {
    let observed = observed?;
    match prior {
        Some(p) if p == observed.raw => None,
        _ => Some(observed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;
    use tempfile::tempdir;

    use crate::fetcher::HttpResponse;
    use crate::state::{FileStore, PriorStatus, TreeState, load, store};

    struct MockFetcher {
        response: Mutex<Option<HttpResponse>>,
    }

    impl MockFetcher {
        fn new(status: u16, body: &str) -> Self {
            Self {
                response: Mutex::new(Some(HttpResponse {
                    status,
                    body: body.into(),
                })),
            }
        }
    }

    impl Fetcher for MockFetcher {
        fn get(&self, _url: &str) -> Result<HttpResponse, Error> {
            Ok(self.response.lock().unwrap().take().expect("called twice"))
        }
    }

    fn github_cfg(base: &std::path::Path) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::GithubReleases {
                repo: "owner/repo".into(),
            },
            upstream_url: "https://api.github.com".into(),
            recipe_dir: base.join("repo"),
            state_root: base.join("state"),
            poll_interval: Duration::from_secs(60),
        }
    }

    fn gitlab_cfg(base: &std::path::Path) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::GitlabReleases {
                project: "g/p".into(),
            },
            upstream_url: "https://gitlab.example".into(),
            recipe_dir: base.join("proj"),
            state_root: base.join("state"),
            poll_interval: Duration::from_secs(60),
        }
    }

    const RELEASE_OK: &str = r#"{
      "tag_name": "v1.2.3",
      "tarball_url": "https://api.github.com/repos/owner/repo/tarball/v1.2.3"
    }"#;

    #[test]
    fn poll_once_reads_state_before_dispatching_backend() {
        // Corrupt state file -> Parse error must surface (proves
        // state load happens before any fetcher call).
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        std::fs::create_dir_all(&cfg.state_root).unwrap();
        std::fs::write(cfg.state_root.join("repo.toml"), "= broken").unwrap();
        // Fetcher should never be invoked -- this'd panic on .take()
        // a second time if we erroneously fell through to the call.
        let m = MockFetcher::new(500, "");
        let err = poll_once_with(&cfg, &m).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_to_github_backend() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        let v = poll_once_with(&github_cfg(dir.path()), &m).unwrap();
        assert_eq!(v.unwrap().raw, "v1.2.3");
    }

    #[test]
    fn poll_once_filters_against_prior_state() {
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        store(
            &cfg.state_root,
            "repo",
            &TreeState {
                last_seen: "v1.2.3".into(),
            },
        )
        .unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        assert_eq!(poll_once_with(&cfg, &m).unwrap(), None);
    }

    #[test]
    fn poll_once_state_is_keyed_by_recipe_dir_name() {
        // Same state root, different recipe dir -> prior state for
        // another upstream must not suppress this one.
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        store(
            &cfg.state_root,
            "other-upstream",
            &TreeState {
                last_seen: "v1.2.3".into(),
            },
        )
        .unwrap();
        let m = MockFetcher::new(200, RELEASE_OK);
        let v = poll_once_with(&cfg, &m).unwrap();
        assert_eq!(v.unwrap().raw, "v1.2.3");
    }

    #[test]
    fn poll_once_rejects_nameless_recipe_dir() {
        let dir = tempdir().unwrap();
        let mut cfg = github_cfg(dir.path());
        cfg.recipe_dir = PathBuf::from("/");
        let m = MockFetcher::new(200, RELEASE_OK);
        let err = poll_once_with(&cfg, &m).unwrap_err();
        assert!(matches!(err, Error::RecipeDirName { .. }), "{err:?}");
    }

    #[test]
    fn poll_once_dispatches_to_anitya_backend() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(
            200,
            r#"{"items": [{"name": "bash", "ecosystem": "e", "stable_version": "5.3"}]}"#,
        );
        let cfg = WatchConfig {
            source_kind: SourceKind::ReleaseMonitoringOrg {
                distro: "Fedora".into(),
                package: "bash".into(),
            },
            upstream_url: "https://release-monitoring.org".into(),
            recipe_dir: dir.path().join("bash"),
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let v = poll_once_with(&cfg, &m).unwrap();
        assert_eq!(v.unwrap().raw, "5.3");
    }

    #[test]
    fn poll_once_other_source_kinds_still_not_implemented() {
        let dir = tempdir().unwrap();
        let m = MockFetcher::new(200, "");
        let err = poll_once_with(&gitlab_cfg(dir.path()), &m).unwrap_err();
        assert!(matches!(err, Error::NotImplemented), "{err:?}");
    }

    #[test]
    fn filter_new_drops_observed_matching_last_seen() {
        let observed = NewVersion {
            raw: "1.2.3".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(Some("1.2.3"), Some(observed)), None);
    }

    #[test]
    fn filter_new_keeps_observed_differing_from_last_seen() {
        let observed = NewVersion {
            raw: "1.2.4".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(
            filter_new(Some("1.2.3"), Some(observed.clone())),
            Some(observed)
        );
    }

    #[test]
    fn filter_new_keeps_observed_when_no_prior_state() {
        let observed = NewVersion {
            raw: "0.1".into(),
            artifact_url: "u".into(),
        };
        assert_eq!(filter_new(None, Some(observed.clone())), Some(observed));
    }

    #[test]
    fn filter_new_returns_none_when_backend_observed_nothing() {
        assert_eq!(filter_new(Some("1.0"), None), None);
        assert_eq!(filter_new(None, None), None);
    }

    // --- submit_once + scheduler ---

    use std::collections::VecDeque;

    struct SeqFetcher {
        responses: Mutex<VecDeque<(u16, String)>>,
    }

    impl SeqFetcher {
        fn new(responses: &[(u16, &str)]) -> Self {
            Self {
                responses: Mutex::new(
                    responses
                        .iter()
                        .map(|(s, b)| (*s, b.to_string()))
                        .collect(),
                ),
            }
        }
    }

    impl Fetcher for SeqFetcher {
        fn get(&self, _url: &str) -> Result<HttpResponse, Error> {
            let (status, body) = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("fetcher called more times than queued");
            Ok(HttpResponse { status, body })
        }
    }

    struct StaticBytes(&'static [u8]);

    impl ByteSource for StaticBytes {
        fn open(&self, _url: &str) -> Result<Box<dyn std::io::Read>, Error> {
            Ok(Box::new(self.0))
        }
    }

    struct FailingBytes;

    impl ByteSource for FailingBytes {
        fn open(&self, url: &str) -> Result<Box<dyn std::io::Read>, Error> {
            Err(Error::HttpStatus {
                url: url.into(),
                status: 503,
            })
        }
    }

    /// Serves one canned directory listing for any url, recording what
    /// was asked for so the index-url derivation is pinned.
    struct IndexFetcher {
        status: u16,
        body: &'static str,
        requested: Mutex<Vec<String>>,
    }

    impl IndexFetcher {
        fn new(status: u16, body: &'static str) -> Self {
            Self {
                status,
                body,
                requested: Mutex::new(Vec::new()),
            }
        }
    }

    impl Fetcher for IndexFetcher {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            self.requested.lock().unwrap().push(url.to_string());
            Ok(HttpResponse {
                status: self.status,
                body: self.body.into(),
            })
        }
    }

    /// A host with no browsable listing: the index repair finds nothing.
    fn no_index() -> IndexFetcher {
        IndexFetcher::new(404, "")
    }

    /// Serves bytes for exactly one url; every other url is a 404.
    struct OnlyUrl(&'static str, &'static [u8]);

    impl ByteSource for OnlyUrl {
        fn open(&self, url: &str) -> Result<Box<dyn std::io::Read>, Error> {
            if url == self.0 {
                Ok(Box::new(self.1))
            } else {
                Err(Error::HttpStatus {
                    url: url.into(),
                    status: 404,
                })
            }
        }
    }

    fn xorg_plan() -> bump::BumpPlan {
        bump::BumpPlan {
            old_version: "1.0.11".into(),
            new_version: "1.0.12".into(),
            old_release: 1,
            old_url: "https://m.example/lib/libXau-1.0.11.tar.gz".into(),
            new_url: "https://m.example/lib/libXau-1.0.12.tar.gz".into(),
            source_ordinal: 0,
        }
    }

    fn observed(url: &str) -> NewVersion {
        NewVersion {
            raw: "1.0.12".into(),
            artifact_url: url.into(),
        }
    }

    /// xorg dropped .tar.gz mid-series: the recipe-derived url is gone,
    /// but the index backend matched the real .tar.xz on the listing.
    /// The plan must be repaired so the recipe records the url we
    /// actually hashed.
    #[test]
    fn fetch_artifact_falls_back_to_the_observed_url_on_404() {
        const XZ: &str = "https://m.example/lib/libXau-1.0.12.tar.xz";
        let mut plan = xorg_plan();
        let sha = fetch_artifact(
            &mut plan,
            &observed(XZ),
            &OnlyUrl(XZ, b"payload"),
            &no_index(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(plan.new_url, XZ);
        assert_eq!(sha, crate::artifact::fetch_sha256(XZ, &OnlyUrl(XZ, b"payload"), 64).unwrap());
    }

    /// The recipe's own url shape is a deliberate pin (mirror choice,
    /// asset layout). When it works, nothing is second-guessed.
    #[test]
    fn fetch_artifact_prefers_the_derived_url_when_it_resolves() {
        const GZ: &str = "https://m.example/lib/libXau-1.0.12.tar.gz";
        let mut plan = xorg_plan();
        fetch_artifact(
            &mut plan,
            &observed("https://m.example/lib/libXau-1.0.12.tar.xz"),
            &OnlyUrl(GZ, b"payload"),
            &no_index(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(plan.new_url, GZ);
    }

    /// A CPAN distribution's archive lives under the uploading author's
    /// id, so a maintainer handover moves it: DBI 1.643 was TIMB's,
    /// 1.644 is HMBRAND's. Substituting the version into the recipe's
    /// pinned url therefore derives a url that never existed, and no
    /// deriver could do better -- the new path is not a function of the
    /// version. This is what the metacpan backend's `download_url` is
    /// for: the observed url carries the answer and the 404 fallback
    /// repoints the recipe onto it.
    #[test]
    fn fetch_artifact_follows_a_cpan_author_handover() {
        const NEW: &str =
            "https://cpan.metacpan.org/authors/id/H/HM/HMBRAND/DBI-1.644.tar.gz";
        let mut plan = bump::BumpPlan {
            old_version: "1.643".into(),
            new_version: "1.644".into(),
            old_release: 1,
            old_url: "https://cpan.metacpan.org/authors/id/T/TI/TIMB/DBI-1.643.tar.gz".into(),
            // Derived by substitution: right version, wrong author, 404.
            new_url: "https://cpan.metacpan.org/authors/id/T/TI/TIMB/DBI-1.644.tar.gz".into(),
            source_ordinal: 0,
        };
        let observed = NewVersion {
            raw: "1.644".into(),
            artifact_url: NEW.into(),
        };
        fetch_artifact(
            &mut plan,
            &observed,
            &OnlyUrl(NEW, b"payload"),
            &no_index(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(plan.new_url, NEW);
    }

    /// Anitya puts the project homepage in artifact_url. Downloading a
    /// landing page and hashing it as the release tarball would be far
    /// worse than staying red. This is also why an Anitya-backed CPAN
    /// recipe cannot survive the handover above: it observes no archive
    /// url at all, so the 404 has nothing to fall back to.
    #[test]
    fn fetch_artifact_never_falls_back_to_a_non_archive_url() {
        let mut plan = xorg_plan();
        let err = fetch_artifact(
            &mut plan,
            &observed("https://www.gnu.org/software/wget/"),
            &OnlyUrl("https://nothing", b""),
            &no_index(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 404, .. }), "{err:?}");
        assert_eq!(plan.new_url, xorg_plan().new_url);
    }

    /// A slice of the real user-dirs.freedesktop.org listing: .tar.gz
    /// through 0.18, .tar.xz from 0.19, detached signatures alongside.
    const XDG_INDEX: &str = r#"<html><body><table>
      <tr><td><a href="xdg-user-dirs-0.18.tar.gz">xdg-user-dirs-0.18.tar.gz</a></td></tr>
      <tr><td><a href="xdg-user-dirs-0.19.tar.xz">xdg-user-dirs-0.19.tar.xz</a></td></tr>
      <tr><td><a href="xdg-user-dirs-0.20.tar.xz">xdg-user-dirs-0.20.tar.xz</a></td></tr>
      <tr><td><a href="xdg-user-dirs-0.20.tar.xz.asc">xdg-user-dirs-0.20.tar.xz.asc</a></td></tr>
    </table></body></html>"#;

    fn xdg_plan() -> bump::BumpPlan {
        bump::BumpPlan {
            old_version: "0.18".into(),
            new_version: "0.20".into(),
            old_release: 1,
            old_url: "https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.18.tar.gz".into(),
            new_url: "https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.20.tar.gz".into(),
            source_ordinal: 0,
        }
    }

    /// xdg-user-dirs 0.20: Anitya sees the version but reports no
    /// artifact, and the recipe-derived .tar.gz stopped existing at
    /// 0.19. Nothing but the directory listing can close that gap, and
    /// it does -- the same stem, one extension over.
    #[test]
    fn fetch_artifact_reads_the_directory_index_when_the_extension_moved() {
        const XZ: &str = "https://user-dirs.freedesktop.org/releases/xdg-user-dirs-0.20.tar.xz";
        let mut plan = xdg_plan();
        let index = IndexFetcher::new(200, XDG_INDEX);
        let sha = fetch_artifact(
            &mut plan,
            // Anitya's artifact_url: the project homepage, unusable.
            &observed("https://freedesktop.org/wiki/Software/xdg-user-dirs/"),
            &OnlyUrl(XZ, b"payload"),
            &index,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(plan.new_url, XZ);
        assert_eq!(sha, crate::artifact::fetch_sha256(XZ, &OnlyUrl(XZ, b"payload"), 64).unwrap());
        // The listing read is the release's own directory, trailing
        // slash included -- an autoindex host needs it.
        assert_eq!(
            index.requested.lock().unwrap().as_slice(),
            ["https://user-dirs.freedesktop.org/releases/".to_string()]
        );
    }

    /// The observed url is more authoritative than a listing guess (the
    /// index backend matched an exact filename, metacpan hands back a
    /// real download url), so a usable one short-circuits the fetch.
    #[test]
    fn fetch_artifact_prefers_the_observed_url_over_the_directory_index() {
        const XZ: &str = "https://m.example/lib/libXau-1.0.12.tar.xz";
        let mut plan = xorg_plan();
        let index = IndexFetcher::new(200, XDG_INDEX);
        fetch_artifact(&mut plan, &observed(XZ), &OnlyUrl(XZ, b"payload"), &index, &mut |_| {})
            .unwrap();
        assert_eq!(plan.new_url, XZ);
        assert!(index.requested.lock().unwrap().is_empty());
    }

    /// A listing that carries no archive under this stem leaves the
    /// upstream red on its original 404 -- the honest report -- rather
    /// than on a second-order error about the index page.
    #[test]
    fn fetch_artifact_surfaces_the_original_404_when_the_listing_has_nothing() {
        let mut plan = xdg_plan();
        let err = fetch_artifact(
            &mut plan,
            &observed("https://freedesktop.org/wiki/Software/xdg-user-dirs/"),
            &OnlyUrl("https://nothing", b""),
            &IndexFetcher::new(200, "<html>an empty directory</html>"),
            &mut |_| {},
        )
        .unwrap_err();
        match err {
            Error::HttpStatus { url, status: 404 } => assert_eq!(url, xdg_plan().new_url),
            other => panic!("{other:?}"),
        }
        assert_eq!(plan.new_url, xdg_plan().new_url);
    }

    /// A sibling named on the listing but not downloadable (a stale
    /// row, a signature whose tarball was pulled) must not repoint the
    /// recipe at a url that does not resolve.
    #[test]
    fn fetch_artifact_keeps_the_original_404_when_the_indexed_sibling_fails() {
        let mut plan = xdg_plan();
        let err = fetch_artifact(
            &mut plan,
            &observed("https://freedesktop.org/wiki/Software/xdg-user-dirs/"),
            // Serves nothing: even the sibling the listing names 404s.
            &OnlyUrl("https://nothing", b""),
            &IndexFetcher::new(200, XDG_INDEX),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 404, .. }), "{err:?}");
        assert_eq!(plan.new_url, xdg_plan().new_url);
    }

    /// Only a 404 means "gone"; a 503 is transient and must retry the
    /// pinned url next pass rather than silently repointing the recipe.
    #[test]
    fn fetch_artifact_does_not_fall_back_on_a_transient_failure() {
        let mut plan = xorg_plan();
        let err = fetch_artifact(
            &mut plan,
            &observed("https://m.example/lib/libXau-1.0.12.tar.xz"),
            &FailingBytes,
            &no_index(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
        assert_eq!(plan.new_url, xorg_plan().new_url);
    }

    struct MockHandoff {
        submissions: Mutex<Vec<CandidateSubmission>>,
        rust_plans: Mutex<Vec<RustPlanSubmission>>,
        resumed: Mutex<Vec<String>>,
        refuse: bool,
        target_info: Option<crate::handoff::TargetInfo>,
    }

    impl MockHandoff {
        fn new() -> Self {
            Self {
                submissions: Mutex::new(Vec::new()),
                rust_plans: Mutex::new(Vec::new()),
                resumed: Mutex::new(Vec::new()),
                refuse: false,
                target_info: None,
            }
        }

        fn refusing() -> Self {
            Self {
                refuse: true,
                ..Self::new()
            }
        }

        fn with_target_state(state: &str) -> Self {
            Self {
                target_info: Some(crate::handoff::TargetInfo {
                    state: state.to_string(),
                    release: None,
                }),
                ..Self::new()
            }
        }

        fn with_target(state: &str, release: u32) -> Self {
            Self {
                target_info: Some(crate::handoff::TargetInfo {
                    state: state.to_string(),
                    release: Some(release),
                }),
                ..Self::new()
            }
        }

        fn count(&self) -> usize {
            self.submissions.lock().unwrap().len()
        }

        fn last(&self) -> CandidateSubmission {
            self.submissions.lock().unwrap().last().unwrap().clone()
        }

        fn plan_count(&self) -> usize {
            self.rust_plans.lock().unwrap().len()
        }

        fn last_plan(&self) -> RustPlanSubmission {
            self.rust_plans.lock().unwrap().last().unwrap().clone()
        }
    }

    impl DesignerHandoff for MockHandoff {
        fn submit(&self, submission: &CandidateSubmission) -> Result<SubmitReceipt, Error> {
            self.submissions.lock().unwrap().push(submission.clone());
            if self.refuse {
                return Err(Error::Handoff {
                    message: "refused".into(),
                });
            }
            Ok(SubmitReceipt {
                target_id: "01TGT".into(),
                candidate_dir: "/d/candidates/repo/01C".into(),
                deduped: false,
                reopened: false,
            })
        }

        fn target_info(
            &self,
            _target_id: &str,
        ) -> Result<Option<crate::handoff::TargetInfo>, Error> {
            Ok(self.target_info.clone())
        }

        fn rust_plan(
            &self,
            submission: &RustPlanSubmission,
        ) -> Result<crate::handoff::RustPlanReceipt, Error> {
            self.rust_plans.lock().unwrap().push(submission.clone());
            if self.refuse {
                return Err(Error::Handoff {
                    message: "refused".into(),
                });
            }
            Ok(crate::handoff::RustPlanReceipt {
                planned: 3,
                submitted: 3,
                root_filed: true,
            })
        }

        fn resume_closure(&self, closure: &str) -> Result<(), Error> {
            self.resumed.lock().unwrap().push(closure.to_string());
            Ok(())
        }
    }

    const RECIPE: &str = r#"[recipe]
name = "repo"
version = "1.2.2"
release = 3
summary = "fixture"

[[source]]
name = "main"
url = "https://example.org/repo-1.2.2.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#;

    fn entry(base: &std::path::Path) -> WatchEntry {
        std::fs::create_dir_all(base.join("repo")).unwrap();
        std::fs::write(base.join("repo/recipe.toml"), RECIPE).unwrap();
        WatchEntry {
            name: "repo".into(),
            closure: "upstream-bumps".into(),
            upstream_note: "https://github.com/owner/repo (releases)".into(),
            track: None,
            published: Published::new(),
            pack: None,
            unpack: None,
            config: github_cfg(base),
            origin: "upstream-watcher".into(),
            cause: None,
            rust_root: false,
            rust_member: None,
        }
    }

    fn release(tag: &str) -> String {
        format!(r#"{{"tag_name": "{tag}", "tarball_url": "t"}}"#)
    }

    #[test]
    fn submit_once_runs_the_full_pipeline() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        // 1st GET = release poll; 2nd = tags history (branch check).
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3")), (200, "[]")]);
        let h = MockHandoff::new();
        let mut lines = Vec::new();
        let outcome = submit_once_with(&e, &fetcher, &StaticBytes(b"tarball"), &h, &mut |l| {
            lines.push(l.to_string())
        })
        .unwrap();

        let Outcome::Submitted {
            observed, receipt, ..
        } = outcome
        else {
            panic!("expected Submitted");
        };
        assert_eq!(observed, "v1.2.3");
        assert_eq!(receipt.target_id, "01TGT");

        // The handoff saw an absolute work dir under the state root,
        // holding the bumped copy; the watched tree is untouched.
        let subs = h.submissions.lock().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].closure, "upstream-bumps");
        assert_eq!(subs[0].name, "repo");
        assert!(subs[0].recipe_dir.is_absolute());
        assert_eq!(
            subs[0].recipe_dir,
            std::path::absolute(e.config.state_root.join("work/repo")).unwrap()
        );
        let staged = std::fs::read_to_string(subs[0].recipe_dir.join("recipe.toml")).unwrap();
        assert!(staged.contains("version = \"1.2.3\""), "{staged}");
        assert!(staged.contains("repo-1.2.3.tar.gz"), "{staged}");
        assert_eq!(
            std::fs::read_to_string(e.config.recipe_dir.join("recipe.toml")).unwrap(),
            RECIPE
        );

        // State advanced; progress narrated every step.
        let state = load(&e.config.state_root, "repo").unwrap().unwrap();
        assert_eq!(state.last_seen, "v1.2.3");
        let all = lines.join("\n");
        for needle in ["observed: v1.2.3", "bump:", "repo-1.2.3.tar.gz", "sha256:"] {
            assert!(all.contains(needle), "missing {needle:?} in {all}");
        }
    }

    #[test]
    fn submit_once_short_circuits_an_interior_rust_crate() {
        let dir = tempdir().unwrap();
        let base = dir.path();
        // A recipe whose terminal dir name is `rust-*` is an interior crate.
        std::fs::create_dir_all(base.join("rust-foo")).unwrap();
        std::fs::write(base.join("rust-foo/recipe.toml"), RECIPE).unwrap();
        let mut cfg = github_cfg(base);
        cfg.recipe_dir = base.join("rust-foo");
        let e = WatchEntry {
            name: "rust-foo".into(),
            closure: "upstream-bumps-common".into(),
            upstream_note: "https://crates.io/crates/foo".into(),
            track: None,
            published: Published::new(),
            pack: None,
            unpack: None,
            config: cfg,
            origin: "upstream-watcher".into(),
            cause: None,
            rust_root: false,
            rust_member: None,
        };
        // Poll observes a new version; the guard must fire before any fetch
        // or handoff, even though a reputation bump would otherwise proceed.
        let fetcher = SeqFetcher::new(&[(200, &release("v9.9.9"))]);
        let h = MockHandoff::new();
        let outcome = submit_once_with(&e, &fetcher, &StaticBytes(b""), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::RustManaged { .. }));
        // No candidate handed off; last_seen untouched (the row stays quiet
        // and never reads as "already current").
        assert_eq!(h.count(), 0);
        assert!(load(&e.config.state_root, "rust-foo").unwrap().is_none());
    }

    struct VecBytes(Vec<u8>);
    impl ByteSource for VecBytes {
        fn open(&self, _url: &str) -> Result<Box<dyn std::io::Read>, Error> {
            Ok(Box::new(std::io::Cursor::new(self.0.clone())))
        }
    }

    // A `.tar.gz` holding `ca-trust-2.0.0/Cargo.toml` (+ Cargo.lock when
    // `with_lock`), built by the system tar so unpack_archive round-trips it.
    fn make_tarball(with_lock: bool) -> Vec<u8> {
        let d = tempdir().unwrap();
        let inner = d.path().join("ca-trust-2.0.0");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("Cargo.toml"), "[package]\nname=\"ca-trust\"\n").unwrap();
        if with_lock {
            std::fs::write(inner.join("Cargo.lock"), "# lock\n").unwrap();
        }
        let tb = d.path().join("a.tar.gz");
        let st = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tb)
            .arg("-C")
            .arg(d.path())
            .arg("ca-trust-2.0.0")
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::read(&tb).unwrap()
    }

    fn root_entry(base: &std::path::Path) -> WatchEntry {
        let rd = base.join("recipes/common/recipes/ca-trust");
        std::fs::create_dir_all(&rd).unwrap();
        std::fs::write(
            rd.join("recipe.toml"),
            "[recipe]\nname = \"ca-trust\"\nversion = \"1.0.0\"\nrelease = 1\n\n\
             [[source]]\nname = \"main\"\nurl = \"https://example.org/ca-trust-1.0.0.tar.gz\"\n\
             sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\n\
             [probes]\npreferred = \"rustcrate\"\n",
        )
        .unwrap();
        WatchEntry {
            name: "ca-trust".into(),
            closure: "upstream-bumps-common".into(),
            upstream_note: "https://github.com/sofar/ca-trust (releases)".into(),
            track: None,
            published: Published::new(),
            pack: None,
            unpack: None,
            config: WatchConfig {
                source_kind: SourceKind::GithubReleases {
                    repo: "sofar/ca-trust".into(),
                },
                upstream_url: "https://api.github.com".into(),
                recipe_dir: rd,
                state_root: base.join("state"),
                poll_interval: Duration::from_secs(60),
            },
            origin: "upstream-watcher".into(),
            cause: None,
            rust_root: true,
            rust_member: None,
        }
    }

    #[test]
    fn root_release_regenerates_via_rust_plan() {
        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let h = MockHandoff::new();
        let bytes = VecBytes(make_tarball(true));
        let outcome = submit_once_with(&e, &fetcher, &bytes, &h, &mut |_| {}).unwrap();

        assert!(matches!(outcome, Outcome::Planned { .. }), "{outcome:?}");
        // Routed to rust_plan, NOT the candidate submit lane.
        assert_eq!(h.plan_count(), 1);
        assert_eq!(h.count(), 0);
        let plan = h.last_plan();
        // The plan gets its OWN closure, keyed by root and release. Never
        // the registry's bump closure: rust-packaging.md requires that
        // plans not share a closure with each other or with unplanned
        // targets, because a plan flushes only once every member is
        // decided.
        assert_eq!(plan.closure, "rustplan-ca-trust-2.0.0-common");
        assert_ne!(plan.closure, e.closure, "must not reuse the bump closure");
        assert_eq!(plan.registry, "common");
        assert!(plan.app_url.ends_with("ca-trust-2.0.0.tar.gz"), "{}", plan.app_url);
        assert!(plan.app_dir.is_absolute());
        assert!(plan.app_dir.join("Cargo.lock").is_file());
        // The plan's own closure was resumed (never left paused), and the
        // bump closure was not touched.
        assert_eq!(
            *h.resumed.lock().unwrap(),
            vec!["rustplan-ca-trust-2.0.0-common".to_string()]
        );
        // last_seen advanced.
        assert_eq!(
            load(&e.config.state_root, "ca-trust").unwrap().unwrap().last_seen,
            "v2.0.0"
        );
    }

    #[test]
    fn lockless_root_release_is_skipped_and_flagged() {
        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let h = MockHandoff::new();
        let bytes = VecBytes(make_tarball(false)); // no Cargo.lock
        let outcome = submit_once_with(&e, &fetcher, &bytes, &h, &mut |_| {}).unwrap();

        assert!(matches!(outcome, Outcome::PlanSkipped { .. }), "{outcome:?}");
        // No rust_plan filed; the flagged projection wants a look.
        assert_eq!(h.plan_count(), 0);
        assert!(outcome_fields(&Ok(outcome)).2, "plan-skipped must flag");
        // last_seen still advanced -- a permanently-lockless upstream must
        // not refetch its tarball every poll.
        assert_eq!(
            load(&e.config.state_root, "ca-trust").unwrap().unwrap().last_seen,
            "v2.0.0"
        );
    }

    fn tarball_of(files: &[(&str, &str)]) -> Vec<u8> {
        let d = tempdir().unwrap();
        let inner = d.path().join("ca-trust-2.0.0");
        for (rel, body) in files {
            let p = inner.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let tb = d.path().join("a.tar.gz");
        let st = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tb)
            .arg("-C")
            .arg(d.path())
            .arg("ca-trust-2.0.0")
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::read(&tb).unwrap()
    }

    #[test]
    fn rust_plan_work_dir_failure_is_a_write_error_and_keeps_last_seen() {
        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        std::fs::create_dir_all(&e.config.state_root).unwrap();
        std::fs::write(e.config.state_root.join("work"), "not a dir").unwrap();
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let h = MockHandoff::new();
        let err = submit_once_with(&e, &fetcher, &VecBytes(make_tarball(true)), &h, &mut |_| {})
            .unwrap_err();
        assert!(matches!(err, Error::Write { .. }), "{err:?}");
        assert_eq!(h.plan_count(), 0);
        assert_eq!(load(&e.config.state_root, "ca-trust").unwrap(), None);
    }

    #[test]
    fn rust_plan_with_no_matching_workspace_member_errors_and_keeps_last_seen() {
        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        let bytes = VecBytes(tarball_of(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n"),
            ("Cargo.lock", "# lock\n"),
            ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
            ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ]));
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let h = MockHandoff::new();
        let err = submit_once_with(&e, &fetcher, &bytes, &h, &mut |_| {}).unwrap_err();
        assert!(matches!(err, Error::Unpack { .. }), "{err:?}");
        assert_eq!(h.plan_count(), 0);
        assert_eq!(load(&e.config.state_root, "ca-trust").unwrap(), None);
    }

    #[test]
    fn submit_once_skips_off_track_version_without_handoff_or_state() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("return v.minor % 2 == 0").unwrap());
        // Observed an odd-minor (development) release; the tag history has nothing on track either.
        let fetcher = SeqFetcher::new(&[(200, &release("v1.3.0")), (200, "[]")]);
        let h = MockHandoff::new();
        let mut lines = Vec::new();
        let outcome = submit_once_with(&e, &fetcher, &StaticBytes(b""), &h, &mut |l| {
            lines.push(l.to_string())
        })
        .unwrap();
        match outcome {
            Outcome::OffTrack { observed, track } => {
                assert_eq!(observed, "v1.3.0");
                assert_eq!(track, "return v.minor % 2 == 0");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(h.count(), 0);
        assert_eq!(load(&e.config.state_root, "repo").unwrap(), None);
        assert!(lines.iter().any(|l| l.contains("off track")), "{lines:?}");
    }

    #[test]
    fn a_pkgversion_track_holds_a_bump_to_the_published_series() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("local q = pkgversion('qtbase') return v.major == q.major and v.minor == q.minor").unwrap());
        e.published.insert("qtbase".into(), Ok("1.3.2".into()));
        let h = MockHandoff::new();
        let ahead = SeqFetcher::new(&[(200, &release("v1.4.0")), (200, "[]")]);
        let outcome = submit_once_with(&e, &ahead, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::OffTrack { .. }), "{outcome:?}");
        assert_eq!(h.count(), 0);

        e.published.insert("qtbase".into(), Ok("1.4.0".into()));
        let caught_up = SeqFetcher::new(&[(200, &release("v1.4.0"))]);
        let outcome = submit_once_with(&e, &caught_up, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Submitted { .. }), "{outcome:?}");

        e.published.insert("qtbase".into(), Err("no recipe of that name in any registry".into()));
        let unknown = SeqFetcher::new(&[(200, &release("v1.5.0"))]);
        let err = submit_once_with(&e, &unknown, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap_err();
        assert!(err.to_string().contains("no recipe of that name"), "{err}");
    }

    #[test]
    fn an_off_track_newest_falls_back_to_the_newest_on_track_release_in_history() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("return v.minor == 2").unwrap());
        let tags = r#"[{"name":"v1.4.0"},{"name":"v1.2.5-rc1"},{"name":"v1.2.5"},{"name":"v1.2.4"},{"name":"v1.3.1"}]"#;
        let fetcher = SeqFetcher::new(&[(200, &release("v1.4.0")), (200, tags)]);
        let h = MockHandoff::new();
        let outcome = submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        match outcome {
            Outcome::Submitted { observed, .. } => assert_eq!(observed, "v1.2.5"),
            other => panic!("{other:?}"),
        }
        assert_eq!(h.count(), 1);
    }

    #[test]
    fn an_on_track_newest_never_reads_the_history() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("return v.minor == 2").unwrap());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.9"))]);
        let h = MockHandoff::new();
        let outcome = submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Submitted { .. }), "{outcome:?}");
    }

    #[test]
    fn submit_once_proceeds_for_on_track_version() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("return v.minor % 2 == 0").unwrap());
        // Even-minor (stable) release -> full pipeline runs.
        let fetcher = SeqFetcher::new(&[(200, &release("v1.4.0"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Submitted { .. }));
        assert_eq!(h.count(), 1);
    }

    #[test]
    fn submit_once_flags_a_branch_cross_and_still_submits() {
        let dir = tempdir().unwrap();
        let tree = dir.path().join("gnupg");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join("recipe.toml"),
            "[recipe]\nname = \"gnupg\"\nversion = \"2.4.9\"\nrelease = 1\n\n[[source]]\nname = \"main\"\nurl = \"https://gnupg.org/ftp/gcrypt/gnupg/gnupg-2.4.9.tar.bz2\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
        )
        .unwrap();
        let entry = WatchEntry {
            name: "gnupg".into(),
            closure: "c".into(),
            upstream_note: "n".into(),
            track: None,
            published: Published::new(),
            pack: None,
            unpack: None,
            config: WatchConfig {
                source_kind: SourceKind::ReleaseMonitoringOrg {
                    distro: "Fedora".into(),
                    package: "gnupg2".into(),
                },
                upstream_url: "https://anitya".into(),
                recipe_dir: tree,
                state_root: dir.path().join("state"),
                poll_interval: Duration::from_secs(60),
            },
            origin: "upstream-watcher".into(),
            cause: None,
            rust_root: false,
            rust_member: None,
        };
        // 1st GET = packages endpoint (the poll); 2nd = projects
        // endpoint (the lazy history fetch). The observed 2.5 series
        // is deep (2.5.0/.1/.20), i.e. a parallel dev line, so the
        // 2.4 -> 2.5 cross genuinely flags.
        let packages = r#"{"items":[{"name":"gnupg2","ecosystem":"e","stable_version":"2.5.20"}]}"#;
        let projects = r#"{"items":[{"name":"gnupg2","stable_versions":["2.5.20","2.5.1","2.5.0","2.4.9","2.4.0","2.3.0"]}]}"#;
        let fetcher = SeqFetcher::new(&[(200, packages), (200, projects)]);
        let h = MockHandoff::new();
        let mut lines = Vec::new();
        let outcome = submit_once_with(&entry, &fetcher, &StaticBytes(b"t"), &h, &mut |l| {
            lines.push(l.to_string())
        })
        .unwrap();
        let Outcome::Submitted { flag, .. } = outcome else {
            panic!("expected Submitted");
        };
        let ev = flag.expect("branch cross should flag");
        assert_eq!(ev.anomaly, crate::branch::Anomaly::SeriesCross);
        assert_eq!(ev.suggested_track.as_deref(), Some("return v.minor % 2 == 0"));
        // Submit-but-annotate: the candidate was still handed off,
        // with the branch evidence on its provenance for review.
        assert_eq!(h.count(), 1);
        let subs = h.submissions.lock().unwrap();
        assert!(subs[0].upstream.contains("branch-flag: series-cross"), "{}", subs[0].upstream);
        drop(subs);
        assert!(lines.iter().any(|l| l.contains("FLAG")), "{lines:?}");
    }

    #[test]
    fn submit_once_with_a_track_skips_the_branch_check() {
        // A configured track IS the decision -> no history fetch, no
        // flag (and only one GET: the poll).
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(crate::Track::parse("return true").unwrap());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        let Outcome::Submitted { flag, .. } = outcome else {
            panic!("expected Submitted");
        };
        assert!(flag.is_none());
    }

    /// 7-zip publishes 26.02 as `7z2602-src.tar.xz`, so the listing
    /// backend observes "2602". The unpack snippet turns that into the
    /// dotted form BEFORE last-seen is compared -- otherwise a dotted
    /// last-seen never matches a packed observation and every poll
    /// reports a new version forever.
    #[test]
    fn unpack_converts_the_observed_version_before_the_last_seen_compare() {
        let dir = tempdir().unwrap();
        let cfg = WatchConfig {
            source_kind: SourceKind::FtpIndex {
                url: "https://7-zip.org/a/".into(),
                version_regex: r"7z([0-9]{4})-src\.tar\.xz".into(),
            },
            upstream_url: "https://7-zip.org/a/".into(),
            recipe_dir: dir.path().join("p7zip"),
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let unpack = "local n = v.major; return string.format('%d.%02d', n // 100, n % 100)";
        let listing = r#"<a href="7z2301-src.tar.xz">x</a> <a href="7z2602-src.tar.xz">x</a>"#;
        let store = FileStore::new(&cfg.state_root);

        let v = poll_once_unpacked(&cfg, Some(unpack), None, &Published::new(), &MockFetcher::new(200, listing), &store)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "26.02");

        // Record it the way a successful submit would, then re-poll:
        // the packed observation must now read as unchanged.
        store.set_last_seen("p7zip", "26.02").unwrap();
        let again =
            poll_once_unpacked(&cfg, Some(unpack), None, &Published::new(), &MockFetcher::new(200, listing), &store).unwrap();
        assert_eq!(again, None, "dotted last-seen must match the unpacked poll");
    }

    fn gnu_index(dir: &std::path::Path) -> WatchConfig {
        WatchConfig {
            source_kind: SourceKind::FtpIndex {
                url: "https://ftp.gnu.org/gnu/foo/".into(),
                version_regex: r"foo-([0-9.]+)\.tar\.xz".into(),
            },
            upstream_url: "https://ftp.gnu.org/gnu/foo/".into(),
            recipe_dir: dir.join("foo"),
            state_root: dir.join("state"),
            poll_interval: Duration::from_secs(60),
        }
    }

    /// An off-track newest must not hide the newest on-track release.
    #[test]
    fn an_index_row_proposes_the_newest_on_track_release() {
        let dir = tempdir().unwrap();
        let cfg = gnu_index(dir.path());
        let store = FileStore::new(&cfg.state_root);
        let track = version_line::Track::parse("return v.major == 3").unwrap();
        let listing = r#"foo-3.5.1.tar.xz foo-4.0.tar.xz foo-3.6.0.tar.xz"#;
        let v = poll_once_unpacked(&cfg, None, Some(&track), &Published::new(), &MockFetcher::new(200, listing), &store)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "3.6.0");
        assert_eq!(v.artifact_url, "https://ftp.gnu.org/gnu/foo/foo-3.6.0.tar.xz");

        // Nothing on track: the overall newest comes back for the OffTrack report.
        let only_new = "foo-4.0.tar.xz foo-4.1.tar.xz";
        let v = poll_once_unpacked(&cfg, None, Some(&track), &Published::new(), &MockFetcher::new(200, only_new), &store)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "4.1");
    }

    #[test]
    fn a_track_that_errors_on_a_candidate_is_a_track_error() {
        let dir = tempdir().unwrap();
        let cfg = gnu_index(dir.path());
        let store = FileStore::new(&cfg.state_root);
        let track = version_line::Track::parse("return nosuchglobal.x == 1").unwrap();
        let err = poll_once_unpacked(&cfg, None, Some(&track), &Published::new(), &MockFetcher::new(200, "foo-1.0.tar.xz"), &store)
            .unwrap_err();
        assert!(matches!(err, Error::Track { .. }), "{err:?}");
    }

    /// sqlite packs only its URL: `pack` is real, but its Anitya backend
    /// reports dotted versions, so `unpack` must not fire. Running it
    /// over "3.51.0" reads v.major = 3 and yields "0.0.0", which the
    /// planner then packs into `sqlite-autoconf-0000000.tar.gz`.
    #[test]
    fn unpack_leaves_an_already_dotted_observation_alone() {
        assert!(is_packed("2602"));
        assert!(is_packed("3530200"));
        assert!(!is_packed("3.51.0"));
        assert!(!is_packed("1.0.11"));
        assert!(!is_packed(""));

        let dir = tempdir().unwrap();
        let cfg = WatchConfig {
            source_kind: SourceKind::FtpIndex {
                url: "https://x/".into(),
                version_regex: r"sqlite-([0-9.]+)\.tar\.gz".into(),
            },
            upstream_url: "https://x/".into(),
            recipe_dir: dir.path().join("sqlite"),
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let sqlite_unpack =
            "local n = v.major; return string.format('%d.%d.%d', n // 1000000, (n // 10000) % 100, (n // 100) % 100)";
        let f = MockFetcher::new(200, r#"<a href="sqlite-3.51.0.tar.gz">x</a>"#);
        let store = FileStore::new(&cfg.state_root);
        let v = poll_once_unpacked(&cfg, Some(sqlite_unpack), None, &Published::new(), &f, &store)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "3.51.0");
    }

    #[test]
    fn a_broken_unpack_snippet_surfaces_rather_than_silently_passing_through() {
        let dir = tempdir().unwrap();
        let cfg = WatchConfig {
            source_kind: SourceKind::FtpIndex {
                url: "https://x/".into(),
                version_regex: r"7z([0-9]{4})-src\.tar\.xz".into(),
            },
            upstream_url: "https://x/".into(),
            recipe_dir: dir.path().join("p7zip"),
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let store = FileStore::new(&cfg.state_root);
        let f = MockFetcher::new(200, r#"<a href="7z2602-src.tar.xz">x</a>"#);
        let err = poll_once_unpacked(&cfg, Some("return nosuchglobal.x"), None, &Published::new(), &f, &store).unwrap_err();
        assert!(matches!(err, Error::Track { .. }), "{err:?}");
    }

    /// A row that cannot be built into a poll spec must come back as
    /// `rejected`, not vanish. Dropping it left the row parked on its
    /// last poll result forever -- on the status page a permanently
    /// unpollable upstream was indistinguishable from a healthy one.
    #[test]
    fn watched_entries_reports_unbuildable_rows_instead_of_dropping_them() {
        let dir = tempdir().unwrap();
        let db = crate::db::Db::open_in_memory().unwrap();
        for (name, backend, param) in [
            ("good", "github", "owner/repo"),
            // index with no pattern and no recipe to derive one from.
            ("broken", "index", "https://mirror.example/lib/"),
        ] {
            db.insert_if_absent(&crate::db::UpstreamRow::discovered(
                name,
                dir.path().join(name).display().to_string(),
                crate::db::WatchState::Watched,
                backend,
                Some(param.into()),
                None,
                "now",
            ))
            .unwrap();
        }
        let defaults = ServiceDefaults {
            closure: "c".into(),
            work_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
            registry_closures: Default::default(),
            topology: None,
        };
        let (entries, rejected) = watched_entries(&db, &defaults).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "good");
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].name, "broken");

        // ... and recording them turns the row red with a reason.
        let store = crate::db::DbStore::new(&db);
        let mut lines = Vec::new();
        record_rejected(&store, &rejected, &mut |l| lines.push(l.to_string()));
        let row = db.get("broken").unwrap().unwrap();
        assert_eq!(row.outcome.as_deref(), Some("error"));
        assert!(
            row.detail.as_deref().unwrap_or_default().starts_with("misconfigured: "),
            "{:?}",
            row.detail
        );
        assert!(row.last_poll.is_some());
        assert!(lines.iter().any(|l| l.contains("broken: not pollable")), "{lines:?}");
        // The healthy row is untouched.
        assert_eq!(db.get("good").unwrap().unwrap().outcome, None);
    }

    #[test]
    fn submit_once_store_advances_last_seen_in_the_db() {
        // The DB-backed store path: a submit advances the row's
        // last_seen, the same idempotency guarantee the file path gives.
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = crate::db::Db::open_in_memory().unwrap();
        db.insert_if_absent(&crate::db::UpstreamRow::discovered(
            "repo",
            e.config.recipe_dir.display().to_string(),
            crate::db::WatchState::Watched,
            "github",
            Some("owner/repo".into()),
            None,
            "now",
        ))
        .unwrap();
        let store = crate::db::DbStore::new(&db);
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3")), (200, "[]")]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_store(&e, &store, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Submitted { .. }));
        assert_eq!(db.get("repo").unwrap().unwrap().last_seen.as_deref(), Some("v1.2.3"));
        // A repeat poll now short-circuits (last_seen matches upstream).
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3"))]);
        let again =
            submit_once_store(&e, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {}).unwrap();
        assert!(matches!(again, Outcome::Unchanged));
    }

    #[test]
    fn a_forced_bump_submits_the_given_version_and_advances_last_seen() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let store_ = FileStore::new(&e.config.state_root);
        let fetcher = SeqFetcher::new(&[(200, "[]")]);
        let h = MockHandoff::new();
        let outcome = bump_to_version_store(&e, "1.2.5", &store_, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {})
            .unwrap();
        assert!(matches!(outcome, Outcome::Submitted { ref observed, .. } if observed == "1.2.5"), "{outcome:?}");
        assert_eq!(h.count(), 1);
        assert_eq!(load(&e.config.state_root, "repo").unwrap().unwrap().last_seen, "1.2.5");
    }

    #[test]
    fn a_forced_bump_at_or_below_the_recipe_is_already_current() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let store_ = FileStore::new(&e.config.state_root);
        let h = MockHandoff::new();
        for v in ["1.2.2", "1.2.1"] {
            let outcome = bump_to_version_store(&e, v, &store_, &SeqFetcher::new(&[]), &StaticBytes(b""), &h, &mut |_| {})
                .unwrap();
            assert!(matches!(outcome, Outcome::AlreadyCurrent { .. }), "{outcome:?}");
        }
        assert_eq!(h.count(), 0);
        assert_eq!(load(&e.config.state_root, "repo").unwrap(), None);
    }

    #[test]
    fn a_refused_forced_bump_keeps_last_seen() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let store_ = FileStore::new(&e.config.state_root);
        let fetcher = SeqFetcher::new(&[(200, "[]")]);
        let h = MockHandoff::refusing();
        let err = bump_to_version_store(&e, "1.2.5", &store_, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {})
            .unwrap_err();
        assert!(matches!(err, Error::Handoff { .. }), "{err:?}");
        assert_eq!(load(&e.config.state_root, "repo").unwrap(), None);
    }

    #[test]
    fn assess_bump_flags_a_major_cross_from_the_fetched_history() {
        let dir = tempdir().unwrap();
        let cfg = github_cfg(dir.path());
        let tags: Vec<String> = (0..=5)
            .flat_map(|p| [format!("{{\"name\": \"v2.0.{p}\"}}"), format!("{{\"name\": \"v3.0.{p}\"}}")])
            .collect();
        let body = format!("[{}]", tags.join(","));
        let ev = assess_bump_with(&cfg, "2.0.5", "3.0.0", &SeqFetcher::new(&[(200, &body)])).unwrap();
        assert_eq!(ev.suggested_track.as_deref(), Some("return v.major == 2"));
        assert!(!ev.series_summary.is_empty());
        let degraded = assess_bump_with(&cfg, "2.0.5", "3.0.0", &SeqFetcher::new(&[(500, "")])).unwrap();
        assert!(degraded.series_summary.is_empty());
    }

    #[test]
    fn submit_once_unchanged_short_circuits() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        store(
            &e.config.state_root,
            "repo",
            &TreeState {
                last_seen: "v1.2.3".into(),
            },
        )
        .unwrap();
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &StaticBytes(b""), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Unchanged));
        assert_eq!(h.count(), 0);
    }

    #[test]
    fn submit_once_already_current_advances_state_without_handoff() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        // Recipe already carries the observed version.
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.2"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &StaticBytes(b""), &h, &mut |_| {}).unwrap();
        match outcome {
            Outcome::AlreadyCurrent { observed } => assert_eq!(observed, "v1.2.2"),
            other => panic!("{other:?}"),
        }
        assert_eq!(h.count(), 0);
        let state = load(&e.config.state_root, "repo").unwrap().unwrap();
        assert_eq!(state.last_seen, "v1.2.2");
    }

    /// The hole this closes: before the guard, an observed version
    /// BELOW the recipe's was planned, fetched, staged and filed at the
    /// designer, carrying nothing but a branch-flag annotation. Only
    /// the `--to-version` path ever refused to move a recipe backwards.
    #[test]
    fn submit_once_refuses_a_version_older_than_the_recipe() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        // Recipe is at 1.2.2; upstream reports 1.2.1.
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.1"))]);
        let h = MockHandoff::new();
        let mut lines = Vec::new();
        let outcome =
            submit_once_with(&e, &fetcher, &FailingBytes, &h, &mut |l| lines.push(l.to_string()))
                .unwrap();
        match outcome {
            Outcome::Downgrade { observed, current } => {
                assert_eq!(observed, "v1.2.1");
                assert_eq!(current, "1.2.2");
            }
            other => panic!("{other:?}"),
        }
        // Nothing filed, and nothing even fetched -- FailingBytes would
        // have surfaced a 503 had the guard sat after the artifact.
        assert_eq!(h.count(), 0);
        // last_seen untouched: the row re-checks every poll instead of
        // going quiet on a bad reading.
        assert!(load(&e.config.state_root, "repo").unwrap().is_none());
        assert!(lines.iter().any(|l| l.contains("DOWNGRADE")), "{lines:?}");
    }

    /// A track says WHICH SERIES to follow, never that going backwards
    /// inside one is acceptable -- so it must not suppress the guard the
    /// way it suppresses a branch flag.
    #[test]
    fn a_configured_track_does_not_license_a_downgrade() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.track = Some(version_line::Track::parse("return v.major == 1").unwrap());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.1"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &FailingBytes, &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::Downgrade { .. }), "{outcome:?}");
        assert_eq!(h.count(), 0);
    }

    /// Equal is not a downgrade: the recipe already carrying the
    /// observed version stays already-current (last_seen advances,
    /// quieting the row), which the guard must not steal.
    #[test]
    fn the_downgrade_guard_leaves_an_equal_version_already_current() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.2"))]);
        let h = MockHandoff::new();
        let outcome =
            submit_once_with(&e, &fetcher, &StaticBytes(b""), &h, &mut |_| {}).unwrap();
        assert!(matches!(outcome, Outcome::AlreadyCurrent { .. }), "{outcome:?}");
    }

    /// An unorderable observed version judges nothing -- the downgrade
    /// guard must not be what refuses an rc tag. `bump::plan` is: this
    /// used to submit, having normalized `v1.2.3rc1` to version "1".
    #[test]
    fn an_unorderable_observed_version_is_not_read_as_a_downgrade() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3rc1")), (200, "[]")]);
        let h = MockHandoff::new();
        let err = submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no version to bump to"), "{msg}");
        assert!(!msg.contains("downgrade"), "{msg}");
    }

    /// A refused downgrade must reach the operator, not sit in the
    /// quiet pile: its own outcome kind, and flagged so `status` lists
    /// it beside the other rows wanting a look.
    #[test]
    fn a_refused_downgrade_is_a_flagged_status_row() {
        let (kind, detail, flagged) = outcome_fields(&Ok(Outcome::Downgrade {
            observed: "2.4.9".into(),
            current: "2.5.20".into(),
        }));
        assert_eq!(kind, "downgrade");
        assert!(flagged);
        assert!(detail.contains("2.4.9") && detail.contains("2.5.20"), "{detail}");
    }

    #[test]
    fn submit_once_handoff_failure_leaves_state_untouched() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3")), (200, "[]")]);
        let h = MockHandoff::refusing();
        let err = submit_once_with(&e, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {}).unwrap_err();
        assert!(matches!(err, Error::Handoff { .. }), "{err:?}");
        assert_eq!(h.count(), 1);
        // Untouched state -> the next poll retries the iteration.
        assert_eq!(load(&e.config.state_root, "repo").unwrap(), None);
    }

    #[test]
    fn submit_once_fetch_failure_stops_before_handoff() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3")), (200, "[]")]);
        let h = MockHandoff::new();
        let err = submit_once_with(&e, &fetcher, &FailingBytes, &h, &mut |_| {}).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
        assert_eq!(h.count(), 0);
        assert_eq!(load(&e.config.state_root, "repo").unwrap(), None);
    }

    #[test]
    fn scheduler_writes_a_status_record_per_poll() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let state_root = e.config.state_root.clone();
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.2"))]);
        let h = MockHandoff::new();
        let store = FileStore::new(&state_root);
        s.run_due_with(t0, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {});
        let recs = crate::status::load_all(&state_root).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "repo");
        assert_eq!(recs[0].outcome, "already-current");
        assert_eq!(recs[0].consecutive_failures, 0);
    }

    fn behind_prior(available: &str, since: u64, target: Option<&str>) -> PriorStatus {
        PriorStatus {
            available: Some(available.into()),
            behind_since: Some(since),
            target: target.map(Into::into),
            ..PriorStatus::default()
        }
    }

    fn submitted_result(target: &str) -> Result<Outcome, Error> {
        Ok(Outcome::Submitted {
            observed: "v1.2.3".into(),
            receipt: SubmitReceipt {
                target_id: target.into(),
                candidate_dir: "/c".into(),
                deduped: false,
                reopened: false,
            },
            flag: None,
        })
    }

    #[test]
    fn behind_state_flags_lag_carries_since_and_captures_target() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path()); // recipe version 1.2.2; last_seen v1.2.3
        // The submitting poll: no prior, target captured from the receipt.
        let none = PriorStatus::default();
        let b = behind_state(&e, &submitted_result("01TGT"), Some("v1.2.3"), &none, 1000);
        assert_eq!(b.available.as_deref(), Some("v1.2.3"));
        assert_eq!(b.since, Some(1000));
        assert_eq!(b.target.as_deref(), Some("01TGT"));
        // A later unchanged poll on the same lag carries since + target,
        // so the age accrues and the link survives past the submit poll.
        let prior = behind_prior("v1.2.3", 1000, Some("01TGT"));
        let b = behind_state(&e, &Ok(Outcome::Unchanged), Some("v1.2.3"), &prior, 9999);
        assert_eq!(b.available.as_deref(), Some("v1.2.3"));
        assert_eq!(b.since, Some(1000));
        assert_eq!(b.target.as_deref(), Some("01TGT"));
    }

    #[test]
    fn behind_state_resets_when_a_newer_release_lands() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        // The lagging version moved on (v1.2.3 -> v1.3.0): since resets
        // and the stale target is dropped (no submit this poll).
        let prior = behind_prior("v1.2.3", 1000, Some("01OLD"));
        let b = behind_state(&e, &Ok(Outcome::Unchanged), Some("v1.3.0"), &prior, 9999);
        assert_eq!(b.available.as_deref(), Some("v1.3.0"));
        assert_eq!(b.since, Some(9999));
        assert_eq!(b.target, None);
    }

    #[test]
    fn behind_state_is_none_when_caught_up_or_missing() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path()); // recipe 1.2.2
        let none = Ok(Outcome::Unchanged);
        let empty = PriorStatus::default();
        // No last_seen -> nothing to be behind on.
        let b = behind_state(&e, &none, None, &empty, 1000);
        assert!(b.available.is_none() && b.since.is_none() && b.target.is_none());
        // Recipe matches last_seen -> caught up.
        let b = behind_state(&e, &none, Some("1.2.2"), &empty, 1000);
        assert!(b.available.is_none() && b.since.is_none() && b.target.is_none());
    }

    #[test]
    fn scheduler_records_behind_after_a_submitted_bump() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path()); // recipe version 1.2.2
        let state_root = e.config.state_root.clone();
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();
        // Poll observes a newer release -> Submitted advances last_seen
        // to v1.2.3 while the recipe stays at 1.2.2. GETs: release +
        // tags history (branch check).
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3")), (200, "[]")]);
        let h = MockHandoff::new();
        let store = FileStore::new(&state_root);
        s.run_due_with(t0, &store, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {});
        let rec = crate::status::load(&state_root, "repo").unwrap();
        assert_eq!(rec.outcome, "submitted");
        assert_eq!(rec.available.as_deref(), Some("v1.2.3"));
        assert!(rec.behind_since.is_some());
        assert_eq!(rec.target.as_deref(), Some("01TGT"));
    }

    #[test]
    fn scheduler_status_records_an_error_with_failure_count() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        // No recipe -> Read error after the poll.
        e.config.recipe_dir = dir.path().join("missing");
        std::fs::create_dir_all(dir.path().join("missing")).unwrap();
        let state_root = e.config.state_root.clone();
        e.name = "missing".into();
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();
        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.3"))]);
        let h = MockHandoff::new();
        let store = FileStore::new(&state_root);
        s.run_due_with(t0, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {});
        let recs = crate::status::load_all(&state_root).unwrap();
        assert_eq!(recs[0].outcome, "error");
        assert_eq!(recs[0].consecutive_failures, 1);
    }

    #[test]
    fn sync_adds_updates_removes_and_repolls_changed_slots() {
        let dir = tempdir().unwrap();
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![entry(dir.path())], t0).unwrap(); // "repo", github
        let t1 = t0 + Duration::from_secs(100);

        // repo's backend changed (github -> anitya), plus a new "bash".
        let mut repo_changed = entry(dir.path());
        repo_changed.config.source_kind = SourceKind::ReleaseMonitoringOrg {
            distro: "Fedora".into(),
            package: "repo".into(),
        };
        repo_changed.upstream_note = repo_changed.config.source_kind.provenance();
        let mut bash = entry(dir.path());
        bash.name = "bash".into();
        let rep = s.sync(vec![repo_changed, bash], t1);
        assert_eq!(rep, SyncReport { added: 1, updated: 1, removed: 0 });
        assert!(s.has("repo") && s.has("bash"));
        // The changed slot is due now (t1) so it re-polls with the new backend.
        assert_eq!(s.next_due(), Some(t1));

        // Re-syncing the identical set changes nothing (no spurious re-poll).
        let mut repo_same = entry(dir.path());
        repo_same.config.source_kind = SourceKind::ReleaseMonitoringOrg {
            distro: "Fedora".into(),
            package: "repo".into(),
        };
        repo_same.upstream_note = repo_same.config.source_kind.provenance();
        let mut bash2 = entry(dir.path());
        bash2.name = "bash".into();
        let rep = s.sync(vec![repo_same, bash2], t1 + Duration::from_secs(50));
        assert_eq!(rep, SyncReport::default());

        // Dropping "repo" from the desired set removes its slot (disabled).
        let mut only_bash = entry(dir.path());
        only_bash.name = "bash".into();
        let rep = s.sync(vec![only_bash], t1);
        assert_eq!(rep.removed, 1);
        assert!(!s.has("repo") && s.has("bash"));
    }

    #[test]
    fn sync_repolls_a_row_when_a_version_its_track_reads_is_published() {
        let dir = tempdir().unwrap();
        let t0 = Instant::now();
        let follower = |qtbase: &str| {
            let mut e = entry(dir.path());
            e.track = Some(crate::Track::parse("return v.minor == pkgversion('qtbase').minor").unwrap());
            e.published.insert("qtbase".into(), Ok(qtbase.to_string()));
            e
        };
        let mut s = Scheduler::new(vec![follower("6.11.2")], t0).unwrap();
        s.slots[0].due = t0 + Duration::from_secs(21_600);
        let t1 = t0 + Duration::from_secs(100);
        assert_eq!(s.sync(vec![follower("6.11.2")], t1), SyncReport::default());
        let rep = s.sync(vec![follower("6.12.0")], t1);
        assert_eq!(rep, SyncReport { added: 0, updated: 1, removed: 0 });
        assert_eq!(s.next_due(), Some(t1));
    }

    #[test]
    fn sync_picks_up_unpack_rust_member_and_recipe_dir_changes() {
        let dir = tempdir().unwrap();
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![entry(dir.path())], t0).unwrap();
        let mut e = entry(dir.path());
        e.unpack = Some("return v.raw".into());
        assert_eq!(s.sync(vec![e.clone()], t0).updated, 1);
        e.rust_member = Some("cli".into());
        assert_eq!(s.sync(vec![e.clone()], t0).updated, 1);
        e.config.recipe_dir = dir.path().join("elsewhere/repo");
        assert_eq!(s.sync(vec![e.clone()], t0).updated, 1);
        assert_eq!(s.sync(vec![e], t0), SyncReport::default());
    }

    #[test]
    fn scheduler_rejects_empty_entry_list() {
        let err = Scheduler::new(Vec::new(), Instant::now()).unwrap_err();
        assert!(matches!(err, Error::NoWatches), "{err:?}");
    }

    #[test]
    fn scheduler_runs_due_slots_and_skips_not_due() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let interval = e.config.poll_interval;
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();
        assert_eq!(s.next_due(), Some(t0));

        let fetcher = SeqFetcher::new(&[(200, &release("v1.2.2")), (200, &release("v1.2.2"))]);
        let h = MockHandoff::new();
        let sr = dir.path().join("state");
        let store = FileStore::new(&sr);
        let r = s.run_due_with(t0, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {});
        assert_eq!(r.len(), 1);
        assert!(matches!(r[0].result, Ok(Outcome::AlreadyCurrent { .. })));
        assert_eq!(s.next_due(), Some(t0 + interval));

        // Same instant again: nothing due, fetcher not consumed.
        let r = s.run_due_with(t0, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {});
        assert!(r.is_empty());

        // One interval later it polls again (now Unchanged: state
        // was advanced by the AlreadyCurrent pass).
        let r = s.run_due_with(t0 + interval, &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {});
        assert_eq!(r.len(), 1);
        assert!(matches!(r[0].result, Ok(Outcome::Unchanged)));
    }

    #[test]
    fn scheduler_backs_off_on_failure_capped_then_resets_on_success() {
        let dir = tempdir().unwrap();
        let mut e = entry(dir.path());
        e.config.poll_interval = Duration::from_secs(10);
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();

        // Four consecutive 5xx polls: waits 20, 40, 80, 80 (capped).
        let fetcher = SeqFetcher::new(&[
            (500, ""),
            (500, ""),
            (500, ""),
            (500, ""),
            (200, &release("v1.2.2")),
        ]);
        let h = MockHandoff::new();
        let sr = dir.path().join("state");
        let store = FileStore::new(&sr);
        let mut emit_lines = Vec::new();
        let mut emit = |l: &str| emit_lines.push(l.to_string());

        let mut t = t0;
        for expected_wait in [20u64, 40, 80, 80] {
            let r = s.run_due_with(t, &store, &fetcher, &StaticBytes(b""), &h, &mut emit);
            assert_eq!(r.len(), 1);
            assert!(r[0].result.is_err());
            assert_eq!(s.next_due(), Some(t + Duration::from_secs(expected_wait)));
            t += Duration::from_secs(expected_wait);
        }
        // Success resets the backoff to the plain interval.
        let r = s.run_due_with(t, &store, &fetcher, &StaticBytes(b""), &h, &mut emit);
        assert!(r[0].result.is_ok());
        assert_eq!(s.next_due(), Some(t + Duration::from_secs(10)));

        assert!(
            emit_lines
                .iter()
                .any(|l| l.contains("error:") && l.contains("backing off 80s")),
            "{emit_lines:?}"
        );
    }

    #[test]
    fn scheduler_isolates_failures_between_upstreams() {
        let dir = tempdir().unwrap();
        let mut broken = entry(dir.path());
        broken.name = "broken".into();
        broken.config.recipe_dir = dir.path().join("broken");
        std::fs::create_dir_all(dir.path().join("broken")).unwrap();
        // No recipe.toml in broken/ -> Read error after the poll.
        let healthy = entry(dir.path());

        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![broken, healthy], t0).unwrap();
        let fetcher = SeqFetcher::new(&[
            (200, &release("v1.2.3")),
            (200, &release("v1.2.2")),
        ]);
        let h = MockHandoff::new();
        let sr = dir.path().join("state");
        let store = FileStore::new(&sr);
        let mut lines = Vec::new();
        let r = s.run_due_with(t0, &store, &fetcher, &StaticBytes(b""), &h, &mut |l| {
            lines.push(l.to_string())
        });
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].name, "broken");
        assert!(r[0].result.is_err());
        assert_eq!(r[1].name, "repo");
        assert!(r[1].result.is_ok(), "{:?}", r[1].result);
        assert!(
            lines.iter().any(|l| l.starts_with("broken: error:")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("repo: recipe already at")),
            "{lines:?}"
        );
    }

    #[test]
    fn describe_covers_every_outcome() {
        assert_eq!(describe(&Outcome::Unchanged), "unchanged");
        assert!(
            describe(&Outcome::AlreadyCurrent {
                observed: "v2".into()
            })
            .contains("already at v2")
        );
        let submitted = |deduped, reopened| Outcome::Submitted {
            observed: "v2".into(),
            receipt: SubmitReceipt {
                target_id: "01T".into(),
                candidate_dir: "/c".into(),
                deduped,
                reopened,
            },
            flag: None,
        };
        assert!(describe(&submitted(false, false)).contains("(new)"));
        assert!(describe(&submitted(false, true)).contains("(reopened)"));
        assert!(describe(&submitted(true, false)).contains("(deduped)"));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let i = Duration::from_secs(100);
        assert_eq!(backoff(i, 1), Duration::from_secs(200));
        assert_eq!(backoff(i, 2), Duration::from_secs(400));
        assert_eq!(backoff(i, 3), Duration::from_secs(800));
        assert_eq!(backoff(i, 9), Duration::from_secs(800));
    }

    // ---- regeneration ----

    fn prior_with(base_hash: Option<&str>, base_release: Option<u32>, regen: bool) -> PriorStatus {
        PriorStatus {
            target: Some("01TGT".into()),
            base_recipe_hash: base_hash.map(Into::into),
            base_release,
            regenerate_requested: regen,
            ..PriorStatus::default()
        }
    }

    #[test]
    fn regenerate_reason_manual_honored_without_fork_point() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        // No fork point, no manual request -> nothing to do.
        assert_eq!(regenerate_reason(&e, &prior_with(None, None, false)), None);
        // A manual request with a target in flight fires even for a
        // candidate filed before staleness tracking (no fork point).
        assert_eq!(
            regenerate_reason(&e, &prior_with(None, None, true)),
            Some("manual request")
        );
        // ...but a manual request with no target has nothing to act on.
        let mut no_target = prior_with(None, None, true);
        no_target.target = None;
        assert_eq!(regenerate_reason(&e, &no_target), None);
    }

    #[test]
    fn regenerate_reason_manual_then_stale_then_clean() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let current = bump::recipe_body_hash(&e.config.recipe_dir).unwrap();
        // Manual request wins regardless of body match.
        assert_eq!(
            regenerate_reason(&e, &prior_with(Some(&current), Some(1), true)),
            Some("manual request")
        );
        // A moved canonical body is stale.
        assert_eq!(
            regenerate_reason(&e, &prior_with(Some("stale"), Some(1), false)),
            Some("stale base recipe")
        );
        // Matching body, no manual request -> poll as usual.
        assert_eq!(
            regenerate_reason(&e, &prior_with(Some(&current), Some(1), false)),
            None
        );
    }

    fn inflight_db(e: &WatchEntry, base_release: u32) -> crate::db::Db {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.insert_if_absent(&crate::db::UpstreamRow::discovered(
            "repo",
            e.config.recipe_dir.display().to_string(),
            crate::db::WatchState::Watched,
            "github",
            Some("owner/repo".into()),
            None,
            "now",
        ))
        .unwrap();
        db.set_last_seen("repo", "1.2.3").unwrap();
        let h = bump::recipe_body_hash(&e.config.recipe_dir).unwrap();
        db.record_candidate_base("repo", &h, base_release).unwrap();
        // The behind-tracking records the designer target the candidate
        // lives at; the regenerate gate reads it back.
        db.record_status(
            "repo",
            &crate::db::StatusUpdate {
                last_poll: 1,
                outcome: "submitted",
                detail: "",
                flagged: false,
                consecutive_failures: 0,
                available: Some("1.2.3"),
                behind_since: Some(1),
                target: Some("01TGT"),
            },
        )
        .unwrap();
        db
    }

    #[test]
    fn regenerate_resubmits_at_next_release_when_target_in_review() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = inflight_db(&e, 3);
        let store = crate::db::DbStore::new(&db);
        db.request_regenerate("repo").unwrap();
        let prior = store.prior_status("repo");
        let h = MockHandoff::with_target_state("proposed");
        let fetcher = SeqFetcher::new(&[(200, "[]")]);
        let out = regenerate(
            &e, &prior, "manual request", &store, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {},
        )
        .unwrap();
        assert!(matches!(out, Some(Outcome::Submitted { .. })));
        // Re-emitted the in-flight version at base_release + 1.
        let staged = std::fs::read_to_string(h.last().recipe_dir.join("recipe.toml")).unwrap();
        assert!(staged.contains("version = \"1.2.3\""), "{staged}");
        assert!(staged.contains("release = 4"), "{staged}");
        // The fork point advanced and the manual flag cleared.
        let row = db.get("repo").unwrap().unwrap();
        assert_eq!(row.base_release, Some(4));
        assert!(!row.regenerate_requested);
    }

    #[test]
    fn manual_regenerate_of_a_pre_tracking_candidate_uses_live_release() {
        // The deploy case: an in-flight candidate filed before staleness
        // tracking -- no base_recipe_hash, no base_release. A manual
        // request must still fire, re-emitting at the live designer
        // release + 1 (not a stale guess).
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = crate::db::Db::open_in_memory().unwrap();
        db.insert_if_absent(&crate::db::UpstreamRow::discovered(
            "repo",
            e.config.recipe_dir.display().to_string(),
            crate::db::WatchState::Watched,
            "github",
            Some("owner/repo".into()),
            None,
            "now",
        ))
        .unwrap();
        db.set_last_seen("repo", "1.2.3").unwrap();
        db.request_regenerate("repo").unwrap();
        db.record_status(
            "repo",
            &crate::db::StatusUpdate {
                last_poll: 1,
                outcome: "submitted",
                detail: "",
                flagged: false,
                consecutive_failures: 0,
                available: Some("1.2.3"),
                behind_since: Some(1),
                target: Some("01TGT"),
            },
        )
        .unwrap();
        let store = crate::db::DbStore::new(&db);
        let prior = store.prior_status("repo");
        assert_eq!(prior.base_recipe_hash, None);
        assert_eq!(prior.base_release, None);
        // Designer reports the in-flight candidate at release 2.
        let h = MockHandoff::with_target("proposed", 2);
        let fetcher = SeqFetcher::new(&[(200, "[]")]);
        let out = regenerate(
            &e, &prior, "manual request", &store, &fetcher, &StaticBytes(b"t"), &h, &mut |_| {},
        )
        .unwrap();
        assert!(matches!(out, Some(Outcome::Submitted { .. })));
        let staged = std::fs::read_to_string(h.last().recipe_dir.join("recipe.toml")).unwrap();
        // Re-emitted at live release (2) + 1, not the base_release default.
        assert!(staged.contains("release = 3"), "{staged}");
        let row = db.get("repo").unwrap().unwrap();
        assert_eq!(row.base_release, Some(3));
        assert!(!row.regenerate_requested);
    }

    #[test]
    fn regenerate_skips_and_clears_flag_when_target_not_in_review() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = inflight_db(&e, 3);
        let store = crate::db::DbStore::new(&db);
        db.request_regenerate("repo").unwrap();
        let prior = store.prior_status("repo");
        // A promoted target must never be re-emitted over.
        let h = MockHandoff::with_target_state("promoted");
        let fetcher = SeqFetcher::new(&[]);
        let out = regenerate(
            &e, &prior, "manual request", &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {},
        )
        .unwrap();
        // Not applicable -> the caller polls instead; the row must not be
        // parked on a permanent Unchanged.
        assert!(out.is_none(), "{out:?}");
        assert_eq!(h.count(), 0, "no submission to a promoted target");
        // The manual request is consumed so it does not loop forever.
        assert!(!db.get("repo").unwrap().unwrap().regenerate_requested);
        // The fork point is dropped: a promoted target's recorded hash can
        // only diverge from the canonical body from here on, and keeping it
        // would send this row back down the regenerate branch every tick.
        let row = db.get("repo").unwrap().unwrap();
        assert_eq!(row.base_recipe_hash, None);
        assert_eq!(row.base_release, None);
    }

    #[test]
    fn regenerate_skips_when_no_target_recorded() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = inflight_db(&e, 3);
        let store = crate::db::DbStore::new(&db);
        let mut prior = store.prior_status("repo");
        prior.target = None;
        prior.regenerate_requested = true;
        let h = MockHandoff::with_target_state("proposed");
        let fetcher = SeqFetcher::new(&[]);
        let out = regenerate(
            &e, &prior, "manual request", &store, &fetcher, &StaticBytes(b""), &h, &mut |_| {},
        )
        .unwrap();
        assert!(out.is_none(), "{out:?}");
        assert_eq!(h.count(), 0);
    }

    /// The regression the live DB was sitting in: 103 watched rows carried
    /// a fork point whose target had left review, so every tick took the
    /// regenerate branch, skipped, and reported Unchanged without ever
    /// reaching the upstream. The kernel row was one of them -- pinned at
    /// last_seen 7.1.5 while 7.1.10 shipped.
    #[test]
    fn a_stale_fork_point_does_not_park_the_row_off_the_poll_path() {
        let dir = tempdir().unwrap();
        let e = entry(dir.path());
        let db = inflight_db(&e, 3);
        let store = crate::db::DbStore::new(&db);
        let h = MockHandoff::with_target_state("promoted");
        // The canonical body moved after the candidate was filed -- the
        // ordinary aftermath of a promotion.
        db.record_candidate_base("repo", "a-hash-from-before-the-promotion", 3)
            .unwrap();

        // Tick one: the fork point is stale, the target is gone.
        let prior = store.prior_status("repo");
        assert!(prior.base_recipe_hash.is_some());
        assert_eq!(
            regenerate_reason(&e, &prior),
            Some("stale base recipe"),
            "precondition: the row would take the regenerate branch"
        );
        let out = regenerate(
            &e, &prior, "stale base recipe", &store, &SeqFetcher::new(&[]),
            &StaticBytes(b""), &h, &mut |_| {},
        )
        .unwrap();
        assert!(out.is_none(), "falls through to a real poll");

        // Tick two: the branch is not taken at all any more.
        let prior = store.prior_status("repo");
        assert_eq!(regenerate_reason(&e, &prior), None);
    }

    fn tick_registry(root: &std::path::Path) {
        let d = root.join("rhash");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("recipe.toml"),
            "[recipe]\nname=\"rhash\"\nversion=\"1.4.6\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/v1.4.6.tar.gz\"\nsha256=\"0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("registry.toml"), "[registry]\nname=\"base\"\n\n[[recipe]]\npath = \"rhash\"\n").unwrap();
    }

    fn tick_topology(path: &std::path::Path, root: &std::path::Path, watch: bool) {
        std::fs::write(
            path,
            format!(
                "[[registries]]\nname = \"base\"\nlocal_path = \"{}\"\nclosure = \"base-bumps\"\n\n\
                 [[stage_repos]]\nrealizes = \"base\"\nprimary = true\nwatch_upstream = {watch}\n",
                root.display()
            ),
        )
        .unwrap();
    }

    fn tick_defaults(closure: &str) -> ServiceDefaults {
        ServiceDefaults {
            closure: closure.into(),
            registry_closures: std::collections::BTreeMap::new(),
            poll_interval: Duration::from_secs(3600),
            work_root: PathBuf::from("/var/lib/uw"),
            topology: None,
        }
    }

    #[test]
    fn an_empty_root_set_idles_and_says_so_once() {
        let db = Db::open_in_memory().unwrap();
        let mut t = TickState::new(&tick_defaults("c"));
        let mut lines = Vec::new();
        for _ in 0..2 {
            reconcile_tick(&db, &WatchRoots::Fixed(Vec::new()), &mut t, Duration::from_secs(60), &mut |l| {
                lines.push(l.to_string())
            });
        }
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("idle"), "{lines:?}");
        assert!(t.scheduler.next_due().is_none());
    }

    #[test]
    fn a_topology_tick_schedules_routes_and_survives_an_unreadable_topology() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("base");
        tick_registry(&root);
        let topo = dir.path().join("dispatch.toml");
        tick_topology(&topo, &root, true);
        let roots = WatchRoots::Topology(topo.clone());
        let db = Db::open_in_memory().unwrap();
        let mut t = TickState::new(&tick_defaults(""));
        let every = Duration::from_secs(60);
        reconcile_tick(&db, &roots, &mut t, every, &mut |_| {});
        assert!(t.scheduler.has("rhash"));
        assert_eq!(t.defaults.closure, "base-bumps");

        std::fs::remove_file(&topo).unwrap();
        reconcile_tick(&db, &roots, &mut t, every, &mut |_| {});
        assert!(t.scheduler.has("rhash"), "an unreadable topology keeps the previous set");

        tick_topology(&topo, &root, false);
        let mut lines = Vec::new();
        reconcile_tick(&db, &roots, &mut t, every, &mut |l| lines.push(l.to_string()));
        assert!(t.scheduler.next_due().is_none());
        assert!(lines.iter().any(|l| l.contains("idle")), "{lines:?}");
    }

    #[test]
    fn an_explicit_closure_wins_over_the_topology_one() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("base");
        tick_registry(&root);
        let topo = dir.path().join("dispatch.toml");
        tick_topology(&topo, &root, true);
        let db = Db::open_in_memory().unwrap();
        let mut t = TickState::new(&tick_defaults("explicit"));
        reconcile_tick(&db, &WatchRoots::Topology(topo), &mut t, Duration::from_secs(60), &mut |_| {});
        assert_eq!(t.defaults.closure, "explicit");
        assert_eq!(t.defaults.registry_closures.get("base").map(String::as_str), Some("base-bumps"));
    }

    #[test]
    fn a_failing_reconcile_is_reported_not_fatal() {
        let dir = tempdir().unwrap();
        let db = Db::open_in_memory().unwrap();
        let mut t = TickState::new(&tick_defaults("c"));
        let mut lines = Vec::new();
        reconcile_tick(
            &db,
            &WatchRoots::Fixed(vec![dir.path().join("no-registry")]),
            &mut t,
            Duration::from_secs(60),
            &mut |l| lines.push(l.to_string()),
        );
        assert!(lines.iter().any(|l| l.starts_with("reconcile failed")), "{lines:?}");
    }

    #[test]
    fn the_reconcile_clock_is_due_from_its_start_until_armed() {
        let t0 = Instant::now();
        let every = Duration::from_secs(60);
        let mut c = ReconcileClock::new(every, t0);
        assert!(c.due(t0));
        c.arm(t0);
        assert!(!c.due(t0));
        assert!(!c.due(t0 + every - Duration::from_millis(1)));
        assert!(c.due(t0 + every));
    }

    #[test]
    fn the_watch_loop_sleeps_until_the_earlier_of_a_poll_and_a_reconcile() {
        let t0 = Instant::now();
        let mut c = ReconcileClock::new(Duration::from_secs(60), t0);
        c.arm(t0);
        assert_eq!(c.sleep_for(None, t0), Duration::from_secs(60));
        assert_eq!(c.sleep_for(Some(t0 + Duration::from_secs(5)), t0), Duration::from_secs(5));
        assert_eq!(c.sleep_for(Some(t0 + Duration::from_secs(90)), t0), Duration::from_secs(60));
        assert_eq!(c.sleep_for(Some(t0), t0 + Duration::from_secs(1)), Duration::ZERO);
        assert_eq!(c.sleep_for(None, t0 + Duration::from_secs(61)), Duration::ZERO);
    }

    #[test]
    fn the_watch_loop_reconciles_before_it_polls() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let db = Db::open_in_memory().unwrap();
            let h = MockHandoff::new();
            let r = watch_db(
                &db,
                &WatchRoots::Fixed(Vec::new()),
                &tick_defaults("c"),
                Duration::from_secs(3600),
                &h,
                &mut |l| {
                    tx.send(l.to_string()).unwrap();
                    panic!("stop the loop");
                },
            );
            drop(r);
        });
        let line = rx.recv_timeout(Duration::from_secs(5)).expect("watch_db must run a reconcile tick");
        assert!(line.contains("idle"), "{line}");
    }

    #[test]
    fn a_reconcile_tick_reports_a_change_once() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("base");
        tick_registry(&root);
        let roots = WatchRoots::Fixed(vec![root]);
        let db = Db::open_in_memory().unwrap();
        let mut t = TickState::new(&tick_defaults("c"));
        let every = Duration::from_secs(60);
        let mut first = Vec::new();
        reconcile_tick(&db, &roots, &mut t, every, &mut |l| first.push(l.to_string()));
        assert!(first.iter().any(|l| l.starts_with("reconcile: 1 scanned, 1 new")), "{first:?}");
        let mut second = Vec::new();
        reconcile_tick(&db, &roots, &mut t, every, &mut |l| second.push(l.to_string()));
        assert!(second.is_empty(), "{second:?}");
    }

    #[test]
    fn a_rust_plan_that_collided_is_described_and_flagged() {
        let partial = Outcome::Planned {
            observed: "v2.0.0".into(),
            planned: 3,
            submitted: 1,
        };
        let (kind, detail, flagged) = outcome_fields(&Ok(partial));
        assert_eq!(kind, "planned");
        assert!(flagged);
        assert_eq!(
            detail,
            "v2.0.0 -> rust_plan filed 1/3 crate(s); 2 crate(s) collided (version pinned elsewhere); last_seen advanced"
        );
        let whole = Outcome::Planned {
            observed: "v2.0.0".into(),
            planned: 3,
            submitted: 3,
        };
        let (_, detail, flagged) = outcome_fields(&Ok(whole));
        assert!(!flagged);
        assert_eq!(detail, "v2.0.0 -> rust_plan filed 3/3 crate(s); last_seen advanced");
    }

    #[test]
    fn the_series_summary_shows_the_five_newest_series() {
        let history: Vec<String> = (1..=7)
            .flat_map(|m| (0..3).map(move |p| format!("1.{m}.{p}")))
            .collect();
        let ev = branch::assess("9.0.0", "1.7.2", &history).unwrap();
        assert_eq!(
            summarize_series(&ev),
            "1.7->1.7.2 (x3), 1.6->1.6.2 (x3), 1.5->1.5.2 (x3), 1.4->1.4.2 (x3), 1.3->1.3.2 (x3)"
        );
    }

    #[test]
    fn a_workspace_member_plan_names_the_member_it_picked() {
        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        let bytes = VecBytes(tarball_of(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"ca-trust\", \"other\"]\n"),
            ("Cargo.lock", "# lock\n"),
            ("ca-trust/Cargo.toml", "[package]\nname = \"ca-trust\"\n"),
            ("other/Cargo.toml", "[package]\nname = \"other\"\n"),
        ]));
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let h = MockHandoff::new();
        let mut lines = Vec::new();
        submit_once_with(&e, &fetcher, &bytes, &h, &mut |l| lines.push(l.to_string())).unwrap();
        assert!(h.last_plan().app_dir.ends_with("ca-trust"));
        assert!(lines.iter().any(|l| l.starts_with("member:   ca-trust ")), "{lines:?}");

        let dir = tempdir().unwrap();
        let e = root_entry(dir.path());
        let fetcher = SeqFetcher::new(&[(200, &release("v2.0.0"))]);
        let mut lines = Vec::new();
        submit_once_with(&e, &fetcher, &VecBytes(make_tarball(true)), &h, &mut |l| {
            lines.push(l.to_string())
        })
        .unwrap();
        assert!(!lines.iter().any(|l| l.starts_with("member:")), "{lines:?}");
    }

    fn refused_github_cfg(base: &std::path::Path) -> WatchConfig {
        WatchConfig {
            upstream_url: "http://127.0.0.1:1".into(),
            ..github_cfg(base)
        }
    }

    #[test]
    fn the_real_transport_wrappers_poll_through_ureq() {
        let dir = tempdir().unwrap();
        let cfg = refused_github_cfg(dir.path());
        assert!(matches!(observe(&cfg), Err(Error::Http { .. })));
        assert!(matches!(poll_once(&cfg), Err(Error::Http { .. })));
        let ev = assess_bump(&cfg, "3.0.0", "2.0.0").expect("a downgrade needs no history");
        assert_eq!(ev.anomaly, branch::Anomaly::Downgrade);
        assert!(ev.series_summary.is_empty());

        let mut e = entry(dir.path());
        e.config = refused_github_cfg(dir.path());
        let t0 = Instant::now();
        let mut s = Scheduler::new(vec![e], t0).unwrap();
        let state_root = dir.path().join("state");
        let store = FileStore::new(&state_root);
        let r = s.run_due(t0, &store, &MockHandoff::new(), &mut |_| {});
        assert_eq!(r.len(), 1);
        assert!(matches!(r[0].result, Err(Error::Http { .. })), "{:?}", r[0].result);
    }

    #[test]
    fn an_anitya_fallback_breaks_a_name_tie_on_the_recipe_source_host() {
        let dir = tempdir().unwrap();
        let rd = dir.path().join("wget");
        std::fs::create_dir_all(&rd).unwrap();
        std::fs::write(
            rd.join("recipe.toml"),
            "[recipe]\nname = \"wget\"\nversion = \"1.0\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://ftp.gnu.org/gnu/wget/wget-1.0.tar.gz\"\nsha256 = \"0\"\n",
        )
        .unwrap();
        let cfg = WatchConfig {
            source_kind: SourceKind::ReleaseMonitoringOrg {
                distro: "Fedora".into(),
                package: "wget".into(),
            },
            upstream_url: "https://release-monitoring.org".into(),
            recipe_dir: rd,
            state_root: dir.path().join("state"),
            poll_interval: Duration::from_secs(60),
        };
        let projects = r#"{"items": [
            {"name": "wget", "homepage": "https://crates.io/crates/wget", "stable_versions": ["0.9"]},
            {"name": "wget", "homepage": "https://www.gnu.org/software/wget/", "stable_versions": ["1.25"]}
        ]}"#;
        let fetcher = SeqFetcher::new(&[(200, r#"{"items": []}"#), (200, projects)]);
        let v = poll_once_with(&cfg, &fetcher).unwrap().unwrap();
        assert_eq!(v.raw, "1.25");
    }
}
