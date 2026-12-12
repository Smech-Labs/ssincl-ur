//! The design loop: pick pending targets, dispatch scratch builds, and
//! file a promotion proposal on a pass or a block on a failure.

use registry_layout::RegistryLayout;
use std::path::{Path, PathBuf};
use std::time::Duration;

use autobuilder_api::{ArtifactRef, BuildMode, CheckCounts, Job, JobId, JobState};
use serde_json::json;

use crate::config::Config;
use crate::dispatcher::{DispatcherClient, is_terminal};
use crate::error::Error;
use crate::id::{AttemptId, BlockId, ClosureId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;

/// Result of a single scratch dispatch. Carries everything the
/// runner needs to write the attempt's terminal state into the
/// journal: classifier verdict, an excerpt suitable for the
/// `attempts.error_excerpt` column on failure, the published
/// artefact list (manifest-scan reads these), and the absolute
/// path to the worker subprocess's combined stdout+stderr log.
#[derive(Debug, Clone)]
struct DispatchOutcome {
    verdict: AttemptVerdict,
    error_excerpt: Option<String>,
    artifacts: Vec<ArtifactRef>,
    log_path: Option<String>,
    /// Package-check result the dispatcher recorded for this build, to
    /// be mirrored into build_metrics. None when no suite ran. Carried
    /// with the N-V-R/arch needed to key the mirror.
    check: Option<CheckCounts>,
    version: String,
    release: u64,
    arch: String,
}

/// The version-release an attempt actually built -- the "to" half of a
/// proposal's version vector. Read off the finished build rather than
/// off the candidate recipe, so it reports what was produced.
struct BuiltNvr<'a> {
    version: &'a str,
    release: u64,
}

impl BuiltNvr<'_> {
    fn nvr(&self) -> String {
        if self.version.is_empty() {
            // The dispatcher reported no artifacts to read a version
            // off. Rare, and never worth a fabricated number.
            return "(unknown)".to_string();
        }
        format!("{}-{}", self.version, self.release)
    }
}

/// Whether a dropped capability in `namespace` auto-seeds consumer rebuilds.
/// `rustlib` is detected and gated at promotion but never seeded: its cascade
/// cannot converge in one pass, and each intermediate state leaves the
/// promoted set internally inconsistent (docs/design/abi-rebuild.md, "Rust:
/// detect, do not auto-seed").
fn seeds_rebuild(namespace: &str) -> bool {
    matches!(namespace, "soname" | "perlapi")
}

/// The capability vector behind an ABI cascade: what `provider` stopped
/// providing, paired with what replaced it under the same base key
/// (`libhogweed.so.6 -> libhogweed.so.8`, `rustlib:serde@9f3a1c ->
/// serde@4be201`). A drop with no replacement prints the removed cap
/// alone. Caps beyond the first two are elided -- this is a rationale
/// cell, and the full set is in the cascade's stderr line.
fn abi_cause(diff: &autobuilder_rebuild::AbiDiff, provider: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for removed in diff.caps_removed.iter().take(2) {
        let replacement = diff
            .caps_added
            .iter()
            .find(|added| added.base_key() == removed.base_key());
        parts.push(match replacement {
            Some(new) => format!("{} -> {}", removed.wire(), new.wire()),
            None => format!("{} dropped", removed.wire()),
        });
    }
    if diff.caps_removed.len() > 2 {
        parts.push(format!("+{} more", diff.caps_removed.len() - 2));
    }
    format!("{} from {provider}", parts.join(", "))
}

const ORPHAN_NO_RUN_ID: &str = "orphaned: designer restarted before the dispatcher run-id was persisted";

/// One scratch build the runner has submitted but not yet
/// finalized. The concurrent scheduler keeps up to
/// `max_parallel_targets` of these in flight at once; the serial
/// `run_once` path holds exactly one.
struct InFlight {
    target: Target,
    attempt_id: AttemptId,
    budget_class: String,
    recipe_path: PathBuf,
    job_id: JobId,
    /// Start of the current run of transient poll failures.
    failing_since: Option<std::time::Instant>,
}

/// Result of starting a target. Either a live build to wait on,
/// or an already-terminal `Step` for targets that never reached
/// dispatch (no recipe_path) or whose submit errored.
enum BeginOutcome {
    InFlight(Box<InFlight>),
    Done(Step),
}

/// Scratch builds recovered at startup by
/// [`Runner::reconcile_inflight`]: the still-live ones are carried
/// as `inflight` to seed the scheduler (they are NOT waited on here,
/// so a long build like gcc no longer blocks the parallel loop from
/// filling its other slots); `reset` counts targets returned to
/// `pending` because their job could not be reconnected. Opaque to
/// callers -- `len` / `is_empty` exist only for startup logging.
#[derive(Default)]
pub struct Reconciled {
    inflight: Vec<InFlight>,
    reset: usize,
}

impl Reconciled {
    pub fn len(&self) -> usize {
        self.inflight.len() + self.reset
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
use crate::manifest_scan;
use crate::model::{AttemptVerdict, BlockKind, TargetState};
use crate::rows::{Closure, NewAttempt, NewBlock, NewBuildMetric, NewProposal, Target};

/// Outcome of one iteration of the loop.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// No pending targets across any active closure -- nothing to do.
    Idle,
    /// Designer dispatched a build that succeeded; a promotion
    /// proposal was created.
    Proposed { target_id: TargetId, proposal_id: ProposalId },
    /// Designer dispatched a build that failed; a block was opened.
    Failed { target_id: TargetId, block_id: BlockId },
    /// The seed has no `recipe_path` and designer can't generate
    /// recipes yet -- a `dep_inference_uncertain` block was opened.
    NeedRecipePath { target_id: TargetId, block_id: BlockId },
    /// A build-dep that is a peer member of this closure has not
    /// published the N-V-R designer would pin it to (its declared
    /// recipe N-V-R ran ahead of its last build). Rather than dispatch
    /// a build whose sysroot would silently drop that dep, a
    /// `WaitingOnTarget` block holds this target until the peer passes.
    HeldOnPeer { target_id: TargetId, block_id: BlockId },
}

/// One unbacked build-dep pin, classified by whether anything will ever
/// back it. The distinction is what keeps a wait from being eternal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PinBacking {
    /// A live closure member is going to publish this exact N-V-R, so a
    /// `WaitingOnTarget` hold on it auto-resolves when it proposes.
    Awaiting(TargetId),
    /// Nothing in this closure will: no member owns the name, the one that
    /// does is abandoned, or it is going to publish a different N-V-R.
    /// Carries the reason, for the block detail.
    Unbackable(String),
}

/// Counters across a multi-step `run_until_idle`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub iterations: u32,
    pub proposed: u32,
    pub failed: u32,
    pub need_recipe_path: u32,
    pub held_on_peer: u32,
}

impl std::ops::AddAssign for RunSummary {
    fn add_assign(&mut self, o: Self) {
        self.iterations += o.iterations;
        self.proposed += o.proposed;
        self.failed += o.failed;
        self.need_recipe_path += o.need_recipe_path;
        self.held_on_peer += o.held_on_peer;
    }
}

/// Polling cadence + optional per-build wait budget. Driven
/// from `Config` but overridable in tests.
///
/// `per_build_budget` is None in production: the dispatcher owns
/// the build-side timeout (pkg-build's `PHASE_TIMEOUT` plus the
/// dispatcher's job state machine), and designer just waits for
/// the dispatcher to report a terminal state. A redundant
/// designer-side cap was the previous shape and it surfaced as
/// false "waited too long" blocks on legitimately slow recipes
/// (gcc serial build). Tests set a short Some(d) for fast loops.
#[derive(Debug, Clone)]
pub struct LoopParams {
    pub poll_interval: Duration,
    pub per_build_budget: Option<Duration>,
    /// Polled from the runner's wait loops so SIGTERM / SIGINT
    /// can break out promptly. Default `|| false` makes the
    /// check a no-op for tests and one-shot CLI paths; the
    /// long-lived `designer run --watch` binary swaps in
    /// `crate::wake::should_exit`. Holding the signal-check as
    /// an injectable function pointer rather than reading the
    /// global directly keeps parallel unit tests of the loops
    /// isolated from each other's flag manipulation.
    pub exit_check: fn() -> bool,
}

impl Default for LoopParams {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(2),
            per_build_budget: None,
            exit_check: || false,
        }
    }
}

/// Long-lived loop driver.
pub struct Runner {
    pub journal: Journal,
    pub dispatcher: DispatcherClient,
    pub dirs: DataDirs,
    pub config: Config,
    pub params: LoopParams,
    pub topology: TopologyCache,
}

/// The last topology fetched, answered when a fetch fails: an empty set
/// mid-tick would write a pin map with no base pointers.
#[derive(Default)]
pub struct TopologyCache {
    last: std::sync::Mutex<Option<crate::decision::TopologyView>>,
    registries: std::sync::Mutex<Option<Vec<(String, PathBuf)>>>,
}

impl TopologyCache {
    /// A cache already holding `view`, answered while the dispatcher is
    /// unreachable.
    pub fn seeded(view: crate::decision::TopologyView) -> Self {
        Self { last: std::sync::Mutex::new(Some(view)), ..Self::default() }
    }
}

impl Runner {
    /// Open the journal, resolve the dispatcher token, and ready a
    /// runner against `<data-dir>/`. The config file must exist; use
    /// `designer init` to create one.
    ///
    /// `config.dispatcher_socket` may be absolute or relative.
    /// Relative paths are resolved against the *current working
    /// directory*, matching how the dispatcher itself interprets its
    /// own config. `designer init` writes the absolute deployment-layout
    /// path, so this only matters for a hand-edited config.
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self, Error> {
        let dirs = DataDirs::at(data_dir);
        let config = Config::read(&dirs.config_path)?;
        let journal = Journal::open_or_init(&dirs.journal_path)?;
        let socket_path = PathBuf::from(&config.dispatcher_socket);
        let dispatcher =
            DispatcherClient::from_token_source(socket_path, &config.dispatcher_token)?;
        let runner = Self {
            journal,
            dispatcher,
            dirs,
            config,
            params: LoopParams::default(),
            topology: TopologyCache::default(),
        };
        runner.refresh_topology();
        Ok(runner)
    }

    /// Fetch the topology and re-run the reconcile sweep when its registry
    /// list changed, so a topology edit is followed without a restart.
    pub fn refresh_topology(&self) {
        let Ok(view) = self.dispatcher.layout() else {
            return;
        };
        let set = self.config.registry_set_with(Some(&view));
        let now: Vec<(String, PathBuf)> =
            set.roots().map(|(n, p)| (n.to_string(), p.to_path_buf())).collect();
        *self.topology.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(view);
        let mut seen = self.topology.registries.lock().unwrap_or_else(|e| e.into_inner());
        if seen.as_ref() == Some(&now) {
            return;
        }
        if seen.is_some() {
            let names: Vec<&str> = now.iter().map(|(n, _)| n.as_str()).collect();
            eprintln!("designer run: topology registries now [{}]", names.join(", "));
        }
        crate::reconcile::reconcile_and_log(&self.journal, &set, "designer run");
        *seen = Some(now);
    }

    /// Process one pending target, if there is one. Returns
    /// [`Step::Idle`] when there's nothing pending in any active
    /// closure.
    ///
    /// Before picking a target, drains any outstanding replay
    /// verdicts (attempts injected by designer-mcp's
    /// `attempt_replay`) so the runner's view of the journal is
    /// up-to-date. Dispatcher failures during the drain are
    /// swallowed -- they don't block the main loop.
    pub fn run_once(&self) -> Result<Step, Error> {
        let _ = self.poll_replay_verdicts();
        self.sweep_blocks();
        let Some((_, target)) = self.pick_next_target()? else {
            return Ok(Step::Idle);
        };
        self.process_target(&target)
    }

    /// Loop until every active closure runs dry. Stops on any error
    /// from a journal write; a dispatcher error on one build becomes a
    /// `novel_failure` block on its target (after the transient grace,
    /// for a poll) and the loop continues.
    ///
    /// Keeps up to `config.max_parallel_targets` scratch builds in
    /// flight at once. Each fill pulls fresh `pending` targets and
    /// submits them without waiting; the wait phase polls every
    /// in-flight build and finalizes the ones that reached a
    /// terminal state, then loops back to refill. The wait phase
    /// also loops back to refill whenever a slot is merely idle --
    /// not only when a build finishes -- so a long build holding one
    /// slot never strands the rest while fresh targets appear (an
    /// operator resuming a closure or seeding via designer-mcp, a dep
    /// that unblocked). At `max_parallel_targets == 1` this is exactly
    /// the old serial shape (one submit, one wait, repeat).
    ///
    /// Inter-target ordering is preserved by the journal, not here:
    /// a target waiting on a dependency is `blocked`, not `pending`,
    /// so `pick_next_target` never hands it out. Parallelism only
    /// ever runs targets that are simultaneously `pending` (mutually
    /// independent).
    pub fn run_until_idle(&self) -> Result<RunSummary, Error> {
        self.run_until_idle_seeded(Reconciled::default())
    }

    /// `run_until_idle`, but the scheduler starts with the in-flight
    /// builds recovered by [`Runner::reconcile_inflight`] already
    /// occupying slots. The fill loop tops up the remaining slots up
    /// to `max_parallel_targets`, so a reattached gcc build runs
    /// concurrently with fresh pending targets instead of blocking
    /// them. `reconciled.reset` targets are already back in `pending`
    /// and get picked up by the fill loop in the normal way.
    pub fn run_until_idle_seeded(&self, reconciled: Reconciled) -> Result<RunSummary, Error> {
        let cap = self.config.max_parallel_targets.max(1) as usize;
        let mut summary = RunSummary::default();
        let mut inflight: Vec<InFlight> = reconciled.inflight;
        loop {
            // Honour SIGTERM / SIGINT promptly even if there are still
            // in-flight builds. The journal already persists their
            // 'building' state; the next startup's reconcile_inflight
            // picks them back up cleanly, so an early return here is
            // just the documented crash-tolerance contract.
            if (self.params.exit_check)() {
                return Ok(summary);
            }
            while inflight.len() < cap {
                let Some((_cid, target)) = self.pick_next_target()? else {
                    break;
                };
                match self.begin_target(&target)? {
                    BeginOutcome::InFlight(f) => inflight.push(*f),
                    BeginOutcome::Done(step) => self.tally(&mut summary, &step),
                }
            }
            if inflight.is_empty() {
                return Ok(summary);
            }
            // Wait phase: sweep every in-flight build, finalize each
            // one that's terminal, and loop back to refill once at
            // least one slot frees up. A get_job error that outlasts the
            // transient grace (or a 404) settles that single target and
            // frees the slot, never crashing the whole loop.
            loop {
                if (self.params.exit_check)() {
                    return Ok(summary);
                }
                let mut freed = false;
                let mut i = 0;
                while i < inflight.len() {
                    let step = match self.poll_inflight(&mut inflight[i]) {
                        Ok(None) => {
                            i += 1;
                            continue;
                        }
                        Ok(Some(outcome)) => {
                            let f = inflight.swap_remove(i);
                            self.finalize_attempt(f, outcome)?
                        }
                        Err(e) => {
                            let f = inflight.swap_remove(i);
                            self.settle_poll_error(&f, e)?
                        }
                    };
                    self.tally(&mut summary, &step);
                    freed = true;
                }
                if freed {
                    break;
                }
                // No slot freed this sweep. Sleep one interval, then if
                // a slot is idle break back to the fill phase: a long
                // build must not strand the idle slots while fresh
                // targets appear (an operator resuming a closure or
                // seeding via designer-mcp on the same journal, a dep
                // that just unblocked). Without this the wait loop only
                // refills when a build finishes, so a single long build
                // pins throughput to one slot while work waits in
                // another closure.
                std::thread::sleep(self.params.poll_interval);
                // A long build holds this loop for hours; closures
                // abandoned meanwhile still stop being offered for testing.
                crate::closed_marker::sync_now_and_then(&self.dirs, &self.journal);
                if inflight.len() < cap {
                    break;
                }
            }
        }
    }

    /// Re-attach to scratch builds that were in flight when designer
    /// last exited (a restart, crash, or SIGKILL mid-build). For every
    /// `building` target with an open (not-yet-finalized) attempt, in an
    /// active or paused closure (a pause stops new dispatches, not a
    /// running build):
    ///
    ///   - run_id present and the job is reconnectable: re-derive the
    ///     dispatcher job and hand the live build back to the caller as
    ///     an in-flight slot -- the SAME attempt, no new attempt, no
    ///     extra budget burned. The build is NOT waited on here; that
    ///     would serialize the whole closure behind a long build (gcc)
    ///     before the parallel scheduler ever starts. The scheduler
    ///     polls it to terminal alongside fresh targets instead.
    ///   - run_id present but the dispatcher reports no job, or run_id
    ///     absent (a legacy orphan that predates run-id persistence and
    ///     can never be reconnected): record the attempt as errored and
    ///     return the target to `pending` for a clean re-dispatch.
    ///
    /// Returns the recovered builds as a [`Reconciled`] seed. Call once
    /// at startup and feed the result into `run_watch` /
    /// `run_until_idle_seeded`. See docs/components/designer.md
    /// "Design loop".
    pub fn reconcile_inflight(&self) -> Result<Reconciled, Error> {
        let mut stmt = self.journal.conn().prepare(
            "SELECT id FROM closures WHERE state IN ('active', 'paused') ORDER BY name ASC",
        )?;
        let closures = stmt
            .query_map([], |row| row.get::<_, ClosureId>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut recovered = Reconciled::default();
        for cid in closures {
            let building = self
                .journal
                .list_targets_by_state(&cid, TargetState::Building)?;
            for target in building {
                let Some(attempt) = self.open_attempt_for_target(&target.id)? else {
                    continue;
                };
                match attempt.run_id.as_deref() {
                    Some(run_id) if !run_id.is_empty() => {
                        match self.reattach_inflight(&target, &attempt, run_id)? {
                            Some(f) => recovered.inflight.push(f),
                            None => recovered.reset += 1,
                        }
                    }
                    _ => {
                        self.reset_orphan_attempt(&target, &attempt.id, ORPHAN_NO_RUN_ID)?;
                        recovered.reset += 1;
                    }
                }
            }
        }
        Ok(recovered)
    }

    /// Wait on each reattached build to terminal and finalize it. Used
    /// only by the single-step `--once` path, where there is no
    /// long-lived scheduler to fold the builds into; the `--watch` and
    /// `run_until_idle` paths seed them instead via
    /// [`Runner::run_until_idle_seeded`].
    pub fn drain_inflight(&self, reconciled: Reconciled) -> Result<(), Error> {
        for f in reconciled.inflight {
            match self.wait_inflight(&f) {
                Ok(outcome) => {
                    self.finalize_attempt(f, outcome)?;
                }
                Err(e) => {
                    self.settle_poll_error(&f, e)?;
                }
            }
        }
        Ok(())
    }

    /// The most recent not-yet-finalized attempt on a target -- the one
    /// designer was waiting on when it exited. `list_attempts_for_target`
    /// returns rows oldest-first, so the last verdict-less row wins.
    fn open_attempt_for_target(
        &self,
        target_id: &TargetId,
    ) -> Result<Option<crate::rows::Attempt>, Error> {
        let mut open = None;
        for a in self.journal.list_attempts_for_target(target_id)? {
            if a.verdict.is_none() {
                open = Some(a);
            }
        }
        Ok(open)
    }

    /// Rebuild the in-flight slot for a `building` target whose attempt
    /// carries a run_id. Returns `None` (after resetting the target to
    /// `pending`) when the dispatcher no longer knows the run, so the
    /// build can never be reconnected. Does not wait on the job.
    fn reattach_inflight(
        &self,
        target: &Target,
        attempt: &crate::rows::Attempt,
        run_id: &str,
    ) -> Result<Option<InFlight>, Error> {
        let jobs = self
            .dispatcher
            .list_jobs_for_run(&autobuilder_api::RunId::from(run_id))?;
        let Some(job) = jobs.into_iter().next() else {
            eprintln!(
                "designer reconcile: run {run_id} for target {} reports no job; resetting to pending",
                target.name
            );
            self.reset_orphan_attempt(
                target,
                &attempt.id,
                &format!("orphaned: the dispatcher reports no job for run {run_id}"),
            )?;
            return Ok(None);
        };
        eprintln!(
            "designer reconcile: re-attaching target {} to job {} (run {run_id})",
            target.name,
            job.id.as_str()
        );
        Ok(Some(InFlight {
            target: target.clone(),
            attempt_id: attempt.id.clone(),
            budget_class: attempt
                .budget_class
                .clone()
                .unwrap_or_else(|| "default".to_string()),
            recipe_path: PathBuf::from(&attempt.recipe_path),
            job_id: job.id,
            failing_since: None,
        }))
    }

    fn reset_orphan_attempt(
        &self,
        target: &Target,
        attempt_id: &AttemptId,
        reason: &str,
    ) -> Result<(), Error> {
        eprintln!(
            "designer: target {}: {reason}; cannot reconnect -- resetting to pending",
            target.name
        );
        self.journal
            .attempt_finish(attempt_id, AttemptVerdict::Error, Some(reason), None)?;
        if self.decided_while_building(target)? {
            return Ok(());
        }
        self.journal
            .advance_target_state(&target.id, TargetState::Pending)?;
        Ok(())
    }

    /// A poll that gave up on an in-flight build: a job the dispatcher no
    /// longer knows is an orphan and goes back to pending; anything else
    /// is a dispatcher error on the target.
    fn settle_poll_error(&self, f: &InFlight, e: Error) -> Result<Step, Error> {
        if crate::dispatcher::is_unknown_job(&e) {
            self.reset_orphan_attempt(
                &f.target,
                &f.attempt_id,
                &format!("orphaned: the dispatcher no longer knows job {}", f.job_id.as_str()),
            )?;
            return Ok(Step::Idle);
        }
        self.record_dispatch_error(&f.target, &f.attempt_id, e)
    }

    /// Once-per-tick block housekeeping, cheap no-ops when clear. Heals
    /// WaitingOnTarget holds whose awaited peer already reached Proposed
    /// (the resolve event fired before the hold was opened), then withdraws
    /// blocks their target has moved past. Deliberately not looped on its
    /// own return value -- a target that re-holds on a still-unbacked peer
    /// is left for the next tick, never spun.
    fn sweep_blocks(&self) {
        if let Ok(n) = self.journal.resolve_satisfied_peer_holds() {
            if n > 0 {
                eprintln!("designer peer-hold re-scan: resolved waiters for {n} published peer(s)");
            }
        }
        if let Ok(n) = self.journal.withdraw_stale_blocks() {
            if n > 0 {
                eprintln!("designer block sweep: withdrew {n} block(s) their target moved past");
            }
        }
    }

    /// Fold a finalized `Step` into the running summary.
    fn tally(&self, summary: &mut RunSummary, step: &Step) {
        match step {
            Step::Idle => return,
            Step::Proposed { .. } => summary.proposed += 1,
            Step::Failed { .. } => summary.failed += 1,
            Step::NeedRecipePath { .. } => summary.need_recipe_path += 1,
            Step::HeldOnPeer { .. } => summary.held_on_peer += 1,
        }
        summary.iterations += 1;
    }

    /// Long-running watch mode. Iterates `run_until_idle`, then
    /// sleeps in short `tick` chunks until either:
    /// - a wake signal arrives (designer-mcp wrote a decide and
    ///   raised SIGUSR1), or
    /// - the total sleep reaches `poll_interval` (periodic
    ///   re-check in case the wake channel was unavailable), or
    /// - an exit signal (SIGTERM / SIGINT) arrives.
    ///
    /// Returns the aggregate summary across every iteration the
    /// watch loop processed.
    ///
    /// Callers must install [`crate::wake::install_watch_handlers`]
    /// before entering this function; without real handlers the
    /// default disposition for SIGUSR1 / SIGTERM / SIGINT will kill
    /// the process the moment one arrives.
    pub fn run_watch(
        &self,
        reconciled: Reconciled,
        poll_interval: Duration,
        tick: Duration,
    ) -> Result<RunSummary, Error> {
        let mut summary = RunSummary::default();
        // Seed only the first iteration with the reattached builds; on
        // every subsequent pass there is nothing in flight that the
        // live process isn't already tracking, so the seed is empty.
        let mut seed = Some(reconciled);
        loop {
            if crate::wake::should_exit() {
                return Ok(summary);
            }
            // Drain any pending wake before iterating; otherwise
            // we might immediately fall into the sleep below
            // without acting on a signal that fired while we were
            // already busy.
            let _ = crate::wake::take_wake();
            self.refresh_topology();
            self.sweep_blocks();
            crate::closed_marker::sync_now_and_then(&self.dirs, &self.journal);
            let local = self.run_until_idle_seeded(seed.take().unwrap_or_default())?;
            summary += local;
            if crate::wake::should_exit() {
                return Ok(summary);
            }
            // Tick-quantized sleep so we never sleep through a
            // wake or exit signal for more than `tick` at a time.
            let mut waited = Duration::ZERO;
            while waited < poll_interval {
                if crate::wake::should_exit() {
                    return Ok(summary);
                }
                if crate::wake::take_wake() {
                    break;
                }
                let chunk = tick.min(poll_interval - waited);
                std::thread::sleep(chunk);
                waited += chunk;
            }
        }
    }

    /// Find a pending target in the `active` closure whose oldest
    /// pending target has waited longest, so a newer closure cannot
    /// starve an older one; within it, lowest topo_rank first.
    fn pick_next_target(&self) -> Result<Option<(ClosureId, Target)>, Error> {
        let mut stmt = self.journal.conn().prepare(
            "SELECT c.id FROM closures c JOIN targets t ON t.closure_id = c.id \
             WHERE c.state = 'active' AND t.state = 'pending' \
             GROUP BY c.id ORDER BY MIN(t.updated_at) ASC, c.name ASC",
        )?;
        let closures = stmt
            .query_map([], |row| row.get::<_, ClosureId>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for cid in closures {
            if let Some(t) = self.journal.next_pending_target(&cid)? {
                return Ok(Some((cid, t)));
            }
        }
        Ok(None)
    }

    /// Drive one target through one full attempt synchronously:
    /// submit, block until terminal, finalize. The serial entry
    /// point used by `run_once`; `run_until_idle` instead
    /// interleaves `begin_target` / `poll_inflight` /
    /// `finalize_attempt` across many targets at once.
    fn process_target(&self, target: &Target) -> Result<Step, Error> {
        match self.begin_target(target)? {
            BeginOutcome::Done(step) => Ok(step),
            BeginOutcome::InFlight(f) => match self.wait_inflight(&f) {
                Ok(outcome) => self.finalize_attempt(*f, outcome),
                Err(e) => self.settle_poll_error(&f, e),
            },
        }
    }

    /// Start one target: advance it to `building`, record the
    /// attempt row, and submit the scratch build without waiting.
    /// A target with no recipe_path short-circuits to a block; a
    /// submit error becomes a block too.
    fn begin_target(&self, target: &Target) -> Result<BeginOutcome, Error> {
        // targets.recipe_path is now the source of truth -- the
        // closure loader populates it from seed.recipe_path at load
        // time, and `designer add-seed` writes it directly. The
        // closure.toml on disk is intent (committed); the journal
        // is iteration state (mutable).
        let recipe_path = match target.recipe_path.as_deref() {
            Some(p) => PathBuf::from(p),
            // A bare build-dep seed (no recipe_path) may name a
            // package the Ur Project already has a canonical recipe for --
            // a local-source one like `filesystem` (no upstream
            // tarball exists) or an upstream one like `libxcrypt`.
            // Resolve against the registry before declaring it needs
            // an upstream URL; only block when the name is unknown.
            None => match self.registry_recipe_dir(target) {
                Some(dir) => {
                    let attached = dir.to_string_lossy().into_owned();
                    self.journal.set_target_recipe_path(&target.id, &attached)?;
                    dir
                }
                None => {
                    return Ok(BeginOutcome::Done(
                        self.surface_missing_recipe_path(target)?,
                    ));
                }
            },
        };

        // License gate: a recipe's sources must be scanned before
        // its FIRST build. The daemon fetches + scans them itself
        // (the submitting agent never holds the pen); any scan
        // infrastructure failure blocks the target rather than
        // letting an unscanned recipe burn build cycles (fail
        // closed). See docs/components/designer.md "license scan
        // gate".
        if let Err(e) = self.ensure_license_scan(target, &recipe_path) {
            return Ok(BeginOutcome::Done(
                self.surface_license_scan_failure(target, &e)?,
            ));
        }

        // Malware gate: same chain of custody as the license gate, and
        // the same fail-closed rule -- but note what does NOT block. A
        // scan that runs and finds something records `needs_review` and
        // the build proceeds: the sandbox is the containment, and the
        // payload detectors need a payload. Only the scan failing to
        // run at all blocks. See docs/design/malware.md.
        if let Err(e) = self.ensure_malware_scan(target, &recipe_path) {
            return Ok(BeginOutcome::Done(
                self.surface_malware_scan_failure(target, &e)?,
            ));
        }

        // Proactive pin gate: hold rather than dispatch against a build dep
        // whose pinned N-V-R has not published yet (see
        // hold_on_unbacked_pin). Makes target_retry re-gate against current
        // pins instead of re-dispatching against an unbacked one.
        if let Some(step) = self.hold_on_unbacked_pin(target, &recipe_path)? {
            return Ok(BeginOutcome::Done(step));
        }

        // Move to building, insert attempts row.
        self.journal
            .advance_target_state(&target.id, TargetState::Building)?;
        self.journal.bump_attempts_used(&target.id)?;
        let budget_class = "default".to_string();
        let attempt_id = self.journal.insert_attempt(&NewAttempt {
            target_id: target.id.clone(),
            parent_id: None,
            recipe_path: recipe_path.to_string_lossy().into_owned(),
            mutation: json!({
                "source": "operator-provided",
                "recipe_path": recipe_path.to_string_lossy(),
            })
            .to_string(),
            budget_class: Some(budget_class.clone()),
        })?;

        let closure_store = self.closure_store_for(target)?;
        if let Some(store) = closure_store.as_deref() {
            // Stamp the named-pointer overlay the worker resolves build-deps
            // against. Best-effort: a stamp failure leaves the worker on
            // legacy max-selection rather than blocking the build.
            if let Err(e) = self.write_closure_pins(target, store) {
                eprintln!("designer: could not stamp closure pins: {e}");
            }
        }
        match self.submit_build(target, &recipe_path, closure_store.as_deref()) {
            Ok((run_id, job_id)) => {
                // Persist the run-id onto the attempt row before we
                // begin waiting. If designer restarts mid-build, this
                // is the only handle that lets startup reconciliation
                // reconnect the `building` target to its dispatcher
                // job; without it the attempt is stranded forever.
                self.journal.attempt_set_dispatch(
                    &attempt_id,
                    &run_id,
                    Some(job_id.as_str()),
                )?;
                Ok(BeginOutcome::InFlight(Box::new(InFlight {
                    target: target.clone(),
                    attempt_id,
                    budget_class,
                    recipe_path,
                    job_id,
                    failing_since: None,
                })))
            }
            Err(e) => Ok(BeginOutcome::Done(
                self.record_dispatch_error(target, &attempt_id, e)?,
            )),
        }
    }

    /// Per-closure package store for a target, created on demand. The
    /// dispatcher resolves this member's build_deps from it (ahead of
    /// stage-dev) and publishes the build's output into it, so a later
    /// member of the same closure can link against this one before it
    /// reaches the canonical registry. Absolute (daemon-readable).
    fn closure_store_for(&self, target: &Target) -> Result<Option<PathBuf>, Error> {
        let Some(closure) = self.journal.get_closure(&target.closure_id)? else {
            return Ok(None);
        };
        let store = self.dirs.closure_store(&closure.name);
        std::fs::create_dir_all(&store)?;
        let store = std::path::absolute(&store).unwrap_or(store);
        Ok(Some(store))
    }

    /// Stamp `<closure_store>/pins.toml` with the closure's named-pointer
    /// build-dep overlay (see docs/design/closure-resolution.md): each
    /// package mapped to the exact N-V-R a member should compile against.
    ///
    /// The map is the base registry pointer per package, overridden by each
    /// in-flight closure member's current candidate N-V-R. A member that is
    /// `promoted` and whose canonical stage repo has caught up to it (holds
    /// the package at that N-V-R or newer, `repo_has_ge`) -- or `abandoned` --
    /// is NOT an override: it falls through to the base pointer, exactly as
    /// `reconcile_store` evicts it from the store. This is what makes a promoted
    /// member (openssl 4.0.1) stop shadowing the base's named version (3.5.6)
    /// for its siblings, and what lets a promoted member dissolve once base
    /// advances the package PAST it (an ABI re-cascade, sha2 0.10.9-4 -> -7)
    /// instead of clinging to the frozen release forever.
    fn write_closure_pins(&self, target: &Target, store: &Path) -> Result<(), Error> {
        // Both the base-pointer walk and the "caught up" check resolve against
        // the dispatcher's floor chain -- the overlay the build itself sees.
        let topology = self.topology_for();
        self.write_closure_pins_with_topology(target, store, topology.as_ref())
    }

    /// The dispatcher topology, for every registry-stack resolver (closure
    /// pins, the peer-hold gate, the store reconcile, the publish target).
    /// Fetched fresh; an unreachable dispatcher answers the last snapshot.
    fn topology_for(&self) -> Option<crate::decision::TopologyView> {
        let mut last = self.topology.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(view) = self.dispatcher.layout() {
            *last = Some(view);
        }
        last.clone()
    }

    fn registry_set(&self) -> crate::config::RegistrySet {
        self.config.registry_set_with(self.topology_for().as_ref())
    }

    fn write_closure_pins_with_topology(
        &self,
        target: &Target,
        store: &Path,
        topology: Option<&crate::decision::TopologyView>,
    ) -> Result<(), Error> {
        let Some(closure) = self.journal.get_closure(&target.closure_id)? else {
            return Ok(());
        };
        let pins = self.closure_pin_map(&closure, topology)?;
        let mut body = String::from("[pins]\n");
        for (name, (v, r)) in &pins {
            body.push_str(&format!("{name} = \"{v}-{r}\"\n"));
        }
        let tmp = store.join("pins.toml.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, store.join("pins.toml"))?;
        Ok(())
    }

    /// The named-pointer map `write_closure_pins` stamps, as data. One
    /// definition, because the pre-dispatch gate must gate against exactly
    /// the pins the build will resolve -- a gate computing its own
    /// almost-the-same map lets the two disagree about which N-V-R a member
    /// compiles against, which is the failure mode the whole pin mechanism
    /// exists to prevent.
    fn closure_pin_map(
        &self,
        closure: &Closure,
        topology: Option<&crate::decision::TopologyView>,
    ) -> Result<std::collections::BTreeMap<String, (String, i64)>, Error> {
        let set = self.config.registry_set_with(topology);
        let mut pins: std::collections::BTreeMap<String, (String, i64)> =
            std::collections::BTreeMap::new();

        // Base registry pointers: one current N-V-R per registered recipe,
        // across the closure's target registry plus its transitive floor chain,
        // deepest floor first so a nearer registry's pointer overrides a deeper
        // one on a name both ship.
        let recipe_roots = crate::decision::RegistryStack::with_topology(&set, topology)
            .recipe_roots(closure.registry.as_deref());
        for root in &recipe_roots {
            if let Ok(Some(names)) =
                crate::reconcile::read_registered_recipe_names(&root.join("registry.toml"))
            {
                for name in names {
                    let dir = root.recipe_dir(&name);
                    if let Ok((n, v, r)) = crate::closure::recipe_nvr(&dir) {
                        pins.insert(n, (v, r));
                    }
                }
            }
        }

        // In-flight members override the base pointer; promoted-in-canonical
        // and abandoned members do not (they defer to base). The "canonical
        // caught up" check reads the closure registry's floor-chain stage-repo
        // overlay (Common over Base for a common closure), not the single global
        // root -- else a promoted common member is never seen as landed and
        // shadows base forever.
        let stage_roots =
            crate::decision::closure_stage_roots(&set, closure.registry.as_deref(), topology);
        for t in self.journal.all_targets_in_closure(&closure.id)? {
            // One definition of the desired set, shared with
            // reconcile_store: the pin map and the store must never
            // disagree about which member N-V-Rs are live.
            if let Some((name, v, r)) =
                crate::reap::overlay_contribution(&self.journal, &t, &stage_roots)?
            {
                pins.insert(name, (v, r));
            }
        }
        Ok(pins)
    }

    /// Every cross-recipe build-dep pin of `recipe_path` that no repo the
    /// build resolves from has built, each classified by [`PinBacking`].
    /// Sorted by `name=v-r` so the reported order is stable.
    ///
    /// The pin map is [`Self::closure_pin_map`], the exact one
    /// `write_closure_pins` stamps -- so a dep pinned by a *base registry
    /// pointer* (a recipe promoted into the registry whose build has not
    /// published yet) is gated too, not just a peer member's candidate.
    /// Backing is looked for in the closure store and in every stage root
    /// the closure floors on, which is the same resolve chain the worker's
    /// `hard_pin_unbacked` enumerates.
    fn classify_unbacked_pins(
        &self,
        target: &Target,
        recipe_path: &Path,
        store: &Path,
    ) -> Result<Vec<(String, String, i64, PinBacking)>, Error> {
        let Some(closure) = self.journal.get_closure(&target.closure_id)? else {
            return Ok(Vec::new());
        };
        // Same overlay stack write_closure_pins stamps against. Resolving this
        // gate with a different topology than the pin map would let the two
        // disagree about which member N-V-Rs are live -- the desired set must
        // have exactly one definition, inputs included.
        let topology = self.topology_for();
        let set = self.config.registry_set_with(topology.as_ref());
        let stage_roots = crate::decision::closure_stage_roots(
            &set,
            closure.registry.as_deref(),
            topology.as_ref(),
        );
        let pins = self.closure_pin_map(&closure, topology.as_ref())?;

        let mut dep_names = crate::closure::read_build_deps_needed(recipe_path);
        dep_names.extend(crate::closure::read_build_deps_host_only(recipe_path));
        dep_names.sort();
        dep_names.dedup();

        let mut out: Vec<(String, String, i64, PinBacking)> = Vec::new();
        for name in dep_names {
            // The worker drops the self-pin before the needed pass, so a
            // recipe that build-deps on itself is never hard-pinned.
            if name == target.name {
                continue;
            }
            let Some((v, r)) = pins.get(&name).cloned() else {
                continue; // unpinned -- resolves newest-wins down the chain
            };
            if crate::reap::nvr_in_repo(store, &name, &v, r)
                || stage_roots
                    .iter()
                    .any(|root| crate::reap::nvr_in_repo(root, &name, &v, r))
            {
                continue;
            }
            // Fail open on a pin we cannot verify. With no stage roots (no
            // topology and no configured stage repo) the closure store is the
            // only place looked at, which is where a MEMBER publishes but not
            // where a base-pointer pin would ever be. Calling such a pin
            // unbacked would block on blindness.
            if stage_roots.is_empty()
                && self
                    .journal
                    .target_by_name_in_closure(&closure.id, &name)?
                    .is_none()
            {
                continue;
            }
            let backing = self.who_backs(&closure.id, &name, &v, r, &stage_roots)?;
            out.push((name.clone(), v.clone(), r, backing));
        }
        out.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
        Ok(out)
    }

    /// Which closure member, if any, is going to publish `name` at `v-r`.
    /// The guard that keeps a wait from being eternal: a pin no live member
    /// owns has nobody to auto-resolve against, so it must read as a block
    /// instead (the shape that once starved a whole closure behind a failed
    /// bump member -- see docs/design/closure-resolution.md).
    fn who_backs(
        &self,
        closure_id: &crate::id::ClosureId,
        name: &str,
        v: &str,
        r: i64,
        stage_roots: &[PathBuf],
    ) -> Result<PinBacking, Error> {
        let Some(peer) = self.journal.target_by_name_in_closure(closure_id, name)? else {
            return Ok(PinBacking::Unbackable(format!(
                "this closure has no target named {name}"
            )));
        };
        if peer.state == TargetState::Abandoned {
            return Ok(PinBacking::Unbackable(format!(
                "target {name} is abandoned, so it will never publish it"
            )));
        }
        // overlay_contribution is the one definition of the desired set: it
        // says which N-V-R this member will actually put in the store. A
        // member contributing nothing (promoted-and-landed, or an option an
        // operator dropped) resolves from base and has no store copy coming.
        match crate::reap::overlay_contribution(&self.journal, &peer, stage_roots)? {
            Some((_, pv, pr)) if pv == v && pr == r => Ok(PinBacking::Awaiting(peer.id)),
            Some((_, pv, pr)) => Ok(PinBacking::Unbackable(format!(
                "target {name} is building {pv}-{pr}, not the pinned N-V-R"
            ))),
            None => Ok(PinBacking::Unbackable(format!(
                "target {name} contributes no build to this closure (state {}), \
                 so the pin resolves from base and nothing will publish it here",
                peer.state.as_str()
            ))),
        }
    }

    /// Proactive pin gate. Before dispatching `target`, hold it if any of its
    /// cross-recipe build deps is pinned to an N-V-R nothing has built yet.
    /// Dispatching anyway hard-pins the sysroot at an artifact that does not
    /// exist, so the worker silently drops the dep and the build dies later on
    /// a missing header/tool -- or, with hard pins enforced, dies immediately
    /// with the dispatcher's `PinUnbacked`, which spends an attempt and files a
    /// `novel_failure` for what is only a scheduling fact. This is also what
    /// makes a `target_retry` reliable: retry clears the block and re-enters
    /// here, which re-gates against the current pins instead of re-dispatching
    /// against an unbacked one.
    ///
    /// Two outcomes, never one:
    ///
    /// - A live member is going to publish the pinned N-V-R -> a
    ///   `WaitingOnTarget` block whose `waiting_for_target_id` is that member,
    ///   so `advance_target_state(peer, Proposed)` auto-resolves it the moment
    ///   the peer publishes (the same machinery
    ///   `reblock_dependents_on_dropped_option` leans on, applied proactively).
    ///   Costs no attempt: the gate runs before `bump_attempts_used`.
    /// - Nothing will ever publish it -> a `PinUnbackable` block naming the
    ///   pin, because a wait with no producer to auto-resolve against is an
    ///   eternal wait.
    ///
    /// Returns the held step, or None when every pinned dep is backed.
    fn hold_on_unbacked_pin(
        &self,
        target: &Target,
        recipe_path: &Path,
    ) -> Result<Option<Step>, Error> {
        let Some(store) = self.closure_store_for(target)? else {
            return Ok(None);
        };
        let unbacked = self.classify_unbacked_pins(target, recipe_path, &store)?;
        if unbacked.is_empty() {
            return Ok(None);
        }

        let mut dead: Vec<(String, String)> = Vec::new();
        let mut awaited: Option<TargetId> = None;
        for (n, v, r, backing) in &unbacked {
            match backing {
                PinBacking::Unbackable(reason) => {
                    dead.push((format!("{n}={v}-{r}"), reason.clone()))
                }
                PinBacking::Awaiting(id) => awaited = awaited.or(Some(id.clone())),
            }
        }
        let listing = unbacked
            .iter()
            .map(|(n, v, r, _)| format!("{n}={v}-{r}"))
            .collect::<Vec<_>>()
            .join(", ");

        // An unbackable pin decides the whole gate: holding the member would
        // wait on something that is never coming, whatever the other pins do.
        if !dead.is_empty() {
            let why = dead
                .iter()
                .map(|(nvr, reason)| format!("{nvr}: {reason}"))
                .collect::<Vec<_>>()
                .join("; ");
            let dead_listing = dead
                .iter()
                .map(|(nvr, _)| nvr.clone())
                .collect::<Vec<_>>()
                .join(", ");
            let block_id = self.journal.open_block(&NewBlock {
                target_id: Some(target.id.clone()),
                closure_id: None,
                kind: BlockKind::PinUnbackable,
                summary: format!(
                    "{} is pinned to a build dep nothing will build: {dead_listing}",
                    target.name,
                ),
                detail: format!(
                    "No repo this closure resolves from has built the pinned N-V-R, and \
                     no closure member is going to publish it -- {why}. Waiting would \
                     never end. Build the pinned N-V-R into the closure store or stage \
                     repo, re-file the member that owns it, or drop the pin, then retry {}.",
                    target.name,
                ),
                attempts_ladder: "[]".to_string(),
                waiting_for_target_id: None,
            })?;
            return Ok(Some(Step::Failed {
                target_id: target.id.clone(),
                block_id,
            }));
        }

        let Some(waiting_for) = awaited else {
            return Ok(None); // nothing unbacked and nothing to wait on
        };
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: format!(
                "{} waits on build-dep(s) not yet published: {listing}",
                target.name,
            ),
            detail: format!(
                "The closure pin for these build-dep(s) names an N-V-R that has \
                 not been built into the closure store, so dispatching now would hard-pin \
                 the sysroot at an artifact that does not exist and silently drop the dep. \
                 Holding {} until the peer(s) publish; auto-resolves when the first \
                 waited-on peer reaches proposed.",
                target.name
            ),
            attempts_ladder: "[]".to_string(),
            waiting_for_target_id: Some(waiting_for),
        })?;
        Ok(Some(Step::HeldOnPeer {
            target_id: target.id.clone(),
            block_id,
        }))
    }

    /// Eager reblock on a failed supersede. When a target that previously
    /// served a passing build fails a later attempt, that option is dropped
    /// (the model never falls back to the stale prior pass -- see
    /// docs/design/closure-resolution.md). Its in-closure dependents were
    /// built against the dropped option, so hold each `Proposed` dependent
    /// on a `WaitingOnTarget` block pointing at this target; when the target
    /// produces a fresh pass and advances to `Proposed`,
    /// `auto_resolve_waiters_for` reopens them to rebuild. An `Accepted`
    /// dependent has its acceptance reverted first, then takes the same
    /// block: staged is one flush away from canonical, and a flush would
    /// write a build made against an option that no longer exists.
    /// `Promoted` dependents are human-gated -- surfaced in the log, state
    /// untouched. The same three-way split `cascade_abandoned_dependents`
    /// makes, over the same transitive walk: a member that consumed a
    /// member we just held consumed bytes that are about to change.
    /// See docs/design/closure-resolution.md.
    ///
    /// No-op unless the target has a prior passing attempt: a first-time
    /// failure never served an option, so nothing downstream depended on it.
    fn reblock_dependents_on_dropped_option(&self, target: &Target) -> Result<(), Error> {
        if !self.journal.has_passing_attempt(&target.id)? {
            return Ok(());
        }
        crate::closure::walk_dropped_option_dependents(
            &self.journal,
            &target.closure_id,
            &target.name,
            |t| {
                match t.state {
                    TargetState::Proposed | TargetState::Accepted => {
                        // Un-stage before blocking: a flush ignores blocks,
                        // so leaving it accepted would land a build made
                        // against an option that no longer exists.
                        if t.state == TargetState::Accepted {
                            if let Err(e) = self.journal.revert_acceptance(
                                &t.id,
                                "system:dropped-option",
                                Some(&format!(
                                    "built against a dropped option from {}",
                                    target.name
                                )),
                            ) {
                                eprintln!(
                                    "designer: could not revert staged dependent {} of {}: {e}",
                                    t.name, target.name
                                );
                                return Ok(crate::closure::Propagation::Left);
                            }
                        }
                        // Every waiter points at the root of the drop, not
                        // at its own build-dep: the whole chain is stuck
                        // until that target passes again, and one
                        // auto_resolve_waiters_for then reopens all of
                        // them. hold_on_unbacked_pin re-gates any that
                        // outrun their provider.
                        let res = self.journal.open_block(&NewBlock {
                            target_id: Some(t.id.clone()),
                            closure_id: None,
                            kind: BlockKind::WaitingOnTarget,
                            summary: format!(
                                "{} waits on {}: its build-dep dropped a passing build",
                                t.name, target.name
                            ),
                            detail: format!(
                                "{} failed a supersede attempt; the option {} was built \
                                 against is withdrawn until {} passes again.",
                                target.name, target.name, target.name
                            ),
                            attempts_ladder: "[]".to_string(),
                            waiting_for_target_id: Some(target.id.clone()),
                        });
                        if let Err(e) = res {
                            eprintln!(
                                "designer: could not reblock {} on {}: {e}",
                                t.name, target.name
                            );
                            return Ok(crate::closure::Propagation::Left);
                        }
                        Ok(crate::closure::Propagation::Broke)
                    }
                    TargetState::Promoted => {
                        eprintln!(
                            "designer: promoted dependent {} may be stale -- its build-dep {} \
                             dropped a passing build (human-gated; left as-is)",
                            t.name, target.name
                        );
                        Ok(crate::closure::Propagation::Left)
                    }
                    _ => Ok(crate::closure::Propagation::Left),
                }
            },
        )
    }

    /// The primary repo of `target`'s registry; a registry without one, or
    /// gone from the topology, is refused rather than published elsewhere.
    fn scratch_stage_repo_for(&self, target: &Target) -> Result<String, Error> {
        let registry = self
            .journal
            .get_closure(&target.closure_id)?
            .and_then(|c| c.registry);
        let set = self.registry_set();
        if let Some(repo) = set.stage_repo_for(registry.as_deref()) {
            return Ok(repo.to_string());
        }
        let reason = match (registry.as_deref(), set.name_for(registry.as_deref())) {
            (_, Some(name)) => format!("registry {name:?} has no primary repo in the dispatcher topology"),
            (Some(name), None) => format!("registry {name:?} is not in the dispatcher topology"),
            (None, None) => "the closure names no registry and the topology offers no default".into(),
        };
        Err(Error::ConfigInvalid { field: "registry", reason })
    }

    /// Collect the pin-time signature attestations for a recipe's
    /// sources out of the journal, keyed by source sha256, to ride the
    /// build job. Best-effort: an unreadable recipe or a source with no
    /// recorded attestation contributes nothing (correct-by-omission --
    /// never a false claim, never a hard failure). The dispatcher stamps
    /// each onto the signed provenance record. See
    /// docs/design/upstream-signature-attestation.md.
    fn collect_attestations(&self, recipe_path: &Path) -> Vec<autobuilder_api::SourceAttestationInput> {
        let recipe_toml = recipe_path.join("recipe.toml");
        let sources = match crate::promote::remote_sources(&recipe_toml) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for (_name, sha) in sources {
            if let Ok(Some(row)) = self.journal.attestation_by_sha256(&sha) {
                out.push(autobuilder_api::SourceAttestationInput {
                    sha256: row.sha256,
                    verified_by: row.verified_by,
                    key_fpr: row.key_fpr,
                    sig_created: row.sig_created,
                });
            }
        }
        out
    }

    /// Submit one scratch build and resolve its single job id. No
    /// waiting.
    fn submit_build(
        &self,
        target: &Target,
        recipe_path: &Path,
        closure_store: Option<&Path>,
    ) -> Result<(String, JobId), Error> {
        let stage_repo = self.scratch_stage_repo_for(target)?;
        let attestations = self.collect_attestations(recipe_path);
        let run = self.dispatcher.submit_scratch(
            recipe_path,
            &stage_repo,
            closure_store,
            BuildMode::Release,
            attestations,
        )?;
        let jobs = self.dispatcher.list_jobs_for_run(&run.id)?;
        let job = jobs.into_iter().next().ok_or_else(|| {
            Error::DispatcherProtocol(format!("run {} reports no jobs", run.id.as_str()))
        })?;
        Ok((run.id.as_str().to_string(), job.id))
    }

    /// Block until an in-flight build reaches a terminal state.
    /// The dispatcher owns the build-side timeout in production
    /// (`per_build_budget` is None); tests pass a short cap.
    fn wait_inflight(&self, f: &InFlight) -> Result<DispatchOutcome, Error> {
        let job = self.dispatcher.wait_for_job_done(
            &f.job_id,
            self.params.poll_interval,
            self.params.per_build_budget,
        )?;
        Ok(Self::outcome_from_job(job))
    }

    /// Non-blocking check on an in-flight build. `None` while still
    /// running, or while its polls have failed transiently for less than
    /// the dispatcher client's `transient_grace`; `Some(outcome)` once
    /// terminal.
    fn poll_inflight(&self, f: &mut InFlight) -> Result<Option<DispatchOutcome>, Error> {
        let job = match self.dispatcher.get_job(&f.job_id) {
            Ok(job) => {
                f.failing_since = None;
                job
            }
            Err(e) if crate::dispatcher::is_transient(&e) => {
                let since = *f.failing_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= self.dispatcher.transient_grace {
                    return Err(e);
                }
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if is_terminal(job.state) {
            Ok(Some(Self::outcome_from_job(job)))
        } else {
            Ok(None)
        }
    }

    /// Build the classifier `DispatchOutcome` from a terminal job.
    fn outcome_from_job(job: Job) -> DispatchOutcome {
        let verdict = job_to_verdict(&job);
        let error_excerpt = if verdict == AttemptVerdict::Pass {
            None
        } else {
            Some(format!(
                "job {} ended in state {:?}",
                job.id.as_str(),
                job.state
            ))
        };
        // arch is per-artifact; a recipe's subpackages share one arch,
        // so the first artifact's arch keys the metric (x86_64 until
        // aarch64 lands).
        let arch = job
            .artifacts
            .first()
            .map(|a| a.arch.clone())
            .unwrap_or_else(|| "x86_64".to_string());
        DispatchOutcome {
            verdict,
            error_excerpt,
            check: job.check,
            version: job.version,
            release: job.release,
            arch,
            artifacts: job.artifacts,
            log_path: job.log_path,
        }
    }

    /// Rationale for a promotion proposal, in the one-line grammar the
    /// review surfaces render (ellipsized in a table cell, so the
    /// load-bearing data leads):
    ///
    /// ```text
    /// Origin: <ORIGIN>[ <cause>]; <name> <from> -> <to>; <closure>
    ///
    /// Origin: CVE CVE-2026-0001,CVE-2026-0134 [KEV]; openssl 3.5.6-1 -> 3.5.7-1; common-bumps
    /// Origin: Upstream; nettle 3.9.1-2 -> 3.10.2-1; common-bumps
    /// Origin: ABI soname:libhogweed.so.6 -> libhogweed.so.8 from nettle; gnutls 3.8.4-1 -> 3.8.4-2; common-bumps
    /// Origin: Dep of gnutls; nettle (new) -> 3.10.2-1; common
    /// ```
    ///
    /// Origin and cause are recorded facts, supplied by whoever filed
    /// the target ([`crate::model::Attribution`]). The version vector
    /// is NOT: it is derived here from what the canonical registry
    /// currently ships versus what this attempt actually built, so it
    /// cannot drift from reality the way a producer's claim can.
    ///
    /// Deliberately absent: attempt counts, "clean pass", and the
    /// scratch run id. None of it tells a reviewer whether to promote,
    /// and the attempts table holds the full audit trail anyway.
    fn proposal_rationale(
        &self,
        target: &Target,
        built: &BuiltNvr,
    ) -> Result<String, Error> {
        let closure = self.journal.get_closure(&target.closure_id)?;
        let closure_name = closure
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "(unknown closure)".to_string());
        let from = self.canonical_nvr(target, closure.as_ref());

        let mut out = format!("Origin: {}", target.origin.label());
        if let Some(cause) = target.cause.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            out.push(' ');
            out.push_str(cause);
        }
        // A target with no canonical predecessor is new to the registry
        // -- say so rather than printing a half-empty vector.
        let from = from.unwrap_or_else(|| "(new)".to_string());
        out.push_str(&format!(
            "; {} {from} -> {}; {closure_name}",
            target.name,
            built.nvr()
        ));
        Ok(out)
    }

    /// The version-release the canonical registry currently ships for
    /// this target's recipe -- the "from" half of the proposal vector.
    /// `None` when the recipe is new to the registry, when no registry
    /// root is configured, or when its recipe.toml won't parse (a
    /// rationale must never fail a promotion over cosmetics).
    fn canonical_nvr(&self, target: &Target, closure: Option<&Closure>) -> Option<String> {
        let registry_set = self.registry_set();
        let root = registry_set.recipe_root_for(closure.and_then(|c| c.registry.as_deref()))?;
        let dir = root.recipe_dir(&target.name);
        let (_, version, release) = crate::closure::recipe_nvr(&dir).ok()?;
        Some(format!("{version}-{release}"))
    }

    /// Record one finished build's terminal verdict and route the
    /// target onward: Pass -> promotion proposal + manifest scan;
    /// failure -> BudgetExhausted once the budget is spent, else a
    /// NovelFailure block.
    fn finalize_attempt(&self, f: InFlight, outcome: DispatchOutcome) -> Result<Step, Error> {
        let InFlight {
            target,
            attempt_id,
            budget_class,
            recipe_path,
            job_id,
            ..
        } = f;
        let DispatchOutcome {
            verdict,
            error_excerpt,
            artifacts,
            log_path,
            check,
            version,
            release,
            arch,
        } = outcome;
        self.journal.attempt_finish(
            &attempt_id,
            verdict,
            error_excerpt.as_deref(),
            log_path.as_deref(),
        )?;
        // Mirror the package-check result into build_metrics, keyed by
        // N-V-R + closure, for the cross-closure test diff. Advisory:
        // a mirror failure is logged, never blocks finalization.
        if let Some(c) = &check {
            let extra_json = if c.extra.is_empty() {
                None
            } else {
                serde_json::to_string(&c.extra).ok()
            };
            if let Err(e) = self.journal.record_build_metric(&NewBuildMetric {
                closure_id: target.closure_id.clone(),
                recipe_name: target.name.clone(),
                version: version.clone(),
                release: release as i64,
                arch: arch.clone(),
                passed: c.passed as i64,
                failed: c.failed as i64,
                skipped: c.skipped as i64,
                errored: c.errored as i64,
                xfailed: c.xfailed as i64,
                status: c.status.clone(),
                extra_json,
            }) {
                eprintln!("designer: failed to record build_metric for {}: {e}", target.name);
            }
        }
        // A decision may have landed on this target while the build was
        // in flight (approve promotes it, abandon kills it). A finishing
        // build must not clobber it back to Proposed, Blocked or Pending.
        if self.decided_while_building(&target)? {
            return Ok(Step::Idle);
        }
        if verdict == AttemptVerdict::Pass {
            // Dedup: an identical rebuild (same recipe path AND same
            // content digest) must not stack a second pending proposal
            // on the first. The target is already Proposed; hand the
            // caller the existing proposal rather than piling on a
            // duplicate. Keyed on the digest too because the candidate
            // editor rewrites in place: on path alone an edited rebuild
            // dedups against the pre-edit proposal, which then stays
            // pinned to bytes no longer on disk and the target can never
            // promote (promote::refuse_on_content_drift).
            let recipe_path_str = recipe_path.to_string_lossy();
            let built_digest = self
                .journal
                .get_attempt(&attempt_id)?
                .and_then(|a| a.recipe_digest);
            if let Some(existing) = self.journal.pending_proposal_for_target_recipe(
                &target.id,
                &recipe_path_str,
                built_digest.as_deref(),
            )? {
                eprintln!(
                    "designer: {} already has a pending proposal for this recipe; \
                     not filing a duplicate",
                    target.name,
                );
                // Still advance state: a rebuild of an already-Proposed
                // target (operator retry, converger re-run) lands here
                // with the target back in Building. Without this it would
                // strand in Building forever -- the proposal exists but
                // the state flag never catches up. Idempotent when the
                // target is already Proposed.
                self.journal
                    .advance_target_state(&target.id, TargetState::Proposed)?;
                return Ok(Step::Proposed {
                    target_id: target.id.clone(),
                    proposal_id: existing,
                });
            }
            let rationale = self.proposal_rationale(
                &target,
                &BuiltNvr {
                    version: version.as_str(),
                    release,
                },
            )?;
            let (proposal_id, superseded) =
                self.journal.propose_promotion_superseding(&NewProposal {
                    target_id: target.id.clone(),
                    winning_attempt_id: attempt_id.clone(),
                    rationale,
                })?;
            for old in &superseded {
                eprintln!(
                    "designer: {} rebuilt from edited content; withdrew stale proposal {}",
                    target.name,
                    old.as_str(),
                );
            }
            self.journal
                .advance_target_state(&target.id, TargetState::Proposed)?;
            // This member just published a new N-V-R into the closure
            // store; reconcile drops the prior release it superseded
            // and evicts any sibling now accepted into the canonical
            // registry. Best-effort: never unwinds the Pass.
            if let Err(e) = self.reconcile_closure_store(&target) {
                eprintln!("designer: closure-store reconcile for {} failed: {e}", target.name);
            }
            // ABI cascade: if this build dropped a soname, auto-seed
            // release-bumped rebuilds of its canonical consumers into this
            // closure. Best-effort; a failure never unwinds the Pass.
            if let Err(e) = self.cascade_abi_rebuilds(&target, &artifacts, &job_id) {
                eprintln!("designer: ABI cascade for {} failed: {e}", target.name);
            }
            Ok(Step::Proposed {
                target_id: target.id.clone(),
                proposal_id,
            })
        } else {
            // A pin that moved under the in-flight job. `pins.toml` is
            // shared, mutable closure state: a sibling re-filed at a newer
            // N-V-R *after* this member was gated and dispatched re-stamps
            // the map the worker then reads, and the worker refuses it
            // (`pin unbacked`). Same scheduling fact the pre-dispatch gate
            // holds on, arriving late -- so re-gate, and when it holds, hand
            // the budget slot back. The closure was not ready; the recipe is
            // not broken, and this must not read as a novel failure.
            if failed_on_unbacked_pin(log_path.as_deref()) {
                match self.hold_on_unbacked_pin(&target, &recipe_path) {
                    Ok(Some(step)) => {
                        if let Err(e) = self.journal.refund_attempt(&attempt_id, &target.id) {
                            eprintln!(
                                "designer: refunding the not-ready attempt on {} failed: {e}",
                                target.name,
                            );
                        }
                        return Ok(step);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!(
                        "designer: re-gating the unbacked pin on {} failed: {e}",
                        target.name,
                    ),
                }
            }
            // Failed-supersede drop: the moment a target that previously
            // served a passing build fails a later attempt, that option is
            // withdrawn. Hold its in-closure dependents until it re-passes
            // rather than letting them stand on a vanished pointer. Runs
            // before any auto-retry below -- if the retry passes, the
            // waiters auto-resolve. Best-effort; never unwinds the fail.
            if let Err(e) = self.reblock_dependents_on_dropped_option(&target) {
                eprintln!(
                    "designer: reblock-on-drop for {} failed: {e}",
                    target.name
                );
            }
            // Budget guard: once the target has burned
            // explore_budget.default attempts, surface a
            // BudgetExhausted block so the operator sees the dead-end.
            let class_count = self
                .journal
                .count_attempts_for_target_in_class(&target.id, &budget_class)?
                as u32;
            let class_cap = self.config.explore_budget.default;
            if class_count >= class_cap {
                let block_id = self.journal.open_block(&NewBlock {
                    target_id: Some(target.id.clone()),
                    closure_id: None,
                    kind: BlockKind::BudgetExhausted,
                    summary: format!(
                        "exhausted {budget_class:?} budget ({class_count}/{class_cap}) on {}",
                        target.name
                    ),
                    detail: error_excerpt.clone().unwrap_or_default(),
                    attempts_ladder: json!([attempt_id.as_str()]).to_string(),
                    waiting_for_target_id: None,
                })?;
                return Ok(Step::Failed {
                    target_id: target.id.clone(),
                    block_id,
                });
            }
            let block_id = self.journal.open_block(&NewBlock {
                target_id: Some(target.id.clone()),
                closure_id: None,
                kind: BlockKind::NovelFailure,
                summary: format!("scratch build of {} failed ({verdict:?})", target.name),
                detail: error_excerpt.unwrap_or_else(|| {
                    "dispatcher reported a failed terminal state; \
                     no error excerpt available yet (classifier integration pending)."
                        .into()
                }),
                attempts_ladder: json!([attempt_id.as_str()]).to_string(),
                waiting_for_target_id: None,
            })?;
            Ok(Step::Failed {
                target_id: target.id.clone(),
                block_id,
            })
        }
    }

    /// True when the target reached Promoted, Abandoned or Accepted while
    /// its build was in flight; logs that the result is left unfiled.
    fn decided_while_building(&self, target: &Target) -> Result<bool, Error> {
        let Some(t) = self.journal.get_target(&target.id)? else {
            return Ok(false);
        };
        if !matches!(
            t.state,
            TargetState::Promoted | TargetState::Abandoned | TargetState::Accepted
        ) {
            return Ok(false);
        }
        eprintln!(
            "designer: build of {} finished after the target reached {}; \
             leaving it terminal (nothing filed)",
            target.name,
            t.state.as_str(),
        );
        Ok(true)
    }

    /// Mark the attempt errored and open a NovelFailure block when
    /// the dispatcher itself fails (submit, list, or wait) before a
    /// terminal verdict -- so the operator can investigate without
    /// crashing the loop.
    fn record_dispatch_error(
        &self,
        target: &Target,
        attempt_id: &AttemptId,
        e: Error,
    ) -> Result<Step, Error> {
        let _ = self.journal.attempt_finish(
            attempt_id,
            AttemptVerdict::Error,
            Some(&format!("{e}")),
            None,
        );
        if self.decided_while_building(target)? {
            return Ok(Step::Idle);
        }
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: format!("dispatcher error while building {}", target.name),
            detail: format!("{e}"),
            attempts_ladder: json!([attempt_id.as_str()]).to_string(),
            waiting_for_target_id: None,
        })?;
        Ok(Step::Failed {
            target_id: target.id.clone(),
            block_id,
        })
    }

    /// Reconcile the target's closure store to its desired set after a
    /// build: drop the release this member just superseded, sweep the
    /// orphaned payload blob, and evict any member already accepted
    /// into the canonical registry (verified present in stage-dev).
    /// Best-effort; a reconcile failure never blocks the build loop.
    fn reconcile_closure_store(&self, target: &Target) -> Result<(), Error> {
        let Some(closure) = self.journal.get_closure(&target.closure_id)? else {
            return Ok(());
        };
        let topology = self.topology_for();
        let set = self.config.registry_set_with(topology.as_ref());
        let roots =
            crate::decision::closure_stage_roots(&set, closure.registry.as_deref(), topology.as_ref());
        let out =
            crate::reap::reconcile_store(&self.dirs, &self.journal, &closure.name, &roots)?;
        if out.builds_reaped > 0 || out.blobs_reaped > 0 {
            eprintln!(
                "designer closure-store reconcile [{}]: reaped {} build(s), {} blob(s), {} bytes",
                closure.name, out.builds_reaped, out.blobs_reaped, out.bytes_freed
            );
        }
        Ok(())
    }

    /// ABI-cascade propagation. When this just-built recipe dropped a
    /// soname that its previously-promoted build provided, auto-seed a
    /// release-bumped rebuild of every canonical consumer into the SAME
    /// closure, so each is validated against the new ABI and reviewed
    /// before anything is promoted. The seeded target carries
    /// `upstream = "abi-rebuild-of: <dep>@<ver>"`, the linkage the
    /// promotion gate and the atomic flush key on. Best-effort: never
    /// unwinds the Pass. See docs/design/abi-rebuild.md.
    fn cascade_abi_rebuilds(
        &self,
        target: &Target,
        artifacts: &[ArtifactRef],
        parent_job: &JobId,
    ) -> Result<(), Error> {
        // Everything resolves through the closure's own registry. The global
        // scratch root names only the default registry's repo: a common-registry
        // provider read there has no previous build, so every soname drop looks
        // like an addition and nothing is seeded.
        let Some(closure) = self.journal.get_closure(&target.closure_id)? else {
            return Ok(());
        };
        let topology = self.topology_for();
        let registry_set = self.config.registry_set_with(topology.as_ref());
        let registry = closure.registry.as_deref();
        let stage_roots =
            crate::decision::closure_stage_roots(&registry_set, registry, topology.as_ref());
        let Some(own_root) = stage_roots.first() else {
            return Ok(());
        };
        let Some(recipes_root) = registry_set.recipe_root_for(registry).map(Path::to_path_buf) else {
            return Ok(());
        };
        // Candidate provides: union this build's per-subpackage pkg-meta
        // provides, read from the closure store where the member just
        // published, keeping only the namespaces that seed.
        let Some(store) = self.closure_store_for(target)? else {
            return Ok(());
        };
        let mut provides: std::collections::BTreeSet<autobuilder_rebuild::AbiCap> =
            std::collections::BTreeSet::new();
        let mut version = String::new();
        for artifact in artifacts {
            let meta_path = manifest_scan::pkg_meta_path(&store, artifact);
            let Ok(bytes) = std::fs::read(&meta_path) else {
                continue;
            };
            let Ok(m) = pkg_format::parse(&bytes) else {
                continue;
            };
            version = m.package.version.clone();
            for cap in autobuilder_rebuild::classify_provides_caps(&m) {
                if seeds_rebuild(&cap.namespace) {
                    provides.insert(cap);
                }
            }
        }
        let candidate =
            crate::abi_index::provides_only_manifest(&target.name, &version, &provides);
        // Both sides of the diff are gated, so a namespace that does not seed
        // is neither a removal nor an addition and reaches no consumer walk.
        let previous = stage_roots
            .iter()
            .find_map(|root| crate::abi_index::latest_provides_manifest(root, &target.name))
            .map(|mut m| {
                m.deps.provides.retain(|cap, _| seeds_rebuild(cap.namespace.as_str()));
                m
            });
        let recipe = autobuilder_rebuild::RecipeName::from(target.name.as_str());
        // diff_abi / propagate only error on a package-name mismatch, which
        // can't happen here (candidate + previous are the same recipe); treat
        // any error as "no cascade" rather than unwinding the Pass.
        let Ok(diff) =
            autobuilder_rebuild::diff_abi(previous.as_ref(), &candidate, recipe.clone())
        else {
            return Ok(());
        };
        if !autobuilder_rebuild::is_abi_break(&diff) {
            return Ok(());
        }
        let mut consumer_roots = vec![own_root.clone()];
        consumer_roots.extend(crate::decision::closure_upper_roots(
            &registry_set,
            registry,
            topology.as_ref(),
        ));
        let index = crate::abi_index::StageRepoIndex::load_all(&consumer_roots);
        let Ok(jobs) = autobuilder_rebuild::propagate(
            &candidate,
            &recipe,
            previous.as_ref(),
            &index,
            autobuilder_rebuild::JobId::from(parent_job.as_str()),
            1,
            None,
        ) else {
            return Ok(());
        };
        if jobs.is_empty() {
            return Ok(());
        }
        let mut seeded = 0usize;
        let mut elsewhere: Vec<&str> = Vec::new();
        for job in &jobs {
            let consumer = job.recipe.as_str();
            // Never cascade onto the soname-bumper itself.
            if consumer == target.name {
                continue;
            }
            // Already a target here -> being handled; don't reopen a
            // possibly-Accepted/Proposed consumer back to Building. This
            // also bounds the cascade: each recipe is seeded at most once
            // per closure, so a dependency cycle cannot loop.
            if self
                .journal
                .target_by_name_in_closure(&target.closure_id, consumer)?
                .is_some()
            {
                continue;
            }
            let src = recipes_root.recipe_dir(consumer);
            // A closure promotes into one registry, so a consumer that lives in
            // another cannot be seeded here; the soname-drop promotion gate
            // holds the provider until it is rebuilt there.
            let Some(src) = crate::recipe_source::has_recipe(&src)
                .then(|| std::fs::canonicalize(&src).ok())
                .flatten()
            else {
                elsewhere.push(consumer);
                continue;
            };
            crate::closure::redo_into_closure(
                &self.dirs,
                &self.journal,
                &closure.name,
                consumer,
                &src,
                Some(&job.cause),
                true,
                &crate::closure::RedoMeta::default(),
                &crate::model::Attribution::new(
                    crate::model::Origin::Abi,
                    abi_cause(&diff, &target.name),
                ),
            )?;
            seeded += 1;
        }
        if seeded > 0 {
            eprintln!(
                "designer abi-cascade [{}]: dropped ABI cap(s) {} -> seeded {} consumer rebuild(s) into closure {}",
                target.name,
                diff.caps_removed
                    .iter()
                    .map(|s| s.wire())
                    .collect::<Vec<_>>()
                    .join(","),
                seeded,
                closure.name,
            );
        }
        if !elsewhere.is_empty() {
            eprintln!(
                "designer abi-cascade [{}]: consumer(s) {} outside registry {} not seeded; \
                 promotion is refused until they are rebuilt",
                target.name,
                elsewhere.join(","),
                registry.unwrap_or("(default)"),
            );
        }
        Ok(())
    }

    /// Poll the dispatcher for any attempts whose `run_id` is
    /// set but `finished_at` is null -- typically replay attempts
    /// injected by designer-mcp's `attempt_replay` tool (fire-and-
    /// forget; the runner's own dispatch path is synchronous and
    /// always finalizes its attempts before returning). For each
    /// terminal job, write the verdict via `attempt_finish` and
    /// refine any pending rule_application on the same target.
    ///
    /// Per-pending failures (dispatcher unreachable, malformed
    /// run_id, missing jobs) are silently skipped so a single bad
    /// row doesn't poison the entire poll. Returns the number of
    /// attempts finalized this pass.
    pub fn poll_replay_verdicts(&self) -> Result<u32, Error> {
        let pending: Vec<(crate::id::AttemptId, String)> = {
            let mut stmt = self.journal.conn().prepare(
                "SELECT id, run_id FROM attempts \
                 WHERE run_id IS NOT NULL AND finished_at IS NULL",
            )?;
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, crate::id::AttemptId>(0)?,
                    row.get::<_, String>(1)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut finalized: u32 = 0;
        for (attempt_id, run_id_str) in pending {
            let run_id = autobuilder_api::RunId::from(run_id_str.as_str());
            let Ok(jobs) = self.dispatcher.list_jobs_for_run(&run_id) else {
                continue;
            };
            let Some(job) = jobs.into_iter().next() else {
                continue;
            };
            if !crate::dispatcher::is_terminal(job.state) {
                continue;
            }
            let verdict = job_to_verdict(&job);
            let excerpt = if verdict == AttemptVerdict::Pass {
                None
            } else {
                Some(format!(
                    "job {} ended in state {:?}",
                    job.id.as_str(),
                    job.state
                ))
            };
            self.journal
                .attempt_finish(&attempt_id, verdict, excerpt.as_deref(), None)?;
            finalized += 1;
        }
        Ok(finalized)
    }

    /// Probe the target's closure registry for a recipe of the same
    /// name. Returns the absolute recipe-directory path when
    /// `<registry root>/recipes/<name>/recipe.toml` exists.
    /// `submit_scratch` requires an absolute, daemon-readable dir, so
    /// the path is canonicalized. `None` when the registry is unknown
    /// or the recipe is absent.
    fn registry_recipe_dir(&self, target: &Target) -> Option<PathBuf> {
        let registry = self.journal.get_closure(&target.closure_id).ok()??.registry;
        let dir = self
            .registry_set()
            .recipe_root_for(registry.as_deref())?
            .recipe_dir(&target.name);
        if crate::recipe_source::has_recipe(&dir) {
            std::fs::canonicalize(&dir).ok()
        } else {
            None
        }
    }

    fn surface_missing_recipe_path(&self, target: &Target) -> Result<Step, Error> {
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::UpstreamUrlMissing,
            summary: format!(
                "seed {:?} has no recipe_path; needs an upstream URL",
                target.name
            ),
            detail: format!(
                "Designer doesn't know where to fetch the source for {:?}. Resolve via the \
                 `seed_attach_upstream` MCP tool with target_id={} and the canonical upstream URL \
                 (sha256 recommended). Upstream URL on file (may be a placeholder): {}",
                target.name,
                target.id.as_str(),
                target.upstream,
            ),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        })?;
        Ok(Step::NeedRecipePath {
            target_id: target.id.clone(),
            block_id,
        })
    }

    /// The pre-build half of the license gate: make sure a
    /// license_scans row exists for this recipe at its current
    /// source sha-set, running the daemon-side scan if not. A
    /// no-op when `license_api_socket` is unconfigured (the
    /// promotion gate still refuses unscanned candidates) or when
    /// the candidate has no recipe.toml yet (dispatch will surface
    /// that error itself).
    fn ensure_license_scan(&self, target: &Target, recipe_path: &Path) -> Result<(), Error> {
        let Some(socket) = self.config.license_api_socket.as_deref() else {
            return Ok(());
        };
        let recipe_toml = recipe_path.join("recipe.toml");
        if !crate::recipe_source::has_recipe(recipe_path) {
            return Ok(());
        }
        let sha_set = crate::promote::source_sha_set(&recipe_toml)?;
        if self.journal.license_scan_for(&target.name, &sha_set)?.is_some() {
            return Ok(());
        }

        let prior = if sha_set.is_empty() {
            None
        } else {
            self.journal.reusable_license_scan(&sha_set)?
        };
        let (outcome, note) = if let Some(prior) = prior {
            eprintln!(
                "designer run: license gate: reusing {:?}'s scan {} for {:?} (sha-set {sha_set})",
                prior.recipe_name, prior.scan_id, target.name,
            );
            let note = format!(
                "pre-build daemon scan of {:?} at the same sha-set, reused",
                prior.recipe_name,
            );
            (crate::license_scan::reused_outcome(recipe_path, &prior)?, note)
        } else {
            eprintln!(
                "designer run: license gate: scanning sources of {:?} (sha-set {})",
                target.name,
                if sha_set.is_empty() { "<empty>" } else { &sha_set },
            );
            let token = crate::dispatcher::resolve_token(&self.config.dispatcher_token)?;
            let client = crate::license_scan::LicenseScanClient::new(socket, token)
                .with_max_fetch_bytes(self.config.source_fetch_max_bytes)
                .with_source_stores(self.source_cache_root(), self.registry_set().stage_repo_root_paths());
            let outcome = client.scan_recipe_sources(recipe_path, &self.dirs.work)?;
            let note = format!(
                "pre-build daemon scan: {} files, {} low-confidence, {} unknowns",
                outcome.submitted, outcome.low_confidence, outcome.unknowns,
            );
            (outcome, note)
        };
        let (status, review_reason) = crate::license_scan::verdict(&outcome);
        match self.journal.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: target.name.clone(),
            source_sha256s: sha_set.clone(),
            scan_id: outcome.scan_id.clone(),
            aggregate: outcome.aggregate.clone(),
            unknown_unresolved: outcome.unknowns as i64,
            attached_by: "designer-run".into(),
            note: Some(note),
            status,
            review_reason,
            license_hint: outcome.license_hint.clone(),
        }) {
            Ok(_) => {}
            // A parallel begin_target for the same recipe (two
            // closures sharing it) can win the insert race; the
            // gate only needs A row to exist.
            Err(_) if self.journal.license_scan_for(&target.name, &sha_set)?.is_some() => {}
            Err(e) => return Err(e),
        }
        eprintln!(
            "designer run: license gate: {:?} -> {} ({})",
            target.name,
            outcome.aggregate,
            status.as_str(),
        );
        Ok(())
    }

    /// Scan-infrastructure failure (license-api down, fetch error,
    /// malformed archive): block the target instead of dispatching
    /// an unscanned build. Resolved with `retry` once the
    /// infrastructure is back.
    fn surface_license_scan_failure(&self, target: &Target, e: &Error) -> Result<Step, Error> {
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::LicenseUnclear,
            summary: format!("license scan failed for {:?} before first build", target.name),
            detail: format!(
                "The pre-build license gate could not record a scan for {:?}: {e}. \
                 Designer refuses to dispatch an unscanned recipe (fail closed). \
                 Typical causes: license-api not running on the configured \
                 `license_api_socket`, an unreachable upstream, or a source \
                 archive the reader cannot enumerate. Fix the infrastructure, \
                 then resolve this block with the `retry` instruction; the scan \
                 re-runs automatically on the next dispatch of this target.",
                target.name,
            ),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        })?;
        Ok(Step::Failed {
            target_id: target.id.clone(),
            block_id,
        })
    }

    /// The dispatcher's source cache beside designer's data dir. With the
    /// stage repos' `sources/` stores it holds every tarball already built,
    /// so the pre-build gates read rather than re-download.
    fn source_cache_root(&self) -> Option<PathBuf> {
        self.dirs
            .root
            .parent()
            .map(|d| d.join("state").join("cache"))
            .filter(|d| d.is_dir())
    }

    /// The pre-build half of the malware gate: make sure a source scan
    /// covers this recipe at its current sha-set, running the detectors
    /// if not. Inert until `<data-root>/malware` exists, so a host that
    /// has not adopted the criterion is unaffected.
    fn ensure_malware_scan(&self, target: &Target, recipe_path: &Path) -> Result<(), Error> {
        let Some(journal_dir) =
            crate::malware_scan::resolve_journal_dir(self.config.malware_journal_dir.as_deref())
        else {
            return Ok(());
        };
        let recipe_toml = recipe_path.join("recipe.toml");
        if !crate::recipe_source::has_recipe(recipe_path) {
            return Ok(());
        }
        // Patch-aware: the scan reads the patch series too, so editing
        // a patch without touching the tarball has to invalidate
        // coverage. See malware_scan::scan_subject_digest.
        let sha_set = crate::malware_scan::scan_subject_digest(&recipe_toml)?;
        if crate::malware_scan::already_scanned(&journal_dir, &target.name, &sha_set)? {
            return Ok(());
        }

        eprintln!(
            "designer run: malware gate: scanning sources of {:?} (sha-set {})",
            target.name,
            if sha_set.is_empty() { "<empty>" } else { &sha_set },
        );
        let version = crate::malware_scan::recipe_version(&recipe_toml).unwrap_or_default();
        let cache_root = self.source_cache_root();
        let outcome = crate::malware_scan::scan_recipe_sources(
            &journal_dir,
            recipe_path,
            &self.dirs.work,
            &target.name,
            &version,
            &sha_set,
            crate::source_scan::SourceFetch {
                cache_root: cache_root.as_deref(),
                repo_roots: &self.registry_set().stage_repo_root_paths(),
                max_bytes: self.config.source_fetch_max_bytes,
            },
        )?;
        eprintln!(
            "designer run: malware gate: {:?} -> {} scan {} ({} gating of {} recorded across {} files, max {})",
            target.name,
            outcome.status.as_str(),
            outcome.scan_id.as_str(),
            outcome.finding_count,
            outcome.recorded,
            outcome.files_scanned,
            outcome.max_severity.as_str(),
        );
        Ok(())
    }

    /// Scan-infrastructure failure: block instead of dispatching an
    /// unscanned build. Note this is NOT what happens when the scan
    /// finds something -- findings let the build proceed and are
    /// settled at promotion.
    fn surface_malware_scan_failure(&self, target: &Target, e: &Error) -> Result<Step, Error> {
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::MalwareUnclear,
            summary: format!("malware scan failed for {:?} before first build", target.name),
            detail: format!(
                "The pre-build malware gate could not record a scan for {:?}: {e}. \
                 Designer refuses to dispatch an unscanned recipe (fail closed). \
                 Typical causes: an unwritable malware journal under the resolved \
                 data root, an unreachable upstream, or a source archive the \
                 reader cannot enumerate. Fix the infrastructure, then resolve \
                 this block with the `retry` instruction; the scan re-runs \
                 automatically on the next dispatch of this target.",
                target.name,
            ),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        })?;
        Ok(Step::Failed {
            target_id: target.id.clone(),
            block_id,
        })
    }
}

/// Map dispatcher's [`JobState`] terminal values to attempt verdicts.
/// The marker the dispatcher's `Error::PinUnbacked` renders with. Designer
/// reads it off the job log because the wire `Job` carries no error message
/// and `JobFailureKind::Compile` cannot distinguish a refused pin from a
/// refused compile. A structured outcome on the Job would be better; until
/// then this prefix is the contract (dispatcher/src/error.rs).
const PIN_UNBACKED_MARKER: &str = "pin unbacked:";

/// Tail of a job log, bounded. The pin refusal is always the worker's last
/// line (it aborts the pipeline), and a build log can be hundreds of MB.
const LOG_TAIL_BYTES: u64 = 64 * 1024;

/// True when `log_path`'s tail carries the dispatcher's unbacked-pin
/// refusal. An unreadable or absent log reads as false: the reactive
/// not-ready path is an improvement on the failure report, never a
/// precondition for producing one.
fn failed_on_unbacked_pin(log_path: Option<&str>) -> bool {
    let Some(path) = log_path else {
        return false;
    };
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    use std::io::{Read, Seek, SeekFrom};
    if f.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL_BYTES))).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if f.take(LOG_TAIL_BYTES).read_to_end(&mut buf).is_err() {
        return false;
    }
    String::from_utf8_lossy(&buf).contains(PIN_UNBACKED_MARKER)
}

/// Map a finished `Job` into the designer's `AttemptVerdict`,
/// consulting `failure_kind` so `JobState::Failed` resolves to
/// the right bucket:
///
///   - `JobFailureKind::Repro`   -> `AttemptVerdict::FailRepro`
///     (the reproducibility gate caught build-1 != build-2;
///     designer's `repro-retry-serial` curated mutation then
///     forces `[build] serial = true` and retries)
///   - `JobFailureKind::PostPublish` -> `AttemptVerdict::Error`
///     (built and published; a later write failed -- not the recipe's fault)
///   - anything else             -> `AttemptVerdict::FailCompile`
///     (covers compile, sandbox, and any unclassified error)
pub fn job_to_verdict(job: &autobuilder_api::Job) -> AttemptVerdict {
    use autobuilder_api::JobFailureKind;
    match (job.state, job.failure_kind) {
        (JobState::Succeeded, _) => AttemptVerdict::Pass,
        (JobState::Failed, Some(JobFailureKind::Repro)) => AttemptVerdict::FailRepro,
        (JobState::Failed, Some(JobFailureKind::PostPublish)) => AttemptVerdict::Error,
        (JobState::Failed, _) => AttemptVerdict::FailCompile,
        (JobState::Skipped, _) => AttemptVerdict::FailClassify,
        (JobState::Cancelled, _) => AttemptVerdict::Error,
        // Non-terminal: the caller (wait/poll, gated by `is_terminal`)
        // never finalizes on these. Interrupted in particular means
        // the dispatcher is resuming the job -- designer keeps
        // following it and does not score it against the budget.
        (JobState::Pending | JobState::Running | JobState::Interrupted, _) => {
            AttemptVerdict::Error
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::closure::ClosureSpec;
    use crate::config::{ExploreBudget, TokenSource};
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::{Receiver, sync_channel};
    use std::thread;
    use tempfile::tempdir;

    fn ok_with(body: &str) -> &'static [u8] {
        let s = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }
    fn accepted_with(body: &str) -> &'static [u8] {
        let s = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }
    fn sample_run(id: &str) -> String {
        format!(
            r#"{{
                "id": "{id}",
                "trigger": {{ "kind": "manual", "operator": "designer" }},
                "mode": "release",
                "registry": "_scratch",
                "registry_sha": "",
                "stage_repo": "stage-dev",
                "started_at": "2026-05-17T00:00:00Z",
                "summary": {{"recipes_total":1,"recipes_ok":0,"recipes_fail":0,"recipes_skip":0}},
                "recipe_path": "/abs"
            }}"#
        )
    }
    fn sample_job(state: &str) -> String {
        format!(
            r#"[{{
                "id": "01KJB000000000000000000000",
                "run_id": "01KAB000000000000000000000",
                "recipe": "m4",
                "state": "{state}",
                "artifacts": []
            }}]"#
        )
    }
    fn sample_job_single(state: &str) -> String {
        format!(
            r#"{{
                "id": "01KJB000000000000000000000",
                "run_id": "01KAB000000000000000000000",
                "recipe": "m4",
                "state": "{state}",
                "artifacts": []
            }}"#
        )
    }

    fn read_request(conn: &mut impl std::io::Read) -> Vec<u8> {
        let mut buf = vec![0u8; 65536];
        let mut read = 0;
        loop {
            let n = conn.read(&mut buf[read..]).unwrap_or(0);
            if n == 0 { break; }
            read += n;
            let marker = b"\r\n\r\n";
            if let Some(idx) = buf[..read].windows(marker.len()).position(|w| w == marker) {
                let cl = std::str::from_utf8(&buf[..read])
                    .ok()
                    .and_then(|s| {
                        s.split("\r\n").find_map(|l| {
                            l.strip_prefix("Content-Length:")
                                .or_else(|| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                    })
                    .unwrap_or(0);
                let total = idx + 4 + cl;
                while read < total {
                    let n = conn.read(&mut buf[read..]).unwrap_or(0);
                    if n == 0 { break; }
                    read += n;
                }
                break;
            }
        }
        buf.truncate(read);
        buf
    }

    /// One registry, `dev`, published into its primary repo `stage-dev`:
    /// the topology every scripted dispatcher answers unless a test names
    /// the roots. Unnamed roots point nowhere, so nothing is read from them.
    fn dev_layout(canon: Option<&Path>, stage: Option<&Path>) -> serde_json::Value {
        let canon = canon.unwrap_or(Path::new("/nonexistent/recipes/dev"));
        let stage = stage.unwrap_or(Path::new("/nonexistent/repos/stage-dev"));
        serde_json::json!({
            "registries": [{"name": "dev", "local_path": canon}],
            "repos": [{"name": "stage-dev", "root": stage, "realizes": "dev", "primary": true}],
        })
    }

    /// `layout` as the snapshot a runner would have fetched, for tests with
    /// no scripted dispatcher.
    fn seeded(layout: serde_json::Value) -> TopologyCache {
        TopologyCache::seeded(serde_json::from_value(layout).unwrap())
    }

    static STUB_LAYOUTS: std::sync::Mutex<Vec<(PathBuf, String)>> = std::sync::Mutex::new(Vec::new());

    /// Make the scripted dispatcher on `socket` answer `layout`.
    fn stub_layout(socket: &Path, layout: serde_json::Value) {
        let mut all = STUB_LAYOUTS.lock().unwrap();
        all.retain(|(p, _)| p != socket);
        all.push((socket.to_path_buf(), layout.to_string()));
    }

    fn layout_response(socket: &Path) -> Vec<u8> {
        let body = STUB_LAYOUTS
            .lock()
            .unwrap()
            .iter()
            .find(|(p, _)| p == socket)
            .map(|(_, b)| b.clone())
            .unwrap_or_else(|| dev_layout(None, None).to_string());
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn stub(socket: PathBuf, responses: Vec<&'static [u8]>) -> Receiver<Vec<u8>> {
        let (tx, rx) = sync_channel::<Vec<u8>>(responses.len().max(1));
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            for resp in responses {
                // `/api/v1/layout` is always available on a real dispatcher and
                // every registry-stack resolver now fetches it. Answer it inline
                // rather than letting it consume a scripted response -- these
                // tests script job traffic, and a layout probe eating a job
                // reply desynchronizes every request after it.
                let (mut conn, req) = loop {
                    let (mut conn, _) = listener.accept().unwrap();
                    let req = read_request(&mut conn);
                    if req.starts_with(b"GET /api/v1/layout ") {
                        conn.write_all(&layout_response(&socket)).unwrap();
                        conn.flush().unwrap();
                        continue;
                    }
                    break (conn, req);
                };
                let _ = tx.send(req);
                conn.write_all(resp).unwrap();
                conn.flush().unwrap();
            }
        });
        ready_rx.recv().unwrap();
        rx
    }

    fn write_spec(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(format!("{name}.closure.toml"));
        std::fs::write(&p, body).unwrap();
        p
    }

    fn make_runner(
        tmp_root: &Path,
        spec: &ClosureSpec,
        spec_path: PathBuf,
        socket: &Path,
    ) -> Runner {
        let dirs = DataDirs::at(tmp_root.join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let _cid = crate::closure::load_to_journal(&journal, spec, &spec_path, Path::new("/nonexistent-data-root")).unwrap();
        Runner {
            journal,
            dispatcher: DispatcherClient::new(socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams {
                poll_interval: Duration::from_millis(5),
                per_build_budget: Some(Duration::from_secs(5)),
                exit_check: || false,
            },
        }
    }

    const SPEC_WITH_PATH: &str = r#"
[closure]
name = "stage1-core"
[[seeds]]
name         = "m4"
upstream     = "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz"
recipe_path  = "/abs/path/to/m4-recipe"
"#;

    const SPEC_WITHOUT_PATH: &str = r#"
[closure]
name = "stage1-core"
[[seeds]]
name     = "m4"
upstream = "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz"
"#;

    fn m4_target(runner: &Runner) -> Target {
        let cid = runner
            .journal
            .closure_by_name("stage1-core")
            .unwrap()
            .unwrap()
            .id;
        runner.journal.next_pending_target(&cid).unwrap().unwrap()
    }

    const LIBXCRYPT_SPEC: &str = r#"
[closure]
name = "stage1-core"
[[seeds]]
name        = "libxcrypt"
upstream    = "https://example.org/libxcrypt-4.5.2.tar.xz"
recipe_path = "/abs/libxcrypt"
"#;

    fn write_cascade_pkgmeta(
        root: &Path,
        name: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        requires: &[&str],
        provides: &[&str],
    ) {
        use pkg_format::{Capability, ProvideAttrs};
        let req = requires
            .iter()
            .map(|r| (Capability::soname(*r), String::new()))
            .collect();
        let prov = provides
            .iter()
            .map(|p| (Capability::soname(*p), ProvideAttrs::default()))
            .collect();
        write_caps_pkgmeta(root, name, subpkg, version, release, req, prov);
    }

    /// [`write_cascade_pkgmeta`] over arbitrary capability namespaces, for
    /// the rustlib and perlapi halves of the cascade gate.
    fn write_caps_pkgmeta(
        root: &Path,
        name: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        req: std::collections::BTreeMap<pkg_format::Capability, String>,
        prov: std::collections::BTreeMap<pkg_format::Capability, pkg_format::ProvideAttrs>,
    ) {
        use pkg_format::{
            Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
        };
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: req,
                provides: prov,
                conflicts: std::collections::BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(name)
            .join(subpkg)
            .join(version)
            .join(release.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    fn write_canon_recipe(root: &Path, name: &str) {
        let dir = root.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[build_deps]\nneeded = [\"libxcrypt\"]\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn cascade_reads_the_closure_registrys_own_stage_repo() {
        // The accountsservice incident: reading Base, a Common soname drop looked like an addition.
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(LIBXCRYPT_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", LIBXCRYPT_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let base_stage = tmp.path().join("Base");
        std::fs::create_dir_all(base_stage.join("pkgs")).unwrap();
        let common_stage = tmp.path().join("Common");
        write_cascade_pkgmeta(&common_stage, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_cascade_pkgmeta(&common_stage, "perl", "bin", "5.40.4", 9, &["libcrypt.so.1"], &[]);
        let base_canon = tmp.path().join("recipes-base");
        let common_canon = tmp.path().join("recipes-common");
        std::fs::create_dir_all(base_canon.join("recipes")).unwrap();
        write_canon_recipe(&common_canon, "perl");

        runner.config.default_registry = Some("base".into());
        runner.topology = seeded(serde_json::json!({
            "registries": [
                {"name": "base", "local_path": base_canon},
                {"name": "common", "local_path": common_canon},
            ],
            "repos": [
                {"name": "Base", "root": base_stage, "realizes": "base", "primary": true},
                {"name": "Common", "root": common_stage, "realizes": "common", "primary": true},
            ],
        }));
        runner.journal.set_closure_registry_if_unset("stage1-core", "common").unwrap();

        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_cascade_pkgmeta(&store, "libxcrypt", "lib", "4.5.2", 10, &[], &["libcrypt.so.2"]);
        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "libxcrypt")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "libxcrypt".into(),
            subpkg: "lib".into(),
            version: "4.5.2".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };
        runner
            .cascade_abi_rebuilds(&target, &[artifact], &JobId::from("JOB-COMMON".to_string()))
            .unwrap();

        let perl = runner.journal.target_by_name_in_closure(&closure.id, "perl").unwrap();
        assert!(
            perl.is_some_and(|t| t.upstream.contains("abi-rebuild-of: libxcrypt@")),
            "the Common consumer must be seeded from the common registry",
        );
    }

    #[test]
    fn cascade_seeds_consumer_rebuilds_on_soname_drop() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(LIBXCRYPT_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", LIBXCRYPT_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        // Canonical stage repo: previous libxcrypt provides so.1; perl + shadow link so.1.
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_cascade_pkgmeta(&stage, "perl", "bin", "5.40.4", 9, &["libcrypt.so.1"], &[]);
        write_cascade_pkgmeta(&stage, "shadow", "bin", "4.17", 2, &["libcrypt.so.1"], &[]);
        // A recipe linking so.2 already is NOT a consumer of the drop.
        write_cascade_pkgmeta(&stage, "newish", "bin", "1.0", 1, &["libcrypt.so.2"], &[]);

        // Canonical recipe registry with the consumer recipes.
        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "perl");
        write_canon_recipe(&canon, "shadow");
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        // The closure's libxcrypt build just published so.2 into the store.
        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_cascade_pkgmeta(&store, "libxcrypt", "lib", "4.5.2", 10, &[], &["libcrypt.so.2"]);

        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "libxcrypt")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "libxcrypt".into(),
            subpkg: "lib".into(),
            version: "4.5.2".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };
        let job = JobId::from("JOB-LIBXCRYPT".to_string());

        runner.cascade_abi_rebuilds(&target, &[artifact], &job).unwrap();

        // perl + shadow seeded as new targets in the closure, linkage stamped.
        let perl = runner
            .journal
            .target_by_name_in_closure(&closure.id, "perl")
            .unwrap();
        let shadow = runner
            .journal
            .target_by_name_in_closure(&closure.id, "shadow")
            .unwrap();
        assert!(perl.is_some(), "perl consumer not seeded");
        assert!(shadow.is_some(), "shadow consumer not seeded");
        assert!(
            perl.unwrap().upstream.contains("abi-rebuild-of: libxcrypt@"),
            "consumer->dependency linkage not stamped on upstream",
        );
        // newish links so.2, not the dropped so.1 -> not seeded.
        assert!(
            runner
                .journal
                .target_by_name_in_closure(&closure.id, "newish")
                .unwrap()
                .is_none(),
            "non-consumer should not be seeded",
        );
    }

    const RUST_SERDE_SPEC: &str = r#"
[closure]
name = "stage1-core"
[[seeds]]
name        = "rust-serde"
upstream    = "https://example.org/serde-1.0.0.crate"
recipe_path = "/abs/rust-serde"
"#;

    fn rustlib_prov(
        crate_name: &str,
        hash: &str,
    ) -> std::collections::BTreeMap<pkg_format::Capability, pkg_format::ProvideAttrs> {
        std::collections::BTreeMap::from([(
            pkg_format::Capability::rustlib(crate_name),
            pkg_format::ProvideAttrs { abi: Some(hash.to_string()) },
        )])
    }

    fn rustlib_req(
        crate_name: &str,
        hash: &str,
    ) -> std::collections::BTreeMap<pkg_format::Capability, String> {
        std::collections::BTreeMap::from([(
            pkg_format::Capability::rustlib(crate_name),
            hash.to_string(),
        )])
    }

    /// A rotated crate metadata hash is drift, not a rebuild trigger: seeding
    /// the consumer changes its own hash and re-flags its dependents next
    /// pass, so the cascade never converges (docs/design/abi-rebuild.md,
    /// "Rust: detect, do not auto-seed"). The promotion gate catches it.
    #[test]
    fn cascade_does_not_seed_on_rustlib_hash_change() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(RUST_SERDE_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", RUST_SERDE_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let stage = tmp.path().join("stage");
        write_caps_pkgmeta(
            &stage,
            "rust-serde",
            "lib",
            "1.0.0",
            9,
            Default::default(),
            rustlib_prov("serde", "hashA"),
        );
        write_caps_pkgmeta(
            &stage,
            "ripgrep",
            "bin",
            "14.1",
            3,
            rustlib_req("serde", "hashA"),
            Default::default(),
        );

        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "ripgrep");
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_caps_pkgmeta(
            &store,
            "rust-serde",
            "lib",
            "1.0.0",
            10,
            Default::default(),
            rustlib_prov("serde", "hashB"),
        );

        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "rust-serde")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "rust-serde".into(),
            subpkg: "lib".into(),
            version: "1.0.0".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };

        runner
            .cascade_abi_rebuilds(&target, &[artifact], &JobId::from("J".to_string()))
            .unwrap();

        assert!(
            runner
                .journal
                .target_by_name_in_closure(&closure.id, "ripgrep")
                .unwrap()
                .is_none(),
            "rustlib drift is report-only; it must not seed a consumer rebuild",
        );
    }

    /// The gate is namespace-scoped, not a blanket off switch: the same build
    /// dropping a soname and rotating a crate hash seeds the soname's
    /// consumer and only that one.
    #[test]
    fn cascade_seeds_the_soname_consumer_of_a_build_that_also_moved_a_rustlib_hash() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(LIBXCRYPT_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", LIBXCRYPT_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let mut old_prov = rustlib_prov("xcrypt", "hashA");
        old_prov.insert(
            pkg_format::Capability::soname("libcrypt.so.1"),
            pkg_format::ProvideAttrs::default(),
        );
        let mut new_prov = rustlib_prov("xcrypt", "hashB");
        new_prov.insert(
            pkg_format::Capability::soname("libcrypt.so.2"),
            pkg_format::ProvideAttrs::default(),
        );

        let stage = tmp.path().join("stage");
        write_caps_pkgmeta(
            &stage,
            "libxcrypt",
            "lib",
            "4.5.2",
            9,
            Default::default(),
            old_prov,
        );
        write_cascade_pkgmeta(&stage, "shadow", "bin", "4.17", 2, &["libcrypt.so.1"], &[]);
        write_caps_pkgmeta(
            &stage,
            "ripgrep",
            "bin",
            "14.1",
            3,
            rustlib_req("xcrypt", "hashA"),
            Default::default(),
        );

        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "shadow");
        write_canon_recipe(&canon, "ripgrep");
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_caps_pkgmeta(
            &store,
            "libxcrypt",
            "lib",
            "4.5.2",
            10,
            Default::default(),
            new_prov,
        );

        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "libxcrypt")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "libxcrypt".into(),
            subpkg: "lib".into(),
            version: "4.5.2".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };

        runner
            .cascade_abi_rebuilds(&target, &[artifact], &JobId::from("J".to_string()))
            .unwrap();

        assert!(
            runner
                .journal
                .target_by_name_in_closure(&closure.id, "shadow")
                .unwrap()
                .is_some(),
            "a dropped soname still seeds its consumer",
        );
        assert!(
            runner
                .journal
                .target_by_name_in_closure(&closure.id, "ripgrep")
                .unwrap()
                .is_none(),
            "the rustlib consumer of the same build stays report-only",
        );
    }

    #[test]
    fn seeds_rebuild_gates_on_namespace() {
        assert!(seeds_rebuild("soname"));
        assert!(seeds_rebuild("perlapi"));
        assert!(!seeds_rebuild("rustlib"));
        assert!(!seeds_rebuild("pkgconfig"));
    }

    #[test]
    fn write_closure_pins_defers_promoted_member_to_base() {
        // The openssl incident. A promoted-and-landed member (openssl 4.0.1)
        // must NOT pin its siblings to 4.0.1: it falls through to the base
        // registry pointer (3.5.6-14). An in-flight member (zlib) overrides
        // the base pointer with its own candidate.
        let tmp = tempdir().unwrap();

        let write_recipe = |dir: &Path, name: &str, ver: &str, rel: u32| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"{ver}\"\nrelease = {rel}\nlicense_hint = \"MIT\"\n"
                ),
            )
            .unwrap();
        };

        // Candidate recipe dirs the closure targets point at.
        let cand_ossl = tmp.path().join("cand/openssl");
        write_recipe(&cand_ossl, "openssl", "4.0.1", 1);
        let cand_zlib = tmp.path().join("cand/zlib");
        write_recipe(&cand_zlib, "zlib", "1.3.1", 2);

        let spec_body = format!(
            "[closure]\nname = \"bumps\"\n\
             [[seeds]]\nname = \"openssl\"\nupstream = \"https://openssl.org/o.tar.gz\"\nrecipe_path = {:?}\n\
             [[seeds]]\nname = \"zlib\"\nupstream = \"https://zlib.net/z.tar.gz\"\nrecipe_path = {:?}\n",
            cand_ossl.to_string_lossy(),
            cand_zlib.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp.path(), "s", &spec_body);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        // Base registry: openssl was downgraded back to 3.5.6-14; zlib is 1.3.0-5.
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[[recipe]]\npath = \"recipes/openssl\"\n[[recipe]]\npath = \"recipes/zlib\"\n",
        )
        .unwrap();
        write_recipe(&canon.join("recipes/openssl"), "openssl", "3.5.6", 14);
        write_recipe(&canon.join("recipes/zlib"), "zlib", "1.3.0", 5);

        // Canonical stage repo holds the landed openssl 4.0.1 (so the promoted
        // member is recognised as present-in-canonical and evicted to base).
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "openssl", "lib", "4.0.1", 1, &[], &[]);
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("bumps").unwrap().unwrap();
        let ossl = runner
            .journal
            .target_by_name_in_closure(&closure.id, "openssl")
            .unwrap()
            .unwrap();
        let zlib = runner
            .journal
            .target_by_name_in_closure(&closure.id, "zlib")
            .unwrap()
            .unwrap();
        runner
            .journal
            .advance_target_state(&ossl.id, TargetState::Promoted)
            .unwrap();
        runner
            .journal
            .advance_target_state(&zlib.id, TargetState::Building)
            .unwrap();

        let store = runner.dirs.closure_store("bumps");
        std::fs::create_dir_all(&store).unwrap();
        runner.write_closure_pins(&ossl, &store).unwrap();

        let pins = std::fs::read_to_string(store.join("pins.toml")).unwrap();
        assert!(
            pins.contains("openssl = \"3.5.6-14\""),
            "promoted openssl must defer to the base pointer 3.5.6-14, got:\n{pins}"
        );
        assert!(
            !pins.contains("4.0.1"),
            "the promoted 4.0.1 must not appear as a pin, got:\n{pins}"
        );
        assert!(
            pins.contains("zlib = \"1.3.1-2\""),
            "in-flight zlib must override the base 1.3.0-5, got:\n{pins}"
        );
    }

    #[test]
    fn write_closure_pins_drops_a_withdrawn_option_to_base() {
        // The gcr incident. gcr 4.3.91 was built, its proposal withdrawn by
        // an operator, and nothing filed after it -- yet the pin map kept
        // naming 4.3.91, so gnome-shell built against a provider with no
        // valid source. A parked member with no live proposal must fall
        // through to the base pointer. See docs/design/closure-resolution.md.
        let tmp = tempdir().unwrap();
        let write_recipe = |dir: &Path, name: &str, ver: &str, rel: u32| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"{ver}\"\nrelease = {rel}\nlicense_hint = \"MIT\"\n"
                ),
            )
            .unwrap();
        };
        let cand_gcr = tmp.path().join("cand/gcr");
        write_recipe(&cand_gcr, "gcr", "4.3.91", 1);
        let cand_shell = tmp.path().join("cand/gnome-shell");
        write_recipe(&cand_shell, "gnome-shell", "48.8", 1);

        let spec_body = format!(
            "[closure]\nname = \"bumps\"\n\
             [[seeds]]\nname = \"gcr\"\nupstream = \"https://g.nome/gcr.tar.gz\"\nrecipe_path = {:?}\n\
             [[seeds]]\nname = \"gnome-shell\"\nupstream = \"https://g.nome/s.tar.gz\"\nrecipe_path = {:?}\n",
            cand_gcr.to_string_lossy(),
            cand_shell.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp.path(), "s", &spec_body);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        // Base registry still carries the good gcr 4.3.1-2.
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[[recipe]]\npath = \"recipes/gcr\"\n",
        )
        .unwrap();
        write_recipe(&canon.join("recipes/gcr"), "gcr", "4.3.1", 2);
        runner.topology = seeded(dev_layout(Some(&canon), None));

        let closure = runner.journal.closure_by_name("bumps").unwrap().unwrap();
        let gcr = runner
            .journal
            .target_by_name_in_closure(&closure.id, "gcr")
            .unwrap()
            .unwrap();
        let shell = runner
            .journal
            .target_by_name_in_closure(&closure.id, "gnome-shell")
            .unwrap()
            .unwrap();

        // gcr: built, proposed, then the proposal withdrawn by an operator.
        let a = runner
            .journal
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: gcr.id.clone(),
                parent_id: None,
                recipe_path: cand_gcr.to_string_lossy().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        let p = runner
            .journal
            .propose_promotion(&crate::rows::NewProposal {
                target_id: gcr.id.clone(),
                winning_attempt_id: a,
                rationale: "x".into(),
            })
            .unwrap();
        runner
            .journal
            .advance_target_state(&gcr.id, TargetState::Proposed)
            .unwrap();

        let store = runner.dirs.closure_store("bumps");
        std::fs::create_dir_all(&store).unwrap();

        // While the proposal is live, the closure legitimately pins 4.3.91.
        runner.write_closure_pins(&shell, &store).unwrap();
        let before = std::fs::read_to_string(store.join("pins.toml")).unwrap();
        assert!(
            before.contains("gcr = \"4.3.91-1\""),
            "a live proposal keeps its pin, got:\n{before}"
        );

        runner
            .journal
            .decide_proposal(&p, crate::model::ProposalState::Withdrawn, "sofar", None)
            .unwrap();
        runner.write_closure_pins(&shell, &store).unwrap();

        let after = std::fs::read_to_string(store.join("pins.toml")).unwrap();
        assert!(
            after.contains("gcr = \"4.3.1-2\""),
            "a withdrawn option must defer to the base pointer, got:\n{after}"
        );
        assert!(
            !after.contains("4.3.91"),
            "the withdrawn N-V-R must not be named, got:\n{after}"
        );
    }

    #[test]
    fn write_closure_pins_defers_promoted_member_after_base_advances_past_it() {
        // ABI re-cascade. The closure promoted rust-sha2 0.10.9-4, then base
        // rebuilt sha2 to 0.10.9-7 (new registry pointer, landed in stage-dev).
        // The promoted member's exact -4 is gone from canonical, but the
        // promotion plainly landed and base is ahead -> the pin must defer to
        // base's 0.10.9-7, not re-stamp the frozen -4 (the closure-store shadow
        // bug that wedged ca-trust).
        let tmp = tempdir().unwrap();
        let write_recipe = |dir: &Path, name: &str, ver: &str, rel: u32| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"{ver}\"\nrelease = {rel}\nlicense_hint = \"MIT\"\n"
                ),
            )
            .unwrap();
        };

        let cand_sha2 = tmp.path().join("cand/rust-sha2");
        write_recipe(&cand_sha2, "rust-sha2", "0.10.9", 4);
        let spec_body = format!(
            "[closure]\nname = \"abi\"\n\
             [[seeds]]\nname = \"rust-sha2\"\nupstream = \"https://x/s.tgz\"\nrecipe_path = {:?}\n",
            cand_sha2.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp.path(), "s", &spec_body);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        // Base registry pointer: sha2 advanced to 0.10.9-7.
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[[recipe]]\npath = \"recipes/rust-sha2\"\n",
        )
        .unwrap();
        write_recipe(&canon.join("recipes/rust-sha2"), "rust-sha2", "0.10.9", 7);

        // Canonical stage repo holds 0.10.9-7 (ahead of the promoted -4), NOT -4.
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "rust-sha2", "rustlib", "0.10.9", 7, &[], &[]);
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("abi").unwrap().unwrap();
        let sha2 = runner
            .journal
            .target_by_name_in_closure(&closure.id, "rust-sha2")
            .unwrap()
            .unwrap();
        runner
            .journal
            .advance_target_state(&sha2.id, TargetState::Promoted)
            .unwrap();

        let store = runner.dirs.closure_store("abi");
        std::fs::create_dir_all(&store).unwrap();
        runner.write_closure_pins(&sha2, &store).unwrap();

        let pins = std::fs::read_to_string(store.join("pins.toml")).unwrap();
        assert!(
            pins.contains("rust-sha2 = \"0.10.9-7\""),
            "promoted member must defer to base's advanced 0.10.9-7, got:\n{pins}"
        );
        assert!(
            !pins.contains("0.10.9-4"),
            "the frozen promoted 0.10.9-4 must not be re-pinned, got:\n{pins}"
        );
    }

    fn hold_peer_setup(
        tmp: &Path,
    ) -> (Runner, crate::id::ClosureId, Target, PathBuf) {
        let write_recipe = |dir: &Path, body: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("recipe.toml"), body).unwrap();
        };
        let cand_a = tmp.join("cand/liba");
        write_recipe(
            &cand_a,
            "[recipe]\nname = \"liba\"\nversion = \"1.0\"\nrelease = 2\nlicense_hint = \"MIT\"\n",
        );
        let cand_b = tmp.join("cand/appb");
        write_recipe(
            &cand_b,
            "[recipe]\nname = \"appb\"\nversion = \"2.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\
             [build_deps]\nneeded = [\"liba\"]\n",
        );
        let spec_body = format!(
            "[closure]\nname = \"cl\"\n\
             [[seeds]]\nname = \"liba\"\nupstream = \"https://x/a.tgz\"\nrecipe_path = {:?}\n\
             [[seeds]]\nname = \"appb\"\nupstream = \"https://x/b.tgz\"\nrecipe_path = {:?}\n",
            cand_a.to_string_lossy(),
            cand_b.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp, "s", &spec_body);
        let runner = make_runner(tmp, &spec, spec_path, &tmp.join("d.sock"));
        let closure = runner.journal.closure_by_name("cl").unwrap().unwrap();
        let b = runner
            .journal
            .target_by_name_in_closure(&closure.id, "appb")
            .unwrap()
            .unwrap();
        (runner, closure.id, b, cand_b)
    }

    #[test]
    fn hold_on_unbacked_peer_holds_when_peer_pin_not_published() {
        // appb needs liba (a peer member). liba's declared N-V-R (1.0-2) is
        // the pin designer would stamp, but nothing has published it into the
        // closure store -> dispatching would hard-pin the sysroot at an
        // artifact that does not exist. hold_on_unbacked_pin must hold appb.
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = hold_peer_setup(tmp.path());

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        assert!(
            matches!(held, Some(Step::HeldOnPeer { .. })),
            "expected a hold, got {held:?}"
        );
        let b2 = runner.journal.get_target(&b.id).unwrap().unwrap();
        assert_eq!(
            b2.state,
            TargetState::Blocked,
            "held target must transition to Blocked"
        );
    }

    #[test]
    fn hold_on_unbacked_peer_passes_when_peer_published() {
        // Same closure, but liba 1.0-2 is present in the closure store -> the
        // pin is backed and appb dispatches (no hold).
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = hold_peer_setup(tmp.path());
        let store = runner.dirs.closure_store("cl");
        write_cascade_pkgmeta(&store, "liba", "lib", "1.0", 2, &[], &[]);

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        assert!(held.is_none(), "backed peer pin must not hold, got {held:?}");
    }

    #[test]
    fn hold_on_unbacked_peer_ignores_promoted_peer_in_stage_dev() {
        // liba is promoted and landed in stage-dev at its declared N-V-R:
        // write_closure_pins defers it to the base pointer (reachable via
        // stage-dev), so the peer gate must not hold appb on it.
        let tmp = tempdir().unwrap();
        let (mut runner, cid, b, cand_b) = hold_peer_setup(tmp.path());
        let a = runner
            .journal
            .target_by_name_in_closure(&cid, "liba")
            .unwrap()
            .unwrap();
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Promoted)
            .unwrap();
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "liba", "lib", "1.0", 2, &[], &[]);
        runner.topology = seeded(dev_layout(None, Some(&stage)));

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        assert!(
            held.is_none(),
            "promoted peer in stage-dev defers to base; must not hold, got {held:?}"
        );
    }

    #[test]
    fn hold_on_unbacked_peer_ignores_a_peer_whose_option_was_dropped() {
        // liba's proposal was withdrawn by an operator, so it contributes
        // no pin and appb resolves it from base. Holding appb on it would
        // wait for a store copy that reconcile_store just evicted, on a
        // block that auto-resolves only when liba reaches proposed -- which
        // it already is and will never re-enter. See
        // docs/design/closure-resolution.md.
        let tmp = tempdir().unwrap();
        let (runner, cid, b, cand_b) = hold_peer_setup(tmp.path());
        let a = runner
            .journal
            .target_by_name_in_closure(&cid, "liba")
            .unwrap()
            .unwrap();
        let att = runner
            .journal
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: a.id.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        let p = runner
            .journal
            .propose_promotion(&crate::rows::NewProposal {
                target_id: a.id.clone(),
                winning_attempt_id: att,
                rationale: "x".into(),
            })
            .unwrap();
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Proposed)
            .unwrap();

        // While the option stands, the gate holds: nothing published 1.0-2.
        assert!(
            runner.hold_on_unbacked_pin(&b, &cand_b).unwrap().is_some(),
            "a live peer option with no store copy still holds"
        );

        runner
            .journal
            .decide_proposal(&p, crate::model::ProposalState::Withdrawn, "sofar", None)
            .unwrap();

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        assert!(
            held.is_none(),
            "a dropped option resolves from base; holding on it wedges appb forever, got {held:?}"
        );
    }

    /// A closure whose only member is `appb`, build-depping on `dep`, with a
    /// canonical registry pointing `dep` at `dep_v-dep_r` and a stage repo
    /// that has built nothing. The pin on `dep` therefore comes from the base
    /// registry pointer -- the case a member-only scan never saw. `dep_member`
    /// also files `dep` as a closure target.
    fn base_pin_setup(
        tmp: &Path,
        dep: &str,
        dep_v: &str,
        dep_r: u32,
        dep_member: bool,
    ) -> (Runner, crate::id::ClosureId, Target, PathBuf) {
        let write_recipe = |dir: &Path, body: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("recipe.toml"), body).unwrap();
        };
        let cand_dep = tmp.join("cand").join(dep);
        write_recipe(
            &cand_dep,
            &format!(
                "[recipe]\nname = \"{dep}\"\nversion = \"{dep_v}\"\nrelease = {dep_r}\n\
                 license_hint = \"MIT\"\n"
            ),
        );
        let cand_b = tmp.join("cand/appb");
        write_recipe(
            &cand_b,
            &format!(
                "[recipe]\nname = \"appb\"\nversion = \"2.0\"\nrelease = 1\n\
                 license_hint = \"MIT\"\n[build_deps]\nneeded = [\"{dep}\"]\n"
            ),
        );
        let mut spec_body = format!(
            "[closure]\nname = \"cl\"\n\
             [[seeds]]\nname = \"appb\"\nupstream = \"https://x/b.tgz\"\nrecipe_path = {:?}\n",
            cand_b.to_string_lossy(),
        );
        if dep_member {
            spec_body.push_str(&format!(
                "[[seeds]]\nname = \"{dep}\"\nupstream = \"https://x/d.tgz\"\nrecipe_path = {:?}\n",
                cand_dep.to_string_lossy(),
            ));
        }
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp, "s", &spec_body);
        let mut runner = make_runner(tmp, &spec, spec_path, &tmp.join("d.sock"));

        // Base registry pointer for the dep; nothing published it anywhere.
        let canon = tmp.join("canon");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            format!("[[recipe]]\npath = \"recipes/{dep}\"\n"),
        )
        .unwrap();
        write_recipe(
            &canon.join("recipes").join(dep),
            &format!(
                "[recipe]\nname = \"{dep}\"\nversion = \"{dep_v}\"\nrelease = {dep_r}\n\
                 license_hint = \"MIT\"\n"
            ),
        );
        let stage = tmp.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("cl").unwrap().unwrap();
        let b = runner
            .journal
            .target_by_name_in_closure(&closure.id, "appb")
            .unwrap()
            .unwrap();
        (runner, closure.id, b, cand_b)
    }

    #[test]
    fn unbacked_pin_on_a_building_sibling_waits_and_auto_resolves() {
        // The filing race: appb is claimed while liba, re-filed in the same
        // batch, is still building. Nothing is wrong, so appb must wait --
        // no attempt spent, no novel_failure -- and drain by itself when liba
        // proposes.
        let tmp = tempdir().unwrap();
        let (runner, cid, b, cand_b) = hold_peer_setup(tmp.path());
        let a = runner
            .journal
            .target_by_name_in_closure(&cid, "liba")
            .unwrap()
            .unwrap();
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Building)
            .unwrap();

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        let Some(Step::HeldOnPeer { block_id, .. }) = held else {
            panic!("expected a wait, got {held:?}");
        };
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::WaitingOnTarget);
        assert_eq!(block.waiting_for_target_id, Some(a.id.clone()));
        assert!(
            block.summary.contains("liba=1.0-2"),
            "the wait must still name the pin, got {:?}",
            block.summary
        );

        let held_b = runner.journal.get_target(&b.id).unwrap().unwrap();
        assert_eq!(held_b.state, TargetState::Blocked);
        assert_eq!(held_b.attempts_used, 0, "a wait must spend no attempt");
        assert_eq!(
            runner
                .journal
                .count_attempts_for_target_in_class(&b.id, "default")
                .unwrap(),
            0,
            "a wait must not record an attempt row either"
        );

        // liba publishes -> the hold auto-resolves and appb re-enters the loop.
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Proposed)
            .unwrap();
        assert_eq!(
            runner.journal.get_block(&block_id).unwrap().unwrap().state,
            crate::model::BlockState::Resolved
        );
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().state,
            TargetState::Pending
        );
    }

    #[test]
    fn unbacked_pin_whose_target_is_abandoned_blocks_instead_of_waiting() {
        // liba is abandoned, so it contributes no overlay pin -- but the base
        // registry still points liba at 1.0-2 and nothing ever built it.
        // Waiting on an abandoned target never auto-resolves (the shape that
        // starved a closure behind a failed bump member), so this is a block.
        let tmp = tempdir().unwrap();
        let (runner, cid, b, cand_b) = base_pin_setup(tmp.path(), "liba", "1.0", 2, true);
        let a = runner
            .journal
            .target_by_name_in_closure(&cid, "liba")
            .unwrap()
            .unwrap();
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Abandoned)
            .unwrap();

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        let Some(Step::Failed { block_id, .. }) = held else {
            panic!("expected a real block, got {held:?}");
        };
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::PinUnbackable);
        assert!(
            block.summary.contains("liba=1.0-2"),
            "the block must name the pin, got {:?}",
            block.summary
        );
        assert!(
            block.detail.contains("abandoned"),
            "the block must say why the pin is unbackable, got {:?}",
            block.detail
        );
        assert!(
            block.waiting_for_target_id.is_none(),
            "an unbackable pin must not look like a wait"
        );
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().attempts_used,
            0,
            "a block must spend no attempt either"
        );
    }

    #[test]
    fn unbacked_pin_with_no_target_at_all_blocks() {
        // Same unbacked base pointer, but the closure has no libz member to
        // build it. There is nothing to attach waiting_for_target_id to.
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = base_pin_setup(tmp.path(), "libz", "1.0", 5, false);

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        let Some(Step::Failed { block_id, .. }) = held else {
            panic!("expected a real block, got {held:?}");
        };
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::PinUnbackable);
        assert!(
            block.summary.contains("libz=1.0-5"),
            "the block must name the pin, got {:?}",
            block.summary
        );
        assert!(
            block.detail.contains("no target named libz"),
            "the block must say why the pin is unbackable, got {:?}",
            block.detail
        );
    }

    #[test]
    fn a_base_pin_backed_by_the_stage_repo_does_not_hold() {
        // The widened scan must not hold on every base pointer: a pin the
        // stage repo has built is backed and appb dispatches. Without this
        // the gate would wedge most of a wave.
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = base_pin_setup(tmp.path(), "libz", "1.0", 5, false);
        write_cascade_pkgmeta(&tmp.path().join("stage"), "libz", "lib", "1.0", 5, &[], &[]);

        let held = runner.hold_on_unbacked_pin(&b, &cand_b).unwrap();
        assert!(held.is_none(), "a stage-backed base pin must not hold, got {held:?}");
    }

    #[test]
    fn a_build_refused_on_an_unbacked_pin_waits_and_gives_the_attempt_back() {
        // pins.toml is shared, mutable closure state: liba was re-filed at a
        // newer N-V-R after appb was gated and dispatched, so the worker read
        // a pin nothing had built and refused. That is a scheduling fact, not
        // a broken recipe -- finalize_attempt must file the wait, not a
        // novel_failure, and must not charge appb for the try.
        let tmp = tempdir().unwrap();
        let (runner, cid, b, cand_b) = hold_peer_setup(tmp.path());
        let a = runner
            .journal
            .target_by_name_in_closure(&cid, "liba")
            .unwrap()
            .unwrap();
        let log = tmp.path().join("job.log");
        std::fs::write(
            &log,
            "/usr/bin/dispatch: pin unbacked: cross-recipe build dep(s) pinned ahead of \
             any built artifact: liba=1.0-2.\n",
        )
        .unwrap();

        runner
            .journal
            .advance_target_state(&b.id, TargetState::Building)
            .unwrap();
        runner.journal.bump_attempts_used(&b.id).unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: b.id.clone(),
                parent_id: None,
                recipe_path: cand_b.to_string_lossy().into_owned(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        let inflight = InFlight {
            target: runner.journal.get_target(&b.id).unwrap().unwrap(),
            attempt_id: attempt_id.clone(),
            budget_class: "default".to_string(),
            recipe_path: cand_b.clone(),
            job_id: JobId::from("JOB-APPB".to_string()),
            failing_since: None,
        };
        let outcome = DispatchOutcome {
            verdict: AttemptVerdict::FailCompile,
            error_excerpt: Some("job JOB-APPB ended in state Failed".to_string()),
            artifacts: Vec::new(),
            log_path: Some(log.to_string_lossy().into_owned()),
            check: None,
            version: "2.0".to_string(),
            release: 1,
            arch: "x86_64".to_string(),
        };

        let step = runner
            .finalize_attempt(inflight, outcome)
            .unwrap();
        let Step::HeldOnPeer { block_id, .. } = step else {
            panic!("expected a wait, got {step:?}");
        };
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::WaitingOnTarget);
        assert_eq!(block.waiting_for_target_id, Some(a.id.clone()));
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().attempts_used,
            0,
            "the refused build must not spend an attempt"
        );
        assert_eq!(
            runner
                .journal
                .count_attempts_for_target_in_class(&b.id, "default")
                .unwrap(),
            0,
            "nor count against the default budget"
        );
        // The verdict is still recorded -- the evidence is kept.
        assert_eq!(
            runner.journal.get_attempt(&attempt_id).unwrap().unwrap().verdict,
            Some(AttemptVerdict::FailCompile)
        );
        // And it drains by itself once liba publishes.
        runner
            .journal
            .advance_target_state(&a.id, TargetState::Proposed)
            .unwrap();
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().state,
            TargetState::Pending
        );
    }

    #[test]
    fn a_genuine_compile_failure_still_files_a_novel_failure() {
        // Guard on the reactive path: with no pin marker in the log, nothing
        // changes -- the failure is reported as a failure.
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = hold_peer_setup(tmp.path());
        let log = tmp.path().join("job.log");
        std::fs::write(&log, "configure: error: no acceptable C compiler\n").unwrap();
        runner
            .journal
            .advance_target_state(&b.id, TargetState::Building)
            .unwrap();
        runner.journal.bump_attempts_used(&b.id).unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: b.id.clone(),
                parent_id: None,
                recipe_path: cand_b.to_string_lossy().into_owned(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        let step = runner
            .finalize_attempt(
                InFlight {
                    target: runner.journal.get_target(&b.id).unwrap().unwrap(),
                    attempt_id,
                    budget_class: "default".to_string(),
                    recipe_path: cand_b.clone(),
                    job_id: JobId::from("JOB-APPB".to_string()),
                    failing_since: None,
                },
                DispatchOutcome {
                    verdict: AttemptVerdict::FailCompile,
                    error_excerpt: Some("boom".to_string()),
                    artifacts: Vec::new(),
                    log_path: Some(log.to_string_lossy().into_owned()),
                    check: None,
                    version: "2.0".to_string(),
                    release: 1,
                    arch: "x86_64".to_string(),
                },
            )
            .unwrap();
        let Step::Failed { block_id, .. } = step else {
            panic!("expected a failure, got {step:?}");
        };
        assert_eq!(
            runner.journal.get_block(&block_id).unwrap().unwrap().kind,
            BlockKind::NovelFailure
        );
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().attempts_used,
            1,
            "a real failure still spends the attempt"
        );
    }

    #[test]
    fn failed_on_unbacked_pin_reads_the_dispatcher_marker_off_the_log() {
        let tmp = tempdir().unwrap();
        assert!(!failed_on_unbacked_pin(None));
        assert!(!failed_on_unbacked_pin(Some("/nonexistent/log")));
        let clean = tmp.path().join("clean.log");
        std::fs::write(&clean, "worker: building cve-watcher\nconfigure: error\n").unwrap();
        assert!(!failed_on_unbacked_pin(Some(clean.to_str().unwrap())));
        let refused = tmp.path().join("refused.log");
        std::fs::write(
            &refused,
            format!(
                "{}\n/usr/bin/dispatch: pin unbacked: cross-recipe build dep(s) pinned \
                 ahead of any built artifact: rust-cve-watcher=0.0.63-2.\n",
                "x".repeat(200_000),
            ),
        )
        .unwrap();
        assert!(
            failed_on_unbacked_pin(Some(refused.to_str().unwrap())),
            "the marker must be found in the tail of a large log"
        );
    }

    #[test]
    fn refund_attempt_takes_the_try_back_out_of_the_budget() {
        let tmp = tempdir().unwrap();
        let (runner, cid, b, _cand_b) = hold_peer_setup(tmp.path());
        let _ = cid;
        runner.journal.bump_attempts_used(&b.id).unwrap();
        let att = runner
            .journal
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: b.id.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        assert_eq!(
            runner
                .journal
                .count_attempts_for_target_in_class(&b.id, "default")
                .unwrap(),
            1
        );

        runner.journal.refund_attempt(&att, &b.id).unwrap();

        assert_eq!(
            runner
                .journal
                .count_attempts_for_target_in_class(&b.id, "default")
                .unwrap(),
            0,
            "the refunded attempt must leave the default budget class"
        );
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().attempts_used,
            0
        );
        // The row and its log survive: the journal is append-mostly.
        assert!(runner.journal.get_attempt(&att).unwrap().is_some());
        // Idempotent floor: a second refund must not go negative.
        runner.journal.refund_attempt(&att, &b.id).unwrap();
        assert_eq!(
            runner.journal.get_target(&b.id).unwrap().unwrap().attempts_used,
            0
        );
    }

    #[test]
    fn write_closure_pins_includes_consumed_registry_pointers() {
        // A common closure (default registry) floors on base. Its pins.toml
        // must carry base-only pointers (filesystem) and, for a name both
        // registries ship (openssl), the nearer (common) registry's pointer
        // wins. The floor layer is resolved from the dispatcher topology
        // (Common floors on Base), mapped back to the local base recipe root by
        // its declared stage_repo.
        let tmp = tempdir().unwrap();
        let write_recipe = |dir: &Path, name: &str, ver: &str, rel: u32| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"{ver}\"\nrelease = {rel}\nlicense_hint = \"MIT\"\n"
                ),
            )
            .unwrap();
        };

        let cand_clang = tmp.path().join("cand/clang");
        write_recipe(&cand_clang, "clang", "21.1.8", 4);
        let spec_body = format!(
            "[closure]\nname = \"common-bld\"\n\
             [[seeds]]\nname = \"clang\"\nupstream = \"https://llvm.org/c.tar.xz\"\nrecipe_path = {:?}\n",
            cand_clang.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp.path(), "s", &spec_body);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let base_canon = tmp.path().join("recipes/base");
        std::fs::create_dir_all(base_canon.join("recipes")).unwrap();
        std::fs::write(
            base_canon.join("registry.toml"),
            "[[recipe]]\npath = \"recipes/filesystem\"\n[[recipe]]\npath = \"recipes/openssl\"\n",
        )
        .unwrap();
        write_recipe(&base_canon.join("recipes/filesystem"), "filesystem", "1.0", 3);
        write_recipe(&base_canon.join("recipes/openssl"), "openssl", "3.5.6", 14);

        let common_canon = tmp.path().join("recipes/common");
        std::fs::create_dir_all(common_canon.join("recipes")).unwrap();
        std::fs::write(
            common_canon.join("registry.toml"),
            "[[recipe]]\npath = \"recipes/openssl\"\n",
        )
        .unwrap();
        write_recipe(&common_canon.join("recipes/openssl"), "openssl", "4.0.1", 1);

        // Common floors on Base; each registry maps back to its recipes through its primary repo.
        runner.config.default_registry = Some("common".into());
        let topology: crate::decision::TopologyView = serde_json::from_value(serde_json::json!({
            "registries": [
                {"name": "common", "local_path": common_canon},
                {"name": "base", "local_path": base_canon},
            ],
            "repos": [
                {"name": "Common", "root": "/data/repo/Common", "realizes": "common",
                 "primary": true, "buildroot_repo": "Base"},
                {"name": "Base", "root": "/data/repo/Base", "realizes": "base", "primary": true},
            ],
        }))
        .unwrap();

        let closure = runner.journal.closure_by_name("common-bld").unwrap().unwrap();
        let clang = runner
            .journal
            .target_by_name_in_closure(&closure.id, "clang")
            .unwrap()
            .unwrap();

        let store = runner.dirs.closure_store("common-bld");
        std::fs::create_dir_all(&store).unwrap();
        runner.write_closure_pins_with_topology(&clang, &store, Some(&topology)).unwrap();

        let pins = std::fs::read_to_string(store.join("pins.toml")).unwrap();
        assert!(
            pins.contains("filesystem = \"1.0-3\""),
            "base-only filesystem pointer must be present, got:\n{pins}"
        );
        assert!(
            pins.contains("openssl = \"4.0.1-1\""),
            "consuming registry (common) openssl must win over base 3.5.6-14, got:\n{pins}"
        );
    }

    #[test]
    fn scratch_stage_repo_for_prefers_registry_stage_repo_over_global() {
        let tmp = tempdir().unwrap();
        let cand = tmp.path().join("cand/clang");
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname = \"clang\"\nversion = \"21\"\nrelease = 1\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        let spec_body = format!(
            "[closure]\nname = \"c\"\n\
             [[seeds]]\nname = \"clang\"\nupstream = \"https://llvm.org/c.tar.xz\"\nrecipe_path = {:?}\n",
            cand.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp.path(), "s", &spec_body);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let closure = runner.journal.closure_by_name("c").unwrap().unwrap();
        let clang =
            runner.journal.target_by_name_in_closure(&closure.id, "clang").unwrap().unwrap();

        // The default registry publishes into its primary repo.
        runner.topology = seeded(dev_layout(None, None));
        assert_eq!(runner.scratch_stage_repo_for(&clang).unwrap(), "stage-dev");

        // A registry with no primary repo is refused, never routed to another's repo.
        runner.topology = seeded(serde_json::json!({
            "registries": [{"name": "buildroot", "local_path": "/r/buildroot"}],
            "repos": [{"name": "Buildroot-6.4", "root": "/r/Buildroot-6.4", "primary": true}],
        }));
        let err = runner.scratch_stage_repo_for(&clang).unwrap_err().to_string();
        assert!(err.contains("no primary repo"), "{err}");

        // A closure naming a registry the topology has dropped is refused.
        runner.journal.set_closure_registry_if_unset("c", "gone").unwrap();
        runner.topology = seeded(dev_layout(None, None));
        let err = runner.scratch_stage_repo_for(&clang).unwrap_err().to_string();
        assert!(err.contains("\"gone\" is not in the dispatcher topology"), "{err}");
    }

    /// A registry added or deleted in the topology editor reaches the
    /// runner on its next refresh, with no restart and no config edit; an
    /// unreachable dispatcher keeps the last snapshot rather than emptying it.
    #[test]
    fn refresh_follows_topology_edits_and_survives_an_outage() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(SPEC_WITH_PATH).unwrap();
        let spec_path = write_spec(tmp.path(), "s", SPEC_WITH_PATH);
        let socket = tmp.path().join("d.sock");
        stub_layout(&socket, dev_layout(None, None));
        let _ = stub(socket.clone(), vec![ok_with("{}")]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let names = |r: &Runner| -> Vec<String> {
            r.registry_set().roots().map(|(n, _)| n.to_string()).collect()
        };

        runner.refresh_topology();
        assert_eq!(names(&runner), ["dev"]);

        stub_layout(
            &socket,
            serde_json::json!({
                "registries": [{"name": "extras", "local_path": "/nonexistent/recipes/extras"}],
                "repos": [{"name": "Extras", "root": "/nonexistent/repos/Extras",
                           "realizes": "extras", "primary": true}],
            }),
        );
        runner.refresh_topology();
        assert_eq!(names(&runner), ["extras"]);
        assert_eq!(
            runner.topology.registries.lock().unwrap().as_ref().map(|v| v[0].0.clone()),
            Some("extras".to_string())
        );

        std::fs::remove_file(&socket).unwrap();
        runner.refresh_topology();
        assert_eq!(names(&runner), ["extras"], "an outage keeps the last snapshot");
    }

    /// Build a closure with `openssl` and a `python` that build-deps it.
    /// Returns (runner, openssl target, python target).
    fn make_dep_closure(tmp: &Path) -> (Runner, Target, Target) {
        let cand_ossl = tmp.join("cand/openssl");
        std::fs::create_dir_all(&cand_ossl).unwrap();
        std::fs::write(
            cand_ossl.join("recipe.toml"),
            "[recipe]\nname = \"openssl\"\nversion = \"3.5.6\"\nrelease = 14\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        let cand_py = tmp.join("cand/python");
        std::fs::create_dir_all(&cand_py).unwrap();
        std::fs::write(
            cand_py.join("recipe.toml"),
            "[recipe]\nname = \"python\"\nversion = \"3.13\"\nrelease = 1\nlicense_hint = \"PSF\"\n\n[build_deps]\nneeded = [\"openssl\"]\n",
        )
        .unwrap();
        let spec_body = format!(
            "[closure]\nname = \"bumps\"\n\
             [[seeds]]\nname = \"openssl\"\nupstream = \"https://openssl.org/o.tar.gz\"\nrecipe_path = {:?}\n\
             [[seeds]]\nname = \"python\"\nupstream = \"https://python.org/p.tar.gz\"\nrecipe_path = {:?}\n",
            cand_ossl.to_string_lossy(),
            cand_py.to_string_lossy(),
        );
        let spec = ClosureSpec::parse_str(&spec_body).unwrap();
        let spec_path = write_spec(tmp, "s", &spec_body);
        let runner = make_runner(tmp, &spec, spec_path, &tmp.join("d.sock"));
        let closure = runner.journal.closure_by_name("bumps").unwrap().unwrap();
        let ossl = runner
            .journal
            .target_by_name_in_closure(&closure.id, "openssl")
            .unwrap()
            .unwrap();
        let python = runner
            .journal
            .target_by_name_in_closure(&closure.id, "python")
            .unwrap()
            .unwrap();
        (runner, ossl, python)
    }

    #[test]
    fn reblock_holds_proposed_dependent_on_failed_supersede() {
        let tmp = tempdir().unwrap();
        let (runner, ossl, python) = make_dep_closure(tmp.path());

        // openssl served a passing build; python built against it (Proposed).
        let a = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: ossl.id.clone(),
                parent_id: None,
                recipe_path: "/cand/openssl".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_finish(&a, AttemptVerdict::Pass, None, None)
            .unwrap();
        runner
            .journal
            .advance_target_state(&python.id, TargetState::Proposed)
            .unwrap();

        runner.reblock_dependents_on_dropped_option(&ossl).unwrap();

        let p = runner.journal.get_target(&python.id).unwrap().unwrap();
        assert_eq!(
            p.state,
            TargetState::Blocked,
            "dependent must be held when its dep's option is dropped"
        );
        let block = runner
            .journal
            .get_block(p.blocked_on.as_ref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(block.kind, BlockKind::WaitingOnTarget);
        assert_eq!(block.waiting_for_target_id.as_ref(), Some(&ossl.id));
    }

    #[test]
    fn reblock_reverts_a_staged_dependent_on_failed_supersede() {
        // A staged dependent is one flush away from canonical, and a
        // flush ignores blocks. Holding it without un-staging it would
        // land a build made against an option that no longer exists --
        // the same hazard an operator withdrawal closes, reached by a
        // different trigger. See docs/design/closure-resolution.md.
        let tmp = tempdir().unwrap();
        let (runner, ossl, python) = make_dep_closure(tmp.path());

        let a = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: ossl.id.clone(),
                parent_id: None,
                recipe_path: "/cand/openssl".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_finish(&a, AttemptVerdict::Pass, None, None)
            .unwrap();

        // python built against it, was reviewed, and is staged.
        let pa = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: python.id.clone(),
                parent_id: None,
                recipe_path: "/cand/python".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        let prop = runner
            .journal
            .propose_promotion(&crate::rows::NewProposal {
                target_id: python.id.clone(),
                winning_attempt_id: pa,
                rationale: "x".into(),
            })
            .unwrap();
        runner
            .journal
            .advance_target_state(&python.id, TargetState::Proposed)
            .unwrap();
        runner
            .journal
            .accept_proposal_advancing_target(&prop, "auke", None)
            .unwrap();

        runner.reblock_dependents_on_dropped_option(&ossl).unwrap();

        let p = runner.journal.get_target(&python.id).unwrap().unwrap();
        assert_eq!(
            p.state,
            TargetState::Blocked,
            "un-staged and held, not left one flush from canonical"
        );
        assert_eq!(
            runner.journal.get_proposal(&prop).unwrap().unwrap().state,
            crate::model::ProposalState::Withdrawn,
        );
        let block = runner
            .journal
            .get_block(p.blocked_on.as_ref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(block.waiting_for_target_id.as_ref(), Some(&ossl.id));
    }

    #[test]
    fn reblock_holds_a_dependent_two_hops_from_the_dropped_option() {
        // openssl -> python -> ansible. python will rebuild, so ansible's
        // build is against bytes that are about to change. Every waiter
        // points at openssl: the chain is stuck until it passes again,
        // and one auto-resolve then reopens all of them.
        let tmp = tempdir().unwrap();
        let (runner, ossl, python) = make_dep_closure(tmp.path());
        let cand_ansible = tmp.path().join("cand/ansible");
        std::fs::create_dir_all(&cand_ansible).unwrap();
        std::fs::write(
            cand_ansible.join("recipe.toml"),
            "[recipe]\nname = \"ansible\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
             [build_deps]\nneeded = [\"python\"]\n",
        )
        .unwrap();
        let ansible = runner
            .journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: ossl.closure_id.clone(),
                name: "ansible".into(),
                upstream: "u".into(),
                topo_rank: 2,
                recipe_path: Some(cand_ansible.display().to_string()),
            })
            .unwrap();

        let a = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: ossl.id.clone(),
                parent_id: None,
                recipe_path: "/cand/openssl".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_finish(&a, AttemptVerdict::Pass, None, None)
            .unwrap();
        runner
            .journal
            .advance_target_state(&python.id, TargetState::Proposed)
            .unwrap();
        runner
            .journal
            .advance_target_state(&ansible, TargetState::Proposed)
            .unwrap();

        runner.reblock_dependents_on_dropped_option(&ossl).unwrap();

        let far = runner.journal.get_target(&ansible).unwrap().unwrap();
        assert_eq!(far.state, TargetState::Blocked, "the second hop must be held too");
        let block = runner
            .journal
            .get_block(far.blocked_on.as_ref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            block.waiting_for_target_id.as_ref(),
            Some(&ossl.id),
            "waiters point at the root of the drop, not at their own build-dep",
        );
    }

    #[test]
    fn reblock_noop_when_target_never_served_an_option() {
        let tmp = tempdir().unwrap();
        let (runner, ossl, python) = make_dep_closure(tmp.path());
        // No passing attempt on openssl -> it never served an option.
        runner
            .journal
            .advance_target_state(&python.id, TargetState::Proposed)
            .unwrap();

        runner.reblock_dependents_on_dropped_option(&ossl).unwrap();

        let p = runner.journal.get_target(&python.id).unwrap().unwrap();
        assert_eq!(
            p.state,
            TargetState::Proposed,
            "a first-time failure served nothing; dependents stay untouched"
        );
    }

    #[test]
    fn cascade_noop_when_no_soname_dropped() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(LIBXCRYPT_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", LIBXCRYPT_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let stage = tmp.path().join("stage");
        // Previous and candidate both provide so.2 -> no drop, no cascade.
        write_cascade_pkgmeta(&stage, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.2"]);
        write_cascade_pkgmeta(&stage, "perl", "bin", "5.40.4", 9, &["libcrypt.so.2"], &[]);
        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "perl");
        runner.topology = seeded(dev_layout(Some(&canon), Some(&stage)));

        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_cascade_pkgmeta(&store, "libxcrypt", "lib", "4.5.2", 10, &[], &["libcrypt.so.2"]);

        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "libxcrypt")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "libxcrypt".into(),
            subpkg: "lib".into(),
            version: "4.5.2".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };
        runner
            .cascade_abi_rebuilds(&target, &[artifact], &JobId::from("J".to_string()))
            .unwrap();
        assert!(
            runner
                .journal
                .target_by_name_in_closure(&closure.id, "perl")
                .unwrap()
                .is_none(),
            "no cascade expected when no soname dropped",
        );
    }

    const BUILT_1_4_20: BuiltNvr<'static> = BuiltNvr {
        version: "1.4.20",
        release: 1,
    };

    /// No canonical predecessor (the recipe is new to the registry) and
    /// no cause: the vector still says what happened.
    #[test]
    fn proposal_rationale_operator_new_recipe() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(SPEC_WITH_PATH).unwrap();
        let spec_path = write_spec(tmp.path(), "s", SPEC_WITH_PATH);
        let runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));
        let target = m4_target(&runner);
        let r = runner
            .proposal_rationale(&target, &BUILT_1_4_20)
            .unwrap();
        assert_eq!(r, "Origin: Operator; m4 (new) -> 1.4.20-1; stage1-core");
    }

    /// The "from" half is derived from what the canonical registry
    /// currently ships, never from a producer's claim.
    #[test]
    fn proposal_rationale_vector_reads_the_canonical_registry() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(SPEC_WITH_PATH).unwrap();
        let spec_path = write_spec(tmp.path(), "s", SPEC_WITH_PATH);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));
        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "m4");
        runner.topology = seeded(dev_layout(Some(&canon), None));
        let mut target = m4_target(&runner);
        let attribution = crate::model::Attribution::of(crate::model::Origin::UpstreamWatcher);
        runner
            .journal
            .set_target_attribution(&target.id, &attribution)
            .unwrap();
        target.origin = attribution.origin;
        let r = runner
            .proposal_rationale(&target, &BUILT_1_4_20)
            .unwrap();
        assert_eq!(r, "Origin: Upstream; m4 1.0-1 -> 1.4.20-1; stage1-core");
    }

    /// The case that motivated the rewrite: a cve-watcher bump used to
    /// render as "operator-provided recipe" with no CVE anywhere in it.
    #[test]
    fn proposal_rationale_leads_with_the_cve_ids() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(SPEC_WITH_PATH).unwrap();
        let spec_path = write_spec(tmp.path(), "s", SPEC_WITH_PATH);
        let runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));
        let mut target = m4_target(&runner);
        let attribution = crate::model::Attribution::new(
            crate::model::Origin::CveWatcher,
            "CVE-2026-0001,CVE-2026-0134 [KEV]",
        );
        runner
            .journal
            .set_target_attribution(&target.id, &attribution)
            .unwrap();
        let stored = runner.journal.get_target(&target.id).unwrap().unwrap();
        target.origin = stored.origin;
        target.cause = stored.cause;
        let r = runner
            .proposal_rationale(&target, &BUILT_1_4_20)
            .unwrap();
        assert_eq!(
            r,
            "Origin: CVE CVE-2026-0001,CVE-2026-0134 [KEV]; \
             m4 (new) -> 1.4.20-1; stage1-core"
        );
    }

    /// A build that reported no version must say so, not invent one.
    #[test]
    fn built_nvr_without_a_version_is_unknown() {
        assert_eq!(
            BuiltNvr {
                version: "",
                release: 3
            }
            .nvr(),
            "(unknown)"
        );
        assert_eq!(
            BuiltNvr {
                version: "1.2",
                release: 3
            }
            .nvr(),
            "1.2-3"
        );
    }

    fn cap_diff(removed: &[&str], added: &[&str]) -> autobuilder_rebuild::AbiDiff {
        autobuilder_rebuild::AbiDiff {
            recipe: autobuilder_rebuild::RecipeName::from("nettle"),
            old_version: "1".into(),
            new_version: "2".into(),
            caps_removed: removed
                .iter()
                .map(|s| autobuilder_rebuild::AbiCap::soname(s))
                .collect(),
            caps_added: added
                .iter()
                .map(|s| autobuilder_rebuild::AbiCap::soname(s))
                .collect(),
        }
    }

    #[test]
    fn abi_cause_pairs_a_dropped_cap_with_its_replacement() {
        assert_eq!(
            abi_cause(&cap_diff(&["libhogweed.so.6"], &["libhogweed.so.8"]), "nettle"),
            "libhogweed.so.6 -> libhogweed.so.8 from nettle"
        );
    }

    #[test]
    fn abi_cause_reports_an_unreplaced_drop_as_dropped() {
        assert_eq!(
            abi_cause(&cap_diff(&["libhogweed.so.6"], &[]), "nettle"),
            "libhogweed.so.6 dropped from nettle"
        );
    }

    #[test]
    fn abi_cause_elides_past_two_caps() {
        let c = abi_cause(
            &cap_diff(&["liba.so.1", "libb.so.1", "libc.so.1", "libd.so.1"], &[]),
            "nettle",
        );
        assert_eq!(
            c,
            "liba.so.1 dropped, libb.so.1 dropped, +2 more from nettle"
        );
    }

    #[test]
    fn abi_cause_renders_a_rustlib_vector() {
        let diff = autobuilder_rebuild::AbiDiff {
            recipe: autobuilder_rebuild::RecipeName::from("rust-serde"),
            old_version: "1".into(),
            new_version: "2".into(),
            caps_removed: vec![autobuilder_rebuild::AbiCap::rustlib("serde", "9f3a1c")],
            caps_added: vec![autobuilder_rebuild::AbiCap::rustlib("serde", "4be201")],
        };
        assert_eq!(
            abi_cause(&diff, "rust-serde"),
            "rustlib:serde@9f3a1c -> rustlib:serde@4be201 from rust-serde"
        );
    }

    #[test]
    fn idle_when_no_pending_targets() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary, RunSummary::default());
    }

    #[test]
    fn reconcile_resets_orphan_building_attempt_with_no_run_id() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);

        // Strand a target the way a designer crash mid-dispatch would:
        // building, with an attempt that never got its run_id persisted.
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();

        // No dispatcher call happens on this path, so the socket can
        // stay dead.
        let recovered = runner.reconcile_inflight().unwrap();
        assert_eq!(recovered.len(), 1);
        let t = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(t.state, TargetState::Pending, "orphan resets to pending");
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Error));
    }

    #[test]
    fn reconcile_reattaches_building_attempt_without_finalizing() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // Reconcile only re-derives the job (GET /jobs?run_id=); it must
        // NOT wait on it (no GET /jobs/{id}), so the build is left in
        // flight for the scheduler to poll alongside fresh targets. A
        // long build (gcc) must not block the loop at startup.
        let _ = stub(socket.clone(), vec![ok_with(&sample_job("running"))]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);

        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_set_dispatch(&attempt_id, "01KAB000000000000000000000", None)
            .unwrap();

        let recovered = runner.reconcile_inflight().unwrap();
        assert_eq!(recovered.len(), 1);
        let t = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(
            t.state,
            TargetState::Building,
            "reattached build stays in flight, not finalized by reconcile"
        );
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, None, "verdict deferred to the scheduler");
    }

    #[test]
    fn reconciled_seed_is_finalized_by_the_scheduler() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // reconcile: GET /jobs?run_id= -> running. Then the scheduler
        // polls the seeded slot: GET /jobs/{id} -> succeeded -> Proposed.
        // The single-seed spec has no other pending target, so no POST.
        let _ = stub(
            socket.clone(),
            vec![
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);

        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_set_dispatch(&attempt_id, "01KAB000000000000000000000", None)
            .unwrap();

        let recovered = runner.reconcile_inflight().unwrap();
        let summary = runner.run_until_idle_seeded(recovered).unwrap();
        assert_eq!(summary.proposed, 1);
        let t = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(t.state, TargetState::Proposed, "scheduler finalizes the seed");
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Pass));
    }

    #[test]
    fn reconcile_reattaches_a_building_target_in_a_paused_closure() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);

        let (cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_set_dispatch(&attempt_id, "01KAB000000000000000000000", None)
            .unwrap();
        runner
            .journal
            .conn()
            .execute("UPDATE closures SET state='paused' WHERE id=?1", rusqlite::params![&cid])
            .unwrap();

        let recovered = runner.reconcile_inflight().unwrap();
        assert_eq!(recovered.inflight.len(), 1, "paused closure's build is reattached");
        assert_eq!(recovered.reset, 0);
        let summary = runner.run_until_idle_seeded(recovered).unwrap();
        assert_eq!(summary.proposed, 1);
        let t = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(t.state, TargetState::Proposed);
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Pass));
        assert_eq!(runner.poll_replay_verdicts().unwrap(), 0);
    }

    #[test]
    fn success_path_creates_proposal_and_marks_target_proposed() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // The dispatcher gets 3 calls per attempt: POST /jobs,
        // GET /jobs?run_id=, GET /jobs/{id} (terminal=succeeded).
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        match step {
            Step::Proposed { target_id, proposal_id } => {
                let target = runner.journal.get_target(&target_id).unwrap().unwrap();
                assert_eq!(target.state, TargetState::Proposed);
                let proposal = runner.journal.get_proposal(&proposal_id).unwrap().unwrap();
                assert_eq!(proposal.target_id, target_id);
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert_eq!(attempts.len(), 1);
                assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Pass));
                assert_eq!(
                    attempts[0].run_id.as_deref(),
                    Some("01KAB000000000000000000000")
                );
            }
            other => panic!("expected Proposed, got {other:?}"),
        }
    }

    /// Build an `InFlight` + passing `DispatchOutcome` for `target`
    /// against `recipe_path`, inserting the backing attempt row. The
    /// clobber/dedup guard tests drive `finalize_attempt` directly
    /// rather than through a stub dispatcher.
    fn passing_inflight(
        runner: &Runner,
        target: &Target,
        recipe_path: &str,
        run_id: &str,
    ) -> (InFlight, DispatchOutcome) {
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: recipe_path.to_string(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        let inflight = InFlight {
            target: target.clone(),
            attempt_id,
            budget_class: "default".into(),
            recipe_path: PathBuf::from(recipe_path),
            job_id: autobuilder_api::JobId::from(run_id),
            failing_since: None,
        };
        let outcome = DispatchOutcome {
            verdict: AttemptVerdict::Pass,
            error_excerpt: None,
            artifacts: Vec::new(),
            log_path: None,
            check: None,
            version: String::new(),
            release: 0,
            arch: "x86_64".into(),
        };
        (inflight, outcome)
    }

    #[test]
    fn finalize_pass_does_not_clobber_a_promoted_target() {
        // The post-approve race: a scratch build that finishes just
        // after an operator approves must not knock the now-Promoted
        // target back to Proposed or file a moot proposal. Without the
        // guard this is what re-armed the same-N-V-R proposal loop.
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        // Operator approved while a rebuild was still in flight.
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Promoted)
            .unwrap();
        let (inflight, outcome) =
            passing_inflight(&runner, &target, "/abs/path/to/m4-recipe", "01RUN0000000000000000000A");
        let step = runner.finalize_attempt(inflight, outcome).unwrap();
        assert_eq!(step, Step::Idle, "moot build files nothing");
        let after = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(
            after.state,
            TargetState::Promoted,
            "terminal target is not clobbered back to Proposed"
        );
        assert!(
            runner
                .journal
                .list_proposals_by_state(crate::model::ProposalState::Pending)
                .unwrap()
                .is_empty(),
            "no moot proposal filed for a promoted target"
        );
    }

    fn malware_gated_runner(tmp: &Path, source: &str) -> (Runner, PathBuf) {
        let recipe = tmp.join("m4-recipe");
        std::fs::create_dir_all(recipe.join("src")).unwrap();
        std::fs::write(recipe.join("src/configure"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::write(
            recipe.join("recipe.toml"),
            format!("[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\n\n[[source]]\n{source}\n"),
        )
        .unwrap();
        let body = SPEC_WITH_PATH.replace("/abs/path/to/m4-recipe", &recipe.to_string_lossy());
        let spec_path = write_spec(tmp, "stage1-core", &body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let mut runner = make_runner(tmp, &spec, spec_path, &socket);
        let malware = tmp.join("malware");
        std::fs::create_dir_all(&malware).unwrap();
        runner.config.malware_journal_dir = Some(malware.to_string_lossy().into_owned());
        (runner, recipe)
    }

    #[test]
    fn malware_gate_blocks_a_target_whose_scan_cannot_run() {
        let tmp = tempdir().unwrap();
        let (runner, _) =
            malware_gated_runner(tmp.path(), "url = \"https://example.invalid/m4.tar.xz\"");
        let target = m4_target(&runner);
        let step = match runner.begin_target(&target).unwrap() {
            BeginOutcome::Done(step) => step,
            BeginOutcome::InFlight(_) => panic!("an unscanned recipe was dispatched"),
        };
        let Step::Failed { block_id, .. } = step else {
            panic!("expected Step::Failed, got {step:?}");
        };
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::MalwareUnclear);
        assert!(block.detail.contains("fail closed"), "{}", block.detail);
        assert!(block.detail.contains("no sha256"), "{}", block.detail);
    }

    #[test]
    fn malware_gate_records_one_scan_and_skips_a_covered_recipe() {
        let tmp = tempdir().unwrap();
        let (runner, recipe) = malware_gated_runner(tmp.path(), "path = \"src\"");
        let target = m4_target(&runner);
        let journal_dir = tmp.path().join("malware");
        let sha_set =
            crate::malware_scan::scan_subject_digest(&recipe.join("recipe.toml")).unwrap();
        assert!(!crate::malware_scan::already_scanned(&journal_dir, "m4", &sha_set).unwrap());
        runner.ensure_malware_scan(&target, &recipe).unwrap();
        assert!(crate::malware_scan::already_scanned(&journal_dir, "m4", &sha_set).unwrap());
        let db = journal_dir.join("journal.sqlite");
        let count = |db: &Path| -> i64 {
            rusqlite::Connection::open(db)
                .unwrap()
                .query_row("SELECT COUNT(*) FROM malware_scans", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count(&db), 1);
        runner.ensure_malware_scan(&target, &recipe).unwrap();
        assert_eq!(count(&db), 1, "a covered recipe is not rescanned");
    }

    #[test]
    fn malware_gate_passes_a_recipe_dir_without_recipe_toml() {
        let tmp = tempdir().unwrap();
        let (runner, _) = malware_gated_runner(tmp.path(), "path = \"src\"");
        let target = m4_target(&runner);
        let empty = tmp.path().join("no-recipe");
        std::fs::create_dir_all(&empty).unwrap();
        runner.ensure_malware_scan(&target, &empty).unwrap();
        assert!(!tmp.path().join("malware/journal.sqlite").exists());
    }

    #[test]
    fn finalize_mirrors_package_check_counts_into_build_metrics() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let (cid, target) = runner.pick_next_target().unwrap().unwrap();
        let (inflight, mut outcome) =
            passing_inflight(&runner, &target, "/abs/path/to/m4-recipe", "01RUN0000000000000000000C");
        outcome.version = "1.4.19".into();
        outcome.release = 3;
        outcome.check = Some(CheckCounts {
            passed: 7,
            failed: 1,
            skipped: 2,
            errored: 0,
            xfailed: 4,
            status: "failed".into(),
            extra: [("timeouts".to_string(), 5i64)].into_iter().collect(),
        });
        runner.finalize_attempt(inflight, outcome).unwrap();
        let rows = runner.journal.build_metrics_for_closure(&cid).unwrap();
        assert_eq!(rows.len(), 1);
        let m = &rows[0];
        assert_eq!(
            (m.recipe_name.as_str(), m.version.as_str(), m.release, m.arch.as_str()),
            ("m4", "1.4.19", 3, "x86_64")
        );
        assert_eq!((m.passed, m.failed, m.skipped, m.errored, m.xfailed), (7, 1, 2, 0, 4));
        assert_eq!(m.status, "failed");
        let extra: Option<String> = runner
            .journal
            .conn()
            .query_row("SELECT check_extra FROM build_metrics", [], |r| r.get(0))
            .unwrap();
        assert_eq!(extra.as_deref(), Some(r#"{"timeouts":5}"#));
    }

    #[test]
    fn failed_or_errored_build_of_an_abandoned_target_files_nothing() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Abandoned)
            .unwrap();
        let (inflight, mut outcome) =
            passing_inflight(&runner, &target, "/abs/path/to/m4-recipe", "01RUN0000000000000000000B");
        outcome.verdict = AttemptVerdict::FailCompile;
        let attempt_id = inflight.attempt_id.clone();
        assert_eq!(runner.finalize_attempt(inflight, outcome).unwrap(), Step::Idle);
        let step = runner
            .record_dispatch_error(&target, &attempt_id, Error::NotImplemented("gone"))
            .unwrap();
        assert_eq!(step, Step::Idle);
        let after = runner.journal.get_target(&target.id).unwrap().unwrap();
        assert_eq!(after.state, TargetState::Abandoned);
        assert!(runner.journal.list_blocks_by_state(crate::model::BlockState::Open).unwrap().is_empty());
    }

    #[test]
    fn finalize_pass_dedups_identical_pending_proposal() {
        // An identical rebuild (same recipe path) must not stack a
        // second pending proposal: the operator should never face
        // multiple same-N-V-R proposals for one target.
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        let recipe = "/abs/path/to/m4-recipe";
        // First build -> a fresh proposal, target Proposed.
        let (f1, o1) = passing_inflight(&runner, &target, recipe, "01RUN0000000000000000000A");
        let p1 = match runner.finalize_attempt(f1, o1).unwrap() {
            Step::Proposed { proposal_id, .. } => proposal_id,
            other => panic!("expected Proposed, got {other:?}"),
        };
        // Operator retry resets the Proposed target to Building, then
        // an identical rebuild of the same recipe lands -> no second
        // proposal, but the target must not strand in Building.
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let (f2, o2) = passing_inflight(&runner, &target, recipe, "01RUN0000000000000000000B");
        match runner.finalize_attempt(f2, o2).unwrap() {
            Step::Proposed { proposal_id, .. } => {
                assert_eq!(proposal_id, p1, "dedup returns the existing proposal");
            }
            other => panic!("expected the existing Proposed, got {other:?}"),
        }
        let pending = runner
            .journal
            .list_proposals_by_state(crate::model::ProposalState::Pending)
            .unwrap();
        assert_eq!(pending.len(), 1, "exactly one pending proposal, not a duplicate");
        assert_eq!(
            runner.journal.get_target(&target.id).unwrap().unwrap().state,
            TargetState::Proposed,
            "dedup path advances state, not strand in Building",
        );
    }

    #[test]
    fn finalize_pass_supersedes_proposal_when_candidate_was_edited_in_place() {
        // The candidate editor rewrites a recipe at the SAME path. On a
        // path-only dedup the edited rebuild folded into the pre-edit
        // proposal, which stayed pinned to bytes no longer on disk --
        // promote's content-drift gate then refused it forever, and no
        // rebuild could clear it. The rebuild must supersede instead.
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        let candidate = tmp.path().join("candidates/m4/01CAND00000000000000000000");
        std::fs::create_dir_all(&candidate).unwrap();
        let recipe_toml = candidate.join("recipe.toml");
        std::fs::write(&recipe_toml, "[recipe]\nname = \"m4\"\nrelease = 1\n").unwrap();
        let recipe = candidate.to_string_lossy().into_owned();

        let (f1, o1) = passing_inflight(&runner, &target, &recipe, "01RUN0000000000000000000A");
        let p1 = match runner.finalize_attempt(f1, o1).unwrap() {
            Step::Proposed { proposal_id, .. } => proposal_id,
            other => panic!("expected Proposed, got {other:?}"),
        };

        // Operator edits the candidate in place and rebuilds.
        std::fs::write(&recipe_toml, "[recipe]\nname = \"m4\"\nrelease = 2\n").unwrap();
        runner
            .journal
            .advance_target_state(&target.id, TargetState::Building)
            .unwrap();
        let (f2, o2) = passing_inflight(&runner, &target, &recipe, "01RUN0000000000000000000B");
        let p2 = match runner.finalize_attempt(f2, o2).unwrap() {
            Step::Proposed { proposal_id, .. } => proposal_id,
            other => panic!("expected Proposed, got {other:?}"),
        };
        assert_ne!(p2, p1, "edited content files a fresh proposal, not the stale one");

        let pending = runner
            .journal
            .list_proposals_by_state(crate::model::ProposalState::Pending)
            .unwrap();
        assert_eq!(pending.len(), 1, "the stale proposal is withdrawn, not stacked");
        assert_eq!(pending[0].id, p2);
        assert_eq!(
            runner.journal.get_proposal(&p1).unwrap().unwrap().state,
            crate::model::ProposalState::Withdrawn,
            "pre-edit proposal is superseded",
        );
        // The surviving proposal must vouch for what is on disk now --
        // this is exactly what promote's drift gate compares.
        let winner = runner
            .journal
            .get_attempt(&pending[0].winning_attempt_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            winner.recipe_digest.as_deref(),
            Some(crate::promote::recipe_dir_digest(&candidate).unwrap().as_str()),
            "surviving proposal is pinned to the current bytes",
        );
    }

    #[test]
    fn success_path_records_log_path_on_the_attempt() {
        // The dispatcher's Job carries log_path now; designer's
        // runner should thread it through to attempt.log_path so
        // the review surface can read it back later.
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let job_single_with_log = br#"{
            "id": "01KJB000000000000000000000",
            "run_id": "01KAB000000000000000000000",
            "recipe": "m4",
            "state": "succeeded",
            "artifacts": [],
            "log_path": "/var/log/dispatcher/01KJB000000000000000000000.log"
        }"#;
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(std::str::from_utf8(job_single_with_log).unwrap()),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        let target_id = match step {
            Step::Proposed { target_id, .. } => target_id,
            other => panic!("expected Proposed, got {other:?}"),
        };
        let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(
            attempts[0].log_path.as_deref(),
            Some("/var/log/dispatcher/01KJB000000000000000000000.log")
        );
    }

    // ---- pre-build license gate ----

    /// A spec whose seed points at a real on-disk recipe with a
    /// local `path =` payload, so the license gate has something
    /// to scan without touching the network.
    fn write_scannable_recipe(tmp: &Path) -> PathBuf {
        let recipe_dir = tmp.join("m4-recipe");
        std::fs::create_dir_all(recipe_dir.join("payload")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\nlicense_hint = \"GPL-3.0-or-later\"\n\n\
             [[source]]\nname = \"main\"\npath = \"payload\"\n",
        )
        .unwrap();
        std::fs::write(recipe_dir.join("payload/COPYING"), b"license body").unwrap();
        std::fs::write(recipe_dir.join("payload/main.c"), b"int main;").unwrap();
        recipe_dir
    }

    fn spec_for_recipe(recipe_dir: &Path) -> String {
        format!(
            "[closure]\nname = \"stage1-core\"\n[[seeds]]\nname = \"m4\"\n\
             upstream = \"https://example.org/m4.tar.xz\"\nrecipe_path = {:?}\n",
            recipe_dir.to_string_lossy()
        )
    }

    #[test]
    fn license_gate_scans_before_first_dispatch_and_records_auto_row() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_scannable_recipe(tmp.path());
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let license_socket = tmp.path().join("license-api.sock");
        let license_rx =
            crate::license_scan::testutil::stub_license_api(license_socket.clone());

        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.license_api_socket =
            Some(license_socket.to_string_lossy().into_owned());

        let step = runner.run_once().unwrap();
        assert!(matches!(step, Step::Proposed { .. }), "got {step:?}");

        // The daemon recorded the scan before dispatch, stamped as
        // its own actor with the mechanical 'auto' verdict.
        let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
        let row = runner.journal.license_scan_for("m4", &sha_set).unwrap().unwrap();
        assert_eq!(row.status, crate::model::LicenseScanStatus::Auto);
        assert_eq!(row.attached_by, "designer-run");
        assert_eq!(row.aggregate, "ISC");
        assert_eq!(row.scan_id, "01STUBSCAN");
        // And it really called the scan API (begin/chunk/finish).
        let paths: Vec<String> = license_rx.try_iter().map(|(p, _)| p).collect();
        assert_eq!(paths.len(), 3, "{paths:?}");
    }

    #[test]
    fn license_gate_failure_blocks_target_without_dispatch() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_scannable_recipe(tmp.path());
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // No dispatcher calls expected: the gate fails first.
        let _ = stub(socket.clone(), vec![]);

        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Configured but unreachable license-api -> fail closed.
        runner.config.license_api_socket =
            Some(tmp.path().join("absent.sock").to_string_lossy().into_owned());

        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { target_id, block_id } => {
                let block = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(block.kind, BlockKind::LicenseUnclear);
                assert!(block.detail.contains("fail closed"), "{}", block.detail);
                let target = runner.journal.get_target(&target_id).unwrap().unwrap();
                assert_eq!(target.state, TargetState::Blocked);
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert!(attempts.is_empty(), "no dispatch -> no attempt row");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
        assert!(runner.journal.license_scan_for("m4", &sha_set).unwrap().is_none());
    }

    #[test]
    fn license_gate_skips_scan_when_row_already_exists() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_scannable_recipe(tmp.path());
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );

        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Unreachable socket: if the gate tried to scan, the run
        // would block. A pre-existing row must short-circuit it.
        runner.config.license_api_socket =
            Some(tmp.path().join("absent.sock").to_string_lossy().into_owned());
        let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
        runner
            .journal
            .insert_license_scan(&crate::rows::NewLicenseScan {
                recipe_name: "m4".into(),
                source_sha256s: sha_set,
                scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
                aggregate: "GPL-3.0-or-later".into(),
                unknown_unresolved: 0,
                attached_by: "designer-run".into(),
                note: None,
                status: crate::model::LicenseScanStatus::Auto,
                review_reason: None,
                license_hint: None,
            })
            .unwrap();

        let step = runner.run_once().unwrap();
        assert!(matches!(step, Step::Proposed { .. }), "got {step:?}");
    }

    fn sibling_scan(sha_set: String, status: crate::model::LicenseScanStatus, reason: Option<&str>) -> crate::rows::NewLicenseScan {
        crate::rows::NewLicenseScan {
            recipe_name: "m4-workspace-sibling".into(),
            source_sha256s: sha_set,
            scan_id: "01KSIBLINGSCAN000000000000".into(),
            aggregate: "GPL-3.0-or-later".into(),
            unknown_unresolved: 2,
            attached_by: "designer-run".into(),
            note: None,
            status,
            review_reason: reason.map(str::to_string),
            license_hint: None,
        }
    }

    #[test]
    fn license_gate_reuses_a_sibling_scan_of_the_same_sources() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_scannable_recipe(tmp.path());
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Unreachable: only reuse lets the target dispatch.
        runner.config.license_api_socket =
            Some(tmp.path().join("absent.sock").to_string_lossy().into_owned());
        let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
        runner
            .journal
            .insert_license_scan(&sibling_scan(
                sha_set.clone(),
                crate::model::LicenseScanStatus::NeedsReview,
                Some("recipe_policy"),
            ))
            .unwrap();

        let step = runner.run_once().unwrap();
        assert!(matches!(step, Step::Proposed { .. }), "got {step:?}");
        let row = runner.journal.license_scan_for("m4", &sha_set).unwrap().unwrap();
        assert_eq!(row.scan_id, "01KSIBLINGSCAN000000000000");
        assert_eq!(row.aggregate, "GPL-3.0-or-later");
        assert_eq!(row.unknown_unresolved, 2);
        // The sibling's policy block is its own; m4 has none.
        assert_eq!(row.status, crate::model::LicenseScanStatus::Auto);
        assert_eq!(row.review_reason, None);
        assert_eq!(row.license_hint.as_deref(), Some("GPL-3.0-or-later"));
        assert!(row.note.unwrap().contains("m4-workspace-sibling"));
    }

    #[test]
    fn license_gate_rescans_rather_than_reuse_a_curated_or_ambiguous_sibling() {
        use crate::model::LicenseScanStatus;
        for (status, reason) in [
            (LicenseScanStatus::NeedsReview, Some("noassertion")),
            (LicenseScanStatus::NeedsReview, Some("low_confidence")),
            (LicenseScanStatus::Resolved, Some("low_confidence")),
        ] {
            let tmp = tempdir().unwrap();
            let recipe_dir = write_scannable_recipe(tmp.path());
            let spec_body = spec_for_recipe(&recipe_dir);
            let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
            let spec = ClosureSpec::parse(&spec_path).unwrap();
            let socket = tmp.path().join("d.sock");
            let _ = stub(socket.clone(), vec![]);
            let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
            runner.config.license_api_socket =
                Some(tmp.path().join("absent.sock").to_string_lossy().into_owned());
            let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
            runner
                .journal
                .insert_license_scan(&sibling_scan(sha_set.clone(), status, reason))
                .unwrap();

            let step = runner.run_once().unwrap();
            assert!(matches!(step, Step::Failed { .. }), "{status:?}: got {step:?}");
            assert!(runner.journal.license_scan_for("m4", &sha_set).unwrap().is_none());
        }
    }

    #[test]
    fn license_gate_needs_review_scan_still_lets_the_build_proceed() {
        // Ambiguity blocks promotion, not the build: a needs_review
        // row satisfies the pre-build gate so cycles aren't wasted
        // waiting on a curator.
        let tmp = tempdir().unwrap();
        let recipe_dir = write_scannable_recipe(tmp.path());
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.license_api_socket =
            Some(tmp.path().join("absent.sock").to_string_lossy().into_owned());
        let sha_set = crate::promote::source_sha_set(&recipe_dir.join("recipe.toml")).unwrap();
        runner
            .journal
            .insert_license_scan(&crate::rows::NewLicenseScan {
                recipe_name: "m4".into(),
                source_sha256s: sha_set,
                scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
                aggregate: "NOASSERTION".into(),
                unknown_unresolved: 7,
                attached_by: "designer-run".into(),
                note: None,
                status: crate::model::LicenseScanStatus::NeedsReview,
                review_reason: Some("noassertion".into()),
                license_hint: None,
            })
            .unwrap();

        let step = runner.run_once().unwrap();
        assert!(matches!(step, Step::Proposed { .. }), "got {step:?}");
    }

    fn status_with(status: u16) -> &'static [u8] {
        let body = r#"{"code":"x","message":"dispatcher said no"}"#;
        let s = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }

    fn m4_any_state(runner: &Runner) -> Target {
        let id: TargetId = runner
            .journal
            .conn()
            .query_row("SELECT id FROM targets WHERE name = 'm4'", [], |r| r.get(0))
            .unwrap();
        runner.journal.get_target(&id).unwrap().unwrap()
    }

    fn open_blocks_for(runner: &Runner, target: &TargetId) -> Vec<crate::rows::Block> {
        runner
            .journal
            .list_blocks_by_state(crate::model::BlockState::Open)
            .unwrap()
            .into_iter()
            .filter(|b| b.target_id.as_ref() == Some(target))
            .collect()
    }

    #[test]
    fn transient_poll_failures_keep_the_build_in_flight() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                status_with(503),
                status_with(500),
                status_with(502),
                ok_with(&sample_job_single("running")),
                status_with(503),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.proposed, 1);
        assert_eq!(summary.failed, 0);
        let target = m4_any_state(&runner);
        assert_eq!(target.state, TargetState::Proposed);
        let attempts = runner.journal.list_attempts_for_target(&target.id).unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Pass));
        assert!(open_blocks_for(&runner, &target.id).is_empty());
    }

    #[test]
    fn transient_wait_failures_keep_the_serial_build_alive() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                status_with(503),
                status_with(503),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        assert!(matches!(runner.run_once().unwrap(), Step::Proposed { .. }));
    }

    #[test]
    fn poll_failures_past_the_grace_record_one_dispatch_error() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // After the scripted replies the socket refuses every connect.
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                status_with(503),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.dispatcher.transient_grace = Duration::from_millis(60);
        let started = std::time::Instant::now();
        let summary = runner.run_until_idle().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(60));
        assert_eq!(summary.failed, 1);
        let target = m4_any_state(&runner);
        assert_eq!(target.state, TargetState::Blocked);
        let attempts = runner.journal.list_attempts_for_target(&target.id).unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Error));
        let blocks = open_blocks_for(&runner, &target.id);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, BlockKind::NovelFailure);
    }

    #[test]
    fn a_poll_404_resets_the_attempt_as_an_orphan_and_redispatches() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                status_with(404),
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.proposed, 1);
        assert_eq!(summary.failed, 0);
        let target = m4_any_state(&runner);
        assert_eq!(target.state, TargetState::Proposed);
        let attempts = runner.journal.list_attempts_for_target(&target.id).unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Error));
        assert!(
            attempts[0].error_excerpt.as_deref().unwrap_or("").contains("orphaned"),
            "{:?}",
            attempts[0].error_excerpt
        );
        assert!(open_blocks_for(&runner, &target.id).is_empty());
    }

    #[test]
    fn a_wait_404_resets_the_serial_attempt_to_pending() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                status_with(404),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
        let target = m4_any_state(&runner);
        assert_eq!(target.state, TargetState::Pending);
        let attempts = runner.journal.list_attempts_for_target(&target.id).unwrap();
        assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Error));
        assert!(open_blocks_for(&runner, &target.id).is_empty());
    }

    #[test]
    fn failure_path_creates_novel_failure_block() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { target_id, block_id } => {
                let target = runner.journal.get_target(&target_id).unwrap().unwrap();
                assert_eq!(target.state, TargetState::Blocked);
                let block = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(block.kind, BlockKind::NovelFailure);
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert_eq!(attempts[0].verdict, Some(AttemptVerdict::FailCompile));
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn seed_without_recipe_path_opens_upstream_url_missing_block() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITHOUT_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // No dispatcher calls expected; stub bound but unused is fine.
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        match step {
            Step::NeedRecipePath { target_id, block_id } => {
                let block = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(block.kind, BlockKind::UpstreamUrlMissing);
                assert!(block.detail.contains("seed_attach_upstream"),
                    "block detail should point at the resolution tool: {}", block.detail);
                assert!(block.detail.contains(target_id.as_str()),
                    "block detail should embed the target id for easy operator copy-paste");
                let target = runner.journal.get_target(&target_id).unwrap().unwrap();
                assert_eq!(target.state, TargetState::Blocked);
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert!(attempts.is_empty(), "no dispatch -> no attempt row");
            }
            other => panic!("expected NeedRecipePath, got {other:?}"),
        }
    }

    #[test]
    fn seed_without_recipe_path_resolves_against_canonical_registry() {
        // A bare build-dep seed whose name matches an existing
        // canonical recipe must attach that recipe and dispatch --
        // not open an UpstreamUrlMissing block. Mirrors the
        // `filesystem` / `libxcrypt` case (local-source and upstream
        // recipes that already exist in data/recipes/dev).
        let tmp = tempdir().unwrap();
        let registry = tmp.path().join("registry");
        let recipe_dir = registry.join("recipes").join("m4");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        std::fs::write(recipe_dir.join("recipe.toml"), "[recipe]\nname = \"m4\"\n").unwrap();

        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITHOUT_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        stub_layout(&socket, dev_layout(Some(&registry), None));
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);

        let step = runner.run_once().unwrap();
        let target_id = match step {
            Step::Proposed { target_id, .. } => target_id,
            other => panic!("expected Proposed (registry recipe resolved + built), got {other:?}"),
        };
        let target = runner.journal.get_target(&target_id).unwrap().unwrap();
        let attached = target.recipe_path.expect("recipe_path attached from registry");
        assert_eq!(
            std::path::Path::new(&attached),
            std::fs::canonicalize(&recipe_dir).unwrap(),
            "attached path should be the canonical registry recipe dir"
        );
        let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
        assert!(!attempts.is_empty(), "resolved seed should have dispatched");
    }

    #[test]
    fn dispatcher_unreachable_surfaces_failed_step_not_panic() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock"); // never bound
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { target_id, block_id } => {
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert_eq!(attempts[0].verdict, Some(AttemptVerdict::Error));
                let block = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(block.kind, BlockKind::NovelFailure);
                assert!(block.summary.contains("dispatcher error"), "{}", block.summary);
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn run_until_idle_processes_every_target_then_returns_summary() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        // Closure with 2 targets, both have recipe_path -> both
        // dispatch.
        let spec_body = r#"
[closure]
name = "stage1-core"
[[seeds]]
name = "a"
upstream = "https://example.com/a.tar"
recipe_path = "/abs/a"
[[seeds]]
name = "b"
upstream = "https://example.com/b.tar"
recipe_path = "/abs/b"
"#;
        let spec_path = write_spec(tmp.path(), "stage1-core", spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let _cid = crate::closure::load_to_journal(&journal, &spec, &spec_path, Path::new("/nonexistent-data-root")).unwrap();

        let socket = tmp.path().join("d.sock");
        // Two targets x (POST + list-jobs + get-job)
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
                accepted_with(&sample_run("01KAB000000000000000000001")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams {
                poll_interval: Duration::from_millis(5),
                per_build_budget: Some(Duration::from_secs(5)),
                exit_check: || false,
            },
        };
        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.iterations, 2);
        assert_eq!(summary.proposed, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.need_recipe_path, 0);
    }

    #[test]
    fn paused_closure_is_skipped() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let cid = crate::closure::load_to_journal(&journal, &spec, &spec_path, Path::new("/nonexistent-data-root")).unwrap();
        journal
            .conn()
            .execute(
                "UPDATE closures SET state='paused' WHERE id=?1",
                rusqlite::params![&cid],
            )
            .unwrap();
        let socket = tmp.path().join("d.sock");
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
    }

    // ---- end-to-end runner integration ----

    fn write_test_recipe_dir(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = "GNU m4"
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{}"

[build_deps]
needed = ["zlib"]
host_only = []
"#,
                "a".repeat(64),
            ),
        ).unwrap();
        dir
    }

    #[test]
    fn failed_build_opens_a_novel_failure_block() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_test_recipe_dir(tmp.path(), "m4-recipe");
        let spec_body = format!(
            r#"
[closure]
name = "stage1-core"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { block_id, .. } => {
                let b = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(b.kind, BlockKind::NovelFailure);
            }
            other => panic!("expected Failed(NovelFailure), got {other:?}"),
        }
    }

    #[test]
    fn exhausted_budget_opens_a_budget_exhausted_block() {
        let tmp = tempdir().unwrap();
        let recipe_dir = write_test_recipe_dir(tmp.path(), "m4-recipe");
        let spec_body = format!(
            r#"
[closure]
name = "stage1-core"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Force tiny budget so the very first bump exceeds it.
        runner.config.explore_budget.default = 1;
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { block_id, .. } => {
                let b = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(b.kind, BlockKind::BudgetExhausted);
            }
            other => panic!("expected Failed(BudgetExhausted), got {other:?}"),
        }
    }

    // ---- replay verdict polling ----

    #[test]
    fn poll_replay_verdicts_finalizes_terminal_attempts() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // Two responses for the same run-id: list_jobs_for_run
        // (returns one terminal job).
        let _ = stub(
            socket.clone(),
            vec![ok_with(&sample_job("succeeded"))],
        );
        // Seed a closure + target + replay-style attempt (run_id
        // set, finished_at null).
        let c = journal.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "".into(),
        }).unwrap();
        let t = journal.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs".into()),
        }).unwrap();
        let a = journal.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        journal.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();

        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };

        let finalized = runner.poll_replay_verdicts().unwrap();
        assert_eq!(finalized, 1);
        let after = runner.journal.get_attempt(&a).unwrap().unwrap();
        assert_eq!(after.verdict, Some(AttemptVerdict::Pass));
        assert!(after.finished_at.is_some());
    }

    #[test]
    fn poll_replay_verdicts_skips_non_terminal_jobs() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![ok_with(&sample_job("running"))],
        );
        let c = journal.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "".into(),
        }).unwrap();
        let t = journal.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs".into()),
        }).unwrap();
        let a = journal.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            budget_class: None,
        }).unwrap();
        journal.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();

        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        let finalized = runner.poll_replay_verdicts().unwrap();
        assert_eq!(finalized, 0);
        let after = runner.journal.get_attempt(&a).unwrap().unwrap();
        assert!(after.verdict.is_none());
        assert!(after.finished_at.is_none());
    }

    #[test]
    fn poll_replay_verdicts_with_no_pending_returns_zero() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![]);
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        assert_eq!(runner.poll_replay_verdicts().unwrap(), 0);
    }

    #[test]
    fn job_to_verdict_routes_repro_failures_to_fail_repro() {
        use autobuilder_api::{Job, JobFailureKind, JobKind, RecipeName, RunId};
        let mk = |state: JobState, kind: Option<JobFailureKind>| Job {
            id: autobuilder_api::JobId::from("01J"),
            run_id: RunId::from("01R"),
            recipe: RecipeName::from("foo"),
            kind: JobKind::Build,
            state,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: kind,
            version: String::new(),
            release: 0,
            check: None,
        };
        // Pass: failure_kind ignored.
        assert_eq!(
            job_to_verdict(&mk(JobState::Succeeded, None)),
            AttemptVerdict::Pass
        );
        // Failed + Repro -> FailRepro. This is the load-bearing
        // arm for the repro-retry-serial mutation rule.
        assert_eq!(
            job_to_verdict(&mk(JobState::Failed, Some(JobFailureKind::Repro))),
            AttemptVerdict::FailRepro
        );
        // Failed + anything else -> FailCompile.
        assert_eq!(
            job_to_verdict(&mk(JobState::Failed, Some(JobFailureKind::Compile))),
            AttemptVerdict::FailCompile
        );
        assert_eq!(
            job_to_verdict(&mk(JobState::Failed, Some(JobFailureKind::Sandbox))),
            AttemptVerdict::FailCompile
        );
        assert_eq!(
            job_to_verdict(&mk(JobState::Failed, None)),
            AttemptVerdict::FailCompile
        );
        // Built and published; not a compile failure.
        assert_eq!(
            job_to_verdict(&mk(JobState::Failed, Some(JobFailureKind::PostPublish))),
            AttemptVerdict::Error
        );
        // Skipped / Cancelled keep their existing mappings.
        assert_eq!(
            job_to_verdict(&mk(JobState::Skipped, None)),
            AttemptVerdict::FailClassify
        );
        assert_eq!(
            job_to_verdict(&mk(JobState::Cancelled, None)),
            AttemptVerdict::Error
        );
    }

    #[test]
    fn run_summary_add_assign_sums_every_counter() {
        let one = RunSummary {
            iterations: 1,
            proposed: 2,
            failed: 3,
            need_recipe_path: 4,
            held_on_peer: 5,
        };
        let mut total = RunSummary::default();
        total += RunSummary { ..one };
        total += RunSummary { ..one };
        assert_eq!(
            total,
            RunSummary {
                iterations: 2,
                proposed: 4,
                failed: 6,
                need_recipe_path: 8,
                held_on_peer: 10,
            }
        );
    }

    #[test]
    fn run_watch_exits_when_exit_flag_set_before_entry() {
        let _lock = crate::wake::test_flag_lock();
        crate::wake::reset_flags_for_test();
        crate::wake::set_exit_for_test();
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock"); // unused
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        let summary = runner
            .run_watch(
                Reconciled::default(),
                std::time::Duration::from_millis(100),
                std::time::Duration::from_millis(5),
            )
            .unwrap();
        // Exit before anything iterates.
        assert_eq!(summary, RunSummary::default());
        crate::wake::reset_flags_for_test();
    }

    #[test]
    fn run_watch_returns_when_exit_flag_set_during_sleep() {
        let _lock = crate::wake::test_flag_lock();
        crate::wake::reset_flags_for_test();
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                license_api_socket: None,
                malware_journal_dir: None,
                closure_images_url: None,
                source_fetch_max_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            topology: Default::default(),
            params: LoopParams::default(),
        };
        // Fire the exit flag from a side thread after a short
        // delay so the first sleep-tick observes it.
        let h = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            crate::wake::set_exit_for_test();
        });
        let start = std::time::Instant::now();
        let _ = runner
            .run_watch(
                Reconciled::default(),
                std::time::Duration::from_secs(60),
                std::time::Duration::from_millis(10),
            )
            .unwrap();
        h.join().unwrap();
        // Must have exited well before the 60s poll interval.
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        crate::wake::reset_flags_for_test();
    }

    /// Regression: without the exit_check at the top of
    /// `run_until_idle_seeded`'s outer loop, a SIGTERM during a long
    /// in-flight build (gcc) is ignored until the build terminates --
    /// systemd hits TimeoutStopSec and SIGABRTs the process. With
    /// `exit_check` returning true, the function must short-circuit
    /// before doing any work: no pending target is picked up, no
    /// dispatcher call is made, and the function returns with an
    /// empty summary so the watch loop unwinds promptly.
    #[test]
    fn run_until_idle_seeded_returns_when_exit_check_fires() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        // No stub: any dispatcher call would block on connect and fail
        // the test, proving the early-exit check fires first.
        let socket = tmp.path().join("d.sock");
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.params.exit_check = || true;

        // Sanity: a pending target exists; without the early exit the
        // fill loop would try to begin_target it and call the absent
        // dispatcher.
        assert!(runner.pick_next_target().unwrap().is_some());

        let start = std::time::Instant::now();
        let summary = runner.run_until_idle_seeded(Reconciled::default()).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(summary, RunSummary::default());
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
    }

    #[test]
    fn pick_next_target_serves_the_longest_waiting_closure_first() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner
            .journal
            .conn()
            .execute("UPDATE targets SET updated_at = '2026-01-01T00:00:00.000Z'", [])
            .unwrap();
        let newer = runner
            .journal
            .insert_closure(&crate::rows::NewClosure {
                name: "aaa-newer".into(),
                spec_path: "".into(),
            })
            .unwrap();
        let t = runner
            .journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: newer.clone(),
                name: "zlib".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();

        let (cid, _) = runner.pick_next_target().unwrap().unwrap();
        assert_ne!(cid, newer, "a lower-sorting newer closure must not jump the queue");

        runner
            .journal
            .conn()
            .execute(
                "UPDATE targets SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?1",
                rusqlite::params![&t],
            )
            .unwrap();
        let (cid, target) = runner.pick_next_target().unwrap().unwrap();
        assert_eq!(cid, newer);
        assert_eq!(target.id, t);
    }

    // ---- concurrency harness ----

    /// State shared with `routing_stub`: per-job poll counts plus the
    /// high-water mark of simultaneously-in-flight builds, so tests
    /// can assert the scheduler never exceeds its cap.
    #[derive(Default)]
    struct StubState {
        submitted: usize,
        inflight: usize,
        max_inflight: usize,
        polls: std::collections::HashMap<String, usize>,
        terminal: std::collections::HashSet<String>,
    }

    fn run_id_for(idx: usize) -> String {
        format!("01KAB{idx:021}")
    }
    fn job_id_for(idx: usize) -> String {
        format!("01KJB{idx:021}")
    }
    fn idx_of(id: &str) -> usize {
        id[5..].trim_start_matches('0').parse().unwrap_or(0)
    }
    fn job_json(job_id: &str, run_id: &str, state: &str) -> String {
        format!(
            r#"{{"id":"{job_id}","run_id":"{run_id}","recipe":"m4","state":"{state}","artifacts":[]}}"#
        )
    }

    /// A dispatcher stub that correlates requests by run/job id, so
    /// multiple builds can be in flight at once. Each job reports
    /// `running` until polled `flip_after` times, then flips to
    /// `terminal_state` (and the in-flight gauge drops). The Nth
    /// `POST /api/v1/jobs` is assigned run/job index N.
    fn routing_stub(
        socket: PathBuf,
        flip_after: usize,
        terminal_state: &'static str,
    ) -> std::sync::Arc<std::sync::Mutex<StubState>> {
        use std::sync::{Arc, Mutex};
        let state = Arc::new(Mutex::new(StubState::default()));
        let thread_state = Arc::clone(&state);
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            while let Ok((mut conn, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                let mut read = 0;
                loop {
                    let n = conn.read(&mut buf[read..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read += n;
                    let marker = b"\r\n\r\n";
                    if let Some(idx) = buf[..read].windows(marker.len()).position(|w| w == marker) {
                        let cl = std::str::from_utf8(&buf[..idx])
                            .ok()
                            .and_then(|s| {
                                s.split("\r\n").find_map(|l| {
                                    l.strip_prefix("Content-Length:")
                                        .or_else(|| l.strip_prefix("content-length:"))
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                            })
                            .unwrap_or(0);
                        let total = idx + 4 + cl;
                        while read < total {
                            let n = conn.read(&mut buf[read..]).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            read += n;
                        }
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..read]).to_string();
                let line = head.lines().next().unwrap_or("");
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let body: &'static [u8] = {
                    let mut st = thread_state.lock().unwrap();
                    if path.contains("/api/v1/jobs/") {
                        let jid = path.rsplit('/').next().unwrap_or("").to_string();
                        let rid = run_id_for(idx_of(&jid));
                        let count = st.polls.entry(jid.clone()).or_insert(0);
                        *count += 1;
                        let flipped = *count >= flip_after;
                        if flipped && st.terminal.insert(jid.clone()) {
                            st.inflight -= 1;
                        }
                        let s = if flipped { terminal_state } else { "running" };
                        ok_with(&job_json(&jid, &rid, s))
                    } else if method == "GET" && path.contains("run_id=") {
                        let rid = path.split("run_id=").nth(1).unwrap_or("").to_string();
                        let jid = job_id_for(idx_of(&rid));
                        ok_with(&format!("[{}]", job_json(&jid, &rid, "running")))
                    } else if method == "GET" && path == "/api/v1/layout" {
                        // Explicit, ahead of the submit catch-all: a layout probe
                        // falling through to it would count as a job submission
                        // and inflate the in-flight gauge these tests assert on.
                        Box::leak(layout_response(&socket).into_boxed_slice())
                    } else {
                        let idx = st.submitted;
                        st.submitted += 1;
                        st.inflight += 1;
                        if st.inflight > st.max_inflight {
                            st.max_inflight = st.inflight;
                        }
                        accepted_with(&sample_run(&run_id_for(idx)))
                    }
                };
                conn.write_all(body).unwrap();
                conn.flush().unwrap();
            }
        });
        ready_rx.recv().unwrap();
        state
    }

    fn multi_seed_spec(seeds: &[(&str, bool)]) -> String {
        let mut s = String::from("[closure]\nname = \"stage1-core\"\n");
        for (name, has_path) in seeds {
            s.push_str("[[seeds]]\n");
            s.push_str(&format!("name = \"{name}\"\n"));
            s.push_str(&format!("upstream = \"https://example.com/{name}.tar\"\n"));
            if *has_path {
                s.push_str(&format!("recipe_path = \"/abs/{name}\"\n"));
            }
        }
        s
    }

    #[test]
    fn run_until_idle_runs_targets_concurrently_up_to_cap() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(
            tmp.path(),
            "stage1-core",
            &multi_seed_spec(&[("a", true), ("b", true), ("c", true)]),
        );
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // flip terminal on the first poll; cap 4 > 3 targets, so all
        // three are submitted before any is finalized.
        let state = routing_stub(socket.clone(), 1, "succeeded");
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.max_parallel_targets = 4;

        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.proposed, 3);
        assert_eq!(summary.iterations, 3);
        assert_eq!(state.lock().unwrap().submitted, 3);
        // All three overlapped before any finalize.
        assert_eq!(state.lock().unwrap().max_inflight, 3);
    }

    #[test]
    fn run_until_idle_caps_in_flight_builds() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(
            tmp.path(),
            "stage1-core",
            &multi_seed_spec(&[("a", true), ("b", true), ("c", true), ("d", true)]),
        );
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // flip_after 2 keeps each job "running" across one full sweep,
        // so a cap of 2 is observable as the high-water mark.
        let state = routing_stub(socket.clone(), 2, "succeeded");
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.max_parallel_targets = 2;

        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.proposed, 4);
        assert_eq!(summary.iterations, 4);
        let st = state.lock().unwrap();
        assert_eq!(st.submitted, 4);
        assert_eq!(st.max_inflight, 2, "never more than the cap in flight");
    }

    #[test]
    fn run_until_idle_blocks_recipeless_target_without_stalling_others() {
        let tmp = tempdir().unwrap();
        // "b" has no recipe_path -> immediate block in the fill loop;
        // it must not consume a build slot or stall "a".
        let spec_path = write_spec(
            tmp.path(),
            "stage1-core",
            &multi_seed_spec(&[("a", true), ("b", false)]),
        );
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let state = routing_stub(socket.clone(), 1, "succeeded");
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.max_parallel_targets = 4;

        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary.proposed, 1);
        assert_eq!(summary.need_recipe_path, 1);
        assert_eq!(summary.iterations, 2);
        // Only the recipe-bearing target was ever submitted.
        assert_eq!(state.lock().unwrap().submitted, 1);
    }

    #[test]
    fn wait_phase_refills_idle_slot_while_a_long_build_runs() {
        // Regression: a single long-running build must not strand the
        // other slots. While it holds one slot, a target that becomes
        // pending mid-wait -- inserted here via a second journal
        // connection, standing in for designer-mcp seeding the live
        // journal -- must be picked up before the long build finishes.
        use std::sync::atomic::{AtomicBool, Ordering};
        static EXIT: AtomicBool = AtomicBool::new(false);
        EXIT.store(false, Ordering::SeqCst);

        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", &multi_seed_spec(&[("a", true)]));
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // flip_after usize::MAX: "a" never reaches terminal, so the
        // only way "b" gets submitted is the wait phase looping back to
        // refill an idle slot rather than waiting on "a".
        let state = routing_stub(socket.clone(), usize::MAX, "succeeded");
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.max_parallel_targets = 4;
        runner.params.per_build_budget = None;
        runner.params.exit_check = || EXIT.load(Ordering::SeqCst);

        let side = Journal::open_or_init(&runner.dirs.journal_path).unwrap();
        let cid: ClosureId = side
            .conn()
            .query_row("SELECT id FROM closures WHERE name = 'stage1-core'", [], |r| {
                r.get(0)
            })
            .unwrap();

        let handle = std::thread::spawn(move || runner.run_until_idle().unwrap());

        let wait_until = |target: usize| {
            for _ in 0..300 {
                if state.lock().unwrap().submitted >= target {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("submitted never reached {target}");
        };

        // The long build "a" takes its slot.
        wait_until(1);

        // A fresh, independent target appears while "a" is still in
        // flight -- exactly what an operator `closure_resume` / add-seed
        // does to the live journal from designer-mcp.
        side.insert_target(&crate::rows::NewTarget {
            closure_id: cid,
            name: "b".into(),
            upstream: "https://example.com/b.tar".into(),
            topo_rank: 1,
            recipe_path: Some("/abs/b".into()),
        })
        .unwrap();

        // The wait phase must refill the idle slot and submit "b"
        // without waiting on "a" (which never finishes here).
        wait_until(2);
        let st = state.lock().unwrap();
        assert_eq!(st.submitted, 2, "fresh target picked up mid-build");
        assert_eq!(st.max_inflight, 2, "both builds overlapped");
        drop(st);

        EXIT.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    fn strand_building_attempt(runner: &Runner) -> (Target, AttemptId) {
        let (_cid, target) = runner.pick_next_target().unwrap().unwrap();
        runner.journal.advance_target_state(&target.id, TargetState::Building).unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                budget_class: Some("default".into()),
            })
            .unwrap();
        runner
            .journal
            .attempt_set_dispatch(&attempt_id, "01KAB000000000000000000000", None)
            .unwrap();
        (target, attempt_id)
    }

    fn drain_against(tmp: &Path, responses: Vec<&'static [u8]>) -> (Runner, Target, AttemptId) {
        let spec_path = write_spec(tmp, "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.join("d.sock");
        let _ = stub(socket.clone(), responses);
        let runner = make_runner(tmp, &spec, spec_path, &socket);
        let (target, attempt_id) = strand_building_attempt(&runner);
        let recovered = runner.reconcile_inflight().unwrap();
        assert_eq!(recovered.inflight.len(), 1);
        runner.drain_inflight(recovered).unwrap();
        let target = runner.journal.get_target(&target.id).unwrap().unwrap();
        (runner, target, attempt_id)
    }

    #[test]
    fn drain_inflight_finalizes_a_reattached_build_that_succeeded() {
        let tmp = tempdir().unwrap();
        let (runner, target, attempt_id) = drain_against(
            tmp.path(),
            vec![ok_with(&sample_job("running")), ok_with(&sample_job_single("succeeded"))],
        );
        assert_eq!(target.state, TargetState::Proposed);
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Pass));
        assert_eq!(runner.journal.list_attempts_for_target(&target.id).unwrap().len(), 1);
    }

    #[test]
    fn drain_inflight_blocks_a_reattached_build_whose_wait_fails() {
        let tmp = tempdir().unwrap();
        let (runner, target, attempt_id) =
            drain_against(tmp.path(), vec![ok_with(&sample_job("running")), status_with(401)]);
        assert_eq!(target.state, TargetState::Blocked);
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Error));
        let blocks = open_blocks_for(&runner, &target.id);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, BlockKind::NovelFailure);
    }

    #[test]
    fn drain_inflight_resets_a_reattached_build_the_dispatcher_forgot() {
        let tmp = tempdir().unwrap();
        let (runner, target, attempt_id) =
            drain_against(tmp.path(), vec![ok_with(&sample_job("running")), status_with(404)]);
        assert_eq!(target.state, TargetState::Pending);
        let a = runner.journal.get_attempt(&attempt_id).unwrap().unwrap();
        assert_eq!(a.verdict, Some(AttemptVerdict::Error));
        assert!(open_blocks_for(&runner, &target.id).is_empty());
    }

    #[test]
    fn runner_open_reads_config_and_survives_an_unreachable_dispatcher() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        assert!(matches!(Runner::open(&dirs.root), Err(Error::Io(_))), "config.toml is required");

        let socket = tmp.path().join("absent.sock");
        std::fs::write(
            &dirs.config_path,
            format!(
                "dispatcher_socket = {:?}\nmax_parallel_targets = 3\n\n[explore_budget]\ndefault = 7\n\n\
                 [dispatcher_token]\nkind = \"inline\"\ntoken = \"tok\"\n",
                socket.to_string_lossy()
            ),
        )
        .unwrap();
        let runner = Runner::open(&dirs.root).unwrap();
        assert_eq!(runner.config.max_parallel_targets, 3);
        assert_eq!(runner.config.explore_budget.default, 7);
        assert_eq!(runner.dirs.root, dirs.root);
        assert!(dirs.journal_path.is_file());
        assert_eq!(runner.params.poll_interval, Duration::from_secs(2));
        assert!(runner.params.per_build_budget.is_none());
        assert!(runner.topology_for().is_none(), "no layout from a dead socket");
        assert_eq!(runner.run_once().unwrap(), Step::Idle);

        std::fs::write(
            &dirs.config_path,
            format!(
                "dispatcher_socket = {:?}\nmax_parallel_targets = 1\n\n[explore_budget]\ndefault = 7\n\n[dispatcher_token]\nkind = \"file\"\npath = {:?}\n",
                socket.to_string_lossy(),
                tmp.path().join("no-such-token").to_string_lossy()
            ),
        )
        .unwrap();
        let e = Runner::open(&dirs.root).err();
        assert!(matches!(e, Some(Error::DispatcherToken { .. })), "{e:?}");
    }

    #[test]
    fn submit_carries_the_journal_attestations_of_the_recipe_sources() {
        let tmp = tempdir().unwrap();
        let recipe_dir = tmp.path().join("m4-recipe");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        let (signed, unsigned) = ("a".repeat(64), "b".repeat(64));
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"m4\"\nversion = \"1.4.19\"\nrelease = 1\n\n\
                 [[source]]\nname = \"main\"\nurl = \"https://example.org/m4.tar.xz\"\nsha256 = \"{signed}\"\n\n\
                 [[source]]\nname = \"extra\"\nurl = \"https://example.org/x.tar\"\nsha256 = \"{unsigned}\"\n"
            ),
        )
        .unwrap();
        let spec_body = spec_for_recipe(&recipe_dir);
        let spec_path = write_spec(tmp.path(), "stage1-core", &spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let rx = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner
            .journal
            .record_source_attestation(&crate::rows::SourceAttestationRow {
                sha256: signed.clone(),
                source_name: "other-name".into(),
                verified_by: "gpg".into(),
                key_fpr: "FPR1".into(),
                sig_created: Some("2026-01-04T00:00:00+00:00".into()),
                target_id: None,
            })
            .unwrap();
        assert!(matches!(runner.run_once().unwrap(), Step::Proposed { .. }));

        let post = rx.recv().unwrap();
        assert!(post.starts_with(b"POST /api/v1/jobs "));
        let at = post.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body: serde_json::Value = serde_json::from_slice(&post[at..]).unwrap();
        assert_eq!(
            body["attestations"],
            serde_json::json!([{
                "sha256": signed,
                "verified_by": "gpg",
                "key_fpr": "FPR1",
                "sig_created": "2026-01-04T00:00:00+00:00",
            }])
        );
    }

    #[test]
    fn cascade_skips_a_consumer_whose_recipe_lives_in_another_registry() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(LIBXCRYPT_SPEC).unwrap();
        let spec_path = write_spec(tmp.path(), "s", LIBXCRYPT_SPEC);
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));

        let base_stage = tmp.path().join("Base");
        write_cascade_pkgmeta(&base_stage, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_cascade_pkgmeta(&base_stage, "perl", "bin", "5.40.4", 9, &["libcrypt.so.1"], &[]);
        write_cascade_pkgmeta(&base_stage, "shadow", "bin", "4.17", 2, &["libcrypt.so.1"], &[]);
        let base_canon = tmp.path().join("recipes-base");
        let common_canon = tmp.path().join("recipes-common");
        write_canon_recipe(&base_canon, "perl");
        write_canon_recipe(&common_canon, "shadow");
        runner.config.default_registry = Some("base".into());
        runner.topology = seeded(serde_json::json!({
            "registries": [
                {"name": "base", "local_path": base_canon},
                {"name": "common", "local_path": common_canon},
            ],
            "repos": [
                {"name": "Base", "root": base_stage, "realizes": "base", "primary": true},
                {"name": "Common", "root": tmp.path().join("Common"), "realizes": "common", "primary": true},
            ],
        }));
        runner.journal.set_closure_registry_if_unset("stage1-core", "base").unwrap();

        let closure = runner.journal.closure_by_name("stage1-core").unwrap().unwrap();
        let store = runner.dirs.closure_store("stage1-core");
        write_cascade_pkgmeta(&store, "libxcrypt", "lib", "4.5.2", 10, &[], &["libcrypt.so.2"]);
        let target = runner
            .journal
            .target_by_name_in_closure(&closure.id, "libxcrypt")
            .unwrap()
            .unwrap();
        let artifact = ArtifactRef {
            name: "libxcrypt".into(),
            subpkg: "lib".into(),
            version: "4.5.2".into(),
            release: 10,
            arch: "x86_64".into(),
            sha256: "0".repeat(64),
        };
        runner
            .cascade_abi_rebuilds(&target, &[artifact], &JobId::from("JOB-BASE".to_string()))
            .unwrap();

        assert!(
            runner.journal.target_by_name_in_closure(&closure.id, "perl").unwrap().is_some(),
            "the in-registry consumer is seeded",
        );
        assert!(
            runner.journal.target_by_name_in_closure(&closure.id, "shadow").unwrap().is_none(),
            "a consumer whose recipe lives in another registry is not seeded here",
        );
        let libxcrypt = runner.journal.list_targets_by_state(&closure.id, TargetState::Pending).unwrap();
        assert_eq!(
            libxcrypt.iter().filter(|t| t.name == "libxcrypt").count(),
            1,
            "the provider is never seeded onto itself",
        );
    }
}
