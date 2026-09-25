//! The design loop.
//!
//! One iteration of the loop processes one pending target end-to-end:
//!
//! 1. Pick the lowest-topo-rank pending target via
//!    [`Journal::next_pending_target`].
//! 2. Look up its seed in the closure spec on disk -- the spec is
//!    the source of truth for per-seed metadata like `recipe_path`.
//! 3. Transition target to `building`, insert an `attempts` row.
//! 4. If the seed has no `recipe_path`, open a block of kind
//!    `dep_inference_uncertain` and stop (operator hand-off until
//!    designer's recipe generator lands).
//! 5. Submit a scratch build via [`DispatcherClient::submit_scratch`].
//! 6. Wait for the job to reach a terminal state via
//!    [`DispatcherClient::wait_for_job_done`].
//! 7. Record the verdict via [`Journal::attempt_finish`].
//! 8. On success: create a promotion proposal; transition target to
//!    `proposed`. On failure: open a `novel_failure` block.
//!
//! No knowledge rules, no mutations, no exploration budget yet --
//! the first cut is one attempt per target. Budgeted retry +
//! mutation lands on top of this shape, not by replacing it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use autobuilder_api::{ArtifactRef, BuildMode, CheckCounts, Job, JobId, JobState};
use serde_json::{Value, json};

use crate::config::Config;
use crate::dispatcher::{DispatcherClient, is_terminal};
use crate::error::Error;
use crate::id::{AttemptId, BlockId, ClosureId, ProposalId, RuleId, SuggestionId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;

/// (rule slug, target name) pairs a patch-hint rule never fires on.
/// filesystem ships the usrmerge compat symlinks (/bin -> usr/bin, ...)
/// that non-usr-merge-install-path exists to catch everywhere else.
const PATCH_HINT_EXEMPTIONS: &[(&str, &str)] = &[("non-usr-merge-install-path", "filesystem")];

/// Result of a single scratch dispatch. Carries everything the
/// runner needs to write the attempt's terminal state into the
/// journal: classifier verdict, the dispatcher's run id (for the
/// rationale string + audit trail), an excerpt suitable for the
/// `attempts.error_excerpt` column on failure, the published
/// artefact list (manifest-scan reads these), and the absolute
/// path to the worker subprocess's combined stdout+stderr log.
#[derive(Debug, Clone)]
struct DispatchOutcome {
    verdict: AttemptVerdict,
    run_id: String,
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

/// One scratch build the runner has submitted but not yet
/// finalized. The concurrent scheduler keeps up to
/// `max_parallel_targets` of these in flight at once; the serial
/// `run_once` path holds exactly one.
struct InFlight {
    target: Target,
    attempt_id: AttemptId,
    budget_class: String,
    recipe_path: PathBuf,
    run_id: String,
    job_id: JobId,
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
use crate::model::{
    AttemptVerdict, BlockKind, RuleApplicationOutcome, RuleKind, RuleState,
    SuggestionConfidence, SuggestionSource, TargetState,
};
use crate::rows::{
    BlockedTargetDepHints, Closure, KnowledgeRule, NewAttempt, NewBlock, NewBuildMetric,
    NewProposal, NewSeedSuggestion, Target,
};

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
    /// A curated rule matched this attempt's failure and was
    /// applied automatically: the recipe was mutated, the target
    /// is back in `Pending` for the next iteration, and a
    /// rule_application row records the firing.
    RuleApplied {
        target_id: TargetId,
        attempt_id: crate::id::AttemptId,
        rule_id: RuleId,
        new_recipe_path: std::path::PathBuf,
    },
}

/// One row recorded per auto-retirement firing -- enough to log
/// the event without re-querying the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetirementRecord {
    pub rule_id: RuleId,
    pub slug: String,
    pub successes: i64,
    pub failures: i64,
}

impl std::fmt::Display for RetirementRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rule {} ({:?}) -- {}F / {}S",
            self.rule_id, self.slug, self.failures, self.successes,
        )
    }
}

/// One row recorded per auto-maturity firing -- a probationary
/// rule whose score crossed `maturity_score` and was promoted to
/// curated.
#[derive(Debug, Clone, PartialEq)]
pub struct MaturityRecord {
    pub rule_id: RuleId,
    pub slug: String,
    pub score: f64,
}

impl std::fmt::Display for MaturityRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rule {} ({:?}) matured at score {:.2}",
            self.rule_id, self.slug, self.score,
        )
    }
}

/// One row recorded per stale-block auto-retry: a blocked target
/// whose past failure named a dep that is now built in stage-dev,
/// auto-rewired with that dep and returned to pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepRecord {
    pub target_id: TargetId,
    pub target_name: String,
    pub block_id: BlockId,
    /// Names that resolved against the stage registry and were
    /// added to this target's build_deps.
    pub applied_dep_names: Vec<String>,
    /// New candidate recipe directory after the deps were wired in.
    pub new_recipe_path: String,
}

impl std::fmt::Display for SweepRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "target {} ({:?}) auto-retried with deps [{}] (block {} resolved)",
            self.target_id,
            self.target_name,
            self.applied_dep_names.join(", "),
            self.block_id,
        )
    }
}

/// Counters across a multi-step `run_until_idle`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub iterations: u32,
    pub proposed: u32,
    pub failed: u32,
    pub need_recipe_path: u32,
    pub rules_applied: u32,
    pub held_on_peer: u32,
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
}

impl Runner {
    /// Open the journal, resolve the dispatcher token, and ready a
    /// runner against `<data-dir>/`. The config file must exist; use
    /// `designer init` to create one.
    ///
    /// `config.dispatcher_socket` may be absolute or relative.
    /// Relative paths are resolved against the *current working
    /// directory*, matching how the dispatcher itself interprets its
    /// own config: invoking designer from the workspace root with a
    /// config that says `data/state/api.sock` Just Works.
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self, Error> {
        let dirs = DataDirs::at(data_dir);
        let config = Config::read(&dirs.config_path)?;
        let journal = Journal::open_or_init(&dirs.journal_path)?;
        let socket_path = PathBuf::from(&config.dispatcher_socket);
        let dispatcher =
            DispatcherClient::from_token_source(socket_path, &config.dispatcher_token)?;
        // Bring target rows back in sync with the canonical
        // registry.toml before the loop starts dispatching. See
        // `crate::reconcile` for what this catches and why it's
        // safe to run on every Runner::open.
        let registry_set = config.registry_set_with(dispatcher.layout().ok().as_ref());
        crate::reconcile::reconcile_and_log(&journal, &registry_set, "designer run");
        Ok(Self {
            journal,
            dispatcher,
            dirs,
            config,
            params: LoopParams::default(),
        })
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
        // Auto-retire underperforming curated rules before
        // picking the next target so the next attempt's
        // derive_next_budget_class doesn't inherit a rule that
        // designer is about to give up on. Failures here are
        // swallowed (logged-as-zero) and never block the loop.
        // Each retirement emits one stderr line so operators
        // watching the log see the rule lifecycle without
        // having to query the journal.
        if let Ok(records) = self.retire_underperforming_rules() {
            for r in &records {
                eprintln!("designer auto-retire: {r}");
            }
        }
        // Auto-mature probationary rules whose score has crossed the
        // threshold, after retirement so a rule that trips both is
        // retired (not matured). One stderr line per maturation,
        // mirroring the retire pass.
        if let Ok(records) = self.mature_probationary_rules() {
            for r in &records {
                eprintln!("designer auto-mature: {r}");
            }
        }
        // Stale-block sweep: a blocked target whose past failure
        // suggested a dep that has since landed in stage-dev gets
        // auto-retried with that dep wired in. Cheap when there's
        // nothing to do; failures swallowed for the same reason as
        // the retire/mature passes above.
        if let Ok(records) = self.sweep_stale_blocks_for_satisfied_deps() {
            for r in &records {
                eprintln!("designer stale-block sweep: {r}");
            }
        }
        // Heal WaitingOnTarget holds whose awaited peer already reached Proposed
        // (the resolve event fired before the hold was opened); cheap no-op when
        // clear. See Journal::resolve_satisfied_peer_holds.
        if let Ok(n) = self.journal.resolve_satisfied_peer_holds() {
            if n > 0 {
                eprintln!("designer peer-hold re-scan: resolved waiters for {n} published peer(s)");
            }
        }
        let Some((closure_id, target)) = self.pick_next_target()? else {
            return Ok(Step::Idle);
        };
        self.process_target(&closure_id, &target)
    }

    /// Loop until every active closure runs dry. Stops on any error
    /// from a journal write; transient dispatcher errors are mapped
    /// to a `novel_failure` block on the target and the loop
    /// continues.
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
            // least one slot frees up. A get_job error is treated
            // like a dispatcher failure on that single target -- it
            // becomes a block and frees the slot -- never crashing
            // the whole loop.
            loop {
                if (self.params.exit_check)() {
                    return Ok(summary);
                }
                let mut freed = false;
                let mut i = 0;
                while i < inflight.len() {
                    let step = match self.poll_inflight(&inflight[i]) {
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
                            self.record_dispatch_error(&f.target, &f.attempt_id, e)?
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
                if inflight.len() < cap {
                    break;
                }
            }
        }
    }

    /// Re-attach to scratch builds that were in flight when designer
    /// last exited (a restart, crash, or SIGKILL mid-build). For every
    /// `building` target with an open (not-yet-finalized) attempt:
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
            "SELECT id FROM closures WHERE state = 'active' ORDER BY name ASC",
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
                        self.reset_orphan_attempt(&target, &attempt)?;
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
                    self.record_dispatch_error(&f.target, &f.attempt_id, e)?;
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
            self.reset_orphan_attempt(target, attempt)?;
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
            run_id: run_id.to_string(),
            job_id: job.id,
        }))
    }

    fn reset_orphan_attempt(
        &self,
        target: &Target,
        attempt: &crate::rows::Attempt,
    ) -> Result<(), Error> {
        eprintln!(
            "designer reconcile: target {} has an in-flight attempt with no run-id; cannot reconnect -- resetting to pending",
            target.name
        );
        self.journal.attempt_finish(
            &attempt.id,
            AttemptVerdict::Error,
            Some(
                "orphaned: designer restarted before the dispatcher run-id was persisted; cannot reconnect to the build",
            ),
            None,
        )?;
        self.journal
            .advance_target_state(&target.id, TargetState::Pending)?;
        Ok(())
    }

    /// Fold a finalized `Step` into the running summary.
    fn tally(&self, summary: &mut RunSummary, step: &Step) {
        match step {
            Step::Idle => return,
            Step::Proposed { .. } => summary.proposed += 1,
            Step::Failed { .. } => summary.failed += 1,
            Step::NeedRecipePath { .. } => summary.need_recipe_path += 1,
            Step::RuleApplied { .. } => summary.rules_applied += 1,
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
            // Once-per-tick backstop for the peer-hold create-after-publish
            // race: heal any WaitingOnTarget hold whose awaited peer already
            // reached Proposed, so the drain below picks the freshly-pending
            // targets. Deliberately NOT looped on its own return value -- a
            // target that re-holds on a still-unbacked peer is left for the
            // next tick, never spun.
            if let Ok(n) = self.journal.resolve_satisfied_peer_holds() {
                if n > 0 {
                    eprintln!("designer peer-hold re-scan: resolved waiters for {n} published peer(s)");
                }
            }
            let local = self.run_until_idle_seeded(seed.take().unwrap_or_default())?;
            summary.iterations += local.iterations;
            summary.proposed += local.proposed;
            summary.failed += local.failed;
            summary.need_recipe_path += local.need_recipe_path;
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

    /// Find a pending target in any `active` closure, lowest
    /// topo_rank first. Tie-breaks by closure name then target name
    /// for determinism.
    fn pick_next_target(&self) -> Result<Option<(ClosureId, Target)>, Error> {
        let mut stmt = self.journal.conn().prepare(
            "SELECT c.id, c.name FROM closures c \
             WHERE c.state = 'active' ORDER BY c.name ASC",
        )?;
        let closures = stmt
            .query_map([], |row| {
                Ok((row.get::<_, ClosureId>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        // Probation fan-out cap: while `probation_max_inflight`
        // probationary builds are already in flight, skip picking
        // probationary-retry targets so proven work keeps flowing.
        // Skipped retries stay `pending` and are picked on a later
        // tick once a probationary slot frees -- never stranded. The
        // floor is 1: a probationary firing always earns at least one
        // build slot eventually (a cap of 0 would strand it pending).
        let probation_cap = self.config.rule_lifecycle.probation_max_inflight.max(1) as i64;
        let throttle_probationary =
            self.journal.count_inflight_probationary_firings()? >= probation_cap;
        for (cid, _name) in closures {
            let picked = if throttle_probationary {
                self.journal.next_pending_target_excluding_probationary(&cid)?
            } else {
                self.journal.next_pending_target(&cid)?
            };
            if let Some(t) = picked {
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
    fn process_target(
        &self,
        _closure_id: &ClosureId,
        target: &Target,
    ) -> Result<Step, Error> {
        match self.begin_target(target)? {
            BeginOutcome::Done(step) => Ok(step),
            BeginOutcome::InFlight(f) => match self.wait_inflight(&f) {
                Ok(outcome) => self.finalize_attempt(*f, outcome),
                Err(e) => self.record_dispatch_error(&f.target, &f.attempt_id, e),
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
            None => match self.registry_recipe_dir(&target.name) {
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

        // Proactive peer-pin gate: hold rather than dispatch against a peer
        // member whose pinned N-V-R has not published yet (see
        // hold_on_unbacked_peer). Makes target_retry re-gate against current
        // pins instead of re-dispatching against an unbacked one.
        if let Some(step) = self.hold_on_unbacked_peer(target, &recipe_path)? {
            return Ok(BeginOutcome::Done(step));
        }

        // Move to building, insert attempts row.
        self.journal
            .advance_target_state(&target.id, TargetState::Building)?;
        self.journal.bump_attempts_used(&target.id)?;
        // Inherit budget_class from the most-recent neutral
        // rule_application on this target -- if a rule fired
        // last time, the next attempt sits in that rule's class.
        // No rule application -> "default".
        let (budget_class, rule_id_for_attempt) = self.derive_next_budget_class(&target.id)?;
        let attempt_id = self.journal.insert_attempt(&NewAttempt {
            target_id: target.id.clone(),
            parent_id: None,
            recipe_path: recipe_path.to_string_lossy().into_owned(),
            mutation: json!({
                "source": "operator-provided",
                "recipe_path": recipe_path.to_string_lossy(),
            })
            .to_string(),
            rule_id: rule_id_for_attempt,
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
                    run_id,
                    job_id,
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

    /// Best-effort dispatcher topology, for every registry-stack resolver
    /// (closure pins, the peer-hold gate, the store reconcile, the build_dep
    /// suggestion filter).
    ///
    /// Deliberately ungated. This used to bail unless designer's own config
    /// declared a `stage_repo` for the registry, which inverted the authority:
    /// the dispatcher's layout *is* the registry -> stage-repo binding, and a
    /// deployment with no `[[registries]]` block still has a real floor chain.
    /// Skipping the fetch left `closure_stage_roots` empty, so no promoted
    /// member ever read as landed and the peer-hold gate waited forever on
    /// artifacts that had already shipped. An unreachable dispatcher is the
    /// only `None`, degrading the stack to the config mirror.
    fn topology_for(&self) -> Option<crate::decision::TopologyView> {
        self.dispatcher.layout().ok()
    }

    fn registry_set(&self) -> crate::config::RegistrySet {
        self.config.registry_set_with(self.topology_for().as_ref())
    }

    /// The single-registry `canonical_recipes_root`, followed to wherever the
    /// live default registry now lives. Unset stays unset, so a
    /// `[[registries]]` deployment keeps skipping these paths as before.
    fn legacy_canonical_root(&self) -> Option<PathBuf> {
        self.config.canonical_recipes_root.as_ref()?;
        self.registry_set().root_for(None).map(Path::to_path_buf)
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
                    let dir = root.join("recipes").join(&name);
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
        let scratch = self.config.scratch_stage_repo_root.as_deref().map(Path::new);
        let stage_roots = crate::decision::closure_stage_roots(
            &set,
            closure.registry.as_deref(),
            scratch,
            topology,
        );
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

        let mut body = String::from("[pins]\n");
        for (name, (v, r)) in &pins {
            body.push_str(&format!("{name} = \"{v}-{r}\"\n"));
        }
        let tmp = store.join("pins.toml.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, store.join("pins.toml"))?;
        Ok(())
    }

    /// Proactive peer-pin gate. Before dispatching `target`, hold it on a
    /// `WaitingOnTarget` block if any of its build-deps is a peer member of
    /// this closure whose declared N-V-R -- the pin `write_closure_pins` would
    /// stamp -- has not been published into the closure store. Dispatching
    /// anyway hard-pins the sysroot at an N-V-R the store lacks, so the worker
    /// silently drops the dep (the mirror of the dispatcher's `PinUnbacked`
    /// guard) and the build fails later on a missing header/tool. This is what
    /// makes a `target_retry` reliable: retry clears the block and re-enters
    /// here, which re-gates against the current pins instead of re-dispatching
    /// against an unbacked one.
    ///
    /// The block's `waiting_for_target_id` is the first unbacked peer, so
    /// `advance_target_state(peer, Proposed)` auto-resolves it once the peer
    /// publishes -- the same machinery `reblock_dependents_on_dropped_option`
    /// leans on, applied proactively rather than after a drop. Which peers
    /// are eligible to be waited on comes from `overlay_contribution`, the
    /// one definition of the desired set: a peer that contributes no pin
    /// (abandoned, promoted-and-landed, or an option the operator dropped)
    /// resolves from base, has no store copy to wait for, and must never be
    /// held on -- nothing would ever unblock it. Returns the held step, or
    /// None when every peer pin is backed.
    fn hold_on_unbacked_peer(
        &self,
        target: &Target,
        recipe_path: &Path,
    ) -> Result<Option<Step>, Error> {
        let Some(store) = self.closure_store_for(target)? else {
            return Ok(None);
        };
        let scratch = self.config.scratch_stage_repo_root.as_deref().map(Path::new);
        let closure_registry = self
            .journal
            .get_closure(&target.closure_id)?
            .and_then(|c| c.registry);
        // Same overlay stack write_closure_pins stamps against. Resolving this
        // gate with a different topology than the pin map would let the two
        // disagree about which member N-V-Rs are live -- the desired set must
        // have exactly one definition, inputs included.
        let topology = self.topology_for();
        let set = self.config.registry_set_with(topology.as_ref());
        let stage_roots = crate::decision::closure_stage_roots(
            &set,
            closure_registry.as_deref(),
            scratch,
            topology.as_ref(),
        );
        let mut dep_names = crate::closure::read_build_deps_needed(recipe_path);
        dep_names.extend(crate::closure::read_build_deps_host_only(recipe_path));

        let mut unbacked: Vec<(String, String, i64, TargetId)> = Vec::new();
        for name in dep_names {
            if name == target.name {
                continue;
            }
            let Some(peer) = self
                .journal
                .target_by_name_in_closure(&target.closure_id, &name)?
            else {
                continue; // not a member -- resolves from stage-dev / buildroot
            };
            // The same desired set write_closure_pins stamps. A peer
            // that contributes nothing resolves from base, so there is
            // no closure-store copy to wait for and holding on one
            // would wait forever.
            let Some((n, v, r)) =
                crate::reap::overlay_contribution(&self.journal, &peer, &stage_roots)?
            else {
                continue;
            };
            if !crate::reap::nvr_in_repo(&store, &n, &v, r) {
                unbacked.push((n, v, r, peer.id.clone()));
            }
        }

        if unbacked.is_empty() {
            return Ok(None);
        }

        let listing = unbacked
            .iter()
            .map(|(n, v, r, _)| format!("{n} {v}-{r}"))
            .collect::<Vec<_>>()
            .join(", ");
        let waiting_for = unbacked[0].3.clone();
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::WaitingOnTarget,
            summary: format!(
                "{} waits on peer build-dep(s) not yet published: {}",
                target.name, listing
            ),
            detail: format!(
                "The closure pin for these build-dep(s) names a declared N-V-R that has \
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
                        // them. hold_on_unbacked_peer re-gates any that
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

    /// The scratch publish stage repo for `target`'s closure: its
    /// registry's declared `stage_repo`, else the global
    /// `scratch_stage_repo`. Publishing to the registry's own stage repo
    /// is what lets the dispatcher recover the build's registry (from
    /// the publish target) and layer the consumed-registry overlays.
    fn scratch_stage_repo_for(&self, target: &Target) -> Result<String, Error> {
        let registry = self
            .journal
            .get_closure(&target.closure_id)?
            .and_then(|c| c.registry);
        Ok(self
            .registry_set()
            .stage_repo_for(registry.as_deref())
            .map(str::to_string)
            .unwrap_or_else(|| self.config.scratch_stage_repo.clone()))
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
        Ok(self.outcome_from_job(f, job))
    }

    /// Non-blocking check on an in-flight build. `None` while still
    /// running; `Some(outcome)` once terminal.
    fn poll_inflight(&self, f: &InFlight) -> Result<Option<DispatchOutcome>, Error> {
        let job = self.dispatcher.get_job(&f.job_id)?;
        if is_terminal(job.state) {
            Ok(Some(self.outcome_from_job(f, job)))
        } else {
            Ok(None)
        }
    }

    /// Build the classifier `DispatchOutcome` from a terminal job.
    fn outcome_from_job(&self, f: &InFlight, job: Job) -> DispatchOutcome {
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
            run_id: f.run_id.clone(),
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
    /// Origin: <ORIGIN>[ <cause>]; <name> <from> -> <to>; <closure>[; rules: <slugs>]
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
        winning: &AttemptId,
        built: &BuiltNvr,
    ) -> Result<String, Error> {
        let closure = self.journal.get_closure(&target.closure_id)?;
        let closure_name = closure
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "(unknown closure)".to_string());
        let from = self.canonical_nvr(target, closure.as_ref());
        // Walk the winning attempt's lineage back through parent_id and
        // collect the slugs of any knowledge rules that fired. Absent on
        // a first-attempt pass, which is why they print only when set.
        let mut slugs: Vec<String> = Vec::new();
        let mut cursor = Some(winning.clone());
        while let Some(id) = cursor {
            let Some(attempt) = self.journal.get_attempt(&id)? else {
                break;
            };
            if let Some(rule_id) = &attempt.rule_id {
                if let Some(rule) = self.journal.get_rule(rule_id)? {
                    if !slugs.contains(&rule.slug) {
                        slugs.push(rule.slug);
                    }
                }
            }
            cursor = attempt.parent_id;
        }
        slugs.reverse();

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
        if !slugs.is_empty() {
            out.push_str(&format!("; rules: {}", slugs.join(",")));
        }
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
        let dir = root.join("recipes").join(&target.name);
        let (_, version, release) = crate::closure::recipe_nvr(&dir).ok()?;
        Some(format!("{version}-{release}"))
    }

    /// Record one finished build's terminal verdict and route the
    /// target onward: Pass -> promotion proposal + manifest scan;
    /// failure -> budget guard, curated-rule application, else a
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
            run_id: run_id_str,
            error_excerpt,
            artifacts,
            log_path,
            check,
            version,
            release,
            arch,
        } = outcome;
        self.journal.attempt_set_dispatch(
            &attempt_id,
            &run_id_str,
            Some(job_id.as_str()),
        )?;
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
        // If a curated rule fired on the previous attempt
        // for this target, refine its outcome now that we
        // have the next-attempt verdict.
        self.refine_pending_rule_application(&target.id, verdict, log_path.as_deref())?;
        if verdict == AttemptVerdict::Pass {
            // PASS-path patch-hint check: a build can pass the
            // dispatcher's gates (compile, repro) and still ship
            // wrong output -- e.g. an FHS UsrMerge violation where
            // libs land at /lib64 instead of /usr/lib64. A
            // classification rule with verdict=pass and an
            // emit_patch_hint body matches such builds and blocks
            // them; the proposal is NOT filed because the build
            // result isn't ship-able. Pre-empts proposal-filing the
            // same way the FAIL-path patch_hint pre-empts the
            // generic NovelFailure block.
            if let Some(block_id) = self.try_emit_patch_hint(
                &target,
                &attempt_id,
                verdict,
                error_excerpt.as_deref(),
                log_path.as_deref(),
            )? {
                return Ok(Step::Failed {
                    target_id: target.id.clone(),
                    block_id,
                });
            }
            // Classification-suggestion rules also get to fire on
            // PASS so a curated `verdict=pass` pattern can file a
            // seed suggestion against successful manifests (rare
            // today, but the symmetry with the FAIL path keeps the
            // rule-author's mental model simple). Failures here
            // don't unwind the Pass.
            let _ = self.try_emit_classification_suggestions(
                &target,
                &attempt_id,
                verdict,
                error_excerpt.as_deref(),
                log_path.as_deref(),
            );
            // A decision may have landed on this target while the build
            // was in flight: an approve promotes it (promote.rs), an
            // abandon kills it. Re-read state before filing -- a build
            // that finishes just after an operator approves must NOT
            // clobber the now-terminal target back to Proposed, which
            // is what made the converger re-file the same N-V-R forever.
            if let Some(t) = self.journal.get_target(&target.id)? {
                if matches!(
                    t.state,
                    TargetState::Promoted | TargetState::Abandoned | TargetState::Accepted
                ) {
                    eprintln!(
                        "designer: build of {} finished after the target reached {}; \
                         leaving it terminal (no proposal filed)",
                        target.name,
                        t.state.as_str(),
                    );
                    return Ok(Step::Idle);
                }
            }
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
                &attempt_id,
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
            // Best-effort manifest scan: each Pass artifact's
            // [deps.requires] becomes a ClosureExpand seed
            // suggestion (dedup'd against existing targets +
            // pending suggestions). Failures here don't
            // unwind the Pass; they're logged via the
            // returned Vec<Error> being ignored.
            let _ = self.scan_artifacts_for_deps(&target, &attempt_id, &artifacts);
            // This member just published a new N-V-R into the closure
            // store; reconcile drops the prior release it superseded
            // and evicts any sibling now accepted into the canonical
            // registry. Best-effort: never unwinds the Pass.
            let _ = self.reconcile_closure_store(&target);
            // ABI cascade: if this build dropped a soname, auto-seed
            // release-bumped rebuilds of its canonical consumers into this
            // closure. Best-effort; a failure never unwinds the Pass.
            let _ = self.cascade_abi_rebuilds(&target, &artifacts, &job_id);
            Ok(Step::Proposed {
                target_id: target.id.clone(),
                proposal_id,
            })
        } else {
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
            // ---- knowledge-rule application ----
            // Before escalating to a NovelFailure block,
            // look for a curated rule whose condition
            // matches this attempt's (verdict, log
            // excerpt). On match we clone the recipe with
            // the rule's mutation applied, set the target
            // back to Pending so the loop tries again,
            // and record a rule_application row.
            //
            // Budget guard: if the target already burned
            // through explore_budget.default attempts, we
            // skip rule application and surface a
            // BudgetExhausted block so the operator
            // sees the dead-end.
            let fresh_target = self
                .journal
                .get_target(&target.id)?
                .unwrap_or_else(|| target.clone());
            // Read the just-finished attempt's class back
            // from the journal -- that's what derive_next
            // wrote -- and count attempts on this target
            // in that class. >= cap means the class is
            // exhausted: opening a BudgetExhausted block
            // is the only way for the operator to see the
            // class-specific dead-end.
            let class_count = self
                .journal
                .count_attempts_for_target_in_class(&target.id, &budget_class)?
                as u32;
            let class_cap = self.config.explore_budget.cap_for(&budget_class);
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
            let _ = fresh_target;
            // Classification rules fire first: emit any
            // suggestions named by curated patterns. They
            // accumulate for review and don't pre-empt
            // mutation rules from also acting on the same
            // attempt -- a graduated rule will become a
            // mutation rule, at which point this fan-out
            // stops naturally.
            let _ = self.try_emit_classification_suggestions(
                &fresh_target,
                &attempt_id,
                verdict,
                error_excerpt.as_deref(),
                log_path.as_deref(),
            )?;
            // A pattern-matched patch hint is the most specific
            // response available: it names the source-level fix and
            // blocks for human review, pre-empting the catch-all
            // autonomous mutation rules below and the generic
            // NovelFailure fallback.
            if let Some(block_id) = self.try_emit_patch_hint(
                &fresh_target,
                &attempt_id,
                verdict,
                error_excerpt.as_deref(),
                log_path.as_deref(),
            )? {
                return Ok(Step::Failed {
                    target_id: target.id.clone(),
                    block_id,
                });
            }
            if let Some(applied) = self.try_apply_curated_rule(
                &fresh_target,
                &attempt_id,
                verdict,
                error_excerpt.as_deref(),
                log_path.as_deref(),
            )? {
                return Ok(applied);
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
        let scratch = self.config.scratch_stage_repo_root.as_deref().map(Path::new);
        let topology = self.topology_for();
        let set = self.config.registry_set_with(topology.as_ref());
        let roots = crate::decision::closure_stage_roots(
            &set,
            closure.registry.as_deref(),
            scratch,
            topology.as_ref(),
        );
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
        let scratch = self.config.scratch_stage_repo_root.as_deref().map(Path::new);
        let stage_roots =
            crate::decision::closure_stage_roots(&registry_set, registry, scratch, topology.as_ref());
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
            scratch,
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
        let stack = crate::decision::RegistryStack::with_topology(&registry_set, topology.as_ref());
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
            let src = recipes_root.join("recipes").join(consumer);
            // A closure promotes into one registry, so a consumer that lives in
            // another cannot be seeded here; the soname-drop promotion gate
            // holds the provider until it is rebuilt there.
            let Some(src) = src
                .join("recipe.toml")
                .is_file()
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
                Some(&stack),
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

    /// Scan each artifact's published `pkg-meta` for `[deps.requires]`
    /// entries and insert a `ClosureExpand`-source seed suggestion
    /// per unique name. Reads from the closure store, where the
    /// member's build published by N-V-R. No-op when the closure is
    /// gone or a manifest is missing on disk (best-effort). Dedups
    /// against existing targets in the same closure, any pending
    /// suggestion for the same name, any dep that's a member of the
    /// canonical "dev" registry the closure builds against, and any
    /// dep already built in stage-dev (the closure links all of those
    /// automatically, so suggesting them is noise -- only novel/missing
    /// names survive).
    fn scan_artifacts_for_deps(
        &self,
        target: &Target,
        attempt_id: &crate::id::AttemptId,
        artifacts: &[ArtifactRef],
    ) -> Result<u32, Error> {
        let Some(root) = self.closure_store_for(target)? else {
            return Ok(0);
        };
        let mut inserted: u32 = 0;
        let mut seen_in_this_run: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // A dep already built in stage-dev is one the closure links
        // automatically; suggesting it is noise. Filter those out,
        // leaving only novel/missing names.
        let stage_pkgs_dir = self
            .config
            .scratch_stage_repo_root
            .as_deref()
            .map(|r| Path::new(r).join("pkgs"));
        // Likewise a dep that's a member of the canonical "dev"
        // registry the closure builds against is auto-linked, so
        // suggesting it is noise. Read the registry listing once.
        let canonical_members: std::collections::HashSet<String> = self
            .legacy_canonical_root()
            .map(|root| root.join("registry.toml"))
            .and_then(|reg| crate::reconcile::read_registered_recipe_names(&reg).ok().flatten())
            .map(|names| names.into_iter().collect())
            .unwrap_or_default();
        for artifact in artifacts {
            let meta_path = manifest_scan::pkg_meta_path(&root, artifact);
            let bytes = match std::fs::read(&meta_path) {
                Ok(b) => b,
                Err(_) => continue, // missing manifest is best-effort skip
            };
            let names = match manifest_scan::parse_requires_names(&bytes) {
                Ok(n) => n,
                Err(_) => continue,
            };
            for name in names {
                if name == target.name {
                    continue; // self-dep, ignore
                }
                if !seen_in_this_run.insert(name.clone()) {
                    continue; // already proposed this iteration
                }
                if self
                    .journal
                    .target_name_exists_in_closure(&target.closure_id, &name)?
                {
                    continue;
                }
                if self
                    .journal
                    .active_suggestion_exists_in_closure(&target.closure_id, &name)?
                {
                    continue;
                }
                if canonical_members.contains(&name) {
                    continue; // already in the dev registry; closure links it automatically
                }
                if let Some(pkgs) = &stage_pkgs_dir {
                    if pkgs.join(&name).is_dir() {
                        continue; // already in stage-dev; closure links it automatically
                    }
                }
                self.journal.insert_suggestion(&NewSeedSuggestion {
                    name: name.clone(),
                    detail: format!(
                        "manifest scan: pkg-meta of {}/{} {} requires {name}",
                        artifact.name, artifact.subpkg, artifact.version,
                    ),
                    source_kind: SuggestionSource::ClosureExpand,
                    source_attempt_id: Some(attempt_id.clone()),
                    confidence: SuggestionConfidence::High,
                    version: None,
                    closure_id: Some(target.closure_id.clone()),
                    derived_from_rule_id: None,
                })?;
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    /// Iterate curated mutation rules in journal order; return
    /// the first whose `condition` JSON matches this attempt.
    /// Classification-kind rules are skipped here -- they fire
    /// via a separate path that emits suggestions instead of
    /// acting on the recipe. Returns `None` when no rule matches
    /// or the rule body is malformed (malformed rules log nothing
    /// and stay candidates for the operator to fix; the attempt
    /// falls through to NovelFailure).
    ///
    /// Pattern matching reads the full build log via `log_path`
    /// (sliced by the rule's `log_scope`, defaulting to the whole
    /// log) -- the build-content patterns that mutation rules
    /// like `needs-attr-on-missing-error-context-h` actually
    /// target only appear there. When no log file is recorded,
    /// fall back to `error_excerpt` for rules that didn't ask for
    /// a specific phase (mirrors `try_emit_classification_*` and
    /// `try_emit_patch_hint`); rules naming a phase need the log
    /// and are skipped in the fallback.
    fn select_matching_rule(
        &self,
        verdict: AttemptVerdict,
        error_excerpt: Option<&str>,
        log_path: Option<&str>,
    ) -> Result<Option<KnowledgeRule>, Error> {
        let firing = self.journal.list_firing_rules()?;
        let log_full: Option<String> = log_path.and_then(|p| std::fs::read_to_string(p).ok());
        for rule in firing {
            if rule.kind != RuleKind::Mutation {
                continue;
            }
            let Ok(cond) = serde_json::from_str::<Value>(&rule.condition) else {
                continue;
            };
            let scope = cond.get("log_scope").and_then(|v| v.as_str());
            let slice: Option<&str> = match log_full.as_deref() {
                Some(full) => phase_slice(full, scope),
                None => match scope.unwrap_or("any") {
                    "any" => error_excerpt,
                    _ => None,
                },
            };
            if rule_condition_matches(&cond, verdict, slice).is_some() {
                return Ok(Some(rule));
            }
        }
        Ok(None)
    }

    /// Walk every curated `classification` rule and emit a
    /// `seed_suggestion` for each one that matches the just-
    /// failed attempt's verdict + log slice. Returns the ids of
    /// every suggestion inserted (typically zero or one, but
    /// nothing prevents multiple rules from matching the same
    /// log).
    ///
    /// Robustness contract: any single malformed rule (bad
    /// condition JSON, unparseable emit body, missing capture in
    /// template, empty name after expansion) is silently skipped
    /// so a bad rule never breaks the runner loop. The operator
    /// retires bad rules via the existing `rule_retire` flow.
    ///
    /// Dedupe: a pending suggestion with the same `name` already
    /// in flight *in this closure* blocks a duplicate emission --
    /// `active_suggestion_exists_in_closure` is the dedupe gate.
    fn try_emit_classification_suggestions(
        &self,
        target: &Target,
        attempt_id: &AttemptId,
        verdict: AttemptVerdict,
        error_excerpt: Option<&str>,
        log_path: Option<&str>,
    ) -> Result<Vec<SuggestionId>, Error> {
        let firing = self.journal.list_firing_rules()?;
        let log_full: Option<String> = log_path
            .and_then(|p| std::fs::read_to_string(p).ok());
        let mut emitted = Vec::new();
        for rule in firing {
            if rule.kind != RuleKind::Classification {
                continue;
            }
            let Ok(cond) = serde_json::from_str::<Value>(&rule.condition) else {
                continue;
            };
            let scope = cond.get("log_scope").and_then(|v| v.as_str());
            let slice: Option<&str> = match log_full.as_deref() {
                Some(full) => phase_slice(full, scope),
                None => {
                    // No full log; fall back to the error excerpt
                    // only when the rule didn't ask for a specific
                    // phase (or asked for "any").
                    match scope.unwrap_or("any") {
                        "any" => error_excerpt,
                        _ => None,
                    }
                }
            };
            let Some(m) = rule_condition_matches(&cond, verdict, slice) else {
                continue;
            };
            let Ok(emit) = parse_emit_suggestion(&rule.mutation) else {
                continue;
            };
            let name = expand_template(&emit.name_template, &m);
            if name.is_empty() {
                continue;
            }
            // Don't file a seed suggestion for something the closure
            // already knows about: an existing target (built, in
            // flight, or even just queued) means the consumer just
            // needs the build_dep wired through the rule-driven
            // add_build_deps path -- a new seed would be redundant
            // operator noise.
            if self
                .journal
                .target_name_exists_in_closure(&target.closure_id, &name)?
            {
                continue;
            }
            // Skip if any non-rejected suggestion for this name
            // already exists -- two rules firing in the same loop
            // tick, a stale match from a prior attempt, or an
            // accepted suggestion whose target row hasn't been
            // materialised yet.
            if self
                .journal
                .active_suggestion_exists_in_closure(&target.closure_id, &name)?
            {
                continue;
            }
            let detail = if emit.detail.is_empty() {
                format!(
                    "classification rule {:?} matched on {} (attempt {})",
                    rule.slug,
                    verdict.as_str(),
                    attempt_id.as_str(),
                )
            } else {
                expand_template(&emit.detail, &m)
            };
            let sid = self.journal.insert_suggestion(&NewSeedSuggestion {
                name,
                detail,
                source_kind: emit.source_kind,
                source_attempt_id: Some(attempt_id.clone()),
                confidence: emit.confidence,
                version: None,
                closure_id: Some(target.closure_id.clone()),
                derived_from_rule_id: Some(rule.id.clone()),
            })?;
            emitted.push(sid);
        }
        Ok(emitted)
    }

    /// Walk curated `classification` rules and, for the first whose
    /// `emit_patch_hint` body and `condition` both match this just-
    /// failed attempt, open a `PatchHint` block pointing the Claude
    /// session straight at the source-level fix. Returns the opened
    /// block's id, or `None` when no patch-hint rule matches.
    ///
    /// First match wins: a patch hint is a terminal escalation (the
    /// target blocks for human review), so unlike suggestion fan-out
    /// there's no value in opening several at once.
    ///
    /// Called ahead of `try_apply_curated_rule` in the failure path:
    /// a specific, pattern-matched hint pre-empts both the catch-all
    /// autonomous mutation rules (e.g. `repro-retry-serial`) and the
    /// generic NovelFailure block. Robustness mirrors the suggestion
    /// path: a malformed rule (bad condition JSON, non-patch-hint
    /// body, empty summary after templating) is silently skipped.
    fn try_emit_patch_hint(
        &self,
        target: &Target,
        attempt_id: &AttemptId,
        verdict: AttemptVerdict,
        error_excerpt: Option<&str>,
        log_path: Option<&str>,
    ) -> Result<Option<BlockId>, Error> {
        let firing = self.journal.list_firing_rules()?;
        let log_full: Option<String> = log_path.and_then(|p| std::fs::read_to_string(p).ok());
        for rule in firing {
            if rule.kind != RuleKind::Classification {
                continue;
            }
            if PATCH_HINT_EXEMPTIONS.contains(&(rule.slug.as_str(), target.name.as_str())) {
                continue;
            }
            let Ok(emit) = parse_emit_patch_hint(&rule.mutation) else {
                continue;
            };
            let Ok(cond) = serde_json::from_str::<Value>(&rule.condition) else {
                continue;
            };
            let scope = cond.get("log_scope").and_then(|v| v.as_str());
            let slice: Option<&str> = match log_full.as_deref() {
                Some(full) => phase_slice(full, scope),
                None => match scope.unwrap_or("any") {
                    "any" => error_excerpt,
                    _ => None,
                },
            };
            let Some(m) = rule_condition_matches(&cond, verdict, slice) else {
                continue;
            };
            let summary = expand_template(&emit.summary_template, &m);
            if summary.is_empty() {
                continue;
            }
            let detail = if emit.detail_template.is_empty() {
                format!(
                    "patch-hint rule {:?} matched on {} (attempt {}); no detail authored",
                    rule.slug,
                    verdict.as_str(),
                    attempt_id.as_str(),
                )
            } else {
                expand_template(&emit.detail_template, &m)
            };
            let block_id = self.journal.open_block(&NewBlock {
                target_id: Some(target.id.clone()),
                closure_id: None,
                kind: BlockKind::PatchHint,
                summary,
                detail,
                attempts_ladder: json!([attempt_id.as_str()]).to_string(),
                waiting_for_target_id: None,
            })?;
            // Record the firing as a neutral rule_application so the
            // patch hint is scored like any other rule. The block
            // parks the target, so no attempt runs until a human
            // resolves it:
            //   - resolve with Retry -> the next attempt's verdict
            //     refines this row (pass -> helped, fail -> harmful)
            //     via the normal refine_pending_rule_application path;
            //   - resolve with Abandon -> decision::resolve_block
            //     settles this row to harmful directly.
            // Until then it sits neutral (a mild -0.25), matching the
            // emit_suggestion scoring loop.
            let _ = self.journal.insert_rule_application(
                &rule.id,
                attempt_id,
                RuleApplicationOutcome::Neutral,
            )?;
            return Ok(Some(block_id));
        }
        Ok(None)
    }

    /// On a matching curated rule, clone the recipe with the
    /// rule's mutation applied, point the target at the new
    /// candidate dir, set state back to Pending, and record a
    /// rule_application row. Returns `None` (so the caller falls
    /// through to NovelFailure) when:
    /// - no rule matches,
    /// - the matched rule's mutation can't be parsed into a
    ///   shape the runner understands (today: build_deps adds),
    /// - target has no recipe_path to clone from.
    fn try_apply_curated_rule(
        &self,
        target: &Target,
        attempt_id: &crate::id::AttemptId,
        verdict: AttemptVerdict,
        error_excerpt: Option<&str>,
        log_path: Option<&str>,
    ) -> Result<Option<Step>, Error> {
        let Some(rule) = self.select_matching_rule(verdict, error_excerpt, log_path)? else {
            return Ok(None);
        };
        let Some(src_recipe_path) = target.recipe_path.as_deref() else {
            return Ok(None);
        };
        // Dispatch on the recognized mutation body shape. Today:
        //   - {add_build_deps: [...]} -> add_build_dep loop
        //   - {set: {build_deps: [...]}} -> same (legacy shape)
        //   - {set_overrides_build_serial: true|false}
        //       -> set_overrides_build_serial (the repro-retry
        //          path)
        //   - {set_overrides_build_hardening: true|false}
        //       -> set_overrides_build_hardening (the toolchain-core
        //          FORTIFY/CET opt-out)
        //   - {add_probe_args: {<probe>: [...]}} / {set_probe_args: ...}
        //       -> stamp_probe_args (configure / cmake / meson flags)
        // Unknown shapes return Ok(None) so the next attempt
        // surfaces as a novel_failure rather than a silent miss.
        let mut current = std::path::PathBuf::from(src_recipe_path);
        if let Ok(deps) = parse_rule_mutation_build_deps(&rule.mutation) {
            if deps.is_empty() {
                return Ok(None);
            }
            for dep in &deps {
                current = crate::recipe_gen::add_build_dep(
                    &self.dirs, &current, &target.name, dep,
                )?;
            }
        } else if let Ok(serial) = parse_rule_mutation_set_serial(&rule.mutation) {
            current = crate::recipe_gen::set_overrides_build_serial(
                &self.dirs,
                &current,
                &target.name,
                serial,
            )?;
        } else if let Ok(hardening) = parse_rule_mutation_set_hardening(&rule.mutation) {
            current = crate::recipe_gen::set_overrides_build_hardening(
                &self.dirs,
                &current,
                &target.name,
                hardening,
            )?;
        } else if let Ok((replace, probe_args)) = parse_rule_mutation_probe_args(&rule.mutation) {
            if probe_args.is_empty() {
                return Ok(None);
            }
            current = crate::recipe_gen::stamp_probe_args(
                &self.dirs,
                &current,
                &target.name,
                &probe_args,
                replace,
            )?;
        } else {
            return Ok(None);
        }
        // No-progress guard: a mutation that produced a recipe
        // byte-identical to the one that just failed (e.g.
        // set_overrides_build_serial=true on a recipe already
        // serial, or an add_build_dep whose dep was present) would
        // re-dispatch the same inputs and fail the same way, looping
        // until the budget cap. Detect it, drop the orphan candidate,
        // and surface a MutationNoProgress block instead.
        if crate::recipe_gen::recipe_contents_equal(
            std::path::Path::new(src_recipe_path),
            &current,
        )? {
            let _ = std::fs::remove_dir_all(&current);
            let block_id = self.journal.open_block(&NewBlock {
                target_id: Some(target.id.clone()),
                closure_id: None,
                kind: BlockKind::MutationNoProgress,
                summary: format!(
                    "rule {} fired on {verdict:?} but produced no recipe change for {}",
                    rule.id.as_str(),
                    target.name
                ),
                detail: format!(
                    "the rule's mutation is a no-op for this recipe; retrying would loop. \
                     source recipe: {src_recipe_path}\n{}",
                    error_excerpt.unwrap_or_default()
                ),
                attempts_ladder: json!([attempt_id.as_str()]).to_string(),
                waiting_for_target_id: None,
            })?;
            return Ok(Some(Step::Failed {
                target_id: target.id.clone(),
                block_id,
            }));
        }
        let new_path_str = current.display().to_string();
        let now = crate::journal::now_rfc3339_public();
        self.journal.conn().execute(
            "UPDATE targets SET recipe_path = ?1, state = 'pending', \
                                 blocked_on = NULL, updated_at = ?2 \
             WHERE id = ?3",
            rusqlite::params![&new_path_str, &now, &target.id],
        )?;
        // Record the firing. Outcome stays Neutral at application
        // time; refining to Helped / Harmful based on the next
        // attempt's verdict is a future slice.
        let _app_id = self
            .journal
            .insert_rule_application(&rule.id, attempt_id, RuleApplicationOutcome::Neutral)?;
        Ok(Some(Step::RuleApplied {
            target_id: target.id.clone(),
            attempt_id: attempt_id.clone(),
            rule_id: rule.id,
            new_recipe_path: current,
        }))
    }

    /// Walk every curated rule and retire any that match the
    /// `rule_retirement` policy. Returns a record per retirement
    /// so callers can log / surface them; an empty Vec is a clean
    /// no-op pass. The `retired_by` audit field is set to
    /// `"auto-retire"` so journal queries can distinguish operator
    /// decisions from automation. Per-rule retire failures are
    /// silently swallowed -- this pass should never block the
    /// main loop.
    pub fn retire_underperforming_rules(&self) -> Result<Vec<RetirementRecord>, Error> {
        retire_underperforming_rules_against(&self.journal, &self.config.rule_retirement)
    }

    pub fn mature_probationary_rules(&self) -> Result<Vec<MaturityRecord>, Error> {
        mature_probationary_rules_against(&self.journal, &self.config.rule_lifecycle)
    }

    /// Look for blocked targets whose past failures emitted a
    /// classification-rule seed_suggestion naming a dep that is
    /// *now* built in the stage registry, and auto-retry them with
    /// those deps wired into the recipe. Closes the rinse/repeat
    /// loop: foo / bar / baz all hit "foo.h missing" -> classifier
    /// files `foo` suggestion against each -> operator builds foo
    /// (any path) -> this sweep finds bar + baz, adds `foo` to
    /// their build_deps, returns them to `pending`. No operator
    /// intervention needed once foo lands.
    ///
    /// Returns the ids of the targets it unblocked, for the loop's
    /// stderr trace. Cheap when there's nothing to sweep:
    /// list_blocked_targets_with_dep_hints emits zero rows when no
    /// blocked target has any linked suggestion.
    ///
    /// Skipped entirely when `config.scratch_stage_repo_root` is
    /// unset -- the sweep can't probe the registry without it. The
    /// dispatcher's manifest-driven suggestion path skips on the
    /// same condition, so this is consistent.
    pub fn sweep_stale_blocks_for_satisfied_deps(&self) -> Result<Vec<SweepRecord>, Error> {
        sweep_stale_blocks_against(
            &self.journal,
            &self.dirs,
            self.config.scratch_stage_repo_root.as_deref(),
        )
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
        let pending: Vec<(crate::id::AttemptId, String, crate::id::TargetId)> = {
            let mut stmt = self.journal.conn().prepare(
                "SELECT id, run_id, target_id FROM attempts \
                 WHERE run_id IS NOT NULL AND finished_at IS NULL",
            )?;
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, crate::id::AttemptId>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, crate::id::TargetId>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut finalized: u32 = 0;
        for (attempt_id, run_id_str, target_id) in pending {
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
            // Same refinement hook the synchronous dispatch path
            // uses -- replay verdicts feed rule counters too. Replay
            // has no log file to compare against, so Pass is the only
            // signal that lifts a mutation to Helped here; everything
            // else stays Neutral.
            self.refine_pending_rule_application(&target_id, verdict, None)?;
            finalized += 1;
        }
        Ok(finalized)
    }

    /// Derive the budget_class string + the rule_id (if any) for
    /// a freshly-inserted attempt on `target_id`. If the most-
    /// recent rule_application on this target is still neutral
    /// (i.e. the next attempt is testing that rule's mutation),
    /// inherit the rule's `budget_class` and record the rule on
    /// the attempt. Otherwise default to "default" + no rule.
    fn derive_next_budget_class(
        &self,
        target_id: &TargetId,
    ) -> Result<(String, Option<RuleId>), Error> {
        let Some((_app_id, rule_id, _parent_log_path)) = self
            .journal
            .find_unsettled_rule_application_for_target(target_id)?
        else {
            return Ok(("default".to_string(), None));
        };
        let rule = self
            .journal
            .get_rule(&rule_id)?
            .ok_or_else(|| Error::NotImplemented("rule disappeared between lookup and read"))?;
        let class = if crate::config::is_known_budget_class(&rule.budget_class) {
            rule.budget_class.clone()
        } else {
            // Unknown class -- corrupt journal; fall through to
            // default rather than panic.
            "default".to_string()
        };
        // Probation budget guardrail: while a rule is still a
        // candidate, clamp its effective budget down to the
        // costliest allowed probation class so an unproven rule
        // never drives an expensive_build / default retry. A mature
        // (curated) rule spends its declared class unchanged.
        let class = if rule.state == RuleState::Candidate {
            self.config.rule_lifecycle.clamp_budget_class(&class)
        } else {
            class
        };
        Ok((class, Some(rule_id)))
    }

    /// If the previous attempt on `target_id` triggered a rule
    /// (a neutral rule_application row exists), refine that row
    /// based on this attempt's outcome compared to the parent:
    /// - Pass -> Helped (terminal success).
    /// - Fail but the new attempt's build log proceeded materially
    ///   beyond where the parent stopped -> Helped (the mutation
    ///   moved the build past its previous blocker, even if a new
    ///   downstream blocker surfaced).
    /// - Otherwise -> leave Neutral (no refine call, no counter
    ///   bump). The journal refuses Neutral as a refinement value
    ///   by design: Neutral *is* the unsettled state.
    ///
    /// Deliberately never classifies Harmful here. Harmful is
    /// reserved for cases where a mutation actively introduced a
    /// breakage (the patch-hint-abandon path in `decision::resolve_block`
    /// is currently the only such producer). Mutations that simply
    /// "didn't help" -- the build still fails, possibly at a new
    /// downstream point that isn't the mutation's fault -- score
    /// neutral; harmful would over-penalise valid rules whose
    /// targets hit unrelated downstream bugs (sysroot-assembly
    /// failure, header-layout mismatch, ...).
    fn refine_pending_rule_application(
        &self,
        target_id: &TargetId,
        new_verdict: AttemptVerdict,
        new_log_path: Option<&str>,
    ) -> Result<(), Error> {
        let Some((app_id, rule_id, parent_log_path)) = self
            .journal
            .find_unsettled_rule_application_for_target(target_id)?
        else {
            return Ok(());
        };
        let helped = match new_verdict {
            AttemptVerdict::Pass => true,
            _ => attempt_progressed_past(parent_log_path.as_deref(), new_log_path),
        };
        if helped {
            self.journal
                .refine_rule_application(&app_id, &rule_id, RuleApplicationOutcome::Helped)?;
        }
        // No-op when not Helped: leave the row Neutral. refine_rule_application
        // explicitly rejects Neutral as a refinement value.
        Ok(())
    }

    /// Probe the canonical recipe registry for a recipe named
    /// `name`. Returns the absolute recipe-directory path when
    /// `<canonical_recipes_root>/recipes/<name>/recipe.toml` exists.
    /// `submit_scratch` requires an absolute, daemon-readable dir, so
    /// the path is canonicalized. `None` when the registry root is
    /// unconfigured or the recipe is absent.
    fn registry_recipe_dir(&self, name: &str) -> Option<PathBuf> {
        let dir = self.legacy_canonical_root()?.join("recipes").join(name);
        if dir.join("recipe.toml").is_file() {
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
        if !recipe_toml.is_file() {
            return Ok(());
        }
        let sha_set = crate::promote::source_sha_set(&recipe_toml)?;
        if self.journal.license_scan_for(&target.name, &sha_set)?.is_some() {
            return Ok(());
        }

        eprintln!(
            "designer run: license gate: scanning sources of {:?} (sha-set {})",
            target.name,
            if sha_set.is_empty() { "<empty>" } else { &sha_set },
        );
        let token = crate::dispatcher::resolve_token(&self.config.dispatcher_token)?;
        let client = crate::license_scan::LicenseScanClient::new(socket, token);
        let outcome = client.scan_recipe_sources(recipe_path, &self.dirs.work)?;
        let (status, review_reason) = crate::license_scan::verdict(&outcome);
        let note = format!(
            "pre-build daemon scan: {} files, {} low-confidence, {} unknowns",
            outcome.submitted, outcome.low_confidence, outcome.unknowns,
        );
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
        if !recipe_toml.is_file() {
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
        let version = self.recipe_version(&recipe_toml).unwrap_or_default();
        // The dispatcher's source cache sits beside designer's data dir;
        // every tarball it has built is already there, so the gate reads
        // rather than re-downloads. The digest is re-verified either way.
        let cache_root = self
            .dirs
            .root
            .parent()
            .map(|d| d.join("state").join("cache"))
            .filter(|d| d.is_dir());
        let outcome = crate::malware_scan::scan_recipe_sources(
            &journal_dir,
            recipe_path,
            &self.dirs.work,
            &target.name,
            &version,
            &sha_set,
            cache_root.as_deref(),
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

    /// `[recipe].version` from a recipe.toml, for stamping the scan row.
    fn recipe_version(&self, recipe_toml: &Path) -> Option<String> {
        let text = std::fs::read_to_string(recipe_toml).ok()?;
        let doc: toml::Value = toml::from_str(&text).ok()?;
        doc.get("recipe")?
            .get("version")?
            .as_str()
            .map(str::to_string)
    }
}

/// Outcome of a rule condition match. Carries any capture groups
/// pulled from a regex pattern so the caller can expand emission
/// templates (e.g. `${cap1}` -> "readline"). For literal-match
/// rules and bare verdict-only rules the captures collections are
/// empty -- only the presence of `Some(MatchResult)` is meaningful.
#[derive(Debug, Clone, Default)]
pub(crate) struct MatchResult {
    /// Positional captures from a regex match. `captures[0]` is
    /// the whole match (when present); higher indices are
    /// `\1`, `\2`, ... in pattern order.
    pub captures: Vec<String>,
    /// Named captures from a regex match -- maps `(?P<name>...)`
    /// to its captured slice.
    pub named: std::collections::HashMap<String, String>,
}

/// Returns `Some(MatchResult)` iff a rule's parsed condition JSON
/// matches this attempt's (verdict, log slice). Condition shape:
///
/// ```json
/// {
///   "verdict":    "fail_compile",       // optional; AttemptVerdict
///   "log_scope":  "configure",          // optional; "configure"|"build"|"link"|"any"
///                                       // (the caller is responsible for slicing the
///                                       // log to match; this matcher does not slice)
///   "match_kind": "regex",              // optional; "literal" (default) or "regex"
///   "pattern":    "cannot find -l(\\S+)" // optional; preferred over legacy "log_match"
///   "log_match":  "readline/readline.h"  // legacy; treated as literal `pattern`
/// }
/// ```
///
/// At least one of {verdict, pattern/log_match} must be set --
/// otherwise the rule would match every failure, which is almost
/// certainly a recipe bug, and the caller treats `None` as
/// "no match".
///
/// `log_slice` is the substring of the build log the caller has
/// already extracted per the condition's `log_scope`. Passing
/// `None` is "log not available"; if the condition demands a
/// pattern match the result is `None`.
pub(crate) fn rule_condition_matches(
    cond: &Value,
    verdict: AttemptVerdict,
    log_slice: Option<&str>,
) -> Option<MatchResult> {
    let needed_verdict = cond.get("verdict").and_then(|v| v.as_str());
    if let Some(v) = needed_verdict {
        if v != verdict.as_str() {
            return None;
        }
    }
    let pattern = cond
        .get("pattern")
        .and_then(|v| v.as_str())
        .or_else(|| cond.get("log_match").and_then(|v| v.as_str()));
    let match_kind = cond
        .get("match_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("literal");
    let mut result = MatchResult::default();
    if let Some(needle) = pattern {
        let Some(text) = log_slice else { return None };
        match match_kind {
            "regex" => {
                let re = match regex::Regex::new(needle) {
                    Ok(re) => re,
                    Err(_) => return None,
                };
                let caps = re.captures(text)?;
                for c in caps.iter() {
                    result.captures.push(c.map(|m| m.as_str().to_string()).unwrap_or_default());
                }
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        result.named.insert(name.to_string(), m.as_str().to_string());
                    }
                }
            }
            _ => {
                if !text.contains(needle) {
                    return None;
                }
                result.captures.push(needle.to_string());
            }
        }
    }
    // Refuse a totally-empty condition.
    if needed_verdict.is_none() && pattern.is_none() {
        return None;
    }
    Some(result)
}

/// Extract the slice of `log` that pkg-build emitted for one
/// build phase. The recognized scope names are:
///
/// - `"configure"`, `"build"`, `"install"`, `"check"` -- match
///   pkg-build's `=== phase: <name> ===` banners.
/// - `"link"` -- aliased to the `build` phase for now; linker
///   errors appear inside the build phase's stderr. The
///   classifier rule's pattern is responsible for picking out
///   ld-specific lines.
/// - `"any"` -- the whole log; `None` is also treated as `any`.
///
/// Returns `None` when the named phase has no banner in `log`,
/// so a rule scoped to a phase that never ran simply fails to
/// match (rather than firing against unrelated text).
/// Decide whether the new attempt's build log made material progress
/// beyond where the parent attempt's log stopped. Used by
/// `refine_pending_rule_application` to score a mutation Helped when
/// the build moved past its previous failure point even if a new
/// downstream blocker surfaced. Compares log file sizes as a robust
/// monotone proxy (build output before the failure line is the bulk
/// of the log; a longer log means the build got further). The
/// threshold suppresses sub-line jitter (timestamps, stray bytes).
///
/// Returns false (no progress) when either log file is missing or
/// unreadable: in the absence of evidence, do not claim progress.
pub(crate) fn attempt_progressed_past(
    parent_log_path: Option<&str>,
    new_log_path: Option<&str>,
) -> bool {
    // A material gap big enough to skip past pre-failure noise. One
    // configure "checking for X... no" line is ~40-80 bytes; this is
    // generous enough to require real progress, not a stray byte.
    const PROGRESS_THRESHOLD: u64 = 256;
    let Some(p) = parent_log_path else { return false };
    let Some(n) = new_log_path else { return false };
    let parent_len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let new_len = std::fs::metadata(n).map(|m| m.len()).unwrap_or(0);
    new_len > parent_len.saturating_add(PROGRESS_THRESHOLD)
}

pub(crate) fn phase_slice<'a>(log: &'a str, scope: Option<&str>) -> Option<&'a str> {
    let scope = scope.unwrap_or("any");
    if scope == "any" {
        return Some(log);
    }
    let resolved = if scope == "link" { "build" } else { scope };
    // Find the banner. pkg-build emits two shapes:
    //   "=== phase: configure ==="
    //   "=== phase: lua (script) ==="
    // For named phases we match the first form exactly; lua
    // scripts are out of scope for this slicer.
    let needle = format!("=== phase: {resolved} ===");
    let start = log.find(&needle)?;
    let after_banner = start + needle.len();
    // The phase ends at the next banner (any phase) or EOF.
    let rest = &log[after_banner..];
    let end_rel = rest.find("=== phase: ").unwrap_or(rest.len());
    Some(&log[after_banner..after_banner + end_rel])
}

/// Parsed shape of a classification rule's `mutation` body.
/// Today's classification rules emit a single suggestion per
/// match; future multi-emit shapes can extend this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EmitSuggestion {
    pub name_template: String,
    /// May be empty; the caller substitutes a synthesized line
    /// citing the rule slug + verdict.
    pub detail: String,
    pub confidence: SuggestionConfidence,
    pub source_kind: SuggestionSource,
}

/// Parse a classification rule's mutation JSON. Shape:
///
/// ```json
/// {
///   "emit_suggestion": {
///     "name_template": "${cap1}",
///     "detail":        "linker can't resolve -l${cap1}",
///     "confidence":    "medium",
///     "source_kind":   "attempt_dep"
///   }
/// }
/// ```
///
/// `name_template` is required. `detail`, `confidence`, and
/// `source_kind` are optional with safe defaults
/// (`""`, `High`, `AttemptDep`). Unrecognised confidence /
/// source values are errors -- the rule cannot fire until the
/// operator fixes the body.
pub(crate) fn parse_emit_suggestion(mutation_json: &str) -> Result<EmitSuggestion, Error> {
    use std::str::FromStr;
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    let body = v.get("emit_suggestion").ok_or_else(|| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: "classification rule mutation missing 'emit_suggestion'".into(),
    })?;
    let name_template = body
        .get("name_template")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "rule.mutation.emit_suggestion.name_template",
            reason: "missing or not a string".into(),
        })?
        .to_string();
    let detail = body.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let confidence = match body.get("confidence").and_then(|v| v.as_str()) {
        Some(s) => SuggestionConfidence::from_str(s).map_err(|e| Error::ConfigInvalid {
            field: "rule.mutation.emit_suggestion.confidence",
            reason: e,
        })?,
        None => SuggestionConfidence::High,
    };
    let source_kind = match body.get("source_kind").and_then(|v| v.as_str()) {
        Some(s) => SuggestionSource::from_str(s).map_err(|e| Error::ConfigInvalid {
            field: "rule.mutation.emit_suggestion.source_kind",
            reason: e,
        })?,
        None => SuggestionSource::AttemptDep,
    };
    Ok(EmitSuggestion {
        name_template,
        detail,
        confidence,
        source_kind,
    })
}

/// Parsed shape of a classification rule's `emit_patch_hint`
/// mutation body. Unlike `emit_suggestion` (which proposes a
/// dependency to add), a patch hint opens a `PatchHint` block:
/// the rule has recognized a failure with a known source-level
/// remedy (e.g. a Makefile that calls `ar` without the
/// deterministic modifier) and points the Claude session straight
/// at the fix. Both fields are `${capN}` / `${name}` templated
/// against the condition's match captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EmitPatchHint {
    /// One-liner for the block's `summary`. Required.
    pub summary_template: String,
    /// Full diagnosis + remedy for the block's `detail`. Optional;
    /// the caller synthesizes a line citing the rule + verdict when
    /// empty.
    pub detail_template: String,
}

/// Parse a classification rule's `emit_patch_hint` mutation JSON.
/// Shape:
///
/// ```json
/// {
///   "emit_patch_hint": {
///     "summary": "'${ar}' called with '${flags}' (no 'D' modifier)",
///     "detail":  "non-reproducible archive; patch the Makefile ..."
///   }
/// }
/// ```
///
/// `summary` is required; `detail` defaults to empty. A body
/// missing the `emit_patch_hint` key is an error -- the caller
/// uses that to distinguish `emit_suggestion` bodies from
/// `emit_patch_hint` bodies.
pub(crate) fn parse_emit_patch_hint(mutation_json: &str) -> Result<EmitPatchHint, Error> {
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    let body = v.get("emit_patch_hint").ok_or_else(|| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: "classification rule mutation missing 'emit_patch_hint'".into(),
    })?;
    let summary_template = body
        .get("summary")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "rule.mutation.emit_patch_hint.summary",
            reason: "missing or not a string".into(),
        })?
        .to_string();
    let detail_template = body
        .get("detail")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(EmitPatchHint {
        summary_template,
        detail_template,
    })
}

/// Expand `${cap0}`, `${capN}`, and `${name}` against captures
/// from a `MatchResult`. Unknown references expand to the empty
/// string, mirroring most shell-style template tools. Used by
/// classification rules to template the emitted suggestion's
/// `name` and `detail` fields against a regex's captures.
pub(crate) fn expand_template(template: &str, m: &MatchResult) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(end) = template[i + 2..].find('}') {
                let key = &template[i + 2..i + 2 + end];
                if let Some(rest) = key.strip_prefix("cap") {
                    if let Ok(n) = rest.parse::<usize>() {
                        if let Some(v) = m.captures.get(n) {
                            out.push_str(v);
                        }
                    }
                } else if let Some(v) = m.named.get(key) {
                    out.push_str(v);
                }
                i += 2 + end + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Parse a rule's `mutation` JSON into a list of build_deps names
/// to add. V1 accepts two shapes:
///
/// - `{"add_build_deps": ["readline","ncurses"]}`
/// - `{"set": {"build_deps": ["readline"]}}`  (matches the shape
///   the propose_rule MCP path emits)
///
/// Other shapes are rejected so a malformed rule falls through to
/// NovelFailure rather than a silent no-op. Returns an empty Vec
/// only when the recognized array is itself empty (also a no-op).
pub(crate) fn parse_rule_mutation_build_deps(
    mutation_json: &str,
) -> Result<Vec<String>, Error> {
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    let arr = if let Some(arr) = v.get("add_build_deps").and_then(|x| x.as_array()) {
        arr.clone()
    } else if let Some(arr) = v.pointer("/set/build_deps").and_then(|x| x.as_array()) {
        arr.clone()
    } else {
        return Err(Error::ConfigInvalid {
            field: "rule.mutation",
            reason: "no recognized shape; expected {add_build_deps: [...]} or {set: {build_deps: [...]}}".into(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        match v.as_str() {
            Some(s) => out.push(s.to_string()),
            None => {
                return Err(Error::ConfigInvalid {
                    field: "rule.mutation.build_deps",
                    reason: "every entry must be a string".into(),
                });
            }
        }
    }
    Ok(out)
}

/// Parse a `set_overrides_build_serial` mutation body. Accepts
/// `{"set_overrides_build_serial": true|false}` and returns the
/// bool. Used by the `repro-retry-serial` curated mutation rule
/// so the apply path can stamp `[build] serial = <bool>` into a
/// fresh candidate's overrides.toml.
pub(crate) fn parse_rule_mutation_set_serial(
    mutation_json: &str,
) -> Result<bool, Error> {
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    v.get("set_overrides_build_serial")
        .and_then(|x| x.as_bool())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "rule.mutation",
            reason: "expected {set_overrides_build_serial: true|false}".into(),
        })
}

/// Parse a `set_overrides_build_hardening` mutation body. Accepts
/// `{"set_overrides_build_hardening": true|false}` and returns the
/// bool. Operator-authored: stamps `[build] hardening = <bool>` into a
/// fresh candidate so the bootstrap toolchain core (glibc/gcc/binutils,
/// which cannot FORTIFY/CET themselves) opts out of the security floor
/// while keeping the ISA/opt baseline.
pub(crate) fn parse_rule_mutation_set_hardening(
    mutation_json: &str,
) -> Result<bool, Error> {
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    v.get("set_overrides_build_hardening")
        .and_then(|x| x.as_bool())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "rule.mutation",
            reason: "expected {set_overrides_build_hardening: true|false}".into(),
        })
}

/// Parse a rule's `mutation` JSON into a per-probe args map plus a
/// `replace` flag. Two shapes, distinguished only by merge
/// semantics on the apply side:
///
/// - `{"add_probe_args": {"cmake": ["-DBUILD_SHARED_LIBS=ON"]}}`
///   -> `(false, {cmake: [...]})`, args appended to the probe's
///   existing list.
/// - `{"set_probe_args": {"autotools": ["--disable-static"]}}`
///   -> `(true, {autotools: [...]})`, the probe's list replaced.
///
/// The probe key matches `Probe::name()` ("autotools", "cmake",
/// "meson", ...) and maps 1:1 onto the `[probe_args]` table the
/// autobuilder already consumes. Each value must be an array of
/// non-empty strings; an empty probe name or an empty arg string is
/// rejected so a typo lands as an error rather than a rule that
/// stamps garbage. An empty map parses (it is a no-op the apply
/// path drops, mirroring `add_build_deps: []`).
pub(crate) fn parse_rule_mutation_probe_args(
    mutation_json: &str,
) -> Result<(bool, std::collections::BTreeMap<String, Vec<String>>), Error> {
    let v: Value = serde_json::from_str(mutation_json).map_err(|e| Error::ConfigInvalid {
        field: "rule.mutation",
        reason: format!("parse: {e}"),
    })?;
    let (replace, table) = if let Some(t) = v.get("add_probe_args").and_then(|x| x.as_object()) {
        (false, t)
    } else if let Some(t) = v.get("set_probe_args").and_then(|x| x.as_object()) {
        (true, t)
    } else {
        return Err(Error::ConfigInvalid {
            field: "rule.mutation",
            reason: "no recognized shape; expected {add_probe_args: {<probe>: [...]}} \
                     or {set_probe_args: {<probe>: [...]}}"
                .into(),
        });
    };
    let mut out = std::collections::BTreeMap::new();
    for (probe, val) in table {
        if probe.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "rule.mutation.probe_args",
                reason: "probe name (key) must be non-empty".into(),
            });
        }
        let arr = val.as_array().ok_or(Error::ConfigInvalid {
            field: "rule.mutation.probe_args",
            reason: "each probe's value must be an array of strings".into(),
        })?;
        let mut args = Vec::with_capacity(arr.len());
        for a in arr {
            let s = a.as_str().ok_or(Error::ConfigInvalid {
                field: "rule.mutation.probe_args",
                reason: "every arg must be a string".into(),
            })?;
            if s.is_empty() {
                return Err(Error::ConfigInvalid {
                    field: "rule.mutation.probe_args",
                    reason: "arg strings must be non-empty".into(),
                });
            }
            args.push(s.to_string());
        }
        out.insert(probe.clone(), args);
    }
    Ok((replace, out))
}

/// Freestanding auto-retire: callable with just a journal +
/// policy, so operator-driven entrypoints (the `designer
/// retire-rules` CLI) can run the pass without standing up a
/// full dispatcher-aware Runner.
pub fn retire_underperforming_rules_against(
    journal: &Journal,
    policy: &crate::config::RuleRetirement,
) -> Result<Vec<RetirementRecord>, Error> {
    // Both mature (curated) and probationary (candidate) rules are
    // subject to retirement -- a bad probationary rule must be
    // cullable before it ever matures.
    let rules = journal.list_firing_rules()?;
    let mut records = Vec::new();
    for rule in rules {
        if !policy.should_retire(rule.successes, rule.failures) {
            continue;
        }
        let reason = format!(
            "auto-retired: {} failures vs {} successes (>{:.1}x ratio after {} firings)",
            rule.failures,
            rule.successes,
            policy.failure_ratio,
            rule.successes + rule.failures,
        );
        if journal
            .retire_rule(&rule.id, "auto-retire", &reason)
            .is_ok()
        {
            records.push(RetirementRecord {
                rule_id: rule.id.clone(),
                slug: rule.slug.clone(),
                successes: rule.successes,
                failures: rule.failures,
            });
        }
    }
    Ok(records)
}

/// Freestanding auto-maturity: promote every probationary
/// (`candidate`-state) rule whose weighted lifecycle score has
/// reached `lifecycle.maturity_score`. The score combines the
/// rule's `successes` (helped) and `failures` (harmful) columns
/// with its count of still-`neutral` rule_applications. Runs
/// alongside the auto-retire pass each loop iteration; a rule that
/// trips both (rare) is retired by the earlier pass and simply
/// isn't found here.
pub fn mature_probationary_rules_against(
    journal: &Journal,
    lifecycle: &crate::config::RuleLifecycle,
) -> Result<Vec<MaturityRecord>, Error> {
    let mut records = Vec::new();
    for rule in journal.list_rules_by_state(RuleState::Candidate)? {
        let neutral = journal.count_neutral_applications(&rule.id)?;
        if !lifecycle.is_mature(rule.successes, neutral, rule.failures) {
            continue;
        }
        if journal.mature_rule(&rule.id).is_ok() {
            records.push(MaturityRecord {
                rule_id: rule.id.clone(),
                slug: rule.slug.clone(),
                score: lifecycle.score(rule.successes, neutral, rule.failures),
            });
        }
    }
    Ok(records)
}

/// Freestanding stale-block sweep: for each blocked target whose
/// past failed attempts had classification rules emit seed
/// suggestions, check whether any of those suggested dep names is
/// now built in the stage registry on disk. For each that is, add
/// it to the target's recipe build_deps via `recipe_gen::add_build_dep`,
/// update the target row to point at the new candidate dir, return
/// it to `pending`, and resolve the open block.
///
/// `stage_repo_root` is the on-disk path of the stage registry
/// (e.g. `data/repo/stage-dev`). Package existence check is a
/// single directory stat per hinted name: `<stage_repo_root>/pkgs/<name>`.
/// When the root is `None`, the sweep is a no-op (returns an empty
/// vec) -- matches the manifest-driven suggestion path which is
/// likewise skipped under the same condition.
///
/// Anti-loop guard: each hinted name is dropped if it's already
/// in the recipe's build_deps. If the filtered list is empty, the
/// target is left blocked (no signal that adding anything would
/// help). If the filtered list is non-empty but the resulting
/// recipe is byte-identical to the source (defensive -- should be
/// rare given the per-dep filter), the new candidate dir is
/// removed and the target is also left blocked.
///
/// Errors on any one target are swallowed and logged-as-skipped
/// rather than aborting the sweep; the caller treats this as a
/// best-effort pass.
pub fn sweep_stale_blocks_against(
    journal: &Journal,
    dirs: &DataDirs,
    stage_repo_root: Option<&str>,
) -> Result<Vec<SweepRecord>, Error> {
    let Some(root) = stage_repo_root else {
        return Ok(Vec::new());
    };
    let pkgs_dir = Path::new(root).join("pkgs");
    let mut records = Vec::new();
    for candidate in journal.list_blocked_targets_with_dep_hints()? {
        match try_sweep_one(journal, dirs, &pkgs_dir, &candidate) {
            Ok(Some(rec)) => records.push(rec),
            Ok(None) => {} // skipped (no satisfiable hint)
            Err(e) => {
                eprintln!(
                    "designer stale-block sweep: skipping target {} ({:?}): {e}",
                    candidate.target_id, candidate.recipe_path,
                );
            }
        }
    }
    Ok(records)
}

fn try_sweep_one(
    journal: &Journal,
    dirs: &DataDirs,
    pkgs_dir: &Path,
    candidate: &BlockedTargetDepHints,
) -> Result<Option<SweepRecord>, Error> {
    let src_recipe = Path::new(&candidate.recipe_path);
    // Read the target's name + current build_deps from the recipe
    // on disk -- the journal carries the recipe path but not the
    // recipe contents.
    let recipe_toml_path = src_recipe.join("recipe.toml");
    let bytes = std::fs::read(&recipe_toml_path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("{} is not UTF-8", recipe_toml_path.display()),
    })?;
    let doc: toml::Value = toml::from_str(text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", recipe_toml_path.display()),
    })?;
    let target_name = doc
        .get("recipe")
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .ok_or(Error::ConfigInvalid {
            field: "recipe.toml.recipe.name",
            reason: "missing or non-string".into(),
        })?
        .to_string();
    let current_build_deps = recipe_build_deps_set(&doc);
    // Filter to deps that (a) exist in the stage registry, and
    // (b) aren't already in this recipe's build_deps. The second
    // check skips the no-op case before we even copy the directory.
    let mut applied: Vec<String> = Vec::new();
    for name in &candidate.hinted_dep_names {
        if current_build_deps.contains(name) {
            continue;
        }
        if !pkgs_dir.join(name).is_dir() {
            continue;
        }
        applied.push(name.clone());
    }
    if applied.is_empty() {
        return Ok(None);
    }
    // Chain add_build_dep across all applied deps. Each call
    // produces a fresh candidate dir; we use the previous output
    // as the next input so the final dir carries every dep.
    let mut current = src_recipe.to_path_buf();
    for dep in &applied {
        current = crate::recipe_gen::add_build_dep(dirs, &current, &target_name, dep)?;
    }
    // Defensive no-op check: should never trip given the per-dep
    // filter, but if it does (e.g. a quirky TOML serialiser), drop
    // the orphan dir and leave the target blocked.
    if crate::recipe_gen::recipe_contents_equal(src_recipe, &current)? {
        let _ = std::fs::remove_dir_all(&current);
        return Ok(None);
    }
    let new_path_str = current.display().to_string();
    let now = crate::journal::now_rfc3339_public();
    journal.conn().execute(
        "UPDATE targets SET recipe_path = ?1, state = 'pending', \
                             blocked_on = NULL, updated_at = ?2 \
         WHERE id = ?3",
        rusqlite::params![&new_path_str, &now, &candidate.target_id],
    )?;
    let resolution = format!(
        "stale-block sweep: deps [{}] now in stage registry; recipe rewired and target returned to pending",
        applied.join(", "),
    );
    journal.resolve_block(&candidate.block_id, "sweep", &resolution)?;
    Ok(Some(SweepRecord {
        target_id: candidate.target_id.clone(),
        target_name,
        block_id: candidate.block_id.clone(),
        applied_dep_names: applied,
        new_recipe_path: new_path_str,
    }))
}

fn recipe_build_deps_set(doc: &toml::Value) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let Some(bd) = doc.get("build_deps").and_then(|v| v.as_table()) else {
        return out;
    };
    for key in ["needed", "host_only"] {
        let Some(arr) = bd.get(key).and_then(|v| v.as_array()) else {
            continue;
        };
        for entry in arr {
            if let Some(s) = entry.as_str() {
                out.insert(s.to_string());
            }
        }
    }
    out
}

/// Map dispatcher's [`JobState`] terminal values to attempt verdicts.
/// Map a finished `Job` into the designer's `AttemptVerdict`,
/// consulting `failure_kind` so `JobState::Failed` resolves to
/// the right bucket:
///
///   - `JobFailureKind::Repro`   -> `AttemptVerdict::FailRepro`
///     (the reproducibility gate caught build-1 != build-2;
///     designer's `repro-retry-serial` curated mutation then
///     forces `[build] serial = true` and retries)
///   - anything else             -> `AttemptVerdict::FailCompile`
///     (covers compile, sandbox, and any unclassified error)
pub fn job_to_verdict(job: &autobuilder_api::Job) -> AttemptVerdict {
    use autobuilder_api::JobFailureKind;
    match (job.state, job.failure_kind) {
        (JobState::Succeeded, _) => AttemptVerdict::Pass,
        (JobState::Failed, Some(JobFailureKind::Repro)) => AttemptVerdict::FailRepro,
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

/// Legacy state-only variant kept for tests that don't have a
/// full `Job` handy. Prefer `job_to_verdict` in production paths
/// so `FailRepro` reaches designer.
pub fn job_state_to_verdict(state: JobState) -> AttemptVerdict {
    match state {
        JobState::Succeeded => AttemptVerdict::Pass,
        JobState::Failed => AttemptVerdict::FailCompile,
        JobState::Skipped => AttemptVerdict::FailClassify,
        JobState::Cancelled => AttemptVerdict::Error,
        JobState::Pending | JobState::Running | JobState::Interrupted => AttemptVerdict::Error,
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

    fn sample_job_single_with_artifact(
        state: &str,
        name: &str,
        subpkg: &str,
        version: &str,
        release: u64,
        arch: &str,
    ) -> String {
        format!(
            r#"{{
                "id": "01KJB000000000000000000000",
                "run_id": "01KAB000000000000000000000",
                "recipe": "m4",
                "state": "{state}",
                "artifacts": [
                    {{
                        "name": "{name}",
                        "subpkg": "{subpkg}",
                        "version": "{version}",
                        "release": {release},
                        "arch": "{arch}",
                        "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                    }}
                ]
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

    /// An empty topology: no repos, so every registry-stack resolver falls
    /// back to the config mirror -- the shape these tests already assert.
    const LAYOUT_EMPTY: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 14\r\n\r\n{\"repos\":[]}\n\n";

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
                        conn.write_all(LAYOUT_EMPTY).unwrap();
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
        let _cid = crate::closure::load_to_journal(&journal, spec, &spec_path, Path::new("/nonexistent-data-root"), None).unwrap();
        Runner {
            journal,
            dispatcher: DispatcherClient::new(socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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

    fn m4_target_and_attempt(runner: &Runner) -> (Target, AttemptId) {
        let cid = runner
            .journal
            .closure_by_name("stage1-core")
            .unwrap()
            .unwrap()
            .id;
        let target = runner.journal.next_pending_target(&cid).unwrap().unwrap();
        let attempt_id = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: None,
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: Some("default".into()),
            })
            .unwrap();
        (target, attempt_id)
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
        // The accountsservice incident: a [[registries]] deployment with no
        // canonical_recipes_root, the global scratch root naming Base, and the
        // provider plus its consumer both in Common. The cascade bailed on the
        // missing legacy root, and reading Base would have found no previous
        // build anyway, so the soname drop looked like an addition.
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

        let registry = |name: &str, canon: &Path, repo: &str, stage: &Path| crate::config::RegistryRoot {
            name: name.into(),
            root: canon.to_string_lossy().into(),
            stage_repo: Some(repo.into()),
            stage_repo_root: Some(stage.to_string_lossy().into()),
            git: None,
        };
        runner.config.scratch_stage_repo_root = Some(base_stage.to_string_lossy().into());
        runner.config.canonical_recipes_root = None;
        runner.config.canonical_registry_name = None;
        runner.config.default_registry = Some("base".into());
        runner.config.registries = vec![
            registry("base", &base_canon, "Base", &base_stage),
            registry("common", &common_canon, "Common", &common_stage),
        ];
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
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

        // Canonical recipe registry with the consumer recipes.
        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "perl");
        write_canon_recipe(&canon, "shadow");
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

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
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "ripgrep");
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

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
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "shadow");
        write_canon_recipe(&canon, "ripgrep");
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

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
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

        // Canonical stage repo holds the landed openssl 4.0.1 (so the promoted
        // member is recognised as present-in-canonical and evicted to base).
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "openssl", "lib", "4.0.1", 1, &[], &[]);
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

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
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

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
                rule_id: None,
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
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

        // Canonical stage repo holds 0.10.9-7 (ahead of the promoted -4), NOT -4.
        let stage = tmp.path().join("stage");
        write_cascade_pkgmeta(&stage, "rust-sha2", "rustlib", "0.10.9", 7, &[], &[]);
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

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
        // artifact that does not exist. hold_on_unbacked_peer must hold appb.
        let tmp = tempdir().unwrap();
        let (runner, _cid, b, cand_b) = hold_peer_setup(tmp.path());

        let held = runner.hold_on_unbacked_peer(&b, &cand_b).unwrap();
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

        let held = runner.hold_on_unbacked_peer(&b, &cand_b).unwrap();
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
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());

        let held = runner.hold_on_unbacked_peer(&b, &cand_b).unwrap();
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
                rule_id: None,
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
            runner.hold_on_unbacked_peer(&b, &cand_b).unwrap().is_some(),
            "a live peer option with no store copy still holds"
        );

        runner
            .journal
            .decide_proposal(&p, crate::model::ProposalState::Withdrawn, "sofar", None)
            .unwrap();

        let held = runner.hold_on_unbacked_peer(&b, &cand_b).unwrap();
        assert!(
            held.is_none(),
            "a dropped option resolves from base; holding on it wedges appb forever, got {held:?}"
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

        runner.config.canonical_recipes_root = None;
        runner.config.canonical_registry_name = None;
        runner.config.registries = vec![
            crate::config::RegistryRoot {
                name: "common".into(),
                root: common_canon.to_string_lossy().into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "base".into(),
                root: base_canon.to_string_lossy().into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
        ];

        // Common floors on Base -- the overlay the pin walk folds in.
        let topology = crate::decision::TopologyView {
            repos: vec![
                crate::decision::TopologyRepo {
                    name: "Common".into(),
                    root: "/data/repo/Common".into(),
                    buildroot_repo: Some("Base".into()),
                    realizes: None,
                    primary: false,
                    watch: crate::decision::TopologyWatch::default(),
                },
                crate::decision::TopologyRepo {
                    name: "Base".into(),
                    root: "/data/repo/Base".into(),
                    buildroot_repo: None,
                    realizes: None,
                    primary: false,
                    watch: crate::decision::TopologyWatch::default(),
                },
            ],
            registries: Vec::new(),
        };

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

        // No registries configured -> the global scratch_stage_repo.
        runner.config.scratch_stage_repo = "GlobalRepo".into();
        assert_eq!(runner.scratch_stage_repo_for(&clang).unwrap(), "GlobalRepo");

        // Default registry declares its own stage repo -> used instead.
        runner.config.canonical_recipes_root = None;
        runner.config.canonical_registry_name = None;
        runner.config.registries = vec![crate::config::RegistryRoot {
            name: "common".into(),
            root: "/r/common".into(),
            stage_repo: Some("Common".into()),
            git: None,
            ..Default::default()
        }];
        assert_eq!(runner.scratch_stage_repo_for(&clang).unwrap(), "Common");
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
                rule_id: None,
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
                rule_id: None,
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
                rule_id: None,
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
                rule_id: None,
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
        runner.config.scratch_stage_repo_root = Some(stage.to_string_lossy().into());
        let canon = tmp.path().join("canon");
        write_canon_recipe(&canon, "perl");
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());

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
        let (target, attempt_id) = m4_target_and_attempt(&runner);
        let r = runner
            .proposal_rationale(&target, &attempt_id, &BUILT_1_4_20)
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
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());
        let (mut target, attempt_id) = m4_target_and_attempt(&runner);
        let attribution = crate::model::Attribution::of(crate::model::Origin::UpstreamWatcher);
        runner
            .journal
            .set_target_attribution(&target.id, &attribution)
            .unwrap();
        target.origin = attribution.origin;
        let r = runner
            .proposal_rationale(&target, &attempt_id, &BUILT_1_4_20)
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
        let (mut target, attempt_id) = m4_target_and_attempt(&runner);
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
            .proposal_rationale(&target, &attempt_id, &BUILT_1_4_20)
            .unwrap();
        assert_eq!(
            r,
            "Origin: CVE CVE-2026-0001,CVE-2026-0134 [KEV]; \
             m4 (new) -> 1.4.20-1; stage1-core"
        );
    }

    /// Rules that fired are the one part of the old tail worth keeping,
    /// and they print only when a rule actually fired.
    #[test]
    fn proposal_rationale_appends_applied_rule_slugs() {
        let tmp = tempdir().unwrap();
        let spec = ClosureSpec::parse_str(SPEC_WITH_PATH).unwrap();
        let spec_path = write_spec(tmp.path(), "s", SPEC_WITH_PATH);
        let runner = make_runner(tmp.path(), &spec, spec_path, &tmp.path().join("d.sock"));
        let (mut target, first) = m4_target_and_attempt(&runner);
        let rule = runner
            .journal
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: "fix-libdir".into(),
                description: "fix-libdir test rule".into(),
                condition: "{}".into(),
                mutation: "{}".into(),
                budget_class: None,
                kind: None,
                derived_from_block_id: None,
            })
            .unwrap();
        let second = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: target.id.clone(),
                parent_id: Some(first),
                recipe_path: "/abs/path/to/m4-recipe".into(),
                mutation: "{}".into(),
                rule_id: Some(rule),
                budget_class: Some("default".into()),
            })
            .unwrap();
        let attribution = crate::model::Attribution::new(
            crate::model::Origin::Abi,
            "libcrypt.so.1 -> libcrypt.so.2 from libxcrypt",
        );
        runner
            .journal
            .set_target_attribution(&target.id, &attribution)
            .unwrap();
        target.origin = attribution.origin;
        target.cause = attribution.cause;
        let r = runner
            .proposal_rationale(&target, &second, &BUILT_1_4_20)
            .unwrap();
        assert_eq!(
            r,
            "Origin: ABI libcrypt.so.1 -> libcrypt.so.2 from libxcrypt; \
             m4 (new) -> 1.4.20-1; stage1-core; rules: fix-libdir"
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
                scratch_stage_repo: "x".into(),
                scratch_stage_repo_root: None,
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
                rule_id: None,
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
                rule_id: None,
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
                rule_id: None,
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
                rule_id: None,
                budget_class: Some("default".into()),
            })
            .unwrap();
        let inflight = InFlight {
            target: target.clone(),
            attempt_id,
            budget_class: "default".into(),
            recipe_path: PathBuf::from(recipe_path),
            run_id: run_id.to_string(),
            job_id: autobuilder_api::JobId::from(run_id),
        };
        let outcome = DispatchOutcome {
            verdict: AttemptVerdict::Pass,
            run_id: run_id.to_string(),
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
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.canonical_recipes_root = Some(registry.to_string_lossy().into());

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
        let _cid = crate::closure::load_to_journal(&journal, &spec, &spec_path, Path::new("/nonexistent-data-root"), None).unwrap();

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
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
        let cid = crate::closure::load_to_journal(&journal, &spec, &spec_path, Path::new("/nonexistent-data-root"), None).unwrap();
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
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            params: LoopParams::default(),
        };
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
    }

    // ---- rule condition matching ----

    #[test]
    fn rule_condition_matches_verdict_only() {
        let cond = json!({ "verdict": "fail_compile" });
        assert!(rule_condition_matches(&cond, AttemptVerdict::FailCompile, None).is_some());
        assert!(rule_condition_matches(&cond, AttemptVerdict::FailLink, None).is_none());
    }

    #[test]
    fn rule_condition_matches_log_substring() {
        let cond = json!({ "log_match": "readline/readline.h" });
        assert!(
            rule_condition_matches(
                &cond,
                AttemptVerdict::FailCompile,
                Some("fatal error: readline/readline.h: No such file"),
            )
            .is_some()
        );
        assert!(
            rule_condition_matches(
                &cond,
                AttemptVerdict::FailCompile,
                Some("some other failure"),
            )
            .is_none()
        );
        assert!(rule_condition_matches(&cond, AttemptVerdict::FailCompile, None).is_none());
    }

    #[test]
    fn rule_condition_matches_combined() {
        let cond = json!({ "verdict": "fail_compile", "log_match": "readline" });
        assert!(
            rule_condition_matches(
                &cond,
                AttemptVerdict::FailCompile,
                Some("missing readline header"),
            )
            .is_some()
        );
        // Verdict mismatch -> no match even with log match.
        assert!(
            rule_condition_matches(
                &cond,
                AttemptVerdict::FailLink,
                Some("missing readline header"),
            )
            .is_none()
        );
    }

    #[test]
    fn rule_condition_empty_is_no_match() {
        let cond = json!({});
        assert!(
            rule_condition_matches(&cond, AttemptVerdict::FailCompile, Some("anything")).is_none()
        );
    }

    #[test]
    fn rule_condition_matches_explicit_pattern_field() {
        // The new 'pattern' field takes precedence over legacy
        // 'log_match'. Same literal semantics by default.
        let cond = json!({ "pattern": "GNU M4 1.4.6", "match_kind": "literal" });
        assert!(
            rule_condition_matches(
                &cond,
                AttemptVerdict::FailConfigure,
                Some("configure: error: GNU M4 1.4.6 or later"),
            )
            .is_some()
        );
    }

    #[test]
    fn rule_condition_regex_captures_positional() {
        let cond = json!({
            "match_kind": "regex",
            "pattern": r"cannot find -l(\S+)",
        });
        let m = rule_condition_matches(
            &cond,
            AttemptVerdict::FailLink,
            Some("ld: error: cannot find -lreadline"),
        )
        .expect("should match");
        // captures[0] = whole match, captures[1] = first group.
        assert_eq!(m.captures.first().map(String::as_str), Some("cannot find -lreadline"));
        assert_eq!(m.captures.get(1).map(String::as_str), Some("readline"));
    }

    #[test]
    fn rule_condition_regex_named_captures() {
        let cond = json!({
            "match_kind": "regex",
            "pattern": r"No package '(?P<mod>[^']+)' found",
        });
        let m = rule_condition_matches(
            &cond,
            AttemptVerdict::FailConfigure,
            Some("configure: No package 'libxml-2.0' found"),
        )
        .expect("should match");
        assert_eq!(m.named.get("mod").map(String::as_str), Some("libxml-2.0"));
    }

    #[test]
    fn rule_condition_regex_invalid_pattern_returns_none() {
        // Malformed regex is treated as no-match rather than
        // panicking; a corrupt rule must not nuke the runner.
        let cond = json!({ "match_kind": "regex", "pattern": "(unclosed" });
        assert!(
            rule_condition_matches(&cond, AttemptVerdict::FailCompile, Some("anything")).is_none()
        );
    }

    // ---- phase_slice ----

    const SAMPLE_LOG: &str = "\
=== phase: configure ===
+ LANG=C.UTF-8
+ /abs/configure --prefix=/usr
checking for readline... no
=== phase: build ===
+ /usr/bin/make
gcc: error: cannot find -lreadline
=== phase: install ===
+ /usr/bin/make install
done.
";

    #[test]
    fn phase_slice_isolates_configure() {
        let s = phase_slice(SAMPLE_LOG, Some("configure")).unwrap();
        assert!(s.contains("checking for readline... no"));
        assert!(!s.contains("cannot find -lreadline"));
        assert!(!s.contains("make install"));
    }

    #[test]
    fn phase_slice_isolates_build() {
        let s = phase_slice(SAMPLE_LOG, Some("build")).unwrap();
        assert!(s.contains("cannot find -lreadline"));
        assert!(!s.contains("checking for readline"));
        assert!(!s.contains("make install"));
    }

    #[test]
    fn phase_slice_link_aliases_to_build() {
        let s_build = phase_slice(SAMPLE_LOG, Some("build")).unwrap();
        let s_link = phase_slice(SAMPLE_LOG, Some("link")).unwrap();
        assert_eq!(s_build, s_link);
    }

    #[test]
    fn phase_slice_any_returns_whole_log() {
        assert_eq!(phase_slice(SAMPLE_LOG, Some("any")).unwrap(), SAMPLE_LOG);
        assert_eq!(phase_slice(SAMPLE_LOG, None).unwrap(), SAMPLE_LOG);
    }

    #[test]
    fn phase_slice_missing_phase_returns_none() {
        // No 'check' banner in SAMPLE_LOG.
        assert!(phase_slice(SAMPLE_LOG, Some("check")).is_none());
    }

    #[test]
    fn phase_slice_last_phase_runs_to_eof() {
        let s = phase_slice(SAMPLE_LOG, Some("install")).unwrap();
        assert!(s.contains("make install"));
        assert!(s.contains("done."));
    }

    // ---- emit_suggestion parser ----

    #[test]
    fn parse_emit_suggestion_minimal_uses_defaults() {
        let body = r#"{"emit_suggestion": {"name_template": "readline"}}"#;
        let e = parse_emit_suggestion(body).unwrap();
        assert_eq!(e.name_template, "readline");
        assert_eq!(e.detail, "");
        assert_eq!(e.confidence, SuggestionConfidence::High);
        assert_eq!(e.source_kind, SuggestionSource::AttemptDep);
    }

    #[test]
    fn parse_emit_suggestion_full_shape() {
        let body = r#"{"emit_suggestion": {
            "name_template": "${cap1}",
            "detail": "missing -l${cap1}",
            "confidence": "low",
            "source_kind": "attempt_optional"
        }}"#;
        let e = parse_emit_suggestion(body).unwrap();
        assert_eq!(e.name_template, "${cap1}");
        assert_eq!(e.detail, "missing -l${cap1}");
        assert_eq!(e.confidence, SuggestionConfidence::Low);
        assert_eq!(e.source_kind, SuggestionSource::AttemptOptional);
    }

    #[test]
    fn parse_emit_suggestion_rejects_missing_name_template() {
        let body = r#"{"emit_suggestion": {"detail": "no name"}}"#;
        assert!(parse_emit_suggestion(body).is_err());
    }

    #[test]
    fn parse_emit_suggestion_rejects_unknown_confidence() {
        let body =
            r#"{"emit_suggestion": {"name_template": "x", "confidence": "stratospheric"}}"#;
        assert!(parse_emit_suggestion(body).is_err());
    }

    #[test]
    fn parse_emit_suggestion_rejects_non_classification_body() {
        // A mutation-rule body shape -- no emit_suggestion key.
        let body = r#"{"add_build_deps": ["readline"]}"#;
        assert!(parse_emit_suggestion(body).is_err());
    }

    #[test]
    fn parse_emit_patch_hint_minimal_defaults_detail_empty() {
        let body = r#"{"emit_patch_hint": {"summary": "fix the Makefile"}}"#;
        let e = parse_emit_patch_hint(body).unwrap();
        assert_eq!(e.summary_template, "fix the Makefile");
        assert_eq!(e.detail_template, "");
    }

    #[test]
    fn parse_emit_patch_hint_full_shape() {
        let body = r#"{"emit_patch_hint": {"summary": "${ar} flags ${flags}", "detail": "patch it"}}"#;
        let e = parse_emit_patch_hint(body).unwrap();
        assert_eq!(e.summary_template, "${ar} flags ${flags}");
        assert_eq!(e.detail_template, "patch it");
    }

    #[test]
    fn parse_emit_patch_hint_rejects_missing_summary() {
        let body = r#"{"emit_patch_hint": {"detail": "no summary here"}}"#;
        assert!(parse_emit_patch_hint(body).is_err());
    }

    #[test]
    fn parse_emit_patch_hint_rejects_suggestion_body() {
        // An emit_suggestion body has no emit_patch_hint key; the two
        // parsers are mutually exclusive, which is how the propose /
        // seed paths tell the shapes apart.
        let body = r#"{"emit_suggestion": {"name_template": "x"}}"#;
        assert!(parse_emit_patch_hint(body).is_err());
        let body = r#"{"emit_patch_hint": {"summary": "y"}}"#;
        assert!(parse_emit_suggestion(body).is_err());
    }

    #[test]
    fn ar_pattern_matches_nondeterministic_but_skips_deterministic() {
        // The fixture regex captures an ar archive-creation flag
        // cluster only when it lacks an uppercase 'D'. This is the
        // load-bearing discrimination -- without it the hint would
        // misfire on builds that already pass 'D'.
        let cond = json!({
            "match_kind": "regex",
            "pattern": r"(?P<ar>\b[\w-]*ar) (?P<flags>[a-zA-CE-Z]*c[a-zA-CE-Z]*) ",
        });
        let m = rule_condition_matches(
            &cond,
            AttemptVerdict::FailRepro,
            Some("ar cru libbz2.a blocksort.o "),
        )
        .expect("non-deterministic ar should match");
        assert_eq!(m.named.get("ar").map(String::as_str), Some("ar"));
        assert_eq!(m.named.get("flags").map(String::as_str), Some("cru"));
        // gcc-ar prefix still matches the program-name capture.
        assert!(rule_condition_matches(
            &cond,
            AttemptVerdict::FailRepro,
            Some("x86_64-pc-linux-gnu-ar crs libfoo.a a.o "),
        )
        .is_some());
        // Deterministic 'Dcr' must NOT match.
        assert!(rule_condition_matches(
            &cond,
            AttemptVerdict::FailRepro,
            Some("ar Dcru libbz2.a blocksort.o "),
        )
        .is_none());
    }

    #[test]
    fn expand_template_handles_positional_named_and_missing() {
        let mut m = MatchResult::default();
        m.captures.push("FULL".into());
        m.captures.push("first".into());
        m.named.insert("lib".into(), "readline".into());
        assert_eq!(expand_template("${cap0}", &m), "FULL");
        assert_eq!(expand_template("${cap1}", &m), "first");
        assert_eq!(expand_template("${lib}", &m), "readline");
        assert_eq!(expand_template("${unknown}", &m), "");
        assert_eq!(expand_template("plain text", &m), "plain text");
        assert_eq!(
            expand_template("missing ${lib} for ${cap1}", &m),
            "missing readline for first"
        );
    }

    // ---- mutation parser ----

    #[test]
    fn parse_mutation_recognizes_add_build_deps_shape() {
        let m = r#"{"add_build_deps": ["readline", "ncurses"]}"#;
        assert_eq!(
            parse_rule_mutation_build_deps(m).unwrap(),
            vec!["readline".to_string(), "ncurses".into()]
        );
    }

    #[test]
    fn parse_mutation_recognizes_set_build_deps_shape() {
        let m = r#"{"set": {"build_deps": ["readline"]}}"#;
        assert_eq!(
            parse_rule_mutation_build_deps(m).unwrap(),
            vec!["readline".to_string()]
        );
    }

    #[test]
    fn parse_mutation_rejects_unrecognized_shape() {
        let m = r#"{"weird": 1}"#;
        let err = parse_rule_mutation_build_deps(m).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("no recognized shape"));
    }

    #[test]
    fn parse_mutation_recognizes_set_overrides_build_hardening_shape() {
        assert!(!parse_rule_mutation_set_hardening(r#"{"set_overrides_build_hardening": false}"#).unwrap());
        assert!(parse_rule_mutation_set_hardening(r#"{"set_overrides_build_hardening": true}"#).unwrap());
        // A serial body is not a hardening body (distinct keys), so the
        // dispatch chain falls through cleanly.
        let err =
            parse_rule_mutation_set_hardening(r#"{"set_overrides_build_serial": false}"#).unwrap_err();
        assert!(format!("{err}").contains("set_overrides_build_hardening"));
    }

    #[test]
    fn parse_mutation_rejects_non_string_entries() {
        let m = r#"{"add_build_deps": [1, 2]}"#;
        let err = parse_rule_mutation_build_deps(m).unwrap_err();
        assert!(format!("{err}").contains("must be a string"));
    }

    #[test]
    fn parse_probe_args_add_shape_is_append_mode() {
        let m = r#"{"add_probe_args": {"cmake": ["-DBUILD_SHARED_LIBS=ON"], "autotools": ["--disable-static"]}}"#;
        let (replace, map) = parse_rule_mutation_probe_args(m).unwrap();
        assert!(!replace);
        assert_eq!(map.get("cmake").unwrap(), &["-DBUILD_SHARED_LIBS=ON"]);
        assert_eq!(map.get("autotools").unwrap(), &["--disable-static"]);
    }

    #[test]
    fn parse_probe_args_set_shape_is_replace_mode() {
        let m = r#"{"set_probe_args": {"meson": ["-Dfoo=enabled"]}}"#;
        let (replace, map) = parse_rule_mutation_probe_args(m).unwrap();
        assert!(replace);
        assert_eq!(map.get("meson").unwrap(), &["-Dfoo=enabled"]);
    }

    #[test]
    fn parse_probe_args_empty_map_parses_as_noop() {
        let (replace, map) = parse_rule_mutation_probe_args(r#"{"add_probe_args": {}}"#).unwrap();
        assert!(!replace);
        assert!(map.is_empty());
    }

    #[test]
    fn parse_probe_args_rejects_unrecognized_shape() {
        let err = parse_rule_mutation_probe_args(r#"{"add_build_deps": ["x"]}"#).unwrap_err();
        assert!(format!("{err}").contains("no recognized shape"));
    }

    #[test]
    fn parse_probe_args_rejects_non_array_value() {
        let err = parse_rule_mutation_probe_args(r#"{"add_probe_args": {"cmake": "x"}}"#).unwrap_err();
        assert!(format!("{err}").contains("array of strings"));
    }

    #[test]
    fn parse_probe_args_rejects_non_string_arg() {
        let err = parse_rule_mutation_probe_args(r#"{"add_probe_args": {"cmake": [1]}}"#).unwrap_err();
        assert!(format!("{err}").contains("must be a string"));
    }

    #[test]
    fn parse_probe_args_rejects_empty_arg_string() {
        let err = parse_rule_mutation_probe_args(r#"{"add_probe_args": {"cmake": [""]}}"#).unwrap_err();
        assert!(format!("{err}").contains("non-empty"));
    }

    #[test]
    fn parse_probe_args_rejects_empty_probe_name() {
        let err = parse_rule_mutation_probe_args(r#"{"add_probe_args": {"": ["-Dx"]}}"#).unwrap_err();
        assert!(format!("{err}").contains("non-empty"));
    }

    // ---- end-to-end runner integration ----

    fn seed_curated_rule(
        j: &Journal,
        slug: &str,
        condition: &str,
        mutation: &str,
    ) -> crate::id::RuleId {
        let id = j.insert_rule(&crate::rows::NewKnowledgeRule {
            slug: slug.into(),
            description: format!("{slug} test rule"),
            condition: condition.into(),
            mutation: mutation.into(),
            budget_class: None,            kind: None,

            derived_from_block_id: None,
        }).unwrap();
        let _ = j.promote_rule(&id, "test").unwrap();
        id
    }

    fn write_test_recipe_dir(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            &format!(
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
    fn fail_with_matching_curated_rule_applies_mutation_and_resets_to_pending() {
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
        // Seed a curated rule that matches FailCompile and adds
        // readline.
        let rule_id = seed_curated_rule(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        let step = runner.run_once().unwrap();
        let (returned_target, returned_rule, new_path) = match step {
            Step::RuleApplied { target_id, rule_id: r, new_recipe_path, .. } =>
                (target_id, r, new_recipe_path),
            other => panic!("expected RuleApplied, got {other:?}"),
        };
        assert_eq!(returned_rule, rule_id);
        // Target back to pending; recipe_path points at the new
        // candidate dir.
        let target_after = runner.journal.get_target(&returned_target).unwrap().unwrap();
        assert_eq!(target_after.state, TargetState::Pending);
        assert_eq!(target_after.recipe_path.as_deref(), Some(new_path.to_str().unwrap()));
        // The new recipe contains readline AND zlib.
        let body = std::fs::read_to_string(new_path.join("recipe.toml")).unwrap();
        assert!(body.contains("readline"));
        assert!(body.contains("zlib"));
        // rule_applications row recorded.
        let count: i64 = runner.journal.conn().query_row(
            "SELECT COUNT(*) FROM rule_applications WHERE rule_id = ?1",
            rusqlite::params![&rule_id],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn fail_with_noop_mutation_opens_mutation_no_progress_block() {
        let tmp = tempdir().unwrap();
        let base_dir = write_test_recipe_dir(tmp.path(), "m4-recipe");
        let spec_body = format!(
            r#"
[closure]
name = "stage1-core"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            base_dir.display(),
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
        // Pre-generate the recipe's canonical form (zlib already in
        // [build_deps].needed). A second add_build_dep("zlib") then
        // reserializes to byte-identical bytes -- a true no-op.
        let canonical =
            crate::recipe_gen::add_build_dep(&runner.dirs, &base_dir, "m4", "zlib").unwrap();
        runner
            .journal
            .conn()
            .execute(
                "UPDATE targets SET recipe_path = ?1",
                rusqlite::params![canonical.to_str().unwrap()],
            )
            .unwrap();
        // Rule re-adds a dep that is already present -> no-op mutation.
        let rule_id = seed_curated_rule(
            &runner.journal,
            "readd-zlib",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["zlib"]}"#,
        );
        let step = runner.run_once().unwrap();
        let (target_id, block_id) = match step {
            Step::Failed { target_id, block_id } => (target_id, block_id),
            other => panic!("expected Failed, got {other:?}"),
        };
        // The block names the no-op, and the target is parked, not
        // re-queued for another identical attempt.
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::MutationNoProgress);
        let target_after = runner.journal.get_target(&target_id).unwrap().unwrap();
        assert_eq!(target_after.state, TargetState::Blocked);
        // A no-op mutation is not recorded as a rule application.
        let count: i64 = runner
            .journal
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM rule_applications WHERE rule_id = ?1",
                rusqlite::params![&rule_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        // The orphan candidate the guard generated was removed: only
        // the pre-seeded canonical dir remains under candidates/m4.
        let n = std::fs::read_dir(runner.dirs.candidates.join("m4"))
            .unwrap()
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn fail_without_matching_rule_falls_through_to_novel_failure() {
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
        // Curated rule that matches a different verdict.
        let _ = seed_curated_rule(
            &runner.journal,
            "wrong-verdict",
            r#"{"verdict":"fail_link"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { .. } => {}
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn budget_exhausted_skips_rule_application() {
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
        // Curated rule that WOULD match.
        let _ = seed_curated_rule(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        let step = runner.run_once().unwrap();
        match step {
            Step::Failed { block_id, .. } => {
                let b = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(b.kind, BlockKind::BudgetExhausted);
            }
            other => panic!("expected Failed(BudgetExhausted), got {other:?}"),
        }
    }

    // ---- per-rule budget classes ----

    #[test]
    fn budget_class_cap_for_maps_known_classes() {
        let b = ExploreBudget::default();
        assert_eq!(b.cap_for("default"), 20);
        assert_eq!(b.cap_for("known_pattern"), 3);
        assert_eq!(b.cap_for("known_pattern_2x"), 6);
        assert_eq!(b.cap_for("expensive_build"), 10);
        // Unknown -> default fallback.
        assert_eq!(b.cap_for("typo"), 20);
    }

    #[test]
    fn insert_rule_rejects_unknown_budget_class() {
        let j = Journal::open_in_memory().unwrap();
        let err = j.insert_rule(&crate::rows::NewKnowledgeRule {
            slug: "x".into(),
            description: "x".into(),
            condition: "{}".into(),
            mutation: "{}".into(),
            budget_class: Some("not_a_class".into()),            kind: None,

            derived_from_block_id: None,
        }).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("budget_class"), "{msg}");
    }

    /// Seed a curated rule with an explicit budget_class.
    fn seed_curated_rule_with_class(
        j: &Journal,
        slug: &str,
        condition: &str,
        mutation: &str,
        budget_class: &str,
    ) -> crate::id::RuleId {
        let id = j.insert_rule(&crate::rows::NewKnowledgeRule {
            slug: slug.into(),
            description: format!("{slug} test rule"),
            condition: condition.into(),
            mutation: mutation.into(),
            budget_class: Some(budget_class.into()),            kind: None,

            derived_from_block_id: None,
        }).unwrap();
        let _ = j.promote_rule(&id, "test").unwrap();
        id
    }

    #[test]
    fn known_pattern_class_budget_cap_is_honored() {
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
        // Two failing iterations: the first is "default" (cap=20,
        // far from limit) and the rule fires, genuinely adding a
        // dep -- so the next attempt inherits "known_pattern". With
        // that class capped at 1, the second attempt's fail trips
        // the per-class budget. The budget check precedes the
        // no-progress guard, so this exercises the class cap on a
        // genuinely-mutated recipe rather than the idempotent loop
        // (which the no-progress guard now stops at iteration 2).
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
                accepted_with(&sample_run("01KAB000000000000000000001")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.explore_budget.known_pattern = 1;
        let _ = seed_curated_rule_with_class(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
            "known_pattern",
        );
        // Iteration 1 -- attempt class "default"; cap=20; the rule
        // adds readline (genuine change) and re-queues.
        match runner.run_once().unwrap() {
            Step::RuleApplied { .. } => {}
            other => panic!("expected RuleApplied, got {other:?}"),
        }
        // Iteration 2 -- attempt class "known_pattern"; on fail
        // count=1 == cap=1; BudgetExhausted before any mutation.
        match runner.run_once().unwrap() {
            Step::Failed { block_id, .. } => {
                let b = runner.journal.get_block(&block_id).unwrap().unwrap();
                assert_eq!(b.kind, BlockKind::BudgetExhausted);
                assert!(b.summary.contains("known_pattern"), "{}", b.summary);
            }
            other => panic!("expected Failed(BudgetExhausted), got {other:?}"),
        }
    }

    #[test]
    fn attempt_inherits_rule_id_and_budget_class_from_prior_rule_app() {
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
                accepted_with(&sample_run("01KAB000000000000000000001")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let rule_id = seed_curated_rule_with_class(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
            "known_pattern",
        );
        // Iteration 1: rule applies.
        let _ = runner.run_once().unwrap();
        // Iteration 2: attempt inherits rule's budget_class +
        // rule_id from the prior neutral rule_application.
        let _ = runner.run_once().unwrap();
        // Find the second attempt (chronologically later); the
        // target's attempt list is chronological.
        // pick_next_target picked the only one; just find target.
        let stage1 = runner.journal.list_targets_by_state(
            &runner.journal.closure_by_name("stage1-core").unwrap().unwrap().id,
            TargetState::Proposed,
        ).unwrap();
        let t = &stage1[0];
        let attempts = runner.journal.list_attempts_for_target(&t.id).unwrap();
        assert_eq!(attempts.len(), 2);
        // First attempt: default class, no rule_id.
        assert_eq!(attempts[0].budget_class.as_deref(), Some("default"));
        assert!(attempts[0].rule_id.is_none());
        // Second attempt (post-rule-fire): inherits.
        assert_eq!(attempts[1].budget_class.as_deref(), Some("known_pattern"));
        assert_eq!(attempts[1].rule_id.as_ref(), Some(&rule_id));
    }

    // ---- auto-retire ----

    fn make_runner_with_retirement_policy(
        tmp_root: &Path,
        spec: &ClosureSpec,
        spec_path: PathBuf,
        socket: &Path,
        policy: crate::config::RuleRetirement,
    ) -> Runner {
        let mut r = make_runner(tmp_root, spec, spec_path, socket);
        r.config.rule_retirement = policy;
        r
    }

    fn seed_rule_with_counters(
        j: &Journal,
        slug: &str,
        successes: i64,
        failures: i64,
    ) -> crate::id::RuleId {
        let id = seed_curated_rule(
            j,
            slug,
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["x"]}"#,
        );
        // Bump counters via raw SQL to avoid having to drive the
        // full attempt+refinement loop for what's a setup detail.
        j.conn().execute(
            "UPDATE knowledge_rules SET successes = ?1, failures = ?2 WHERE id = ?3",
            rusqlite::params![successes, failures, &id],
        ).unwrap();
        id
    }

    /// Insert a probationary (candidate, un-promoted) mutation rule
    /// with an optional explicit budget_class and starting counters.
    fn seed_candidate_rule_with(
        j: &Journal,
        slug: &str,
        budget_class: Option<&str>,
        successes: i64,
        failures: i64,
    ) -> crate::id::RuleId {
        let id = j
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: slug.into(),
                description: format!("{slug} candidate"),
                condition: r#"{"verdict":"fail_compile"}"#.into(),
                mutation: r#"{"add_build_deps":["x"]}"#.into(),
                budget_class: budget_class.map(|s| s.to_string()),
                kind: Some(RuleKind::Mutation),
                derived_from_block_id: None,
            })
            .unwrap();
        if successes != 0 || failures != 0 {
            j.conn()
                .execute(
                    "UPDATE knowledge_rules SET successes = ?1, failures = ?2 WHERE id = ?3",
                    rusqlite::params![successes, failures, &id],
                )
                .unwrap();
        }
        id
    }

    // ---- probation / maturity lifecycle ----

    #[test]
    fn candidate_mutation_rule_is_eligible_to_fire() {
        // The core lifecycle change: select_matching_rule now returns
        // probationary (candidate) rules, not just curated ones.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, _t, _a) = classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _ = runner
            .journal
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: "cand-mut".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_compile","log_match":"cannot find"}"#.into(),
                mutation: r#"{"add_build_deps":["readline"]}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Mutation),
                derived_from_block_id: None,
            })
            .unwrap();
        // Never promoted -- still candidate.
        let got = runner
            .select_matching_rule(AttemptVerdict::FailCompile, Some("cannot find -lreadline"), None)
            .unwrap()
            .expect("candidate mutation rule should be eligible");
        assert_eq!(got.state, crate::model::RuleState::Candidate);
    }

    #[test]
    fn select_matching_rule_matches_build_log_not_just_error_excerpt() {
        // Regression: previously select_matching_rule matched the rule's
        // pattern only against error_excerpt (the dispatcher's generic
        // "job X ended in state Failed"), so add_build_deps rules whose
        // pattern names build-log content (e.g. "attr/error_context.h")
        // never fired -- the rule engine had applied zero add_build_deps
        // mutations in production. The fix reads the full build log via
        // log_path (sliced by log_scope), mirroring the classification /
        // patch-hint paths. Pins both branches: log-content matches with
        // log_path, and the no-log fallback still respects error_excerpt.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, _t, _a) = classification_fixture(
            &tmp,
            "=== phase: configure ===\n\
             checking for attr/error_context.h... no\n\
             FATAL ERROR: attr/error_context.h does not exist.\n",
        );
        let _ = runner
            .journal
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: "needs-attr-test".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_compile","pattern":"attr/error_context.h"}"#.into(),
                mutation: r#"{"add_build_deps":["attr"]}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Mutation),
                derived_from_block_id: None,
            })
            .unwrap();
        let log_path = tmp.path().join("attempt.log");
        // With log_path: rule's pattern matches the build log -> selected.
        let got = runner
            .select_matching_rule(
                AttemptVerdict::FailCompile,
                Some("job 01K... ended in state Failed"),
                Some(log_path.to_str().unwrap()),
            )
            .unwrap();
        assert!(
            got.is_some(),
            "mutation rule should match against the build log content"
        );
        // Without log_path and an excerpt that lacks the pattern: no match
        // (mirrors the realistic production excerpt format).
        let got = runner
            .select_matching_rule(
                AttemptVerdict::FailCompile,
                Some("job 01K... ended in state Failed"),
                None,
            )
            .unwrap();
        assert!(
            got.is_none(),
            "no match expected when log is absent and excerpt lacks the pattern"
        );
    }

    #[test]
    fn probation_clamps_candidate_budget_but_not_mature() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, LINK_FAILURE_LOG);
        let id = seed_candidate_rule_with(&runner.journal, "exp", Some("expensive_build"), 0, 0);
        // An unsettled neutral application is what derive_next reads.
        runner
            .journal
            .insert_rule_application(&id, &attempt_id, RuleApplicationOutcome::Neutral)
            .unwrap();
        // Candidate: expensive_build clamps down to the ceiling.
        let (class, rule_id) = runner.derive_next_budget_class(&target.id).unwrap();
        assert_eq!(rule_id.as_ref(), Some(&id));
        assert_eq!(class, "known_pattern_2x");
        // Promote to mature: now the declared class is honored.
        runner.journal.promote_rule(&id, "test").unwrap();
        let (class, _) = runner.derive_next_budget_class(&target.id).unwrap();
        assert_eq!(class, "expensive_build");
    }

    #[test]
    fn mature_pass_promotes_candidate_at_threshold() {
        let j = Journal::open_in_memory().unwrap();
        let id = seed_candidate_rule_with(&j, "ripe", None, 3, 0); // score 3.0 >= 3.0
        let recs = mature_probationary_rules_against(&j, &crate::config::RuleLifecycle::default())
            .unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].rule_id, id);
        assert_eq!(
            j.get_rule(&id).unwrap().unwrap().state,
            crate::model::RuleState::Curated
        );
        assert_eq!(j.get_rule(&id).unwrap().unwrap().promoted_by.as_deref(), Some("auto-mature"));
    }

    #[test]
    fn mature_pass_leaves_subthreshold_candidate() {
        let j = Journal::open_in_memory().unwrap();
        let id = seed_candidate_rule_with(&j, "green", None, 2, 0); // 2.0 < 3.0
        let recs = mature_probationary_rules_against(&j, &crate::config::RuleLifecycle::default())
            .unwrap();
        assert!(recs.is_empty());
        assert_eq!(
            j.get_rule(&id).unwrap().unwrap().state,
            crate::model::RuleState::Candidate
        );
    }

    #[test]
    fn neutral_applications_depress_maturity_score() {
        let j = Journal::open_in_memory().unwrap();
        let id = seed_candidate_rule_with(&j, "neut", None, 3, 0); // helped=3
        // Insert a permanent-neutral application + an attempt to hang
        // it on, so the score is 3 - 0.25 = 2.75 < 3.0.
        let cid = j
            .insert_closure(&crate::rows::NewClosure {
                name: "c".into(),
                spec_path: "".into(),
            })
            .unwrap();
        let target = j
            .insert_target(&crate::rows::NewTarget {
                closure_id: cid,
                name: "p".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();
        let att = j
            .insert_attempt(&NewAttempt {
                target_id: target,
                parent_id: None,
                recipe_path: "/abs".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.insert_rule_application(&id, &att, RuleApplicationOutcome::Neutral)
            .unwrap();
        assert_eq!(j.count_neutral_applications(&id).unwrap(), 1);
        let recs = mature_probationary_rules_against(&j, &crate::config::RuleLifecycle::default())
            .unwrap();
        assert!(recs.is_empty(), "2.75 < 3.0 should not mature");
    }

    #[test]
    fn auto_retire_now_culls_candidate_rules() {
        let j = Journal::open_in_memory().unwrap();
        // failures 4 > 2 * successes 1, total 5 >= min_evaluations 5.
        let id = seed_candidate_rule_with(&j, "bad-cand", None, 1, 4);
        let recs = retire_underperforming_rules_against(&j, &crate::config::RuleRetirement::default())
            .unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(
            j.get_rule(&id).unwrap().unwrap().state,
            crate::model::RuleState::Retired
        );
    }

    #[test]
    fn count_inflight_probationary_counts_only_building_candidate_driven() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, t, attempt_id) = classification_fixture(&tmp, LINK_FAILURE_LOG);
        let j = &runner.journal;
        assert_eq!(j.count_inflight_probationary_firings().unwrap(), 0);
        // Candidate rule + unsettled neutral application on the target.
        let cand = seed_candidate_rule_with(j, "cand", None, 0, 0);
        let app = j
            .insert_rule_application(&cand, &attempt_id, RuleApplicationOutcome::Neutral)
            .unwrap();
        // Still 0 while the target is pending -- only building counts.
        assert_eq!(j.count_inflight_probationary_firings().unwrap(), 0);
        j.advance_target_state(&t.id, TargetState::Building).unwrap();
        assert_eq!(j.count_inflight_probationary_firings().unwrap(), 1);
        // A curated rule's neutral application does NOT count.
        let cur = seed_curated_rule(
            j,
            "cur",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["x"]}"#,
        );
        j.insert_rule_application(&cur, &attempt_id, RuleApplicationOutcome::Neutral)
            .unwrap();
        assert_eq!(j.count_inflight_probationary_firings().unwrap(), 1);
        // Settling the candidate's application drops the count to 0.
        j.refine_rule_application(&app, &cand, RuleApplicationOutcome::Helped)
            .unwrap();
        assert_eq!(j.count_inflight_probationary_firings().unwrap(), 0);
    }

    #[test]
    fn pick_next_target_throttles_probationary_at_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut runner, t, attempt_id) = classification_fixture(&tmp, LINK_FAILURE_LOG);
        runner.config.rule_lifecycle.probation_max_inflight = 1;
        let cid = t.closure_id.clone();
        let cand = seed_candidate_rule_with(&runner.journal, "cand", None, 0, 0);
        // Fixture target becomes a building probationary firing -- fills
        // the single probation slot.
        runner
            .journal
            .insert_rule_application(&cand, &attempt_id, RuleApplicationOutcome::Neutral)
            .unwrap();
        runner
            .journal
            .advance_target_state(&t.id, TargetState::Building)
            .unwrap();
        // A plain pending target (high rank) and a probationary pending
        // retry (low rank -- normally picked first).
        let plain = runner
            .journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: cid.clone(),
                name: "plain".into(),
                upstream: "u".into(),
                topo_rank: 5,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();
        let prob = runner
            .journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: cid.clone(),
                name: "prob".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();
        let prob_attempt = runner
            .journal
            .insert_attempt(&NewAttempt {
                target_id: prob.clone(),
                parent_id: None,
                recipe_path: "/abs".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        runner
            .journal
            .insert_rule_application(&cand, &prob_attempt, RuleApplicationOutcome::Neutral)
            .unwrap();
        // Cap reached -> the probationary retry is skipped; proven work
        // (the plain target) is picked instead.
        let (_c, picked) = runner.pick_next_target().unwrap().expect("a pickable target");
        assert_eq!(picked.id, plain);
        // Free the slot: the building firing leaves `building`.
        runner
            .journal
            .advance_target_state(&t.id, TargetState::Proposed)
            .unwrap();
        // Slot open -> the probationary retry (lower rank) is now picked.
        let (_c, picked2) = runner.pick_next_target().unwrap().expect("a target");
        assert_eq!(picked2.id, prob, "probationary retry picked once a slot frees");
    }

    #[test]
    fn retire_underperforming_rules_retires_clear_losers() {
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
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner_with_retirement_policy(
            tmp.path(),
            &spec,
            spec_path,
            &socket,
            crate::config::RuleRetirement { min_evaluations: 5, failure_ratio: 2.0 },
        );
        // Loser: 1 success, 4 failures. 5 total, 4 > 2 * 1 -> retire.
        let loser = seed_rule_with_counters(&runner.journal, "loser", 1, 4);
        // Winner: 4 successes, 1 failure. 5 total, 1 not > 2 * 4 -> keep.
        let winner = seed_rule_with_counters(&runner.journal, "winner", 4, 1);
        // Too-fresh: 1 failure, no successes. 1 < 5 -> keep.
        let fresh = seed_rule_with_counters(&runner.journal, "fresh", 0, 1);

        let records = runner.retire_underperforming_rules().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].slug, "loser");
        assert_eq!(records[0].successes, 1);
        assert_eq!(records[0].failures, 4);
        let loser_after = runner.journal.get_rule(&loser).unwrap().unwrap();
        assert_eq!(loser_after.state, crate::model::RuleState::Retired);
        assert_eq!(loser_after.retired_by.as_deref(), Some("auto-retire"));
        assert!(loser_after.retire_reason.as_deref().unwrap_or("").contains("failures"));
        assert_eq!(
            runner.journal.get_rule(&winner).unwrap().unwrap().state,
            crate::model::RuleState::Curated
        );
        assert_eq!(
            runner.journal.get_rule(&fresh).unwrap().unwrap().state,
            crate::model::RuleState::Curated
        );
    }

    #[test]
    fn retire_underperforming_rules_is_idempotent() {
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
        let _ = stub(socket.clone(), vec![]);
        let runner = make_runner_with_retirement_policy(
            tmp.path(),
            &spec,
            spec_path,
            &socket,
            crate::config::RuleRetirement { min_evaluations: 5, failure_ratio: 2.0 },
        );
        let _loser = seed_rule_with_counters(&runner.journal, "loser", 1, 4);
        assert_eq!(runner.retire_underperforming_rules().unwrap().len(), 1);
        // Second pass finds nothing to retire.
        assert!(runner.retire_underperforming_rules().unwrap().is_empty());
    }

    #[test]
    fn retirement_record_display_includes_slug_and_counters() {
        let r = RetirementRecord {
            rule_id: crate::id::RuleId::from("01ZZ000000000000000000000Z"),
            slug: "add-readline".into(),
            successes: 1,
            failures: 4,
        };
        let s = format!("{r}");
        assert!(s.contains("add-readline"), "{s}");
        assert!(s.contains("4F"), "{s}");
        assert!(s.contains("1S"), "{s}");
    }

    // ---- outcome refinement ----

    #[test]
    fn fail_with_matching_rule_then_pass_marks_rule_helped() {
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
        // First iteration fails (rule applies); second succeeds.
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
                accepted_with(&sample_run("01KAB000000000000000000001")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let rule_id = seed_curated_rule(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        // Iteration 1: fail -> rule applies.
        match runner.run_once().unwrap() {
            Step::RuleApplied { .. } => {}
            other => panic!("expected RuleApplied, got {other:?}"),
        }
        // Iteration 2: pass -> rule_application refined to helped.
        match runner.run_once().unwrap() {
            Step::Proposed { .. } => {}
            other => panic!("expected Proposed, got {other:?}"),
        }
        let rule = runner.journal.get_rule(&rule_id).unwrap().unwrap();
        assert_eq!(rule.successes, 1, "rule should have one success");
        assert_eq!(rule.failures, 0);
        // The rule_application row was also refined.
        let app_outcome: String = runner.journal.conn().query_row(
            "SELECT outcome FROM rule_applications WHERE rule_id = ?1",
            rusqlite::params![&rule_id],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(app_outcome, "helped");
    }

    #[test]
    fn fail_then_fail_again_leaves_rule_neutral_not_harmful() {
        // Corrected semantics: a mutation that didn't make the build
        // pass is at worst Neutral, not Harmful. Harmful is reserved
        // for cases where the mutation actively introduced a break
        // (the patch-hint-abandon path in decision::resolve_block).
        // A fail-then-fail run with no log evidence of progress past
        // the parent's failure point leaves the rule_application as
        // Neutral, bumping neither counter -- previously the runner
        // mis-scored this Harmful and over-penalised valid rules
        // whose targets hit unrelated downstream issues.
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
                accepted_with(&sample_run("01KAB000000000000000000001")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single("failed")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let rule_id = seed_curated_rule(
            &runner.journal,
            "add-readline",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        let _ = runner.run_once().unwrap(); // applies the rule
        let _ = runner.run_once().unwrap(); // attempt N+1 fails too
        let rule = runner.journal.get_rule(&rule_id).unwrap().unwrap();
        assert_eq!(rule.successes, 0, "still no pass");
        assert_eq!(
            rule.failures, 0,
            "fail-then-fail must not score Harmful: at worst Neutral"
        );
    }

    #[test]
    fn attempt_progressed_past_compares_log_sizes_with_threshold() {
        let tmp = tempdir().unwrap();
        let parent = tmp.path().join("parent.log");
        let new = tmp.path().join("new.log");
        // No paths -> never claims progress.
        assert!(!attempt_progressed_past(None, None));
        assert!(!attempt_progressed_past(Some(parent.to_str().unwrap()), None));
        // Equal length: no progress.
        std::fs::write(&parent, vec![b'x'; 1024]).unwrap();
        std::fs::write(&new, vec![b'x'; 1024]).unwrap();
        assert!(!attempt_progressed_past(
            Some(parent.to_str().unwrap()),
            Some(new.to_str().unwrap()),
        ));
        // Sub-threshold growth: still no progress (jitter / one extra line).
        std::fs::write(&new, vec![b'x'; 1024 + 100]).unwrap();
        assert!(!attempt_progressed_past(
            Some(parent.to_str().unwrap()),
            Some(new.to_str().unwrap()),
        ));
        // Material growth (> 256 byte threshold): build proceeded past
        // the parent's failure point -> helped.
        std::fs::write(&new, vec![b'x'; 1024 + 512]).unwrap();
        assert!(attempt_progressed_past(
            Some(parent.to_str().unwrap()),
            Some(new.to_str().unwrap()),
        ));
    }

    #[test]
    fn pass_with_no_rule_application_does_not_touch_counters() {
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
                ok_with(&sample_job_single("succeeded")),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let rule_id = seed_curated_rule(
            &runner.journal,
            "irrelevant",
            r#"{"verdict":"fail_compile"}"#,
            r#"{"add_build_deps":["readline"]}"#,
        );
        let _ = runner.run_once().unwrap();
        let rule = runner.journal.get_rule(&rule_id).unwrap().unwrap();
        assert_eq!(rule.successes, 0);
        assert_eq!(rule.failures, 0);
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
            rule_id: None,
            budget_class: None,
        }).unwrap();
        journal.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();

        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
            rule_id: None,
            budget_class: None,
        }).unwrap();
        journal.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();

        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
    fn job_state_to_verdict_mapping() {
        assert_eq!(job_state_to_verdict(JobState::Succeeded), AttemptVerdict::Pass);
        assert_eq!(job_state_to_verdict(JobState::Failed), AttemptVerdict::FailCompile);
        assert_eq!(job_state_to_verdict(JobState::Cancelled), AttemptVerdict::Error);
        assert_eq!(job_state_to_verdict(JobState::Skipped), AttemptVerdict::FailClassify);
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
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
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

    /// Write a minimal pkg-meta TOML with one require: `<dep>/main`,
    /// using the same shape as test-corpus/manifests/happy/01-minimal.
    fn write_pkg_meta_with_one_dep(path: &Path, dep_name: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let body = format!(
            r#"[package]
name    = "m4"
subpkg  = "bin"
version = "1.4.19"
release = 1
arch    = "x86_64"

[payload]
sha256    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
size      = 0
algorithm = "tar.zst"

[deps.requires.package]
"{dep_name}/bin" = "*"

[deps.provides]

[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]

[drops.tmpfiles]

[drops.preset]

[license]
spdx  = "MIT"
files = []

[signature]
algorithm  = "ed25519"
public_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
value      = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
"#,
        );
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn pass_with_stage_root_emits_closure_expand_suggestion() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "bin", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Pre-stage a pkg-meta in the closure store, where the runner
        // now scans a finished member's published output by N-V-R.
        let meta_path = runner
            .dirs
            .closure_store("stage1-core")
            .join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta");
        write_pkg_meta_with_one_dep(&meta_path, "readline");
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert_eq!(pending.len(), 1, "exactly one suggestion expected");
        assert_eq!(pending[0].name, "readline");
        assert_eq!(pending[0].source_kind, SuggestionSource::ClosureExpand);
    }

    #[test]
    fn closure_expand_skips_deps_already_in_dev_registry() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "bin", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let meta_path = runner
            .dirs
            .closure_store("stage1-core")
            .join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta");
        write_pkg_meta_with_one_dep(&meta_path, "readline");
        // readline is a member of the canonical "dev" registry the
        // closure builds against, so the closure links it automatically
        // and the expander must not suggest re-adding it.
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(&canon).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"dev\"\n\n[[recipe]]\npath = \"recipes/readline\"\n",
        )
        .unwrap();
        runner.config.canonical_recipes_root = Some(canon.to_string_lossy().into());
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert!(
            pending.is_empty(),
            "dep already in the dev registry must not be suggested, got {pending:?}"
        );
    }

    #[test]
    fn pass_without_published_metas_emits_no_suggestion() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "bin", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // Nothing staged in the closure store -> nothing to scan.
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert!(pending.is_empty());
    }

    #[test]
    fn pass_filters_dep_already_built_in_stage_dev() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let stage_root = tmp.path().join("stage");
        // readline is already built in stage-dev -> the closure links it
        // automatically, so the manifest scan must not suggest it.
        std::fs::create_dir_all(stage_root.join("pkgs/readline")).unwrap();
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "bin", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.scratch_stage_repo_root = Some(stage_root.display().to_string());
        let meta_path = runner
            .dirs
            .closure_store("stage1-core")
            .join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta");
        write_pkg_meta_with_one_dep(&meta_path, "readline");
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert!(
            pending.is_empty(),
            "readline is already in stage-dev -> no suggestion"
        );
    }

    #[test]
    fn pass_dedups_against_existing_target_in_same_closure() {
        let tmp = tempdir().unwrap();
        let spec_body = r#"
[closure]
name = "stage1-core"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "/abs/m4"
[[seeds]]
name = "readline"
upstream = "u"
recipe_path = "/abs/readline"
"#;
        let spec_path = write_spec(tmp.path(), "stage1-core", spec_body);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let stage_root = tmp.path().join("stage");
        write_pkg_meta_with_one_dep(
            &stage_root.join("pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta"),
            "readline", // already a target in this closure -> skipped
        );
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "bin", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let mut runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        runner.config.scratch_stage_repo_root = Some(stage_root.display().to_string());
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert!(pending.is_empty(), "readline is already a target -> no suggestion");
    }

    // ---- classification rule firing ----

    /// Seed a journal with a closure, target, and failed attempt
    /// and return their ids plus the Runner. The attempt carries
    /// an on-disk log file with one phase-scoped marker so we can
    /// drive `phase_slice`-based classification rules through the
    /// firing path end-to-end.
    fn classification_fixture(
        tmp: &tempfile::TempDir,
        log_body: &str,
    ) -> (Runner, Target, AttemptId) {
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let cid = journal
            .insert_closure(&crate::rows::NewClosure {
                name: "stage1".into(),
                spec_path: "".into(),
            })
            .unwrap();
        let t = journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: cid,
                name: "bash".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();
        let a = journal
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "/abs".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        let log_path = tmp.path().join("attempt.log");
        std::fs::write(&log_path, log_body).unwrap();
        journal
            .attempt_finish(
                &a,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(log_path.to_str().unwrap()),
            )
            .unwrap();
        let socket = tmp.path().join("d.sock");
        let target = journal.get_target(&t).unwrap().unwrap();
        let runner = Runner {
            journal,
            dispatcher: DispatcherClient::new(&socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                scratch_stage_repo: "stage-dev".into(),
                canonical_recipes_root: None,
                canonical_registry_name: None,
                license_api_socket: None,
                malware_journal_dir: None,
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
                rule_retirement: crate::config::RuleRetirement::default(),
                rule_lifecycle: crate::config::RuleLifecycle::default(),
                registries: Vec::new(),
                default_registry: None,
                git: crate::config::GitConfig::default(),
            },
            params: LoopParams::default(),
        };
        (runner, target, a)
    }

    fn seed_curated_classification_rule(
        j: &Journal,
        slug: &str,
        condition_json: &str,
        emit_json: &str,
    ) -> RuleId {
        let id = j
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: slug.into(),
                description: format!("test rule {slug}"),
                condition: condition_json.into(),
                mutation: emit_json.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        j.promote_rule(&id, "tui").unwrap();
        id
    }

    const LINK_FAILURE_LOG: &str = "\
=== phase: configure ===
+ /abs/configure --prefix=/usr
checking for sh... yes
=== phase: build ===
+ /usr/bin/make
ld: error: cannot find -lreadline
";

    #[test]
    fn classification_firing_emits_suggestion_with_regex_capture() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _rid = seed_curated_classification_rule(
            &runner.journal,
            "link-error-generic-l",
            r#"{"verdict":"fail_link","log_scope":"build","match_kind":"regex","pattern":"cannot find -l(?P<lib>\\S+)"}"#,
            r#"{"emit_suggestion":{"name_template":"${lib}","detail":"linker missing -l${lib}","confidence":"medium"}}"#,
        );

        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert_eq!(sugs.len(), 1);
        let s = runner.journal.get_suggestion(&sugs[0]).unwrap().unwrap();
        assert_eq!(s.name, "readline");
        assert_eq!(s.detail, "linker missing -lreadline");
        assert_eq!(s.confidence, SuggestionConfidence::Medium);
        assert_eq!(s.source_attempt_id.as_ref(), Some(&attempt_id));
        assert!(s.derived_from_rule_id.is_some());
    }

    #[test]
    fn classification_firing_skips_mutation_rules() {
        // A curated MUTATION rule with a matching condition must
        // not fire as a classification (no suggestion emitted).
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let id = runner
            .journal
            .insert_rule(&crate::rows::NewKnowledgeRule {
                slug: "mut-rule".into(),
                description: "".into(),
                condition: r#"{"verdict":"fail_link","log_match":"cannot find"}"#.into(),
                mutation: r#"{"add_build_deps":["readline"]}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Mutation),
                derived_from_block_id: None,
            })
            .unwrap();
        runner.journal.promote_rule(&id, "tui").unwrap();
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(sugs.is_empty());
    }

    #[test]
    fn classification_firing_respects_log_scope() {
        // The rule scopes to "configure" but the failure text
        // appears in "build". No match.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "wrong-scope",
            r#"{"verdict":"fail_link","log_scope":"configure","pattern":"cannot find -lreadline"}"#,
            r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        );
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(sugs.is_empty());
    }

    #[test]
    fn classification_firing_dedupes_already_pending_name() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "link-readline",
            r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        );
        // Pre-emit a pending suggestion for "readline".
        runner
            .journal
            .insert_suggestion(&NewSeedSuggestion {
                name: "readline".into(),
                detail: "manually filed".into(),
                source_kind: SuggestionSource::Operator,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: Some(target.closure_id.clone()),
                derived_from_rule_id: None,
            })
            .unwrap();
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(sugs.is_empty(), "dedupe should block; got {sugs:?}");
    }

    #[test]
    fn classification_firing_dedupes_against_existing_target_in_closure() {
        // The autobuilder's classifier hint is a build_dep request,
        // not a request for a new seed: if `name` is already a
        // target in this closure (the registry knows about it), the
        // rule-driven add_build_deps path is the right place to fix
        // the consumer recipe -- emitting a seed suggestion would
        // just clutter the operator's review queue. Real-world
        // example: a procps-ng attempt scraping "ncurses support
        // missing" while ncurses is already a built seed in
        // stage-dev (caught via the suggestion `ncurses` filed
        // 2026-05-28 in the dev registry).
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        // The classifier wants to suggest "readline"; pretend
        // readline is already a target in the same closure.
        runner
            .journal
            .insert_target(&crate::rows::NewTarget {
                closure_id: target.closure_id.clone(),
                name: "readline".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/abs".into()),
            })
            .unwrap();
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "link-readline",
            r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        );
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(
            sugs.is_empty(),
            "existing target in closure should block suggestion; got {sugs:?}",
        );
    }

    #[test]
    fn classification_firing_dedupes_against_accepted_suggestion() {
        // Accepted-but-target-not-yet-materialised window: the
        // operator approved a seed but the closure expander hasn't
        // inserted the target row yet. The classifier must not
        // re-emit the same name.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "link-readline-2",
            r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        );
        let sid = runner
            .journal
            .insert_suggestion(&NewSeedSuggestion {
                name: "readline".into(),
                detail: "earlier emission".into(),
                source_kind: SuggestionSource::AttemptDep,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: Some(target.closure_id.clone()),
                derived_from_rule_id: None,
            })
            .unwrap();
        runner.journal.accept_suggestion(&sid, "auke", None).unwrap();
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(
            sugs.is_empty(),
            "accepted suggestion should still dedupe; got {sugs:?}",
        );
    }

    #[test]
    fn classification_firing_reemits_when_pending_name_is_in_another_closure() {
        // The dedupe gate is per-closure: a pending "readline" in some
        // *other* closure must not suppress emitting "readline" for the
        // closure this attempt belongs to. Each closure expands its own
        // deps independently.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let other = runner
            .journal
            .insert_closure(&crate::rows::NewClosure {
                name: "other".into(),
                spec_path: "".into(),
            })
            .unwrap();
        runner
            .journal
            .insert_suggestion(&NewSeedSuggestion {
                name: "readline".into(),
                detail: "pending in a different closure".into(),
                source_kind: SuggestionSource::Operator,
                source_attempt_id: None,
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: Some(other),
                derived_from_rule_id: None,
            })
            .unwrap();
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "link-readline-x",
            r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        );
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert_eq!(sugs.len(), 1, "should emit despite other-closure pending");
    }

    #[test]
    fn classification_firing_ignores_malformed_rule() {
        // Bad condition JSON + bad emit JSON: the runner must
        // soldier on, not panic, not error.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) =
            classification_fixture(&tmp, LINK_FAILURE_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "bad-cond",
            "this is not json",
            r#"{"emit_suggestion":{"name_template":"x"}}"#,
        );
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "bad-emit",
            r#"{"verdict":"fail_link","pattern":"cannot find"}"#,
            "also not json",
        );
        let sugs = runner
            .try_emit_classification_suggestions(
                &target,
                &attempt_id,
                AttemptVerdict::FailLink,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(sugs.is_empty());
    }

    // ---- patch-hint firing ----

    const REPRO_AR_LOG: &str = "\
=== phase: configure ===
+ /abs/configure --prefix=/usr
=== phase: build ===
+ /usr/bin/make
ar cru libbz2.a blocksort.o huffman.o
";

    #[test]
    fn patch_hint_firing_opens_block_with_templated_summary() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, REPRO_AR_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "repro-ar",
            r#"{"verdict":"fail_repro","log_scope":"build","match_kind":"regex","pattern":"(?P<ar>\\b[\\w-]*ar) (?P<flags>[a-zA-CE-Z]*c[a-zA-CE-Z]*) "}"#,
            r#"{"emit_patch_hint":{"summary":"'${ar}' uses '${flags}' without D","detail":"patch the Makefile; flags ${flags} -> D${flags}"}}"#,
        );
        let block_id = runner
            .try_emit_patch_hint(
                &target,
                &attempt_id,
                AttemptVerdict::FailRepro,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap()
            .expect("patch-hint rule should fire");
        let b = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(b.kind, BlockKind::PatchHint);
        assert_eq!(b.summary, "'ar' uses 'cru' without D");
        assert_eq!(b.detail, "patch the Makefile; flags cru -> Dcru");
        assert_eq!(b.target_id.as_ref(), Some(&target.id));
    }

    #[test]
    fn patch_hint_firing_skips_emit_suggestion_rules() {
        // A classification rule with an emit_suggestion body must not
        // open a patch-hint block.
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, REPRO_AR_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "sugg-only",
            r#"{"verdict":"fail_repro","log_scope":"build","pattern":"ar cru"}"#,
            r#"{"emit_suggestion":{"name_template":"x"}}"#,
        );
        let got = runner
            .try_emit_patch_hint(
                &target,
                &attempt_id,
                AttemptVerdict::FailRepro,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(got.is_none());
    }

    const REPRO_AR_PATTERN: &str = r#"{"verdict":"fail_repro","log_scope":"build","match_kind":"regex","pattern":"(?P<ar>\\b[\\w-]*ar) (?P<flags>[a-zA-CE-Z]*c[a-zA-CE-Z]*) "}"#;

    #[test]
    fn patch_hint_firing_records_neutral_application() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, REPRO_AR_LOG);
        let rid = seed_curated_classification_rule(
            &runner.journal,
            "repro-ar",
            REPRO_AR_PATTERN,
            r#"{"emit_patch_hint":{"summary":"ar ${flags}"}}"#,
        );
        let _ = runner
            .try_emit_patch_hint(
                &target,
                &attempt_id,
                AttemptVerdict::FailRepro,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap()
            .expect("patch-hint rule should fire");
        // The firing is recorded as a neutral application so the rule
        // is scored like any other -- a mild -0.25 until resolved.
        assert_eq!(runner.journal.count_neutral_applications(&rid).unwrap(), 1);
    }

    #[test]
    fn abandon_patch_hint_block_scores_rule_harmful() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, REPRO_AR_LOG);
        let rid = seed_curated_classification_rule(
            &runner.journal,
            "repro-ar",
            REPRO_AR_PATTERN,
            r#"{"emit_patch_hint":{"summary":"ar ${flags}"}}"#,
        );
        let block_id = runner
            .try_emit_patch_hint(
                &target,
                &attempt_id,
                AttemptVerdict::FailRepro,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap()
            .unwrap();
        let _ = &target; // target now blocked on the patch-hint
        let ctx = crate::decision::DecisionCtx {
            journal: &runner.journal,
            pid_path: None,
            data_dirs: None,
            registry_set: crate::config::RegistrySet::default(),
            scratch_stage_repo_root: None,
            topology: None,
            malware_journal_dir: None,
            commit_as: None,
        };
        crate::decision::resolve_block(
            &ctx,
            &block_id,
            crate::decision::BlockInstruction::Abandon {
                reason: "flags already include D; non-determinism is elsewhere".into(),
            },
            "test",
        )
        .unwrap();
        let r = runner.journal.get_rule(&rid).unwrap().unwrap();
        assert_eq!(r.failures, 1, "abandon should score the patch-hint rule harmful");
        assert_eq!(r.successes, 0);
        // The neutral application is settled, not dangling.
        assert_eq!(runner.journal.count_neutral_applications(&rid).unwrap(), 0);
    }

    #[test]
    fn patch_hint_firing_ignores_malformed_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let (runner, target, attempt_id) = classification_fixture(&tmp, REPRO_AR_LOG);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "bad-hint-cond",
            "not json",
            r#"{"emit_patch_hint":{"summary":"x"}}"#,
        );
        let got = runner
            .try_emit_patch_hint(
                &target,
                &attempt_id,
                AttemptVerdict::FailRepro,
                Some("see log"),
                Some(tmp.path().join("attempt.log").to_str().unwrap()),
            )
            .unwrap();
        assert!(got.is_none());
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
                        LAYOUT_EMPTY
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

    // ---- stale-block sweep for satisfied deps ----
    //
    // Drive `sweep_stale_blocks_against` directly so the tests
    // don't have to spin up a full Runner + dispatcher stub. The
    // sweep takes the journal, the DataDirs (for candidate-dir
    // writes), and the on-disk stage_repo_root.

    fn stale_block_fixture(
        tmp: &tempfile::TempDir,
    ) -> (Journal, DataDirs, ClosureId, PathBuf, PathBuf) {
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        let closure_id = journal
            .insert_closure(&crate::rows::NewClosure {
                name: "stage1".into(),
                spec_path: "".into(),
            })
            .unwrap();
        // Pre-create a stage-repo with empty pkgs/ -- tests sprout
        // packages by mkdir-ing under pkgs/<name>/.
        let stage_root = tmp.path().join("stage-dev");
        std::fs::create_dir_all(stage_root.join("pkgs")).unwrap();
        // The candidate recipe lives under the designer data dir's
        // own recipe area so candidate-cloning has somewhere to land.
        let recipe_dir = tmp.path().join("recipes").join("bar");
        std::fs::create_dir_all(recipe_dir.join("patches")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "bar"
version = "1.0"
release = 1
description = "bar"
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/bar.tar.gz"
sha256 = "{}"

[build_deps]
needed = []
host_only = []
"#,
                "a".repeat(64),
            ),
        )
        .unwrap();
        (journal, dirs, closure_id, recipe_dir, stage_root)
    }

    fn seed_blocked_with_hint_at_recipe(
        j: &Journal,
        c: &ClosureId,
        recipe_path: &Path,
        hint_name: &str,
    ) -> (TargetId, BlockId) {
        let t = j
            .insert_target(&crate::rows::NewTarget {
                closure_id: c.clone(),
                name: "bar".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(recipe_path.display().to_string()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: recipe_path.display().to_string(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(
            &a,
            AttemptVerdict::FailCompile,
            Some("see log"),
            Some("/tmp/x.log"),
        )
        .unwrap();
        j.insert_suggestion(&NewSeedSuggestion {
            name: hint_name.into(),
            detail: format!("missing {hint_name}"),
            source_kind: crate::model::SuggestionSource::AttemptDep,
            source_attempt_id: Some(a.clone()),
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        })
        .unwrap();
        let b = j
            .open_block(&NewBlock {
                target_id: Some(t.clone()),
                closure_id: None,
                kind: BlockKind::NovelFailure,
                summary: "scratch build of bar failed".into(),
                detail: "...".into(),
                attempts_ladder: format!("[\"{}\"]", a.as_str()),
                waiting_for_target_id: None,
            })
            .unwrap();
        (t, b)
    }

    #[test]
    fn sweep_no_stage_repo_root_returns_empty() {
        // Manifest-driven suggestions skip on the same condition;
        // the sweep must match for consistency.
        let tmp = tempdir().unwrap();
        let (journal, dirs, c, recipe, _stage_root) = stale_block_fixture(&tmp);
        let _ = seed_blocked_with_hint_at_recipe(&journal, &c, &recipe, "foo");
        let records = sweep_stale_blocks_against(&journal, &dirs, None).unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn sweep_hint_not_in_registry_skips_target() {
        let tmp = tempdir().unwrap();
        let (journal, dirs, c, recipe, stage_root) = stale_block_fixture(&tmp);
        let _ = seed_blocked_with_hint_at_recipe(&journal, &c, &recipe, "foo");
        // foo is NOT in stage-dev/pkgs/.
        let records =
            sweep_stale_blocks_against(&journal, &dirs, Some(stage_root.to_str().unwrap()))
                .unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn sweep_hint_in_registry_unblocks_target_and_adds_dep() {
        // The rinse/repeat win: bar fails because foo.h is missing,
        // foo lands in stage-dev, sweep notices, adds foo to bar's
        // build_deps, returns bar to pending, resolves the block.
        let tmp = tempdir().unwrap();
        let (journal, dirs, c, recipe, stage_root) = stale_block_fixture(&tmp);
        let (tid, bid) = seed_blocked_with_hint_at_recipe(&journal, &c, &recipe, "foo");
        std::fs::create_dir_all(stage_root.join("pkgs").join("foo")).unwrap();

        let records =
            sweep_stale_blocks_against(&journal, &dirs, Some(stage_root.to_str().unwrap()))
                .unwrap();
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.target_id, tid);
        assert_eq!(rec.block_id, bid);
        assert_eq!(rec.applied_dep_names, vec!["foo".to_string()]);

        let target_after = journal.get_target(&tid).unwrap().unwrap();
        assert_eq!(target_after.state, TargetState::Pending);
        assert!(target_after.blocked_on.is_none());
        assert_eq!(
            target_after.recipe_path.as_deref(),
            Some(rec.new_recipe_path.as_str())
        );

        let block_after = journal.get_block(&bid).unwrap().unwrap();
        assert_eq!(block_after.state, crate::model::BlockState::Resolved);
        assert_eq!(block_after.resolved_by.as_deref(), Some("sweep"));
        assert!(
            block_after
                .resolution
                .as_deref()
                .unwrap()
                .contains("stale-block sweep"),
        );

        let new_recipe = std::fs::read_to_string(
            std::path::Path::new(&rec.new_recipe_path).join("recipe.toml"),
        )
        .unwrap();
        assert!(new_recipe.contains("\"foo\""), "got: {new_recipe}");
    }

    #[test]
    fn sweep_skips_dep_already_in_recipe_build_deps() {
        // Anti-loop guard: if foo was added in some earlier pass
        // (operator, prior sweep, rule mutation) and the build
        // still failed, the sweep must NOT redundantly retry --
        // the dep is wired but the failure has a different cause.
        let tmp = tempdir().unwrap();
        let (journal, dirs, c, recipe, stage_root) = stale_block_fixture(&tmp);
        // Pre-load the recipe's build_deps with foo so the sweep
        // sees the dep is already present.
        std::fs::write(
            recipe.join("recipe.toml"),
            r#"[recipe]
name = "bar"
version = "1.0"
release = 1
description = "bar"

[build_deps]
needed = ["foo"]
host_only = []
"#,
        )
        .unwrap();
        let _ = seed_blocked_with_hint_at_recipe(&journal, &c, &recipe, "foo");
        std::fs::create_dir_all(stage_root.join("pkgs").join("foo")).unwrap();
        let records =
            sweep_stale_blocks_against(&journal, &dirs, Some(stage_root.to_str().unwrap()))
                .unwrap();
        assert!(records.is_empty(), "got {records:?}");
    }

    #[test]
    fn sweep_applies_only_satisfied_subset_of_multi_hint_target() {
        // bar's failure named foo + qux; only foo lands in
        // stage-dev. Sweep adds foo, leaves qux for a later pass.
        let tmp = tempdir().unwrap();
        let (journal, dirs, c, recipe, stage_root) = stale_block_fixture(&tmp);
        let (tid, _bid) = seed_blocked_with_hint_at_recipe(&journal, &c, &recipe, "foo");
        // Attach a second pending hint (qux) to the same attempt.
        let last_attempt: AttemptId = journal
            .conn()
            .query_row(
                "SELECT id FROM attempts WHERE target_id = ?1 ORDER BY created_at DESC LIMIT 1",
                rusqlite::params![&tid],
                |row| row.get(0),
            )
            .unwrap();
        journal
            .insert_suggestion(&NewSeedSuggestion {
                name: "qux".into(),
                detail: "missing qux".into(),
                source_kind: crate::model::SuggestionSource::AttemptDep,
                source_attempt_id: Some(last_attempt),
                confidence: SuggestionConfidence::High,
                version: None,
                closure_id: None,
                derived_from_rule_id: None,
            })
            .unwrap();
        std::fs::create_dir_all(stage_root.join("pkgs").join("foo")).unwrap();
        let records =
            sweep_stale_blocks_against(&journal, &dirs, Some(stage_root.to_str().unwrap()))
                .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].applied_dep_names, vec!["foo".to_string()]);
    }

    // ---- PASS-path patch-hint ----
    //
    // A curated classification rule with verdict=pass and an
    // emit_patch_hint body must block a build that passed the
    // dispatcher's compile + repro gates but produced
    // semantically-wrong output (e.g. an FHS UsrMerge violation
    // where libs land at /lib64 instead of /usr/lib64). The
    // proposal must NOT be filed: the build result isn't ship-able
    // even though no individual phase failed.

    #[test]
    fn pass_path_patch_hint_blocks_proposal_when_rule_matches() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        // Real log file the rule's regex can read.
        let log_path = tmp.path().join("attempt.log");
        std::fs::write(
            &log_path,
            "=== phase: install ===\nmkdir -p -m 0755 /build/staging/make/lib64\n",
        )
        .unwrap();
        let job_with_log = format!(
            r#"{{"id":"01KJB000000000000000000000","run_id":"01KAB000000000000000000000",
                  "recipe":"m4","state":"succeeded","artifacts":[],
                  "log_path":"{}"}}"#,
            log_path.display(),
        );
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&job_with_log),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "non-usr-merge-install-path",
            r#"{"verdict":"pass","log_scope":"install","match_kind":"regex","pattern":"staging/[a-z]+/(?:lib(?:32|64|exec)?|s?bin)\\b"}"#,
            r#"{"emit_patch_hint":{"summary":"non-/usr install","detail":"recipe needs FHS fix"}}"#,
        );
        let step = runner.run_once().unwrap();
        let (target_id, block_id) = match step {
            Step::Failed { target_id, block_id } => (target_id, block_id),
            other => panic!("expected Failed (patch_hint), got {other:?}"),
        };
        // Target should NOT be Proposed -- the patch_hint pre-empts.
        let target = runner.journal.get_target(&target_id).unwrap().unwrap();
        assert_eq!(target.state, crate::model::TargetState::Blocked);
        let block = runner.journal.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.kind, BlockKind::PatchHint);
        assert_eq!(block.summary, "non-/usr install");
        // No proposal row should exist for this target.
        let n: i64 = runner
            .journal
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM proposals WHERE target_id = ?1",
                rusqlite::params![&target_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "no proposal should be filed when patch_hint fires on pass");
    }

    #[test]
    fn pass_path_with_non_matching_classification_rule_still_proposes() {
        // Sanity check: a verdict=pass classification rule whose
        // pattern doesn't match this attempt must not interfere
        // with proposal-filing.
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(tmp.path(), "stage1-core", SPEC_WITH_PATH);
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let log_path = tmp.path().join("attempt.log");
        std::fs::write(
            &log_path,
            "=== phase: install ===\ninstall -m 0644 foo /build/staging/make/usr/lib64/foo\n",
        )
        .unwrap();
        let job_with_log = format!(
            r#"{{"id":"01KJB000000000000000000000","run_id":"01KAB000000000000000000000",
                  "recipe":"m4","state":"succeeded","artifacts":[],
                  "log_path":"{}"}}"#,
            log_path.display(),
        );
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&job_with_log),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "non-usr-merge-install-path",
            r#"{"verdict":"pass","log_scope":"install","match_kind":"regex","pattern":"staging/[a-z]+/(?:lib(?:32|64|exec)?|s?bin)\\b"}"#,
            r#"{"emit_patch_hint":{"summary":"x","detail":"y"}}"#,
        );
        match runner.run_once().unwrap() {
            Step::Proposed { .. } => {}
            other => panic!("expected Proposed (rule shouldn't match /usr/lib64), got {other:?}"),
        }
    }

    #[test]
    fn pass_path_usrmerge_hint_exempts_filesystem() {
        let tmp = tempdir().unwrap();
        let spec_path = write_spec(
            tmp.path(),
            "stage1-core",
            r#"
[closure]
name = "stage1-core"
[[seeds]]
name         = "filesystem"
upstream     = "https://example.invalid/filesystem.tar.xz"
recipe_path  = "/abs/path/to/filesystem-recipe"
"#,
        );
        let spec = ClosureSpec::parse(&spec_path).unwrap();
        let socket = tmp.path().join("d.sock");
        let log_path = tmp.path().join("attempt.log");
        std::fs::write(
            &log_path,
            "=== phase: install ===\nln -s usr/bin    /build/staging/make/bin\nln -s usr/lib    /build/staging/make/lib64\n",
        )
        .unwrap();
        let job_with_log = format!(
            r#"{{"id":"01KJB000000000000000000000","run_id":"01KAB000000000000000000000",
                  "recipe":"filesystem","state":"succeeded","artifacts":[],
                  "log_path":"{}"}}"#,
            log_path.display(),
        );
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&job_with_log),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        let _ = seed_curated_classification_rule(
            &runner.journal,
            "non-usr-merge-install-path",
            r#"{"verdict":"pass","log_scope":"install","match_kind":"regex","pattern":"staging/[a-z]+/(?:lib(?:32|64|exec)?|s?bin)\\b"}"#,
            r#"{"emit_patch_hint":{"summary":"non-/usr install","detail":"recipe needs FHS fix"}}"#,
        );
        match runner.run_once().unwrap() {
            Step::Proposed { .. } => {}
            other => panic!("expected Proposed (filesystem is exempt), got {other:?}"),
        }
    }
}
