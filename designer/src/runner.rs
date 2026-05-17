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

use autobuilder_api::{ArtifactRef, BuildMode, JobState};
use serde_json::json;

use crate::config::Config;
use crate::dispatcher::DispatcherClient;
use crate::error::Error;
use crate::id::{BlockId, ClosureId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::manifest_scan;
use crate::model::{
    AttemptVerdict, BlockKind, SuggestionConfidence, SuggestionSource, TargetState,
};
use crate::rows::{NewAttempt, NewBlock, NewProposal, NewSeedSuggestion, Target};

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
}

/// Counters across a multi-step `run_until_idle`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub iterations: u32,
    pub proposed: u32,
    pub failed: u32,
    pub need_recipe_path: u32,
}

/// Polling cadence + per-build wait budget. Driven from `Config`
/// but overridable in tests.
#[derive(Debug, Clone)]
pub struct LoopParams {
    pub poll_interval: Duration,
    pub per_build_budget: Duration,
}

impl Default for LoopParams {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(2),
            per_build_budget: Duration::from_secs(60 * 30),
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
    pub fn run_once(&self) -> Result<Step, Error> {
        let Some((closure_id, target)) = self.pick_next_target()? else {
            return Ok(Step::Idle);
        };
        self.process_target(&closure_id, &target)
    }

    /// Loop until every active closure runs dry. Stops on any error
    /// from a journal write; transient dispatcher errors are mapped
    /// to a `novel_failure` block on the target and the loop
    /// continues.
    pub fn run_until_idle(&self) -> Result<RunSummary, Error> {
        let mut summary = RunSummary::default();
        loop {
            match self.run_once()? {
                Step::Idle => return Ok(summary),
                Step::Proposed { .. } => summary.proposed += 1,
                Step::Failed { .. } => summary.failed += 1,
                Step::NeedRecipePath { .. } => summary.need_recipe_path += 1,
            }
            summary.iterations += 1;
        }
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
        poll_interval: Duration,
        tick: Duration,
    ) -> Result<RunSummary, Error> {
        let mut summary = RunSummary::default();
        loop {
            if crate::wake::should_exit() {
                return Ok(summary);
            }
            // Drain any pending wake before iterating; otherwise
            // we might immediately fall into the sleep below
            // without acting on a signal that fired while we were
            // already busy.
            let _ = crate::wake::take_wake();
            let local = self.run_until_idle()?;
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
        for (cid, _name) in closures {
            if let Some(t) = self.journal.next_pending_target(&cid)? {
                return Ok(Some((cid, t)));
            }
        }
        Ok(None)
    }

    /// Drive one target through the full per-attempt flow. Pure
    /// function of journal + dispatcher; the only side effects on
    /// the wider system are dispatcher API calls.
    fn process_target(
        &self,
        _closure_id: &ClosureId,
        target: &Target,
    ) -> Result<Step, Error> {
        // targets.recipe_path is now the source of truth -- the
        // closure loader populates it from seed.recipe_path at load
        // time, and `designer add-seed` writes it directly. The
        // closure.toml on disk is intent (committed); the journal
        // is iteration state (mutable).
        let recipe_path = match target.recipe_path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => return self.surface_missing_recipe_path(target),
        };

        // Move to building, insert attempts row.
        self.journal
            .advance_target_state(&target.id, TargetState::Building)?;
        self.journal.bump_attempts_used(&target.id)?;
        let attempt_id = self.journal.insert_attempt(&NewAttempt {
            target_id: target.id.clone(),
            parent_id: None,
            recipe_path: recipe_path.to_string_lossy().into_owned(),
            mutation: json!({
                "source": "operator-provided",
                "recipe_path": recipe_path.to_string_lossy(),
            })
            .to_string(),
            rule_id: None,
            budget_class: Some("default".into()),
        })?;

        // Dispatch + wait.
        let dispatch_result = self.dispatch_and_wait(&recipe_path);

        match dispatch_result {
            Ok((verdict, run_id_str, error_excerpt, artifacts)) => {
                self.journal.attempt_set_run_id(&attempt_id, &run_id_str)?;
                self.journal.attempt_finish(
                    &attempt_id,
                    verdict,
                    error_excerpt.as_deref(),
                    None,
                )?;
                if verdict == AttemptVerdict::Pass {
                    let proposal_id = self.journal.propose_promotion(&NewProposal {
                        target_id: target.id.clone(),
                        winning_attempt_id: attempt_id.clone(),
                        rationale: format!(
                            "1 attempt; operator-provided recipe at {} passed scratch build (run {})",
                            recipe_path.display(),
                            run_id_str,
                        ),
                    })?;
                    self.journal
                        .advance_target_state(&target.id, TargetState::Proposed)?;
                    // Best-effort manifest scan: each Pass artifact's
                    // [deps.requires] becomes a ClosureExpand seed
                    // suggestion (dedup'd against existing targets +
                    // pending suggestions). Failures here don't
                    // unwind the Pass; they're logged via the
                    // returned Vec<Error> being ignored.
                    let _ = self.scan_artifacts_for_deps(
                        target,
                        &attempt_id,
                        &artifacts,
                    );
                    Ok(Step::Proposed {
                        target_id: target.id.clone(),
                        proposal_id,
                    })
                } else {
                    let block_id = self.journal.open_block(&NewBlock {
                        target_id: Some(target.id.clone()),
                        closure_id: None,
                        kind: BlockKind::NovelFailure,
                        summary: format!(
                            "scratch build of {} failed ({verdict:?})",
                            target.name
                        ),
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
            Err(e) => {
                // Dispatcher itself errored before we got a terminal
                // verdict. Mark the attempt as "error" and surface a
                // block so the operator can investigate without
                // crashing the loop.
                let _ = self.journal.attempt_finish(
                    &attempt_id,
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
        }
    }

    fn dispatch_and_wait(
        &self,
        recipe_path: &Path,
    ) -> Result<(AttemptVerdict, String, Option<String>, Vec<ArtifactRef>), Error> {
        let run = self.dispatcher.submit_scratch(
            recipe_path,
            &self.config.scratch_stage_repo,
            BuildMode::Release,
        )?;
        let jobs = self.dispatcher.list_jobs_for_run(&run.id)?;
        let job = jobs.into_iter().next().ok_or_else(|| Error::DispatcherProtocol(
            format!("run {} reports no jobs", run.id.as_str()),
        ))?;
        let final_job = self.dispatcher.wait_for_job_done(
            &job.id,
            self.params.poll_interval,
            self.params.per_build_budget,
        )?;
        let verdict = job_state_to_verdict(final_job.state);
        let excerpt = if verdict == AttemptVerdict::Pass {
            None
        } else {
            Some(format!(
                "job {} ended in state {:?}",
                final_job.id.as_str(),
                final_job.state
            ))
        };
        Ok((
            verdict,
            run.id.as_str().to_string(),
            excerpt,
            final_job.artifacts,
        ))
    }

    /// Scan each artifact's published `pkg-meta` for `[deps.requires]`
    /// entries and insert a `ClosureExpand`-source seed suggestion
    /// per unique name. No-op when `scratch_stage_repo_root` isn't
    /// configured or a manifest is missing on disk (best-effort).
    /// Dedups against existing targets in the same closure and any
    /// pending suggestion for the same name.
    fn scan_artifacts_for_deps(
        &self,
        target: &Target,
        attempt_id: &crate::id::AttemptId,
        artifacts: &[ArtifactRef],
    ) -> Result<u32, Error> {
        let Some(root) = self.config.scratch_stage_repo_root.as_deref() else {
            return Ok(0);
        };
        let root = Path::new(root);
        let mut inserted: u32 = 0;
        let mut seen_in_this_run: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for artifact in artifacts {
            let meta_path = manifest_scan::pkg_meta_path(root, artifact);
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
                if self.journal.pending_suggestion_exists_for_name(&name)? {
                    continue;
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
                })?;
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    fn surface_missing_recipe_path(&self, target: &Target) -> Result<Step, Error> {
        let block_id = self.journal.open_block(&NewBlock {
            target_id: Some(target.id.clone()),
            closure_id: None,
            kind: BlockKind::DepInferenceUncertain,
            summary: format!(
                "seed {:?} has no recipe_path and designer cannot generate recipes yet",
                target.name
            ),
            detail: format!(
                "Add `recipe_path = \"/abs/path/to/recipe/dir\"` to this seed in the closure \
                 spec, or wait for the designer recipe generator to land. Upstream URL on file: \
                 {}",
                target.upstream
            ),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        })?;
        Ok(Step::NeedRecipePath {
            target_id: target.id.clone(),
            block_id,
        })
    }

}

/// Map dispatcher's [`JobState`] terminal values to attempt verdicts.
/// Coarse mapping today; the autobuilder-classify-driven verdict
/// arrives once the classifier integration lands.
pub fn job_state_to_verdict(state: JobState) -> AttemptVerdict {
    match state {
        JobState::Succeeded => AttemptVerdict::Pass,
        JobState::Failed => AttemptVerdict::FailCompile,
        JobState::Skipped => AttemptVerdict::FailClassify,
        JobState::Cancelled => AttemptVerdict::Error,
        JobState::Pending | JobState::Running => AttemptVerdict::Error, // shouldn't happen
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
                "summary": {{"layers_total":1,"layers_done":0,"recipes_total":1,"recipes_ok":0,"recipes_fail":0,"recipes_skip":0}},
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
                "layer": 0,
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
                "layer": 0,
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
                "layer": 0,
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

    fn stub(socket: PathBuf, responses: Vec<&'static [u8]>) -> Receiver<Vec<u8>> {
        let (tx, rx) = sync_channel::<Vec<u8>>(responses.len().max(1));
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            for resp in responses {
                let (mut conn, _) = listener.accept().unwrap();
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
                let _ = tx.send(buf[..read].to_vec());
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
        let _cid = crate::closure::load_to_journal(&journal, spec, &spec_path).unwrap();
        Runner {
            journal,
            dispatcher: DispatcherClient::new(socket, "tok"),
            dirs,
            config: Config {
                dispatcher_socket: socket.to_string_lossy().into(),
                scratch_stage_repo: "stage-dev".into(),
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
            },
            params: LoopParams {
                poll_interval: Duration::from_millis(5),
                per_build_budget: Duration::from_secs(5),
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
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
            },
            params: LoopParams::default(),
        };
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
        let summary = runner.run_until_idle().unwrap();
        assert_eq!(summary, RunSummary::default());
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
    fn seed_without_recipe_path_opens_dep_inference_block() {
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
                assert_eq!(block.kind, BlockKind::DepInferenceUncertain);
                let target = runner.journal.get_target(&target_id).unwrap().unwrap();
                assert_eq!(target.state, TargetState::Blocked);
                let attempts = runner.journal.list_attempts_for_target(&target_id).unwrap();
                assert!(attempts.is_empty(), "no dispatch -> no attempt row");
            }
            other => panic!("expected NeedRecipePath, got {other:?}"),
        }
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
        let _cid = crate::closure::load_to_journal(&journal, &spec, &spec_path).unwrap();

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
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
            },
            params: LoopParams {
                poll_interval: Duration::from_millis(5),
                per_build_budget: Duration::from_secs(5),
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
        let cid = crate::closure::load_to_journal(&journal, &spec, &spec_path).unwrap();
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
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
            },
            params: LoopParams::default(),
        };
        assert_eq!(runner.run_once().unwrap(), Step::Idle);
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
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
            },
            params: LoopParams::default(),
        };
        let summary = runner
            .run_watch(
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
                scratch_stage_repo_root: None,
                dispatcher_token: TokenSource::Inline { token: "tok".into() },
                max_parallel_targets: 1,
                explore_budget: ExploreBudget::default(),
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
                std::time::Duration::from_secs(60),
                std::time::Duration::from_millis(10),
            )
            .unwrap();
        h.join().unwrap();
        // Must have exited well before the 60s poll interval.
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        crate::wake::reset_flags_for_test();
    }

    /// Write a minimal pkg-meta TOML with one require: `<dep>/main`,
    /// using the same shape as test-corpus/manifests/happy/01-minimal.
    fn write_pkg_meta_with_one_dep(path: &Path, dep_name: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let body = format!(
            r#"[package]
name    = "m4"
subpkg  = "main"
version = "1.4.19"
release = 1
arch    = "x86_64"

[payload]
sha256    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
size      = 0
algorithm = "tar.zst"

[deps.requires]
"{dep_name}/main" = "*"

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
        let stage_root = tmp.path().join("stage");
        // Pre-stage a pkg-meta the runner will scan after Pass.
        let meta_path = stage_root
            .join("pkgs/m4/main/1.4.19/1/x86_64/pkg-meta");
        write_pkg_meta_with_one_dep(&meta_path, "readline");
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "main", "1.4.19", 1, "x86_64",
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
        assert_eq!(pending.len(), 1, "exactly one suggestion expected");
        assert_eq!(pending[0].name, "readline");
        assert_eq!(pending[0].source_kind, SuggestionSource::ClosureExpand);
    }

    #[test]
    fn pass_without_stage_root_skips_scan() {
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
                    "succeeded", "m4", "main", "1.4.19", 1, "x86_64",
                )),
            ],
        );
        let runner = make_runner(tmp.path(), &spec, spec_path, &socket);
        // No scratch_stage_repo_root set -> manifest path disabled.
        let _ = runner.run_once().unwrap();
        let pending = runner
            .journal
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        assert!(pending.is_empty());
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
            &stage_root.join("pkgs/m4/main/1.4.19/1/x86_64/pkg-meta"),
            "readline", // already a target in this closure -> skipped
        );
        let _ = stub(
            socket.clone(),
            vec![
                accepted_with(&sample_run("01KAB000000000000000000000")),
                ok_with(&sample_job("running")),
                ok_with(&sample_job_single_with_artifact(
                    "succeeded", "m4", "main", "1.4.19", 1, "x86_64",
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
}
