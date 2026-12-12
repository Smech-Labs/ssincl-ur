//! Operator-driven promotion of an approved proposal into a canonical registry: gates, write, commit, flush.
//! See "Promotion ceremony" and "Promotion commits" in docs/components/designer.md.

use registry_layout::RegistryLayout;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::commit_msg;
use crate::config::{GitMode, RegistrySet};
use crate::error::Error;
use crate::id::{ClosureId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::Target;
use crate::model::{ProposalState, TargetState};

/// Refuses (ConfigInvalid) when the closure names a registry the topology does not list: refuse, don't guess.
pub fn resolve_registry_for_proposal(
    journal: &Journal,
    set: &RegistrySet,
    proposal_id: &ProposalId,
) -> Result<(PathBuf, String), Error> {
    let proposal = journal
        .get_proposal(proposal_id)?
        .ok_or(Error::JournalInconsistent("promote: proposal not found"))?;
    let target = journal
        .get_target(&proposal.target_id)?
        .ok_or(Error::JournalInconsistent("promote: proposal target row missing"))?;
    let closure = journal
        .get_closure(&target.closure_id)?
        .ok_or(Error::JournalInconsistent("promote: target closure row missing"))?;
    resolve_registry_for_closure(set, &closure)
}

/// Split out so a closure-scoped flush resolves the destination without going through a proposal.
pub fn resolve_registry_for_closure(
    set: &RegistrySet,
    closure: &crate::rows::Closure,
) -> Result<(PathBuf, String), Error> {
    let closure_registry = closure.registry.as_deref();
    let name = set.name_for(closure_registry).ok_or_else(|| Error::ConfigInvalid {
        field: "closure.registry",
        reason: match closure_registry {
            Some(r) => format!(
                "closure registry {r:?} names no registry in the dispatcher topology; \
                 add it there or re-file the closure"
            ),
            None => "no canonical registry resolved: the dispatcher topology lists none, \
                     or several and config.toml's default_registry names none of them"
                .to_string(),
        },
    })?;
    let root = set
        .root_by_name(name)
        .expect("name_for guarantees the name resolves to a root")
        .to_path_buf();
    Ok((root, name.to_string()))
}

/// Filesystem context for the store-reading gates; no `data_dirs` or empty `stage_roots` skips them,
/// as the ABI cascade seeding no-ops on an unconfigured stage repo.
#[derive(Clone, Copy)]
pub struct AbiGate<'a> {
    pub data_dirs: Option<&'a DataDirs>,
    pub stage_roots: &'a [PathBuf],
    /// Repos whose floor chain reaches the target's: a dropped soname strands consumers up here.
    pub upper_roots: &'a [PathBuf],
    /// The floor chain is missing because the topology could not be read, so an unmet require is
    /// reported as that, not blamed on the candidate.
    pub topology_unavailable: bool,
    /// Passed in, never resolved from the environment, so a real journal cannot change what tests do.
    pub malware_journal_dir: Option<&'a Path>,
    /// Defaults true: absence must not disable a security gate.
    pub malware_enabled: bool,
    /// Already `None` when the registry's primary repo has `watch_cve` off. See [`crate::cve_gate`].
    pub cve_journal: Option<&'a Path>,
    /// Defaults true, like `malware_enabled`. See [`refuse_on_dirty_builder`].
    pub refuse_dirty_builder: bool,
    /// Prebuilt rustlib walk of these same `stage_roots`, amortized across a closure-wide preview;
    /// a cache, never an override. `None` -> the gate walks itself.
    pub rustlib_overlay: Option<&'a crate::abi_index::RustlibScan>,
    /// Prebuilt soname walk of `stage_roots`, on the same terms as `rustlib_overlay`.
    pub soname_overlay: Option<&'a crate::abi_index::SonameOverlay>,
    /// Prebuilt resolution index of `stage_roots`, on the same terms as `rustlib_overlay`.
    pub resolution_index: Option<&'a crate::abi_index::ResolutionIndex>,
    /// Prebuilt index of this closure's Accepted members (never the candidate): building it per
    /// candidate made the closure-wide preview quadratic.
    pub accepted_siblings: Option<&'a crate::abi_index::ResolutionIndex>,
    /// Soname provides of the same accepted members, on the terms of `accepted_siblings`.
    pub accepted_sibling_sonames: Option<&'a std::collections::BTreeMap<String, Option<String>>>,
}

impl Default for AbiGate<'_> {
    fn default() -> Self {
        Self {
            data_dirs: None,
            stage_roots: &[],
            upper_roots: &[],
            topology_unavailable: false,
            malware_journal_dir: None,
            cve_journal: None,
            malware_enabled: true,
            refuse_dirty_builder: true,
            rustlib_overlay: None,
            soname_overlay: None,
            resolution_index: None,
            accepted_siblings: None,
            accepted_sibling_sonames: None,
        }
    }
}

/// Commit mode and identities; designer-side because registry-git is deliberately ignorant of tokens and config.
#[derive(Clone, Copy)]
pub struct GitCommit<'a> {
    pub mode: GitMode,
    /// Registry name, recorded on the promotion intent rows so a
    /// recovery sweep knows which repository to look in.
    pub registry: &'a str,
    /// Commit author: the human who approved, from their token.
    pub approver: &'a registry_git::Identity,
    /// The token subject behind that name, recorded alongside it so the
    /// audit trail does not depend on the name being unique.
    pub approver_sub: &'a str,
    /// Commit committer: this designer instance.
    pub committer: &'a registry_git::Identity,
}

/// `From<AbiGate>` keeps no-git call sites at `git: None`.
pub struct PromoteCtx<'a> {
    pub gate: AbiGate<'a>,
    pub git: Option<&'a GitCommit<'a>>,
}

impl<'a> From<AbiGate<'a>> for PromoteCtx<'a> {
    fn from(gate: AbiGate<'a>) -> Self {
        Self { gate, git: None }
    }
}

impl<'a> From<(AbiGate<'a>, &'a GitCommit<'a>)> for PromoteCtx<'a> {
    fn from((gate, git): (AbiGate<'a>, &'a GitCommit<'a>)) -> Self {
        Self { gate, git: Some(git) }
    }
}

/// What `promote_proposal` actually did. The TUI uses this to
/// compose its flash line so the operator sees each side effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromoteOutcome {
    /// The caller fires the landing dispatch, so a dispatcher hiccup cannot undo the promotion.
    pub promoted_name: String,
    pub dest_dir: PathBuf,
    pub files_copied: usize,
    pub registry_updated: bool,
    /// Always true on success -- promote_proposal returns Err
    /// before mutating the journal if any earlier step fails.
    pub proposal_approved: bool,
    /// Always true on success.
    pub target_promoted: bool,
    /// Acceptance only staged the target; nothing reached canonical and no landing dispatch is due.
    pub staged: bool,
    /// Only a stage-mode hold waits on the operator alone, so the reason is surfaced.
    pub staged_reason: Option<String>,
    /// Cascade members flushed with `promoted_name`; convergence rebuilds them, so no landing dispatch each.
    pub also_flushed: Vec<String>,
    /// `None` when staged or when the registry does not commit.
    pub commit: Option<registry_git::Sha>,
}

/// Accept, then flush to canonical once the ABI cascade set is complete (a standalone recipe is its
/// own set). See docs/design/abi-rebuild.md "Promotion model".
pub fn promote_proposal<'a>(
    journal: &Journal,
    canonical_root: &Path,
    proposal_id: &ProposalId,
    decided_by: &str,
    note: Option<&str>,
    ctx: impl Into<PromoteCtx<'a>>,
) -> Result<PromoteOutcome, Error> {
    accept_or_flush(journal, canonical_root, proposal_id, decided_by, note, None, ctx)
}

/// `abi_override` bypasses the dependents-first cascade gate; its reason is recorded on the note.
pub fn accept_or_flush<'a>(
    journal: &Journal,
    canonical_root: &Path,
    proposal_id: &ProposalId,
    decided_by: &str,
    note: Option<&str>,
    abi_override: Option<&str>,
    ctx: impl Into<PromoteCtx<'a>>,
) -> Result<PromoteOutcome, Error> {
    let ctx = ctx.into();
    check_promotion_gates(journal, canonical_root, proposal_id, abi_override, ctx.gate)?;

    // Phase one: approve this recipe and stage it. The note carries the
    // override reason when present so the bypass is auditable.
    let decision_note = match abi_override {
        Some(reason) => Some(format!(
            "{}[abi-override: {reason}]",
            note.map(|n| format!("{n} ")).unwrap_or_default()
        )),
        None => note.map(str::to_string),
    };
    let target = journal.accept_proposal_advancing_target(
        proposal_id,
        decided_by,
        decision_note.as_deref(),
    )?;

    // Stage mode defers only the canonical write; every gate above already ran. See docs/design/staged-promotion.md.
    if closure_stage_mode(journal, &target.closure_id)? {
        return Ok(PromoteOutcome {
            promoted_name: target.name.clone(),
            dest_dir: PathBuf::new(),
            files_copied: 0,
            registry_updated: false,
            proposal_approved: true,
            target_promoted: false,
            staged: true,
            staged_reason: Some(format!(
                "closure '{}' is in stage mode; flush it to land the accumulated batch",
                journal
                    .get_closure(&target.closure_id)?
                    .map(|c| c.name)
                    .unwrap_or_default()
            )),
            also_flushed: Vec::new(),
            commit: None,
        });
    }
    let flush = match try_flush(journal, canonical_root, &target, ctx.git) {
        Ok(f) => f,
        // The flush rolled back, so the approval must not stand alone outside stage mode.
        Err(e) => {
            let outcome = match journal.undo_acceptance(proposal_id) {
                Ok(true) => "nothing was promoted and the approval was not recorded; \
                             the proposal is pending again"
                    .to_string(),
                Ok(false) => "the approval stands: a promotion commit may exist; a closure \
                              flush retries it and designer-run's reconcile resolves it"
                    .to_string(),
                Err(undo) => format!("the approval stands: taking it back failed ({undo})"),
            };
            return Err(match e {
                Error::Refused { gate, reason } => Error::Refused {
                    gate,
                    reason: format!("{reason}; {outcome}"),
                },
                e => Error::ConfigInvalid {
                    field: "promote",
                    reason: format!("{e}; {outcome}"),
                },
            });
        }
    };
    match flush {
        FlushResult::Staged(reason) => Ok(PromoteOutcome {
            promoted_name: target.name.clone(),
            dest_dir: PathBuf::new(),
            files_copied: 0,
            registry_updated: false,
            proposal_approved: true,
            target_promoted: false,
            staged: true,
            staged_reason: Some(reason),
            also_flushed: Vec::new(),
            commit: None,
        }),
        FlushResult::Flushed { primary, also } => Ok(PromoteOutcome {
            also_flushed: also,
            ..primary
        }),
    }
}

/// The read-only refusals of `accept_or_flush`, shared so the review preview cannot drift from the
/// gate; every gate must stay side-effect free, since this runs on page load.
pub fn check_promotion_gates(
    journal: &Journal,
    canonical_root: &Path,
    proposal_id: &ProposalId,
    abi_override: Option<&str>,
    gate: AbiGate,
) -> Result<Target, Error> {
    let proposal = journal
        .get_proposal(proposal_id)?
        .ok_or(Error::JournalInconsistent("promote: proposal not found"))?;
    if !matches!(proposal.state, ProposalState::Pending) {
        return Err(Error::Refused {
            gate: "proposal.state",
            reason: format!(
                "promote: proposal is already {}; only pending proposals can be promoted",
                proposal.state.as_str()
            ),
        });
    }
    let target = journal
        .get_target(&proposal.target_id)?
        .ok_or(Error::JournalInconsistent("promote: proposal target row missing"))?;
    let attempt = journal
        .get_attempt(&proposal.winning_attempt_id)?
        .ok_or(Error::JournalInconsistent("promote: winning attempt row missing"))?;

    if !canonical_root.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "canonical_recipes_root",
            reason: format!(
                "promote: canonical recipes root {} does not exist or is not a directory",
                canonical_root.display()
            ),
        });
    }
    let candidate_dir = PathBuf::from(&attempt.recipe_path);
    if !candidate_dir.is_dir() {
        return Err(Error::Refused {
            gate: "attempt.recipe_path",
            reason: format!(
                "promote: winning attempt's recipe_path {} is not a directory",
                candidate_dir.display()
            ),
        });
    }
    // An in-place edit after the build would promote bytes never built or reviewed. See migration 0018.
    refuse_on_content_drift(journal, &attempt, &candidate_dir)?;
    // A recipe with no build_deps builds against the host and fabricates FHS dirs the baseline owns.
    check_required_closure_guard(&candidate_dir, canonical_root)?;
    // Runs on the candidate with its own sidecars; warnings do not block.
    refuse_on_lint_errors(&candidate_dir)?;
    // No row for (name, source sha-set) means never scanned or scanned at another version.
    refuse_without_license_scan(journal, &target.name, &candidate_dir)?;
    // A criterion that passes when it did not run is not a criterion. See docs/design/malware.md.
    refuse_without_malware_scan(
        gate.malware_journal_dir.filter(|_| gate.malware_enabled),
        &target.name,
        &candidate_dir,
    )?;
    // CVE gate: a version change must land on a clean or reviewed CVE
    // group. A same-version rebuild passes; see crate::cve_gate.
    refuse_on_cve_version_change(gate.cve_journal, canonical_root, &target.name, &candidate_dir)?;
    // A same-major interface gap is invisible to the capability graph, so no override. See docs/design/abi-rebuild.md.
    let candidate = candidate_store(journal, &target, &gate)?;
    refuse_on_unreadable_manifests(&target.name, candidate.as_ref())?;
    // A build from a tree nobody can reconstruct defeats reproducibility-as-recovery.
    refuse_on_dirty_builder(gate.refuse_dirty_builder, &target.name, candidate.as_ref())?;
    refuse_on_unsatisfied_soname_abi(journal, &target, gate, candidate.as_ref())?;
    // Every require must have some provider once landed (git and texinfo once required private perl modules).
    refuse_on_unsatisfiable_requires(journal, &target, gate, candidate.as_ref())?;
    // Upward: a crate republished at a new hash strands every consumer of the old one, in this closure or not.
    refuse_on_stranded_rustlib_consumers(journal, &target, gate, abi_override, candidate.as_ref())?;
    // Upward for a dropped soname: catches consumers the runner's cascade could not seed.
    refuse_on_stranded_soname_consumers(journal, &target, gate, abi_override, candidate.as_ref())?;

    // A soname-bumping dependency lands last, after every in-closure dependent passed its own review.
    let consumers = cascade_consumers(journal, &target.closure_id, &target.name)?;
    if abi_override.is_none() {
        let pending: Vec<String> = consumers
            .iter()
            .filter(|c| !matches!(c.state, TargetState::Accepted | TargetState::Promoted))
            .map(|c| c.name.clone())
            .collect();
        if !pending.is_empty() {
            return Err(Error::Refused {
                gate: "abi-cascade",
                reason: format!(
                    "accept refused: '{}' bumps an ABI and {} dependent(s) have not been \
                     accepted yet: {}. Review and accept each dependent's rebuild first, then \
                     accept '{}' -- the whole set then promotes atomically. To strand a \
                     dependent deliberately, re-run with --abi-override <reason>.",
                    target.name,
                    pending.len(),
                    pending.join(", "),
                    target.name,
                ),
            });
        }
    }

    Ok(target)
}

/// A missing closure row is "not staging": refusing mid-promote would strand an approved proposal.
fn closure_stage_mode(journal: &Journal, closure_id: &ClosureId) -> Result<bool, Error> {
    Ok(journal.get_closure(closure_id)?.is_some_and(|c| c.stage_mode))
}

/// A staged member the flush deliberately did not write, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldMember {
    pub name: String,
    pub reason: String,
}

/// What `flush_closure` wrote to canonical.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlushOutcome {
    /// Members written to canonical and advanced to `Promoted`, in the
    /// order they were flushed (cascade dependencies before consumers).
    pub flushed: Vec<String>,
    /// Staged members left `Accepted` because their ABI-cascade
    /// dependency is in this closure but is not part of this batch.
    pub held: Vec<HeldMember>,
    pub registry_updated: bool,
    pub files_copied: usize,
    /// The commit this flush landed as, when the registry commits.
    pub commit: Option<registry_git::Sha>,
}

/// All-or-nothing flush of a stage-mode closure; only the content-drift gate re-runs, since a
/// waiting candidate can be edited. See docs/design/staged-promotion.md.
pub fn flush_closure(
    journal: &Journal,
    canonical_root: &Path,
    closure_id: &ClosureId,
    git: Option<&GitCommit>,
) -> Result<FlushOutcome, Error> {
    let all = journal.all_targets_in_closure(closure_id)?;
    let staged: Vec<Target> = all
        .iter()
        .filter(|t| matches!(t.state, TargetState::Accepted))
        .cloned()
        .collect();
    if staged.is_empty() {
        return Ok(FlushOutcome::default());
    }

    let mut drifted = Vec::new();
    let mut ready = Vec::new();
    for t in staged {
        match member_drift(journal, &t)? {
            Some(reason) => drifted.push(HeldMember { name: t.name.clone(), reason }),
            None => ready.push(t),
        }
    }
    // A drifted member counts as undecided, so its plan and its cascade
    // consumers are held with it.
    let view: Vec<Target> = all
        .iter()
        .map(|t| {
            let mut t = t.clone();
            if drifted.iter().any(|d| d.name == t.name) {
                t.state = TargetState::Proposed;
            }
            t
        })
        .collect();
    let (members, mut held) = partition_flushable(&ready, &view);
    held.extend(drifted);
    held.sort_by(|a, b| a.name.cmp(&b.name));
    if members.is_empty() {
        return Ok(FlushOutcome {
            held,
            ..Default::default()
        });
    }

    let written = write_and_promote(journal, canonical_root, &members, git)?;
    Ok(FlushOutcome {
        flushed: written.members.iter().map(|m| m.name.clone()).collect(),
        held,
        registry_updated: written.members.iter().any(|m| m.registry_updated),
        files_copied: written.members.iter().map(|m| m.files_copied).sum(),
        commit: written.commit,
    })
}

/// A promotion that is going to commit: the repository, the head it
/// starts from, and the paths it will stage.
struct OpenCommit<'a> {
    repo: registry_git::Repo,
    head: registry_git::Head,
    /// Registry-root-relative, in a stable order so two runs over the
    /// same set produce the same commit.
    paths: Vec<PathBuf>,
    git: &'a GitCommit<'a>,
}

/// `None` when the registry does not commit; `required` with no repository is an error, since its
/// history may have no gaps.
fn open_commit<'a>(
    journal: &Journal,
    canonical_root: &Path,
    members: &[Target],
    git: Option<&'a GitCommit<'a>>,
) -> Result<Option<OpenCommit<'a>>, Error> {
    let Some(git) = git.filter(|g| !matches!(g.mode, GitMode::Off)) else {
        return Ok(None);
    };
    let repo = match registry_git::Repo::discover(canonical_root).map_err(git_err)? {
        Some(r) => r,
        None => {
            if matches!(git.mode, GitMode::Required) {
                return Err(Error::ConfigInvalid {
                    field: "registry.git",
                    reason: format!(
                        "registry '{}' is git = \"required\" but {} is not inside a git \
                         repository; init one, or set git = \"auto\"",
                        git.registry,
                        canonical_root.display()
                    ),
                });
            }
            return Ok(None);
        }
    };

    let mut paths: Vec<PathBuf> = members
        .iter()
        .map(|t| PathBuf::from("recipes").join(&t.name))
        .collect();
    paths.sort();
    paths.push(PathBuf::from("registry.toml"));

    // An in-tree baseline builds in place, so its dirty destination is the content being promoted.
    let exempt: Vec<PathBuf> = members
        .iter()
        .filter(|t| {
            t.recipe_path
                .as_deref()
                .map(PathBuf::from)
                .is_some_and(|c| same_dir(&c, &canonical_root.recipe_dir(&t.name)))
        })
        .map(|t| PathBuf::from("recipes").join(&t.name))
        .collect();

    let head = repo
        .preflight(&as_refs(&paths), &as_refs(&exempt))
        .map_err(git_err)?;

    // Written before the commit: a trailer cannot prove a human decision, anyone can write one.
    let intents = members
        .iter()
        .map(|t| {
            let proposal = journal
                .approved_proposal_for_target(&t.id)?
                .ok_or_else(|| Error::ConfigInvalid {
                    field: "proposals",
                    reason: format!(
                        "target '{}' is accepted but carries no approved proposal to commit",
                        t.name
                    ),
                })?;
            Ok((t.id.clone(), proposal.id))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    journal.begin_promotions(&intents, git.registry, head.sha.as_str())?;

    Ok(Some(OpenCommit { repo, head, paths, git }))
}

impl OpenCommit<'_> {
    /// A commit whose blobs do not read back as the disk content is taken back off the branch.
    fn commit(
        &self,
        journal: &Journal,
        canonical_root: &Path,
        members: &[Target],
    ) -> Result<registry_git::Sha, CommitFailure> {
        let facts = members
            .iter()
            .map(|t| commit_msg::gather(journal, t, &canonical_root.recipe_dir(&t.name)))
            .collect::<Result<Vec<_>, Error>>()
            .map_err(CommitFailure::NotLanded)?;
        let approver = format!(
            "{} <{}>",
            self.git.approver.name, self.git.approver.email
        );
        let message = commit_msg::message(&facts, &approver, self.git.approver_sub);
        let contributor = commit_msg::author(&facts)
            .map(|c| registry_git::Identity::new(c.name.clone(), c.email.clone()));
        let author = contributor.as_ref().unwrap_or(self.git.approver);

        // The decision's date, not the clock's, so a replay reproduces the same commit object.
        let when = registry_git::Timestamp::new(decided_at(journal, members))
            .map_err(|e| CommitFailure::NotLanded(git_err(e)))?;
        let paths = as_refs(&self.paths);
        let sha = self
            .repo
            .commit(
                &paths,
                &message,
                author,
                self.git.committer,
                &when,
                &self.head,
            )
            .map_err(|e| match e {
                registry_git::Error::Landed { sha, reason } => CommitFailure::Landed { sha, reason },
                e => CommitFailure::NotLanded(git_err(e)),
            })?;
        if let Err(verify) = self.repo.verify_tree(&sha, &paths) {
            return Err(match self.undo(&sha) {
                Ok(()) => CommitFailure::NotLanded(git_err(verify)),
                Err(undo) => CommitFailure::Landed {
                    sha,
                    reason: format!("{verify}; taking it back failed: {undo}"),
                },
            });
        }
        Ok(sha)
    }

    fn undo(&self, sha: &registry_git::Sha) -> Result<(), Error> {
        self.repo
            .undo_ref(sha, &self.head, &as_refs(&self.paths))
            .map_err(git_err)
    }
}

/// Why a promotion commit failed, and whether it is on the branch anyway.
enum CommitFailure {
    NotLanded(Error),
    Landed { sha: registry_git::Sha, reason: String },
}

/// The latest member approval: a batch lands when its last member was decided.
fn decided_at(journal: &Journal, members: &[Target]) -> String {
    members
        .iter()
        .filter_map(|t| journal.approved_proposal_for_target(&t.id).ok().flatten())
        .filter_map(|p| p.decided_at)
        .max()
        .unwrap_or_else(crate::journal::now_rfc3339)
}

fn as_refs(paths: &[PathBuf]) -> Vec<&Path> {
    paths.iter().map(PathBuf::as_path).collect()
}

fn git_err(e: registry_git::Error) -> Error {
    Error::ConfigInvalid {
        field: "registry.git",
        reason: e.to_string(),
    }
}

/// One member's share of a canonical write.
struct MemberWrite {
    name: String,
    dest_dir: PathBuf,
    files_copied: usize,
    registry_updated: bool,
}

/// Everything one canonical write produced.
struct Written {
    members: Vec<MemberWrite>,
    commit: Option<registry_git::Sha>,
}

/// The single all-or-nothing canonical write for a lone accept, a cascade set and a staged flush.
/// No gate runs here; callers re-check `member_drift`. See docs/design/staged-promotion.md.
fn write_and_promote(
    journal: &Journal,
    canonical_root: &Path,
    members: &[Target],
    git: Option<&GitCommit>,
) -> Result<Written, Error> {
    if !canonical_root.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "canonical_recipes_root",
            reason: format!(
                "flush: canonical recipes root {} does not exist or is not a directory",
                canonical_root.display()
            ),
        });
    }

    // Every git refusal happens here, before a byte is written.
    let commit = open_commit(journal, canonical_root, members, git)?;
    // A failure before any commit exists leaves no commit to wait for, so
    // the intent rows go too and the acceptance can be taken back.
    let abort_intents = || {
        if commit.is_some() {
            for t in members {
                let _ = journal.abort_promotion(&t.id);
            }
        }
    };

    let registry_path = canonical_root.join("registry.toml");
    let registry_before = match fs::read(&registry_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            abort_intents();
            return Err(io_err("read registry.toml", &registry_path)(e));
        }
    };
    let rollback_dir = canonical_root.join(format!(".flush-rollback-{}", ulid::Ulid::new()));
    if let Err(e) = fs::create_dir_all(&rollback_dir) {
        abort_intents();
        return Err(io_err("create rollback dir", &rollback_dir)(e));
    }

    let mut ledger = RollbackLedger {
        rollback_dir,
        registry_path,
        registry_before,
        moved_aside: Vec::new(),
        created: Vec::new(),
    };

    let mut written = Vec::new();
    for t in members {
        match write_member(canonical_root, t, &mut ledger) {
            Ok((files_copied, registry_updated)) => written.push(MemberWrite {
                name: t.name.clone(),
                dest_dir: canonical_root.recipe_dir(&t.name),
                files_copied,
                registry_updated,
            }),
            Err(e) => {
                ledger.roll_back();
                abort_intents();
                return Err(e);
            }
        }
    }

    // The commit is the atomic point: it either exists or it does not,
    // and the journal advance below is what makes it official.
    let sha = match commit.as_ref().map(|c| c.commit(journal, canonical_root, members)) {
        Some(Ok(sha)) => Some(sha),
        Some(Err(CommitFailure::NotLanded(e))) => {
            ledger.roll_back();
            abort_intents();
            return Err(e);
        }
        // The branch holds what is on disk, so the tree stays as written
        // and the intent rows stay for the restart reconcile to finish.
        Some(Err(CommitFailure::Landed { sha, reason })) => {
            ledger.discard();
            return Err(Error::ConfigInvalid {
                field: "promotions",
                reason: format!(
                    "commit {sha} landed but the promotion failed ({reason}), and the \
                     commit could not be taken back. The canonical tree is AHEAD of the \
                     journal; restart resolves it from the promotion intent rows."
                ),
            });
        }
        None => None,
    };

    let ids: Vec<TargetId> = members.iter().map(|t| t.id.clone()).collect();
    if let Err(e) = journal.finish_promotions(&ids, sha.as_ref().map(|s| s.as_str())) {
        // Move the branch back, guarded so an operator commit in between is reported, not clobbered.
        if let (Some(open), Some(sha)) = (commit.as_ref(), sha.as_ref()) {
            if let Err(undo) = open.undo(sha) {
                ledger.discard();
                return Err(Error::ConfigInvalid {
                    field: "promotions",
                    reason: format!(
                        "commit {sha} landed but the journal advance failed ({e}), and the \
                         commit could not be taken back ({undo}). The canonical tree is \
                         AHEAD of the journal; restart resolves it from the promotion \
                         intent rows."
                    ),
                });
            }
        }
        ledger.roll_back();
        abort_intents();
        return Err(e);
    }
    ledger.discard();

    Ok(Written {
        members: written,
        commit: sha,
    })
}

/// Dependencies before the consumers seeded against them, otherwise by name; a consumer whose
/// in-closure dependency is neither promoted nor in this batch is held.
fn partition_flushable(staged: &[Target], all: &[Target]) -> (Vec<Target>, Vec<HeldMember>) {
    let staged_names: Vec<&str> = staged.iter().map(|t| t.name.as_str()).collect();
    let incomplete = incomplete_plans(all);
    let mut members = Vec::new();
    let mut held = Vec::new();
    for t in staged {
        if let Some(reason) = t.plan_id.as_deref().and_then(|p| incomplete.get(p)) {
            held.push(HeldMember { name: t.name.clone(), reason: reason.clone() });
            continue;
        }
        match cascade_dep_of(&t.upstream) {
            Some(dep_name) => match all.iter().find(|c| c.name == dep_name) {
                Some(dep)
                    if !matches!(dep.state, TargetState::Promoted)
                        && !staged_names.contains(&dep.name.as_str()) =>
                {
                    held.push(HeldMember {
                        name: t.name.clone(),
                        reason: format!(
                            "ABI dependency '{}' is in this closure and still {}; \
                             it must be accepted before this consumer can land",
                            dep.name,
                            dep.state.as_str()
                        ),
                    });
                }
                _ => members.push(t.clone()),
            },
            None => members.push(t.clone()),
        }
    }
    members.sort_by(|a, b| {
        let a_consumer = cascade_dep_of(&a.upstream).is_some();
        let b_consumer = cascade_dep_of(&b.upstream).is_some();
        a_consumer.cmp(&b_consumer).then_with(|| a.name.cmp(&b.name))
    });
    held.sort_by(|a, b| a.name.cmp(&b.name));
    (members, held)
}

/// Undecided plans mapped to their hold reason: a lock closure is all-or-none, since a subset publishes
/// rustlib requires nothing satisfies. Abandoned members are decisions and do not hold the plan.
fn incomplete_plans(all: &[Target]) -> std::collections::BTreeMap<String, String> {
    let mut total: std::collections::BTreeMap<&str, usize> = Default::default();
    let mut decided: std::collections::BTreeMap<&str, usize> = Default::default();
    let mut waiting: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
    for t in all {
        let Some(plan) = t.plan_id.as_deref() else {
            continue;
        };
        if matches!(t.state, TargetState::Abandoned) {
            continue;
        }
        *total.entry(plan).or_default() += 1;
        if matches!(t.state, TargetState::Accepted | TargetState::Promoted) {
            *decided.entry(plan).or_default() += 1;
        } else {
            waiting.entry(plan).or_default().push(t.name.as_str());
        }
    }
    total
        .into_iter()
        .filter_map(|(plan, n)| {
            let names = waiting.remove(plan)?;
            let have = decided.get(plan).copied().unwrap_or(0);
            let shown = names.len().min(5);
            let rest = names.len() - shown;
            let tail = if rest > 0 { format!(" and {rest} more") } else { String::new() };
            Some((
                plan.to_string(),
                format!(
                    "plan {plan} is {have}/{n} accepted; a lock closure lands all-or-none, so \
                     it is held until every member is decided -- still waiting on {}{tail}",
                    names[..shown].join(", "),
                ),
            ))
        })
        .collect()
}

/// Write one member into canonical, recording enough in `ledger` to
/// undo it. The journal is not touched.
fn write_member(
    canonical_root: &Path,
    target: &Target,
    ledger: &mut RollbackLedger,
) -> Result<(usize, bool), Error> {
    let candidate_dir = target
        .recipe_path
        .as_deref()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .ok_or_else(|| Error::ConfigInvalid {
            field: "target.recipe_path",
            reason: format!(
                "flush: target '{}' has no candidate recipe dir to promote",
                target.name
            ),
        })?;
    let dest_dir = canonical_root.recipe_dir(&target.name);
    // An in-place baseline's candidate IS the destination: moving it aside would move the source.
    if !same_dir(&candidate_dir, &dest_dir) {
        ledger.stash(&dest_dir, &target.name)?;
    }
    let files_copied = copy_recipe_tree(&candidate_dir, &dest_dir)?;
    canonicalize_recipe_in_place(&dest_dir)?;
    let registry_updated = ensure_registry_entry(&ledger.registry_path, &target.name)?;
    Ok((files_copied, registry_updated))
}

/// Same directory, or `candidate` inside `dest`: an in-place candidate.
fn same_dir(candidate: &Path, dest: &Path) -> bool {
    let (Ok(c), Ok(d)) = (fs::canonicalize(candidate), fs::canonicalize(dest)) else {
        return false;
    };
    c == d || c.starts_with(&d)
}

/// Pre-flush registry.toml plus each touched destination; a roll_back that cannot finish leaves
/// the rollback dir in place so a double failure is recoverable by hand.
struct RollbackLedger {
    rollback_dir: PathBuf,
    registry_path: PathBuf,
    registry_before: Option<Vec<u8>>,
    moved_aside: Vec<(PathBuf, PathBuf)>,
    created: Vec<PathBuf>,
}

impl RollbackLedger {
    fn stash(&mut self, dest_dir: &Path, name: &str) -> Result<(), Error> {
        if dest_dir.is_dir() {
            let aside = self.rollback_dir.join(name);
            fs::rename(dest_dir, &aside).map_err(io_err("move aside for rollback", dest_dir))?;
            self.moved_aside.push((dest_dir.to_path_buf(), aside));
        } else {
            self.created.push(dest_dir.to_path_buf());
        }
        Ok(())
    }

    fn roll_back(&self) {
        for dir in &self.created {
            let _ = fs::remove_dir_all(dir);
        }
        for (dest, aside) in &self.moved_aside {
            let _ = fs::remove_dir_all(dest);
            let _ = fs::rename(aside, dest);
        }
        match &self.registry_before {
            Some(bytes) => {
                let _ = fs::write(&self.registry_path, bytes);
            }
            None => {
                let _ = fs::remove_file(&self.registry_path);
            }
        }
        // Only reclaim the staging dir when every move-aside made it
        // home; otherwise it still holds the only copy of that content.
        if self.moved_aside.iter().all(|(dest, _)| dest.is_dir()) {
            let _ = fs::remove_dir_all(&self.rollback_dir);
        }
    }

    fn discard(&self) {
        let _ = fs::remove_dir_all(&self.rollback_dir);
    }
}

/// Whether accepting a target flushed a cascade set or merely staged it.
enum FlushResult {
    /// Nothing reached canonical; the reason tells a plan hold from an ABI-cascade one.
    Staged(String),
    /// `also` names the other members flushed in the same step.
    Flushed {
        primary: PromoteOutcome,
        also: Vec<String>,
    },
}

/// Decide whether the just-accepted `target` completes a cascade set,
/// and if so flush every ready member to canonical.
fn try_flush(
    journal: &Journal,
    canonical_root: &Path,
    target: &Target,
    git: Option<&GitCommit>,
) -> Result<FlushResult, Error> {
    // A planned set always waits for flush_closure, the path with a ledger: a partial lock closure
    // publishes rustlib requires nothing satisfies.
    if let Some(plan) = target.plan_id.as_deref() {
        let all = journal.all_targets_in_closure(&target.closure_id)?;
        return Ok(FlushResult::Staged(
            incomplete_plans(&all).remove(plan).unwrap_or_else(|| {
                format!("plan {plan} is fully accepted; flush the closure to land it atomically")
            }),
        ));
    }
    let consumers = cascade_consumers(journal, &target.closure_id, &target.name)?;
    if !consumers.is_empty() {
        // The accept gate guaranteed every consumer is Accepted or Promoted.
        let mut members = vec![target.clone()];
        members.extend(
            consumers
                .iter()
                .filter(|c| matches!(c.state, TargetState::Accepted))
                .cloned(),
        );
        return flushed(journal, canonical_root, &members, target, git);
    }
    // `target` has no dependents: it is either a cascade consumer or a
    // standalone recipe.
    if let Some(dep_name) = cascade_dep_of(&target.upstream) {
        if let Some(dep) = journal.target_by_name_in_closure(&target.closure_id, &dep_name)? {
            if !matches!(dep.state, TargetState::Promoted) {
                // Held until the dependency's acceptance drives the atomic flush.
                return Ok(FlushResult::Staged(format!(
                    "ABI dependency '{dep_name}' is in this closure and still {}; it lands \
                     first and flushes this consumer with it",
                    dep.state.as_str()
                )));
            }
        }
        // The dependency is already canonical (promoted, or absent from
        // this closure): no ordering hazard, flush the consumer alone.
    }
    flushed(journal, canonical_root, std::slice::from_ref(target), target, git)
}

/// Write `members` and report it as the just-accepted `target`'s
/// promotion, with the rest of the set named alongside.
fn flushed(
    journal: &Journal,
    canonical_root: &Path,
    members: &[Target],
    target: &Target,
    git: Option<&GitCommit>,
) -> Result<FlushResult, Error> {
    for t in members {
        if let Some(reason) = member_drift(journal, t)? {
            return Err(Error::Refused {
                gate: "attempt.recipe_digest",
                reason: format!("'{}': {reason}", t.name),
            });
        }
    }
    let written = write_and_promote(journal, canonical_root, members, git)?;
    let primary = written
        .members
        .iter()
        .find(|m| m.name == target.name)
        .ok_or(Error::JournalInconsistent("flush: accepted target missing from its own write"))?;
    let also = written
        .members
        .iter()
        .filter(|m| m.name != target.name)
        .map(|m| m.name.clone())
        .collect();
    Ok(FlushResult::Flushed {
        primary: PromoteOutcome {
            promoted_name: primary.name.clone(),
            dest_dir: primary.dest_dir.clone(),
            files_copied: primary.files_copied,
            registry_updated: primary.registry_updated,
            proposal_approved: true,
            target_promoted: true,
            staged: false,
            staged_reason: None,
            also_flushed: Vec::new(),
            commit: written.commit.clone(),
        },
        also,
    })
}

/// The candidate's closure-store copy, read once for every store-reading gate.
struct CandidateStore {
    root: PathBuf,
    manifests: Vec<pkg_format::Manifest>,
    /// Pkg-metas exist for this recipe but none parsed.
    unreadable: bool,
}

/// A `-dirty` builder_version names a tree nobody can check out, so the package cannot be reproduced;
/// an empty one (pre-schema-6) refuses too, a missing record is a no-op.
fn refuse_on_dirty_builder(
    refuse: bool,
    name: &str,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    if !refuse {
        return Ok(());
    }
    let Some(store) = candidate else {
        return Ok(());
    };
    let Some(builder) = builder_version_of(store, name) else {
        return Ok(());
    };
    if !builder.is_empty() && !builder.ends_with("-dirty") {
        return Ok(());
    }
    let named = if builder.is_empty() {
        "records no builder version at all (a pre-schema-6 build)".to_string()
    } else {
        format!("names builder version '{builder}'")
    };
    Err(Error::Refused {
        gate: "builder-identity",
        reason: format!(
            "accept refused: the winning build of '{name}' {named}. A `-dirty` version means the \
             builder's tree carried uncommitted changes, so nothing can check out the tool that \
             produced these bytes and no third party can reproduce them -- which is the whole \
             point of recording the version. Deploy a builder from a clean, tagged tree and \
             rebuild this target, then accept."
        ),
    })
}

/// `None` (no stub, no record, nothing parses) means "cannot tell", not "clean".
fn builder_version_of(store: &CandidateStore, recipe: &str) -> Option<String> {
    let dir = store.root.join("pkgs").join(recipe);
    for meta in repo_layout::pkg_meta_paths(&dir).filter_map(Result::ok) {
        let stub_path = meta.with_file_name("provenance.toml");
        let Ok(text) = std::fs::read_to_string(&stub_path) else {
            continue;
        };
        let Ok(stub) = pkg_format::provenance::parse_stub(&text) else {
            continue;
        };
        let Some(sha) = stub.provenance.record_sha() else {
            continue;
        };
        let Ok(blob) = repo_layout::provenance_path(&store.root, sha) else {
            continue;
        };
        let Ok(record_text) = std::fs::read_to_string(&blob) else {
            continue;
        };
        let Ok(record) = pkg_format::provenance::parse_record(&record_text) else {
            continue;
        };
        return Some(record.buildroot.builder_version);
    }
    None
}

/// `None` (no data dir, closure row gone) is the no-op the store-reading gates take.
fn candidate_store(
    journal: &Journal,
    target: &Target,
    gate: &AbiGate,
) -> Result<Option<CandidateStore>, Error> {
    let Some(dirs) = gate.data_dirs else {
        return Ok(None);
    };
    let Some(closure) = journal.get_closure(&target.closure_id)? else {
        return Ok(None);
    };
    let root = dirs.closure_store(&closure.name);
    let manifests = crate::abi_index::latest_manifests(&root, &target.name);
    Ok(Some(CandidateStore {
        unreadable: crate::abi_index::manifests_unreadable(&root, &target.name, &manifests),
        manifests,
        root,
    }))
}

/// Every store-reading gate below reads "no manifests" as "no build, nothing
/// to check"; refuse first when they exist and will not parse.
fn refuse_on_unreadable_manifests(
    name: &str,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    match candidate {
        Some(c) if c.unreadable => Err(Error::Refused {
            gate: "unreadable-manifests",
            reason: format!(
                "accept refused: '{name}' has pkg-meta in the closure store ({}) but none of \
                 it parses, so the ABI, requires and builder gates cannot read the build. This \
                 is not a missing build; re-run the build to regenerate the manifests.",
                c.root.join("pkgs").join(name).display()
            ),
        }),
        _ => Ok(()),
    }
}

/// Accepted siblings flush with `target`, so their provides count as present.
fn accepted_sibling_provides(
    journal: &Journal,
    target: &Target,
    store: &Path,
) -> Result<std::collections::BTreeMap<String, Option<String>>, Error> {
    let mut out = std::collections::BTreeMap::new();
    for sib in journal.all_targets_in_closure(&target.closure_id)? {
        if sib.name == target.name || !matches!(sib.state, TargetState::Accepted) {
            continue;
        }
        for (soname, abi) in crate::abi_index::latest_soname_provides(store, &sib.name) {
            out.entry(soname).or_insert(abi);
        }
    }
    Ok(out)
}

/// The in-closure targets that are ABI-cascade dependents of `dep_name`
/// -- those the runner seeded with `upstream = "abi-rebuild-of: <dep>@..."`.
fn cascade_consumers(
    journal: &Journal,
    closure_id: &crate::id::ClosureId,
    dep_name: &str,
) -> Result<Vec<Target>, Error> {
    Ok(journal
        .all_targets_in_closure(closure_id)?
        .into_iter()
        .filter(|t| cascade_dep_of(&t.upstream).as_deref() == Some(dep_name))
        .collect())
}

/// The consumer's ABI-cascade dependency while it still heads for this closure's flush. The flush
/// holds the consumer until that dependency lands, so the dependency's build may satisfy it.
fn cascade_dep_in_closure(journal: &Journal, target: &Target) -> Result<Option<String>, Error> {
    let Some(dep) = cascade_dep_of(&target.upstream) else {
        return Ok(None);
    };
    Ok(journal
        .target_by_name_in_closure(&target.closure_id, &dep)?
        .filter(|t| !matches!(t.state, TargetState::Abandoned))
        .map(|t| t.name))
}

/// Parse the dependency name out of an ABI-rebuild linkage string
/// (`"abi-rebuild-of: <dep>@<version>"`). `None` for any other upstream.
fn cascade_dep_of(upstream: &str) -> Option<String> {
    let rest = upstream.strip_prefix("abi-rebuild-of: ")?;
    let name = rest.split('@').next().unwrap_or("").trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Replaces `dest` wholesale so stale files never outlive a promotion; returns files written.
fn copy_recipe_tree(src: &Path, dest: &Path) -> Result<usize, Error> {
    // Reasonable safeguard: the candidate directory's recipe.toml
    // must exist. Empty dirs aren't a recipe.
    if !src.join("recipe.toml").is_file() {
        return Err(Error::Refused {
            gate: "recipe.toml",
            reason: format!(
                "promote: candidate {} has no recipe.toml; refusing to copy",
                src.display()
            ),
        });
    }
    // An in-place baseline's recipe_path IS dest: deleting dest would delete the source.
    if same_dir(src, dest) {
        let mut count = 0;
        count_files(src, &mut count)?;
        return Ok(count);
    }
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(io_err("remove_dir_all dest", dest))?;
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(io_err("create_dir_all parent", parent))?;
    }
    let mut count = 0;
    copy_dir_recursive(src, dest, &mut count)?;
    Ok(count)
}

/// Atomic F1-F7 rewrite before any journal transition, so a parse failure leaves the proposal pending.
fn canonicalize_recipe_in_place(dir: &Path) -> Result<(), Error> {
    let recipe = dir.join("recipe.toml");
    let src = fs::read_to_string(&recipe).map_err(io_err("read recipe.toml", &recipe))?;
    let canonical = crate::recipe_fmt::format_recipe(&src)?;
    if canonical == src {
        return Ok(());
    }
    let mut tmp = recipe.clone().into_os_string();
    tmp.push(".fmt-tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, &canonical).map_err(io_err("write recipe.toml.fmt-tmp", &tmp))?;
    fs::rename(&tmp, &recipe).map_err(io_err("rename recipe.toml", &recipe))?;
    Ok(())
}

/// Lists every blocking finding at once; warnings do not block.
fn refuse_on_lint_errors(candidate_dir: &Path) -> Result<(), Error> {
    // A missing recipe.toml is copy_recipe_tree's error to report (with
    // its canonical "no recipe.toml" message); don't pre-empt it here.
    if !candidate_dir.join("recipe.toml").is_file() {
        return Ok(());
    }
    let diags = crate::recipe_lint::lint_recipe_dir(candidate_dir)?;
    let errors: Vec<String> = diags
        .iter()
        .filter(|d| d.is_error())
        .map(|d| d.to_string())
        .collect();
    if errors.is_empty() {
        return Ok(());
    }
    Err(Error::Refused {
        gate: "recipe.toml",
        reason: format!(
            "promote: candidate trips {} lint error(s); not promoted:\n  {}",
            errors.len(),
            errors.join("\n  ")
        ),
    })
}

/// NULL is accepted only on an attempt created before migration 0018 stamped the schema version.
fn refuse_on_content_drift(
    journal: &Journal,
    attempt: &crate::rows::Attempt,
    candidate_dir: &Path,
) -> Result<(), Error> {
    let unverifiable = |why: &str| Error::Refused {
        gate: "attempt.recipe_digest",
        reason: format!(
            "promote: {why}, so nothing vouches that the candidate holds the bytes that \
             built. Rebuild it (the editor's build & preview, or a fresh `designer redo`) \
             so a new attempt records what lands, then promote."
        ),
    };
    let built = match attempt.recipe_digest.as_deref() {
        None if journal.attempt_predates_recipe_digest(&attempt.id)? => return Ok(()),
        None => return Err(unverifiable("the winning attempt recorded no content digest")),
        Some(DIGEST_UNAVAILABLE) => {
            return Err(unverifiable(
                "the candidate's content digest could not be computed when the winning \
                 attempt was dispatched or finished (designer's log names the cause)",
            ))
        }
        Some(DIGEST_DRIFTED) => {
            return Err(unverifiable("the candidate changed while the winning attempt was building"))
        }
        Some(d) => d,
    };
    let (unchanged, current) = recipe_dir_matches(candidate_dir, built)?;
    if unchanged {
        return Ok(());
    }
    Err(Error::Refused {
        gate: "attempt.recipe_digest",
        reason: format!(
            "promote: the candidate has been edited since it built -- its content \
             digest ({:.12}) does not match the winning attempt's ({:.12}). The build, \
             reproducibility gate, and review all attest to the earlier bytes; rebuild \
             the edited candidate (the editor's build & preview, or a fresh `designer \
             redo`) so a new attempt vouches for what lands, then promote.",
            current, built,
        ),
    })
}

/// Stored in place of a digest whose walk failed; the gate refuses it.
pub(crate) const DIGEST_UNAVAILABLE: &str = "unavailable";
/// Stored when the candidate changed between dispatch and finish.
pub(crate) const DIGEST_DRIFTED: &str = "drifted";

/// The digest an attempt records when it is dispatched.
pub(crate) fn dispatch_digest(dir: &Path) -> String {
    recipe_dir_digest(dir).unwrap_or_else(|e| {
        eprintln!("designer: content digest of {} failed at dispatch: {e}", dir.display());
        DIGEST_UNAVAILABLE.to_string()
    })
}

/// The digest a Pass records: the finish-time walk, which must agree with
/// the dispatch-time snapshot when there is one.
pub(crate) fn pass_digest(dir: &Path, at_dispatch: Option<&str>) -> String {
    let at_finish = match recipe_dir_digest(dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("designer: content digest of {} failed at finish: {e}", dir.display());
            return DIGEST_UNAVAILABLE.to_string();
        }
    };
    match at_dispatch {
        None => at_finish,
        Some(d) if d == at_finish => at_finish,
        Some(DIGEST_UNAVAILABLE) => DIGEST_UNAVAILABLE.to_string(),
        Some(_) => {
            eprintln!("designer: {} changed while it was building", dir.display());
            DIGEST_DRIFTED.to_string()
        }
    }
}

/// `None` when unchanged or when there is no approved proposal to check against.
fn member_drift(journal: &Journal, target: &Target) -> Result<Option<String>, Error> {
    let Some(proposal) = journal.approved_proposal_for_target(&target.id)? else {
        return Ok(None);
    };
    let attempt = journal
        .get_attempt(&proposal.winning_attempt_id)?
        .ok_or(Error::JournalInconsistent("flush: winning attempt row missing"))?;
    if target.recipe_path.as_deref() != Some(attempt.recipe_path.as_str()) {
        return Ok(Some(format!(
            "the target's candidate {} is not the dir its winning attempt built ({}); \
             rebuild it before it can land",
            target.recipe_path.as_deref().unwrap_or("(none)"),
            attempt.recipe_path
        )));
    }
    Ok(refuse_on_content_drift(journal, &attempt, Path::new(&attempt.recipe_path))
        .err()
        .map(|e| e.to_string()))
}

/// The `license_scans` key shared by the gate and the scan; a path source's content digest makes
/// an in-tree edit go stale like a version bump.
pub fn source_sha_set(recipe_toml: &Path) -> Result<String, Error> {
    let text = crate::recipe_source::read_text(recipe_toml).map_err(io_err("read recipe", recipe_toml))?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", recipe_toml.display()),
    })?;
    let recipe_dir = recipe_toml.parent().unwrap_or(Path::new("."));
    let mut shas: Vec<String> = Vec::new();
    if let Some(sources) = doc.get("source").and_then(|s| s.as_array()) {
        for src in sources {
            if let Some(sha) = src.get("sha256").and_then(|v| v.as_str()) {
                shas.push(sha.to_string());
            } else if let Some(rel) = src.get("path").and_then(|v| v.as_str()) {
                shas.push(format!("path:{}", path_payload_digest(&recipe_dir.join(rel))?));
            }
        }
    }
    shas.sort();
    Ok(shas.join(","))
}

/// `(name, sha256)` of remote sources in recipe order; an unnamed one is `source<index>`, path sources skipped.
pub fn remote_sources(recipe_toml: &Path) -> Result<Vec<(String, String)>, Error> {
    Ok(sources_with_url(recipe_toml)?.into_iter().map(|(name, _, sha)| (name, sha)).collect())
}

/// Every `[[source]]` carrying a sha256 as `(name, url, sha256)`; `url` is None for a `path =` source.
pub(crate) fn sources_with_url(recipe_toml: &Path) -> Result<Vec<(String, Option<String>, String)>, Error> {
    let text = crate::recipe_source::read_text(recipe_toml).map_err(io_err("read recipe", recipe_toml))?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", recipe_toml.display()),
    })?;
    let mut out = Vec::new();
    if let Some(sources) = doc.get("source").and_then(|s| s.as_array()) {
        for (i, src) in sources.iter().enumerate() {
            if let Some(sha) = src.get("sha256").and_then(|v| v.as_str()) {
                let name = src
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("source{i}"));
                let url = src.get("url").and_then(|v| v.as_str()).map(str::to_string);
                out.push((name, url, sha.to_string()));
            }
        }
    }
    Ok(out)
}

/// `v2:<hex>` over each regular file's length-framed path, exec bit and bytes; symlinks skipped,
/// as copy_recipe_tree does.
pub fn recipe_dir_digest(dir: &Path) -> Result<String, Error> {
    Ok(format!("{DIGEST_V2}{}", tree_digest(dir, Framing::V2)?))
}

const DIGEST_V2: &str = "v2:";

/// Whether `dir` hashes to `stored` under the algorithm `stored` was
/// written with; an unprefixed digest predates v2 and ignores modes.
fn recipe_dir_matches(dir: &Path, stored: &str) -> Result<(bool, String), Error> {
    let current = match stored.strip_prefix(DIGEST_V2) {
        Some(_) => recipe_dir_digest(dir)?,
        None => tree_digest(dir, Framing::Legacy)?,
    };
    Ok((current == stored, current))
}

fn tree_digest(dir: &Path, framing: Framing) -> Result<String, Error> {
    use sha2::{Digest, Sha256};
    if !dir.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "attempt.recipe_path",
            reason: format!("recipe_dir_digest: {} is not a directory", dir.display()),
        });
    }
    let mut hasher = Sha256::new();
    hash_tree(dir, dir, &mut hasher, framing)?;
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Clone, Copy)]
enum Framing {
    /// path, NUL, bytes, NUL: what attempts stored before `v2:`, and still
    /// the path-source key license scans are recorded under.
    Legacy,
    /// u64-LE-length-prefixed path, an exec-bit byte, length-prefixed bytes.
    V2,
}

/// Feed every regular file under `dir` to `hasher` in sorted-walk order.
fn hash_tree(
    root: &Path,
    dir: &Path,
    hasher: &mut sha2::Sha256,
    framing: Framing,
) -> Result<(), Error> {
    use sha2::Digest;
    use std::os::unix::fs::PermissionsExt;
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(io_err("read_dir", dir))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io_err("read_dir entry", dir))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type().map_err(io_err("file_type", &path))?;
        if ft.is_dir() {
            hash_tree(root, &path, hasher, framing)?;
        } else if ft.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let rel = rel.to_string_lossy();
            let bytes = fs::read(&path).map_err(io_err("read", &path))?;
            match framing {
                Framing::Legacy => {
                    hasher.update(rel.as_bytes());
                    hasher.update([0u8]);
                    hasher.update(&bytes);
                    hasher.update([0u8]);
                }
                Framing::V2 => {
                    let mode = entry.metadata().map_err(io_err("stat", &path))?.permissions().mode();
                    hasher.update((rel.len() as u64).to_le_bytes());
                    hasher.update(rel.as_bytes());
                    hasher.update([u8::from(mode & 0o111 != 0)]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(&bytes);
                }
            }
        }
    }
    Ok(())
}

/// A missing payload hashes as `absent`, so a candidate mid-construction still has a key.
fn path_payload_digest(payload: &Path) -> Result<String, Error> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    if payload.is_dir() {
        hash_tree(payload, payload, &mut hasher, Framing::Legacy)?;
    } else if payload.is_file() {
        hasher.update(fs::read(payload).map_err(io_err("read", payload))?);
    } else {
        hasher.update(b"absent");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Promotion gate: refuse a candidate whose (name, source sha-set)
/// has no completed license scan recorded in the journal.
fn refuse_without_license_scan(
    journal: &Journal,
    name: &str,
    candidate_dir: &Path,
) -> Result<(), Error> {
    // A missing recipe.toml is copy_recipe_tree's error to report.
    let recipe_toml = candidate_dir.join("recipe.toml");
    if !recipe_toml.is_file() {
        return Ok(());
    }
    let sha_set = source_sha_set(&recipe_toml)?;
    if let Some(scan) = journal.license_scan_for(name, &sha_set)? {
        // A row exists, but an ambiguous daemon scan still needs a
        // curator's decision before the recipe may land.
        if scan.status == crate::model::LicenseScanStatus::NeedsReview {
            return Err(Error::Refused {
                gate: "license_scans",
                reason: format!(
                    "promote: the license scan for '{name}' needs review \
                     (reason: {}; computed aggregate: {:?}). A curator must \
                     resolve the final SPDX expression in the dispatch-web \
                     License view (or via designer-api \
                     /designer/v1/license-scans/{}/resolve) before this \
                     candidate can be approved.",
                    scan.review_reason.as_deref().unwrap_or("unspecified"),
                    scan.aggregate,
                    scan.id.as_str(),
                ),
            });
        }
        return Ok(());
    }
    let prior = journal.list_license_scans_for(name)?;
    let hint = if prior.is_empty() {
        "no scan has ever been recorded for this recipe".to_string()
    } else {
        format!(
            "{} prior scan record(s) exist but none match the current sources \
             (stale after a source change; the daemon re-scans on the next \
             dispatch)",
            prior.len()
        )
    };
    Err(Error::Refused {
        gate: "license_scans",
        reason: format!(
            "promote: no completed license scan recorded for '{name}' at its \
             current source sha-set; {hint}. Designer's runner scans sources \
             automatically before the first build when `license_api_socket` \
             is configured; for already-built recipes run \
             `designer license-gaps --scan`."
        ),
    })
}

/// CVE gate on a version change; see [`crate::cve_gate`].
fn refuse_on_cve_version_change(
    journal: Option<&Path>,
    canonical_root: &Path,
    name: &str,
    candidate_dir: &Path,
) -> Result<(), Error> {
    if journal.is_none() {
        return Ok(());
    }
    let Some(version) = crate::malware_scan::recipe_version(&candidate_dir.join("recipe.toml")) else {
        return Ok(());
    };
    let promoted = crate::malware_scan::recipe_version(
        &canonical_root.recipe_dir(name).join("recipe.toml"),
    );
    crate::cve_gate::refuse_on_cve_group(journal, name, &version, promoted.as_deref())
}

/// Inert until the malware journal dir exists, so arming the criterion is a deployment step.
fn refuse_without_malware_scan(
    journal_dir: Option<&Path>,
    name: &str,
    candidate_dir: &Path,
) -> Result<(), Error> {
    let Some(journal_dir) = journal_dir else {
        return Ok(());
    };
    // A missing recipe.toml is copy_recipe_tree's error to report.
    let recipe_toml = candidate_dir.join("recipe.toml");
    if !recipe_toml.is_file() {
        return Ok(());
    }
    let version = crate::malware_scan::recipe_version(&recipe_toml).unwrap_or_default();

    let blocked = crate::malware_scan::promotion_gate(journal_dir, name, &version)?;
    let Err(blocked) = blocked else {
        return Ok(());
    };
    Err(Error::Refused {
        gate: "malware_scans",
        reason: match blocked {
            autobuilder_malware::PromotionBlocked::NoScan => format!(
                "promote: no malware scan recorded for '{name}' at version \
                 {version:?}. Designer's runner scans sources automatically \
                 before the first build once the malware journal directory \
                 exists; a missing row here means the scan never ran."
            ),
            autobuilder_malware::PromotionBlocked::NeedsReview {
                scan_id,
                finding_count,
                max_severity,
            } => format!(
                "promote: the malware scan for '{name}' needs review \
                 ({finding_count} gating finding(s), max severity {}). A \
                 curator must decide it (scan {}) before this candidate can \
                 be approved.",
                max_severity.as_str(),
                scan_id.as_str(),
            ),
            autobuilder_malware::PromotionBlocked::Rejected { scan_id, rationale } => format!(
                "promote: the malware scan for '{name}' was REJECTED (scan \
                 {}): {rationale}. Rejection is permanent for this sha-set; \
                 only a new upstream artifact can lift it.",
                scan_id.as_str(),
            ),
            autobuilder_malware::PromotionBlocked::JournalUnreadable { message } => format!(
                "promote: the malware journal could not be read ({message}); \
                 refusing to promote '{name}' without a verdict (fail closed)."
            ),
        },
    })
}

/// A `>=<interface>` soname floor must be met by some provider in the overlay stack, which is what
/// lets a `common` target's floor resolve against Common instead of Base.
fn refuse_on_unsatisfied_soname_abi(
    journal: &Journal,
    target: &Target,
    gate: AbiGate,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    if gate.stage_roots.is_empty() {
        return Ok(());
    }
    let Some(candidate) = candidate else {
        return Ok(());
    };
    let store = &candidate.root;
    let floors = crate::abi_index::soname_floors_of(&candidate.manifests);
    if floors.is_empty() {
        return Ok(());
    }
    let wanted: std::collections::BTreeSet<String> = floors.keys().cloned().collect();
    let dev = match gate.soname_overlay {
        Some(index) => crate::abi_index::overlay_soname_abi_indexed(index, &wanted),
        None => crate::abi_index::overlay_soname_abi(gate.stage_roots, &wanted),
    };
    // Label the stack by its stage-repo basenames (e.g. "Common+Base") so
    // the refusal names the repos actually consulted rather than a fossil.
    let repo_label = stage_repo_label(gate.stage_roots);
    // A package always satisfies the sonames it ships itself, even when dev has an older copy.
    let own = crate::abi_index::soname_provides_of(&candidate.manifests);
    // A provider staged in this closure lands with the consumer, so a batch can hold both.
    let owned_staged;
    let staged = match gate.accepted_sibling_sonames {
        Some(map) => map,
        None => {
            owned_staged = accepted_sibling_provides(journal, target, store)?;
            &owned_staged
        }
    };
    // Accepted-only would deadlock against abi-cascade, which wants this consumer accepted first.
    let dep = match cascade_dep_in_closure(journal, target)? {
        Some(dep) => crate::abi_index::latest_soname_provides(store, &dep),
        None => Default::default(),
    };
    let mut unmet: Vec<String> = Vec::new();
    for (soname, floor) in &floors {
        // A bare provider (realname == soname) satisfies any floor: the soname is its whole ABI contract.
        let sat = |entry: Option<&Option<String>>| match entry {
            Some(Some(abi)) => crate::abi_index::abi_ge(abi, floor),
            Some(None) => true,
            None => false,
        };
        // Satisfied by the candidate's own build, by a sibling already
        // accepted into this closure's batch, by its cascade dependency, or by what dev provides.
        if sat(own.get(soname))
            || sat(staged.get(soname))
            || sat(dep.get(soname))
            || sat(dev.get(soname))
        {
            continue;
        }
        let have = match dev.get(soname) {
            Some(Some(a)) => format!("interface {a}"),
            _ => "no provider".to_string(),
        };
        unmet.push(format!("{soname} >= {floor} ({repo_label} offers {have})"));
    }
    if unmet.is_empty() {
        return Ok(());
    }
    Err(Error::Refused {
        gate: "soname-abi",
        reason: format!(
            "accept refused: '{}' links a newer library interface than the {repo_label} stage \
             repo provides: {}. The soname major is unchanged, so this gap is invisible to the \
             dependency graph -- promote the provider package(s) into {repo_label} first so it \
             offers the required interface, then re-accept '{}'. (A provider accepted into this \
             same closure also satisfies the floor, since the flush lands them together, as \
             does the dependency an abi-rebuild-of consumer was seeded for.)",
            target.name,
            unmet.join("; "),
            target.name,
        ),
    })
}

/// Satisfied by the candidate itself, accepted siblings or the overlay; build-provenance namespaces
/// (`pkgconfig:`, `rustlib:`) are excluded, as in the resolver.
fn refuse_on_unsatisfiable_requires(
    journal: &Journal,
    target: &Target,
    gate: AbiGate,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    if gate.stage_roots.is_empty() {
        return Ok(());
    }
    let Some(candidate) = candidate else {
        return Ok(());
    };
    let store = &candidate.root;
    let wanted = crate::abi_index::resolvable_requires_of(&candidate.manifests);
    if wanted.is_empty() {
        return Ok(());
    }
    // The overlay half is candidate-independent, so a caller checking a whole
    // closure hands it in prebuilt.
    let owned;
    let overlay = match gate.resolution_index {
        Some(index) => index,
        None => {
            owned = crate::abi_index::ResolutionIndex::load(gate.stage_roots);
            &owned
        }
    };
    // An empty overlay means the stage repos are unpopulated, not that
    // everything is missing. Refusing then would wedge a fresh instance.
    if overlay.is_empty() {
        return Ok(());
    }
    // The candidate's own store copy: per-candidate by definition, and one
    // package dir.
    let mut local = crate::abi_index::ResolutionIndex::default();
    for m in &candidate.manifests {
        local.absorb_manifest(m);
    }
    // The same set for every candidate in the closure, so it may come prebuilt.
    let owned_siblings;
    let siblings = match gate.accepted_siblings {
        Some(index) => index,
        None => {
            let mut idx = crate::abi_index::ResolutionIndex::default();
            for sib in journal.all_targets_in_closure(&target.closure_id)? {
                if sib.name != target.name && matches!(sib.state, TargetState::Accepted) {
                    idx.absorb_recipe(store, &sib.name);
                }
            }
            owned_siblings = idx;
            &owned_siblings
        }
    };
    let mut dep = crate::abi_index::ResolutionIndex::default();
    if let Some(dep_name) = cascade_dep_in_closure(journal, target)? {
        dep.absorb_recipe(store, &dep_name);
    }
    let repo_label = stage_repo_label(gate.stage_roots);
    let mut unmet: Vec<String> = Vec::new();
    for (ns, name) in &wanted {
        use crate::abi_index::Satisfaction::Yes;
        if local.satisfies(ns, name) == Yes
            || siblings.satisfies(ns, name) == Yes
            || dep.satisfies(ns, name) == Yes
            || overlay.satisfies(ns, name) == Yes
        {
            continue;
        }
        unmet.push(format!("{ns}:{name}"));
    }
    if unmet.is_empty() {
        return Ok(());
    }
    // Without the floor chain the gate cannot see glibc; "fix the recipe" would be the wrong advice.
    if gate.topology_unavailable {
        return Err(Error::Refused {
            gate: "unsatisfiable-requires",
            reason: format!(
                "accept refused, but this is very likely a dispatcher problem rather than a \
                 recipe problem: '{}' requires {} capability(s) that nothing in the stage stack \
                 provides ({}), and the stack consulted was {} ALONE -- the dispatcher topology \
                 could not be read, so the target's floor chain was left out of the check. Base \
                 runtime providers (libc, the shell interpreter) live in that floor, so requires \
                 naming them will always read as unmet here. Restore the dispatcher connection \
                 and retry before changing the recipe; designer-api logs the fetch error at \
                 startup and on each decision.",
                target.name,
                unmet.len(),
                unmet.join(", "),
                repo_label,
            ),
        });
    }
    Err(Error::Refused {
        gate: "unsatisfiable-requires",
        reason: format!(
            "accept refused: '{}' requires {} capability(s) that nothing provides, so it would \
             land uninstallable: {}. Either promote a package that provides them first, or fix \
             the recipe so the requires are not emitted -- an autodep generator reading a \
             package's own private files is the usual cause. (A provider accepted into this \
             same closure also satisfies the check, since the flush lands them together; \
             {repo_label} is the stage stack consulted.)",
            target.name,
            unmet.len(),
            unmet.join(", "),
        ),
    })
}

/// A rustlib require is an exact hash match, so republishing strands every consumer of the old hash;
/// the repair is to re-plan the lock closure. Consumers landing in the same step are fine.
fn refuse_on_stranded_rustlib_consumers(
    journal: &Journal,
    target: &Target,
    gate: AbiGate,
    abi_override: Option<&str>,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    if abi_override.is_some() {
        return Ok(());
    }
    if gate.stage_roots.is_empty() {
        return Ok(());
    }
    let Some(candidate) = candidate else {
        return Ok(());
    };
    let provides = crate::abi_index::rustlib_provides_of(&candidate.manifests);
    if provides.is_empty() {
        return Ok(());
    }

    // Siblings landing in the same atomic step are rebuilt, not stranded; an abandoned one never lands.
    let handled = lands_with(journal, target)?;

    let bases: std::collections::BTreeSet<String> = provides.keys().cloned().collect();
    // Coexisting semver lines share a base, so only the supplier of the consumer's exact token strands it.
    let (links, providers) = match gate.rustlib_overlay {
        Some(index) => crate::abi_index::filter_rustlib_scan(index, &bases),
        None => crate::abi_index::overlay_rustlib_scan(gate.stage_roots, &bases),
    };
    let mut stranded: Vec<String> = Vec::new();
    for link in links {
        let Some(new) = provides.get(&link.crate_name) else {
            continue;
        };
        if &link.token == new || link.consumer == target.name || handled.contains(&link.consumer) {
            continue;
        }
        // Some other recipe still provides that exact hash -- a second semver
        // line, not a republish of the one being promoted.
        let key = (link.crate_name.clone(), link.token.clone());
        if providers.get(&key).is_some_and(|p| p.iter().any(|r| r != &target.name)) {
            continue;
        }
        stranded.push(format!("{} (links {}@{})", link.consumer, link.crate_name, link.token));
    }
    stranded.dedup();
    if stranded.is_empty() {
        return Ok(());
    }

    let repo_label = stage_repo_label(gate.stage_roots);
    let shown = stranded.len().min(5);
    let rest = stranded.len() - shown;
    let tail = if rest > 0 { format!(" and {rest} more") } else { String::new() };
    let hashes: Vec<String> = provides.iter().map(|(c, t)| format!("{c}@{t}")).collect();
    Err(Error::Refused {
        gate: "rustlib-abi",
        reason: format!(
            "accept refused: '{}' publishes {}, and {} package(s) in {repo_label} were compiled \
             against a different hash of it: {}{tail}. A rustlib require is an exact hash match, \
             so promoting this leaves every one of them with no provider at all. Re-plan the lock \
             closure (rust_plan) so the consumers rebuild against the new hash, then accept them \
             into this closure before this one -- the set flushes atomically.",
            target.name,
            hashes.join(", "),
            stranded.len(),
            stranded[..shown].join(", "),
        ),
    })
}

/// Members landing with `target`: any accepted one and every non-abandoned plan sibling.
fn lands_with(
    journal: &Journal,
    target: &Target,
) -> Result<std::collections::BTreeSet<String>, Error> {
    let plan = target.plan_id.as_deref().filter(|p| !p.is_empty());
    Ok(journal
        .all_targets_in_closure(&target.closure_id)?
        .into_iter()
        .filter(|t| {
            matches!(t.state, TargetState::Accepted | TargetState::Promoted)
                || (plan.is_some()
                    && t.plan_id.as_deref() == plan
                    && t.state != TargetState::Abandoned)
        })
        .map(|t| t.name)
        .collect())
}

/// accountsservice dropped libaccountsservice.so.0 alone and broke every GNOME upgrade; the stage
/// repos are walked only when the candidate drops a soname.
fn refuse_on_stranded_soname_consumers(
    journal: &Journal,
    target: &Target,
    gate: AbiGate,
    abi_override: Option<&str>,
    candidate: Option<&CandidateStore>,
) -> Result<(), Error> {
    if abi_override.is_some() || gate.stage_roots.is_empty() {
        return Ok(());
    }
    let Some(candidate) = candidate else {
        return Ok(());
    };
    let Some(previous) = gate
        .stage_roots
        .iter()
        .map(|root| crate::abi_index::latest_soname_provides(root, &target.name))
        .find(|p| !p.is_empty())
    else {
        return Ok(());
    };
    let now = crate::abi_index::soname_provides_of(&candidate.manifests);
    let dropped: std::collections::BTreeSet<String> =
        previous.into_keys().filter(|s| !now.contains_key(s)).collect();
    if dropped.is_empty() {
        return Ok(());
    }

    let handled = lands_with(journal, target)?;
    let roots: Vec<PathBuf> = gate.stage_roots.iter().chain(gate.upper_roots).cloned().collect();
    let (consumers, providers) = crate::abi_index::soname_links(&roots, &dropped);
    let mut stranded: Vec<String> = Vec::new();
    for soname in &dropped {
        // A compat package (or a second line) still ships it.
        if providers.get(soname).is_some_and(|p| p.iter().any(|r| r != &target.name)) {
            continue;
        }
        for consumer in consumers.get(soname).into_iter().flatten() {
            if consumer != &target.name && !handled.contains(consumer) {
                stranded.push(format!("{consumer} (links {soname})"));
            }
        }
    }
    if stranded.is_empty() {
        return Ok(());
    }

    let repo_label = stage_repo_label(&roots);
    let shown = stranded.len().min(5);
    let rest = stranded.len() - shown;
    let tail = if rest > 0 { format!(" and {rest} more") } else { String::new() };
    Err(Error::Refused {
        gate: "soname-drop",
        reason: format!(
            "accept refused: '{}' no longer provides {}, and {} package(s) in {repo_label} still \
             link it with no other provider: {}{tail}. Promoting this breaks upgrades on every \
             system that has them installed. Rebuild each consumer in this closure (redo) and \
             accept it first -- the set then lands together -- or file the rebuild into the \
             consumer's own registry before this one. To strand them deliberately, re-run \
             with --abi-override <reason>.",
            target.name,
            dropped.iter().cloned().collect::<Vec<_>>().join(", "),
            stranded.len(),
            stranded[..shown].join(", "),
        ),
    })
}

/// e.g. `Common+Base`, so the refusal names the repos it consulted.
fn stage_repo_label(roots: &[PathBuf]) -> String {
    let parts: Vec<String> = roots
        .iter()
        .map(|r| {
            r.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "the stage repo".to_string())
        })
        .collect();
    if parts.is_empty() {
        "the stage repo".to_string()
    } else {
        parts.join("+")
    }
}

/// For the in-place promotion path, which copies nothing but still reports a count.
fn count_files(dir: &Path, count: &mut usize) -> Result<(), Error> {
    for entry in fs::read_dir(dir).map_err(io_err("read_dir", dir))? {
        let entry = entry.map_err(io_err("read_dir entry", dir))?;
        let ft = entry.file_type().map_err(io_err("file_type", &entry.path()))?;
        if ft.is_dir() {
            count_files(&entry.path(), count)?;
        } else if ft.is_file() {
            *count += 1;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dest: &Path, count: &mut usize) -> Result<(), Error> {
    fs::create_dir_all(dest).map_err(io_err("create_dir_all", dest))?;
    for entry in fs::read_dir(src).map_err(io_err("read_dir", src))? {
        let entry = entry.map_err(io_err("read_dir entry", src))?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        let ft = entry.file_type().map_err(io_err("file_type", &from))?;
        if ft.is_dir() {
            copy_dir_recursive(&from, &to, count)?;
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(io_err("copy", &from))?;
            *count += 1;
        }
        // Never dereference a possibly out-of-tree symlink.
    }
    Ok(())
}

/// `true` when registry.toml was rewritten.
fn ensure_registry_entry(registry: &Path, name: &str) -> Result<bool, Error> {
    let existing = match fs::read_to_string(registry) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io_err("read registry.toml", registry)(e)),
    };
    // Any directory structure: an entry whose last path component is `name`
    // already registers it (`rolling/x`, `recipes/x`, `kde/x`, `x`).
    let already = existing.lines().any(|l| {
        let compact: String = l.chars().filter(|c| !c.is_whitespace()).collect();
        compact
            .strip_prefix("path=\"")
            .and_then(|v| v.strip_suffix('"'))
            .and_then(registry_layout::entry_name)
            == Some(name)
    });
    if already {
        return Ok(false);
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() && !updated.ends_with("\n\n") {
        updated.push('\n');
    }
    updated.push_str("[[recipe]]\n");
    let root = registry.parent().unwrap_or(Path::new("."));
    updated.push_str(&format!("path = \"{}\"\n", registry_layout::recipe_entry_path(root, name)));
    // A concurrent registry load or a crash must never see a torn registry.toml.
    write_atomic(registry, updated.as_bytes())?;
    Ok(true)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".promote-tmp");
    let tmp = PathBuf::from(tmp);
    let mut f = fs::File::create(&tmp).map_err(io_err("create registry.toml.promote-tmp", &tmp))?;
    f.write_all(bytes).map_err(io_err("write registry.toml.promote-tmp", &tmp))?;
    f.sync_all().map_err(io_err("fsync registry.toml.promote-tmp", &tmp))?;
    drop(f);
    fs::rename(&tmp, path).map_err(io_err("rename registry.toml", path))?;
    Ok(())
}

/// A `needed = []` stub reaches nothing and fabricates FHS dirs the baseline owns; a registry without
/// `required_in_closure` disables the guard.
fn check_required_closure_guard(candidate_dir: &Path, canonical_root: &Path) -> Result<(), Error> {
    let registry_path = canonical_root.join("registry.toml");
    let Some(required) = read_required_in_closure(&registry_path)? else {
        return Ok(());
    };
    let recipe_path = candidate_dir.join("recipe.toml");
    let text = fs::read_to_string(&recipe_path).map_err(io_err("read recipe.toml", &recipe_path))?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("promote: parse {}: {e}", recipe_path.display()),
    })?;
    // The baseline recipe itself cannot depend on itself -- exempt it,
    // matching the registry-load assertion's `r.name == required` skip.
    let recipe_name = doc
        .get("recipe")
        .and_then(|r| r.get("name"))
        .and_then(|v| v.as_str());
    if recipe_name == Some(required.as_str()) {
        return Ok(());
    }
    let needed_len = doc
        .get("build_deps")
        .and_then(|b| b.get("needed"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if needed_len == 0 {
        return Err(Error::Refused {
            gate: "recipe.build_deps.needed",
            reason: format!(
                "promote: recipe declares no [build_deps].needed; a recipe must depend \
                 (transitively) on '{required}' so it builds in a hermetic sysroot and \
                 does not fabricate FHS directories '{required}' owns. Fill in its real \
                 build_deps before promoting."
            ),
        });
    }
    Ok(())
}

/// Read `[registry].required_in_closure` from the canonical registry,
/// `None` when the field or the file is absent.
fn read_required_in_closure(registry_path: &Path) -> Result<Option<String>, Error> {
    let text = match fs::read_to_string(registry_path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("read registry.toml", registry_path)(e)),
    };
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "registry.toml",
        reason: format!("promote: parse {}: {e}", registry_path.display()),
    })?;
    Ok(doc
        .get("registry")
        .and_then(|r| r.get("required_in_closure"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string()))
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> Error + 'a {
    move |e| Error::ConfigInvalid {
        field: "promote.io",
        reason: format!("{op} {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{AttemptId, ClosureId, TargetId};
    use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};

    // ---- ensure_registry_entry ----

    #[test]
    fn ensure_registry_entry_appends_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("registry.toml");
        fs::write(&reg, "required_in_closure = \"filesystem\"\n").unwrap();

        assert!(ensure_registry_entry(&reg, "zlib").unwrap());
        let after = fs::read_to_string(&reg).unwrap();
        // An empty registry with no recipes directory gets the SSINCL
        // default suite (registry-layout::DEFAULT_RECIPES_DIR).
        assert!(after.contains("path = \"rolling/zlib\""));
        // Second call is a no-op (already listed).
        assert!(!ensure_registry_entry(&reg, "zlib").unwrap());
        assert_eq!(after, fs::read_to_string(&reg).unwrap());
    }

    #[test]
    fn ensure_registry_entry_prefix_is_not_a_false_match() {
        // zlib already present must NOT make a zli promotion think it is
        // already listed (closing-quote disambiguation).
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("registry.toml");
        fs::write(&reg, "[[recipe]]\npath = \"recipes/zlib\"\n").unwrap();
        assert!(ensure_registry_entry(&reg, "zli").unwrap());
        assert!(fs::read_to_string(&reg).unwrap().contains("path = \"recipes/zli\""));
    }

    #[test]
    fn ensure_registry_entry_matches_whitespace_variant() {
        // A hand-written entry without spaces is recognized as present.
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("registry.toml");
        fs::write(&reg, "[[recipe]]\npath=\"recipes/zlib\"\n").unwrap();
        assert!(!ensure_registry_entry(&reg, "zlib").unwrap());
    }

    // ---- promotion guard (required_in_closure) ----

    fn guard_fixture(registry: &str, recipe: &str) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("registry.toml"), registry).unwrap();
        let cand = tmp.path().join("cand");
        fs::create_dir_all(&cand).unwrap();
        fs::write(cand.join("recipe.toml"), recipe).unwrap();
        tmp
    }

    const REG_WITH_REQUIRED: &str =
        "[registry]\nname = \"dev\"\nrequired_in_closure = \"filesystem\"\n";

    #[test]
    fn guard_refuses_empty_needed_non_stage0() {
        let tmp = guard_fixture(
            REG_WITH_REQUIRED,
            "[recipe]\nname=\"bzip2\"\nversion=\"1.0\"\nrelease=1\n[build_deps]\nneeded=[]\n",
        );
        let err = check_required_closure_guard(&tmp.path().join("cand"), tmp.path()).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("filesystem") && msg.contains("build_deps"), "{msg}");
    }

    #[test]
    fn guard_allows_non_empty_needed() {
        let tmp = guard_fixture(
            REG_WITH_REQUIRED,
            "[recipe]\nname=\"m4\"\nversion=\"1.0\"\nrelease=1\n[build_deps]\nneeded=[\"gcc\"]\n",
        );
        assert!(check_required_closure_guard(&tmp.path().join("cand"), tmp.path()).is_ok());
    }

    #[test]
    fn guard_exempts_the_baseline_recipe_itself() {
        // filesystem == required_in_closure: it cannot depend on itself,
        // mirroring autobuilder-deps' `r.name == required` skip.
        let tmp = guard_fixture(
            REG_WITH_REQUIRED,
            "[recipe]\nname=\"filesystem\"\nversion=\"1.0\"\nrelease=1\n[build_deps]\nneeded=[]\n",
        );
        assert!(check_required_closure_guard(&tmp.path().join("cand"), tmp.path()).is_ok());
    }

    #[test]
    fn guard_skipped_without_required_in_closure() {
        // No required_in_closure in the registry -> guard disabled,
        // even an empty-needed recipe promotes (scratch/test registry).
        let tmp = guard_fixture(
            "[registry]\nname = \"scratch\"\n",
            "[recipe]\nname=\"x\"\nversion=\"1.0\"\nrelease=1\n[build_deps]\nneeded=[]\n",
        );
        assert!(check_required_closure_guard(&tmp.path().join("cand"), tmp.path()).is_ok());
    }

    #[test]
    fn guard_skipped_when_registry_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname=\"x\"\nversion=\"1.0\"\nrelease=1\n[build_deps]\nneeded=[]\n",
        )
        .unwrap();
        assert!(check_required_closure_guard(&cand, tmp.path()).is_ok());
    }

    fn write_candidate(root: &Path, name: &str) -> PathBuf {
        let dir = root.join("candidates").join(name).join("01XXX");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        fs::create_dir_all(dir.join("patches")).unwrap();
        fs::write(dir.join("patches/fix-1.patch"), "--- a/x\n+++ b/x\n").unwrap();
        dir
    }

    /// Record a completed license scan for `name` over the
    /// candidate's current sha-set, satisfying the promotion gate.
    fn attach_scan(j: &Journal, name: &str, candidate_dir: &Path) {
        let recipe = candidate_dir.join("recipe.toml");
        let sha_set = if recipe.is_file() {
            source_sha_set(&recipe).unwrap()
        } else {
            String::new()
        };
        j.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: name.into(),
            source_sha256s: sha_set,
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "MIT".into(),
            unknown_unresolved: 0,
            attached_by: "test".into(),
            note: None,
            status: crate::model::LicenseScanStatus::Attached,
            review_reason: None,
            license_hint: None,
        })
        .unwrap();
    }

    fn seed_journal(
        j: &Journal,
        target_name: &str,
        candidate_path: &Path,
    ) -> (ProposalId, TargetId, AttemptId, ClosureId) {
        let ids = seed_journal_unscanned(j, target_name, candidate_path);
        attach_scan(j, target_name, candidate_path);
        ids
    }

    fn seed_journal_unscanned(
        j: &Journal,
        target_name: &str,
        candidate_path: &Path,
    ) -> (ProposalId, TargetId, AttemptId, ClosureId) {
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/s.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: target_name.into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(candidate_path.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: candidate_path.to_str().unwrap().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a.clone(),
                rationale: "clean pass".into(),
            })
            .unwrap();
        (p, t, a, c)
    }

    fn seed_proposal_in_registry(
        j: &Journal,
        name: &str,
        candidate: &Path,
        registry: Option<&str>,
    ) -> ProposalId {
        let c = j
            .insert_closure_with_state(
                &NewClosure { name: format!("c-{name}"), spec_path: String::new() },
                crate::model::ClosureState::Active,
                None,
                registry,
            )
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: name.into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(candidate.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: candidate.to_str().unwrap().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        j.propose_promotion(&NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "ok".into(),
        })
        .unwrap()
    }

    #[test]
    fn resolve_registry_routes_per_closure() {
        use crate::config::TestRegistry;
        let j = Journal::open_in_memory().unwrap();
        let registries = vec![
            TestRegistry { name: "dev".into(), root: "/r/dev".into(), ..Default::default() },
            TestRegistry {
                name: "staging".into(),
                root: "/r/staging".into(),
                ..Default::default()
            },
        ];
        let set = crate::config::test_set(&registries, None);

        // No explicit closure registry -> the default (first entry).
        let p_default = seed_proposal_in_registry(&j, "a", Path::new("/c/a"), None);
        let (root, name) = resolve_registry_for_proposal(&j, &set, &p_default).unwrap();
        assert_eq!(name, "dev");
        assert_eq!(root, Path::new("/r/dev"));

        // Explicit closure registry -> that registry's root.
        let p_staging = seed_proposal_in_registry(&j, "b", Path::new("/c/b"), Some("staging"));
        let (root, name) = resolve_registry_for_proposal(&j, &set, &p_staging).unwrap();
        assert_eq!(name, "staging");
        assert_eq!(root, Path::new("/r/staging"));

        // Closure naming an unconfigured registry -> refuse, don't guess.
        let p_ghost = seed_proposal_in_registry(&j, "c", Path::new("/c/c"), Some("ghost"));
        let err = resolve_registry_for_proposal(&j, &set, &p_ghost).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { field: "closure.registry", .. }));

        // Empty set (nothing configured) -> refuse, message names the knob.
        let empty = RegistrySet::default();
        let err = resolve_registry_for_proposal(&j, &empty, &p_default).unwrap_err();
        assert!(format!("{err}").contains("dispatcher topology lists none"), "{err}");
    }

    fn setup_canonical_root(root: &Path) -> PathBuf {
        let canon = root.join("recipes/dev");
        fs::create_dir_all(canon.join("recipes")).unwrap();
        fs::write(canon.join("registry.toml"), "[registry]\nname = \"dev\"\n").unwrap();
        canon
    }

    /// A canonical root that is a git repository with its seed commit,
    /// plus the `GitCommit` a promotion into it would carry.
    fn setup_git_canonical_root(root: &Path) -> PathBuf {
        let canon = setup_canonical_root(root);
        run_git(&canon, &["init", "-q", "-b", "main"]);
        run_git(&canon, &["add", "-A"]);
        run_git(
            &canon,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.org",
                "commit",
                "-qm",
                "seed",
            ],
        );
        canon
    }

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim_end().to_string()
    }

    struct GitFixture {
        approver: registry_git::Identity,
        committer: registry_git::Identity,
    }

    impl GitFixture {
        fn new() -> Self {
            Self {
                approver: registry_git::Identity::new("Auke Kok", "sofar@foo-projects.org"),
                committer: registry_git::Identity::new("designer", "designer@test"),
            }
        }

        fn commit(&self, mode: GitMode) -> GitCommit<'_> {
            GitCommit {
                mode,
                registry: "dev",
                approver: &self.approver,
                approver_sub: "auke",
                committer: &self.committer,
            }
        }
    }

    #[test]
    fn a_credited_accept_is_authored_by_its_contributor_and_closes_its_request() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);
        let pr = "https://code.example/sofar/registry-common/pulls/3";
        j.set_target_credit(&tid, &crate::model::Credit {
            contributor: Some(
                crate::model::Contributor::parse("Dan P <1+dp@users.noreply.github.com>").unwrap(),
            ),
            pull_request: Some(pr.into()),
        })
        .unwrap();
        let fx = GitFixture::new();

        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap();

        let sha = out.commit.expect("a git registry records the promotion");
        assert_eq!(
            run_git(&canon, &["show", "-s", "--format=%an <%ae>|%cn", sha.as_str()]),
            "Dan P <1+dp@users.noreply.github.com>|designer",
            "the contributor authors, the instance commits"
        );
        let message = run_git(&canon, &["show", "-s", "--format=%B", sha.as_str()]);
        assert!(message.contains(&format!("\nCloses {pr}\n")), "{message}");
        let trailers = registry_git::parse_trailers(&message);
        assert!(
            trailers.contains(&("Approved-By".into(), "Auke Kok <sofar@foo-projects.org>".into())),
            "{message}"
        );
        assert!(trailers.contains(&("Pull-Request".into(), pr.into())), "{message}");
    }

    #[test]
    fn an_accept_into_a_git_registry_commits_what_it_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);
        let fx = GitFixture::new();

        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            Some("deps unchanged"),
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap();

        let sha = out.commit.expect("a git registry records the promotion");
        assert_eq!(
            run_git(&canon, &["show", "--name-only", "--format=", sha.as_str()]),
            "recipes/zlib/patches/fix-1.patch\nrecipes/zlib/recipe.toml\nregistry.toml"
        );
        assert_eq!(
            run_git(&canon, &["show", "-s", "--format=%an <%ae>|%cn", sha.as_str()]),
            "Auke Kok <sofar@foo-projects.org>|designer",
            "the approver authors, the instance commits"
        );
        let message = run_git(&canon, &["show", "-s", "--format=%B", sha.as_str()]);
        let trailers = registry_git::parse_trailers(&message);
        let get = |k: &str| {
            trailers
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("Recipe").as_deref(), Some("zlib"));
        assert_eq!(get("Proposal").as_deref(), Some(pid.as_str()));
        assert_eq!(get("Target").as_deref(), Some(tid.as_str()));
        assert_eq!(get("Approver-Sub").as_deref(), Some("auke"));
        assert_eq!(get("Decision-Note").as_deref(), Some("deps unchanged"));

        // The journal records which commit carried it, and the working
        // tree is clean: the promotion committed everything it wrote.
        let row = j.promotion_for_target(&tid).unwrap().unwrap();
        assert_eq!(row.state, crate::model::PromotionState::Committed);
        assert_eq!(row.commit_sha.as_deref(), Some(sha.as_str()));
        assert_eq!(run_git(&canon, &["status", "--porcelain"]), "");
    }

    #[test]
    fn a_staged_flush_is_one_commit_for_the_whole_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "batch".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "batch");
        let fx = GitFixture::new();
        let git = fx.commit(GitMode::Auto);
        for name in ["aaa", "bbb", "ccc"] {
            let cand = write_candidate(tmp.path(), name);
            let (pid, _) = seed_member(&j, &cid, name, &cand, "u");
            let out =
                promote_proposal(&j, &canon, &pid, "auke", None, (AbiGate::default(), &git))
                    .unwrap();
            assert!(out.staged, "stage mode defers the write");
            assert!(out.commit.is_none(), "and therefore the commit");
        }
        let before = run_git(&canon, &["rev-parse", "HEAD"]);

        let out = flush_closure(&j, &canon, &cid, Some(&git)).unwrap();

        assert_eq!(
            run_git(&canon, &["rev-list", "--count", &format!("{before}..HEAD")]),
            "1",
            "three members, one commit"
        );
        let sha = out.commit.expect("the flush committed");
        let message = run_git(&canon, &["show", "-s", "--format=%B", sha.as_str()]);
        assert!(message.starts_with("flush 3 members of closure batch"), "{message}");
        let members: Vec<_> = registry_git::parse_trailers(&message)
            .into_iter()
            .filter(|(k, _)| k == "Member")
            .collect();
        assert_eq!(members.len(), 3);
        assert_eq!(run_git(&canon, &["status", "--porcelain"]), "");
    }

    #[test]
    fn a_dirty_registry_refuses_the_promotion_before_writing_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);
        let fx = GitFixture::new();
        fs::write(canon.join("registry.toml"), "# operator edit\n").unwrap();

        let err = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap_err();

        assert!(format!("{err}").contains("registry.toml"), "{err}");
        assert!(!canon.join("recipes/zlib").exists(), "nothing was written");
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Proposed,
            "the approval is taken back; approving again retries"
        );
        assert_eq!(j.get_proposal(&pid).unwrap().unwrap().state, ProposalState::Pending);
        assert!(j.promotion_for_target(&tid).unwrap().is_none());
    }

    #[test]
    fn a_registry_that_is_not_a_repository_commits_under_auto_and_refuses_under_required() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let fx = GitFixture::new();

        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _, _, _) = seed_journal(&j, "zlib", &cand);
        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap();
        assert!(out.target_promoted, "auto writes the tree and moves on");
        assert!(out.commit.is_none());

        let cand2 = write_candidate(tmp.path(), "curl");
        let j2 = Journal::open_in_memory().unwrap();
        let (pid2, _, _, _) = seed_journal(&j2, "curl", &cand2);
        let err = promote_proposal(
            &j2,
            &canon,
            &pid2,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Required)),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("not inside a git repository"), "{err}");
        assert!(!canon.join("recipes/curl").exists(), "nothing was written");
    }

    #[test]
    fn a_promotion_that_fails_takes_the_approval_back_and_can_be_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let fx = GitFixture::new();
        let cand = write_candidate(tmp.path(), "curl");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _, _) = seed_journal(&j, "curl", &cand);

        let err = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Required)),
        )
        .unwrap_err();
        assert!(format!("{err}").contains("the proposal is pending again"), "{err}");
        let p = j.get_proposal(&pid).unwrap().unwrap();
        assert_eq!(p.state, ProposalState::Pending);
        assert!(p.decided_by.is_none() && p.decided_at.is_none());
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Proposed);

        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap();
        assert!(out.target_promoted, "the same proposal promotes once the cause is fixed");
    }

    #[test]
    fn a_commit_that_fails_verification_is_taken_back_off_the_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        fs::write(canon.join(".gitattributes"), "*.patch text eol=lf\n").unwrap();
        run_git(&canon, &["add", "-A"]);
        run_git(
            &canon,
            &["-c", "user.name=F", "-c", "user.email=f@x", "commit", "-qm", "attrs"],
        );
        let before = run_git(&canon, &["rev-parse", "HEAD"]);
        let registry_before = fs::read(canon.join("registry.toml")).unwrap();
        let cand = write_candidate(tmp.path(), "curl");
        fs::write(cand.join("patches/fix-1.patch"), "--- a/x\r\n+++ b/x\r\n").unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (pid, _, _, _) = seed_journal(&j, "curl", &cand);
        let fx = GitFixture::new();

        let err = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match what was written"), "{err}");
        assert_eq!(run_git(&canon, &["rev-parse", "HEAD"]), before);
        assert_eq!(fs::read(canon.join("registry.toml")).unwrap(), registry_before);
        assert!(!canon.join("recipes/curl").exists());
        assert_eq!(run_git(&canon, &["status", "--porcelain"]), "");
    }

    #[test]
    fn a_journal_advance_that_fails_after_the_commit_takes_the_commit_back() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let before = run_git(&canon, &["rev-parse", "HEAD"]);
        let registry_before = fs::read(canon.join("registry.toml")).unwrap();
        let cand = write_candidate(tmp.path(), "curl");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _, _) = seed_journal(&j, "curl", &cand);
        j.conn()
            .execute_batch(
                "CREATE TRIGGER no_promote BEFORE UPDATE ON targets \
                 WHEN NEW.state = 'promoted' BEGIN SELECT RAISE(ABORT, 'no promote'); END;",
            )
            .unwrap();
        let fx = GitFixture::new();

        let err = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("no promote"), "{err}");
        assert!(err.to_string().contains("the proposal is pending again"), "{err}");
        assert_eq!(run_git(&canon, &["rev-parse", "HEAD"]), before);
        assert_eq!(run_git(&canon, &["status", "--porcelain"]), "");
        assert_eq!(fs::read(canon.join("registry.toml")).unwrap(), registry_before);
        assert!(!canon.join("recipes/curl").exists());
        let leftovers = fs::read_dir(&canon)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".flush-rollback-"))
            .count();
        assert_eq!(leftovers, 0);
        assert!(j.committing_promotions().unwrap().is_empty());
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Proposed);
    }

    #[test]
    fn a_commit_that_never_lands_aborts_its_intent_rows_and_the_approval() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        fs::write(canon.join(".git/refs/heads/main.lock"), "").unwrap();
        let cand = write_candidate(tmp.path(), "curl");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _, _) = seed_journal(&j, "curl", &cand);
        let fx = GitFixture::new();

        let err = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("the proposal is pending again"), "{err}");
        assert!(j.committing_promotions().unwrap().is_empty());
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Proposed);
        assert!(!canon.join("recipes/curl").exists());
    }

    #[test]
    fn an_acceptance_with_a_commit_in_flight_is_not_undone() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _, _) = seed_journal(&j, "zlib", &cand);
        j.accept_proposal_advancing_target(&pid, "auke", None).unwrap();
        j.begin_promotions(&[(tid.clone(), pid.clone())], "dev", "0000").unwrap();

        assert!(!j.undo_acceptance(&pid).unwrap());
        assert_eq!(j.get_proposal(&pid).unwrap().unwrap().state, ProposalState::Approved);
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Accepted);
    }

    #[test]
    fn mode_off_leaves_the_repository_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);
        let before = run_git(&canon, &["rev-parse", "HEAD"]);
        let fx = GitFixture::new();

        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Off)),
        )
        .unwrap();

        assert!(out.target_promoted);
        assert!(out.commit.is_none());
        assert_eq!(run_git(&canon, &["rev-parse", "HEAD"]), before);
        assert!(j.promotion_for_target(&tid).unwrap().is_none());
        assert!(canon.join("recipes/zlib/recipe.toml").is_file());
    }

    #[test]
    fn the_commit_is_dated_by_the_decision_not_the_clock() {
        // What makes a promotion replayable: the same journal state
        // produces the same commit object. registry-git pins the
        // determinism; this pins where the date comes from.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_git_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);
        let fx = GitFixture::new();

        let out = promote_proposal(
            &j,
            &canon,
            &pid,
            "auke",
            None,
            (AbiGate::default(), &fx.commit(GitMode::Auto)),
        )
        .unwrap();

        let decided = j.get_proposal(&pid).unwrap().unwrap().decided_at.unwrap();
        let sha = out.commit.unwrap();
        let dated = run_git(&canon, &["show", "-s", "--format=%aI", sha.as_str()]);
        assert_eq!(
            dated[..19],
            decided[..19],
            "author date {dated} should be the decision at {decided}"
        );
        assert_eq!(
            run_git(&canon, &["show", "-s", "--format=%cI", sha.as_str()]),
            dated,
            "committer date is the same instant, so the object is reproducible"
        );
    }

    // ---- ABI-cascade gate / two-phase accept ----

    fn seed_member(
        j: &Journal,
        closure_id: &ClosureId,
        name: &str,
        candidate: &Path,
        upstream: &str,
    ) -> (ProposalId, TargetId) {
        let t = j
            .insert_target(&NewTarget {
                closure_id: closure_id.clone(),
                name: name.into(),
                upstream: upstream.into(),
                topo_rank: 0,
                recipe_path: Some(candidate.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: candidate.to_str().unwrap().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a.clone(),
                rationale: "clean pass".into(),
            })
            .unwrap();
        // Mirror the runner: a filed proposal leaves the target Proposed.
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        attach_scan(j, name, candidate);
        (p, t)
    }

    #[test]
    fn accept_dependency_refused_while_consumer_unaccepted() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let (dep_pid, dep_tid) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        let err = promote_proposal(&j, &canon, &dep_pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "abi-cascade");
                assert!(reason.contains("perl"), "{reason}");
                assert!(reason.contains("not been accepted"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Nothing promoted; dependency still proposed.
        assert!(!canon.join("recipes/libxcrypt").exists());
        assert_eq!(
            j.get_target(&dep_tid).unwrap().unwrap().state,
            TargetState::Proposed
        );
    }

    #[test]
    fn accept_consumer_stages_then_dependency_flushes_set_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let (dep_pid, dep_tid) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (con_pid, con_tid) = seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        // Accept the consumer first -> staged, not in canonical.
        let staged = promote_proposal(&j, &canon, &con_pid, "tui", None, AbiGate::default()).unwrap();
        assert!(staged.staged, "consumer accept should stage, not promote");
        assert!(!staged.target_promoted);
        assert!(!canon.join("recipes/perl").exists());
        assert_eq!(
            j.get_target(&con_tid).unwrap().unwrap().state,
            TargetState::Accepted
        );

        // Now accept the dependency -> gate passes, whole set flushes.
        let flushed = promote_proposal(&j, &canon, &dep_pid, "tui", None, AbiGate::default()).unwrap();
        assert!(!flushed.staged);
        assert!(flushed.target_promoted);
        assert_eq!(flushed.promoted_name, "libxcrypt");
        assert_eq!(flushed.also_flushed, vec!["perl".to_string()]);
        // Both in canonical, both promoted.
        assert!(canon.join("recipes/libxcrypt/recipe.toml").is_file());
        assert!(canon.join("recipes/perl/recipe.toml").is_file());
        assert_eq!(
            j.get_target(&dep_tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
        assert_eq!(
            j.get_target(&con_tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn abi_override_promotes_dependency_and_strands_consumer() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let (dep_pid, dep_tid) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (_con_pid, con_tid) = seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        let out =
            accept_or_flush(&j, &canon, &dep_pid, "tui", None, Some("perl is being removed"), AbiGate::default()).unwrap();
        assert!(out.target_promoted);
        assert!(out.also_flushed.is_empty(), "unaccepted consumer must not flush");
        assert!(canon.join("recipes/libxcrypt/recipe.toml").is_file());
        assert!(!canon.join("recipes/perl").exists());
        assert_eq!(
            j.get_target(&dep_tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
        // Consumer left untouched (still proposed, stranded by the override).
        assert_eq!(
            j.get_target(&con_tid).unwrap().unwrap().state,
            TargetState::Proposed
        );
    }

    #[test]
    fn accept_consumer_flushes_immediately_when_dependency_already_canonical() {
        // Remediation case: the soname-bumping dependency is already in
        // canonical (not a target in this closure), so the consumer's
        // rebuild flushes on accept -- no staging, no ordering hazard.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let con = write_candidate(tmp.path(), "perl");
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "remediation".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let (con_pid, con_tid) = seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        let out = promote_proposal(&j, &canon, &con_pid, "tui", None, AbiGate::default()).unwrap();
        assert!(!out.staged, "no in-closure dependency -> flush immediately");
        assert!(out.target_promoted);
        assert!(canon.join("recipes/perl/recipe.toml").is_file());
        assert_eq!(
            j.get_target(&con_tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn cascade_dep_of_parses_linkage() {
        assert_eq!(
            cascade_dep_of("abi-rebuild-of: libxcrypt@4.5.2"),
            Some("libxcrypt".to_string())
        );
        assert_eq!(cascade_dep_of("https://example.org/x.tar.gz"), None);
        assert_eq!(cascade_dep_of("abi-rebuild-of: @1.0"), None);
    }

    #[test]
    fn promote_copies_candidate_into_canonical_and_marks_state() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");

        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let outcome = promote_proposal(&j, &canon, &pid, "tui", Some("LGTM"), AbiGate::default()).unwrap();

        // Outcome reports work done.
        assert_eq!(outcome.dest_dir, canon.join("recipes/m4"));
        assert!(outcome.proposal_approved);
        assert!(outcome.target_promoted);
        assert!(outcome.registry_updated);
        // Recipe + patches/fix-1.patch.
        assert_eq!(outcome.files_copied, 2);

        // Canonical tree mirrors the candidate.
        assert!(canon.join("recipes/m4/recipe.toml").is_file());
        assert!(!canon.join("recipes/m4/sources.toml").exists());
        assert!(canon.join("recipes/m4/patches/fix-1.patch").is_file());

        // Registry now lists the recipe.
        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        assert!(reg.contains("path = \"recipes/m4\""), "registry was:\n{reg}");

        // Journal state advanced.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Approved
        );
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn promote_canonicalizes_noncanonical_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());

        // A candidate authored out of canonical form: description ahead
        // of name, aligned '=', inline deps array.
        let cand = tmp.path().join("cand/zlib");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            "[recipe]\ndescription = \"z\"\nname        = \"zlib\"\nversion     = \"1.3\"\nrelease     = 1\nlicense_hint = \"Zlib\"\n\n[build_deps]\nneeded = [\"filesystem\", \"gcc\"]\n",
        )
        .unwrap();

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "zlib", &cand);

        promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();

        let out = fs::read_to_string(canon.join("recipes/zlib/recipe.toml")).unwrap();
        assert!(
            out.starts_with("[recipe]\nname = \"zlib\"\nversion = \"1.3\""),
            "{out}"
        );
        assert!(!out.contains("name        ="), "{out}");
        assert!(
            out.contains("needed = [\n    \"filesystem\",\n    \"gcc\",\n]"),
            "{out}"
        );
        // Landed canonical: a re-format is a no-op.
        assert_eq!(crate::recipe_fmt::format_recipe(&out).unwrap(), out);
    }

    #[test]
    fn promote_refuses_candidate_with_lint_error() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());

        // Candidate names a patch blob that does not exist -> a
        // patch-missing ERROR. Promote must refuse and leave both the
        // canonical tree and the journal untouched.
        let cand = tmp.path().join("cand/broken");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname = \"broken\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[patch]]\nfile = \"0001-absent.patch\"\nstrip = 1\nstage = \"build\"\n",
        )
        .unwrap();

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "broken", &cand);

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "recipe.toml");
                assert!(reason.contains("patch-missing"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        // Nothing landed; proposal still pending for a retry.
        assert!(!canon.join("recipes/broken").exists());
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    // ---- license scan gate ----

    #[test]
    fn promote_refuses_candidate_without_license_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal_unscanned(&j, "m4", &candidate);

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "license_scans");
                assert!(reason.contains("no completed license scan"), "{reason}");
                assert!(reason.contains("ever been recorded"), "{reason}");
                assert!(reason.contains("license-gaps --scan"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        // Nothing landed; proposal still pending.
        assert!(!canon.join("recipes/m4").exists());
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    #[test]
    fn promote_refuses_needs_review_license_scan() {
        // A daemon scan exists at the right sha-set but came back
        // ambiguous: promotion must point at the curator path, not
        // pass on mere row presence.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal_unscanned(&j, "m4", &candidate);
        let recipe = candidate.join("recipe.toml");
        let sha_set = if recipe.is_file() {
            source_sha_set(&recipe).unwrap()
        } else {
            String::new()
        };
        j.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: "m4".into(),
            source_sha256s: sha_set,
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "NOASSERTION".into(),
            unknown_unresolved: 5,
            attached_by: "designer-run".into(),
            note: None,
            status: crate::model::LicenseScanStatus::NeedsReview,
            review_reason: Some("noassertion".into()),
            license_hint: None,
        })
        .unwrap();

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "license_scans");
                assert!(reason.contains("needs review"), "{reason}");
                assert!(reason.contains("noassertion"), "{reason}");
                assert!(reason.contains("resolve"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(!canon.join("recipes/m4").exists());
    }

    #[test]
    fn promote_refuses_stale_license_scan_after_source_change() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());

        // Candidate carries a [[source]] sha the recorded scan does
        // not cover -- the version-bump staleness case.
        let cand = tmp.path().join("cand/zlib");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname = \"zlib\"\nversion = \"1.3\"\nrelease = 1\nlicense_hint = \"Zlib\"\n\n\
             [[source]]\nname = \"main\"\nurl = \"https://example.org/zlib-1.3.tar.gz\"\nsha256 = \"newsha\"\n",
        )
        .unwrap();

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal_unscanned(&j, "zlib", &cand);
        j.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: "zlib".into(),
            source_sha256s: "oldsha".into(),
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "Zlib".into(),
            unknown_unresolved: 0,
            attached_by: "test".into(),
            note: None,
            status: crate::model::LicenseScanStatus::Attached,
            review_reason: None,
            license_hint: None,
        })
        .unwrap();

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "license_scans");
                assert!(reason.contains("1 prior scan record(s)"), "{reason}");
                assert!(reason.contains("stale"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn attempt_finish_captures_recipe_digest_on_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (_pid, _tid, aid, _cid) = seed_journal(&j, "m4", &candidate);
        let a = j.get_attempt(&aid).unwrap().unwrap();
        // The Pass verdict snapshotted a digest of exactly the built dir.
        assert_eq!(
            a.recipe_digest.as_deref(),
            Some(recipe_dir_digest(&candidate).unwrap().as_str())
        );
    }

    #[test]
    fn promote_refuses_candidate_edited_after_build() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        // Tamper after the build captured its digest: edit a patch blob --
        // a build-affecting file the license sha-set does not even cover,
        // so only the content-drift gate can catch it.
        fs::write(candidate.join("patches/fix-1.patch"), "--- a/x\n+++ b/x\nEVIL\n").unwrap();

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        assert!(format!("{err}").contains("edited since it built"), "{err}");
        // Nothing landed; the refused promote left the proposal pending and
        // did not advance the target (seed_journal leaves it Pending).
        assert!(!canon.join("recipes/m4").exists());
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn v2_digest_sees_the_exec_bit_and_frames_every_field() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("c");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("configure"), "#!/bin/sh\n").unwrap();
        let before = recipe_dir_digest(&dir).unwrap();
        assert!(before.starts_with("v2:") && before.len() == 3 + 64, "{before}");
        let legacy = tree_digest(&dir, Framing::Legacy).unwrap();
        fs::set_permissions(dir.join("configure"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(recipe_dir_digest(&dir).unwrap(), before, "chmod +x must change v2");
        assert_eq!(tree_digest(&dir, Framing::Legacy).unwrap(), legacy, "legacy ignores modes");

        let two = tmp.path().join("two");
        fs::create_dir_all(&two).unwrap();
        fs::write(two.join("a"), "x").unwrap();
        fs::write(two.join("b"), "y").unwrap();
        let one = tmp.path().join("one");
        fs::create_dir_all(&one).unwrap();
        fs::write(one.join("a"), "x\0b\0y").unwrap();
        assert_eq!(
            tree_digest(&two, Framing::Legacy).unwrap(),
            tree_digest(&one, Framing::Legacy).unwrap(),
            "the collision v2 closes"
        );
        assert_ne!(recipe_dir_digest(&two).unwrap(), recipe_dir_digest(&one).unwrap());
    }

    #[test]
    fn a_legacy_digest_still_verifies_by_the_legacy_algorithm() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, aid, _cid) = seed_journal(&j, "m4", &candidate);
        let legacy = tree_digest(&candidate, Framing::Legacy).unwrap();
        j.conn()
            .execute(
                "UPDATE attempts SET recipe_digest = ?1 WHERE id = ?2",
                rusqlite::params![&legacy, &aid],
            )
            .unwrap();
        let a = j.get_attempt(&aid).unwrap().unwrap();
        // A mode flip is invisible to the legacy form it was stored in.
        fs::set_permissions(candidate.join("recipe.toml"), fs::Permissions::from_mode(0o755)).unwrap();
        refuse_on_content_drift(&j, &a, &candidate).unwrap();
        fs::write(candidate.join("patches/fix-1.patch"), "changed\n").unwrap();
        let err = refuse_on_content_drift(&j, &a, &candidate).unwrap_err();
        assert!(err.to_string().contains("edited since it built"), "{err}");
        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: "attempt.recipe_digest", .. }), "{err}");
    }

    #[test]
    fn a_v2_digest_refuses_a_chmod_after_the_build() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (_pid, _tid, aid, _cid) = seed_journal(&j, "m4", &candidate);
        let a = j.get_attempt(&aid).unwrap().unwrap();
        refuse_on_content_drift(&j, &a, &candidate).unwrap();
        fs::set_permissions(candidate.join("patches/fix-1.patch"), fs::Permissions::from_mode(0o755)).unwrap();
        let err = refuse_on_content_drift(&j, &a, &candidate).unwrap_err();
        assert!(err.to_string().contains("edited since it built"), "{err}");
    }

    #[test]
    fn content_drift_gate_skips_legacy_null_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, aid, _cid) = seed_journal(&j, "m4", &candidate);

        // A NULL digest on a row created after 0018 is unverifiable.
        j.conn()
            .execute(
                "UPDATE attempts SET recipe_digest = NULL WHERE id = ?1",
                rusqlite::params![&aid],
            )
            .unwrap();
        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        assert!(err.to_string().contains("recorded no content digest"), "{err}");

        // Only a row older than the 0018 stamp keeps the skip.
        backdate_before_0018(&j, "id", &aid);
        fs::write(candidate.join("patches/fix-1.patch"), "changed\n").unwrap();
        promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();
        assert!(canon.join("recipes/m4/recipe.toml").is_file());
    }

    fn backdate_before_0018(j: &Journal, column: &str, value: &dyn rusqlite::ToSql) {
        j.conn()
            .execute(
                &format!(
                    "UPDATE attempts SET recipe_digest = NULL, created_at = '2000-01-01T00:00:00.000Z' \
                     WHERE {column} = ?1"
                ),
                [value],
            )
            .unwrap();
    }

    #[test]
    fn an_unreadable_recipe_dir_at_finish_records_unavailable_and_never_promotes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let secret = candidate.join("patches/fix-1.patch");
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&secret).is_ok() {
            return; // root reads anything
        }
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, aid, _cid) = seed_journal(&j, "m4", &candidate);
        let a = j.get_attempt(&aid).unwrap().unwrap();
        assert_eq!(a.recipe_digest.as_deref(), Some(DIGEST_UNAVAILABLE));
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: "attempt.recipe_digest", .. }), "{err}");
        assert!(err.to_string().contains("could not be computed"), "{err}");
    }

    #[test]
    fn an_edit_during_the_build_is_recorded_as_drift_and_refused() {
        use crate::rows::NewAttempt;
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (_pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);
        let new_attempt = || {
            j.insert_attempt(&NewAttempt {
                target_id: tid.clone(),
                parent_id: None,
                recipe_path: candidate.display().to_string(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap()
        };

        let steady = new_attempt();
        j.attempt_set_dispatch(&steady, "run", None).unwrap();
        j.attempt_finish(&steady, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let built = j.get_attempt(&steady).unwrap().unwrap();
        assert_eq!(built.recipe_digest, Some(recipe_dir_digest(&candidate).unwrap()));

        let edited = new_attempt();
        j.attempt_set_dispatch(&edited, "run", None).unwrap();
        fs::write(candidate.join("patches/fix-1.patch"), "mid-build edit\n").unwrap();
        j.attempt_finish(&edited, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let a = j.get_attempt(&edited).unwrap().unwrap();
        assert_eq!(a.recipe_digest.as_deref(), Some(DIGEST_DRIFTED));
        let err = refuse_on_content_drift(&j, &a, &candidate).unwrap_err();
        assert!(err.to_string().contains("changed while the winning attempt was building"), "{err}");
    }

    #[test]
    fn a_failed_build_keeps_no_dispatch_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (_pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);
        let a = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: tid,
                parent_id: None,
                recipe_path: candidate.display().to_string(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_set_dispatch(&a, "run", None).unwrap();
        assert!(j.get_attempt(&a).unwrap().unwrap().recipe_digest.is_some());
        j.attempt_finish(&a, crate::model::AttemptVerdict::FailCompile, None, None).unwrap();
        assert_eq!(j.get_attempt(&a).unwrap().unwrap().recipe_digest, None);
    }

    #[test]
    fn promote_passes_with_matching_license_scan() {
        // Multi-source candidate; the record must match the sorted,
        // comma-joined sha-set regardless of [[source]] order.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = tmp.path().join("cand/gcc");
        fs::create_dir_all(&cand).unwrap();
        fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname = \"gcc\"\nversion = \"15.1\"\nrelease = 1\nlicense_hint = \"GPL-3.0-or-later\"\n\n\
             [[source]]\nname = \"main\"\nurl = \"https://example.org/gcc.tar.gz\"\nsha256 = \"bbb\"\n\n\
             [[source]]\nname = \"mpfr\"\nurl = \"https://example.org/mpfr.tar.gz\"\nsha256 = \"aaa\"\n",
        )
        .unwrap();

        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal_unscanned(&j, "gcc", &cand);
        j.insert_license_scan(&crate::rows::NewLicenseScan {
            recipe_name: "gcc".into(),
            source_sha256s: "aaa,bbb".into(),
            scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
            aggregate: "GPL-3.0-or-later".into(),
            unknown_unresolved: 3,
            attached_by: "test".into(),
            note: None,
            status: crate::model::LicenseScanStatus::Attached,
            review_reason: None,
            license_hint: None,
        })
        .unwrap();

        promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn source_sha_set_sorts_and_joins() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe.toml");
        fs::write(
            &recipe,
            "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n\
             [[source]]\nname = \"main\"\nurl = \"u\"\nsha256 = \"zz\"\n\n\
             [[source]]\nname = \"extra\"\nurl = \"u2\"\nsha256 = \"aa\"\n",
        )
        .unwrap();
        assert_eq!(source_sha_set(&recipe).unwrap(), "aa,zz");
    }

    #[test]
    fn source_sha_set_empty_for_sourceless_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe.toml");
        fs::write(&recipe, "[recipe]\nname = \"filesystem\"\nversion = \"1\"\nrelease = 1\n").unwrap();
        assert_eq!(source_sha_set(&recipe).unwrap(), "");
    }

    #[test]
    fn source_sha_set_hashes_path_sources() {
        // In-tree `path =` sources contribute a content digest --
        // without it their key never rotates, and a stale verdict
        // keeps vouching for bytes the daemon never scanned (the
        // filesystem-recipe case: payload fixed, NOASSERTION row
        // stuck).
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("files")).unwrap();
        fs::write(tmp.path().join("files/extra.conf"), b"v1").unwrap();
        let recipe = tmp.path().join("recipe.toml");
        fs::write(
            &recipe,
            "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n\
             [[source]]\nname = \"main\"\nurl = \"u\"\nsha256 = \"aa\"\n\n\
             [[source]]\nname = \"intree\"\npath = \"files/extra.conf\"\n",
        )
        .unwrap();
        let set1 = source_sha_set(&recipe).unwrap();
        assert!(set1.contains("aa"), "{set1}");
        assert!(set1.contains("path:"), "{set1}");
        // Deterministic for unchanged content...
        assert_eq!(set1, source_sha_set(&recipe).unwrap());
        // ...and the key rotates when the payload changes.
        fs::write(tmp.path().join("files/extra.conf"), b"v2 -- now with SPDX header").unwrap();
        let set2 = source_sha_set(&recipe).unwrap();
        assert_ne!(set1, set2, "payload edit must rotate the sha-set");
        // A directory payload hashes its tree the same way.
        fs::create_dir_all(tmp.path().join("payload")).unwrap();
        fs::write(tmp.path().join("payload/a.conf"), b"a").unwrap();
        let recipe2 = tmp.path().join("recipe2.toml");
        fs::write(
            &recipe2,
            "[recipe]\nname = \"y\"\nversion = \"1\"\nrelease = 1\n\n\
             [[source]]\nname = \"main\"\npath = \"payload\"\n",
        )
        .unwrap();
        let dir_set = source_sha_set(&recipe2).unwrap();
        assert!(dir_set.starts_with("path:"), "{dir_set}");
        fs::write(tmp.path().join("payload/a.conf"), b"b").unwrap();
        assert_ne!(dir_set, source_sha_set(&recipe2).unwrap());
    }

    #[test]
    fn promote_replaces_existing_canonical_recipe() {
        // A canonical hello/ already exists with stale content; a
        // promoted candidate should wipe it before copy so nothing
        // lingers.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let prior = canon.join("recipes/hello");
        fs::create_dir_all(&prior).unwrap();
        fs::write(prior.join("recipe.toml"), "OLD\n").unwrap();
        fs::write(prior.join("STALE_LEFTOVER"), "garbage\n").unwrap();

        let candidate = write_candidate(tmp.path(), "hello");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "hello", &candidate);

        promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();

        // Stale file is gone; new recipe.toml is from the candidate.
        assert!(!prior.join("STALE_LEFTOVER").exists());
        let r = fs::read_to_string(prior.join("recipe.toml")).unwrap();
        assert!(r.contains("name = \"hello\""));
        assert!(!r.contains("OLD"));
    }

    #[test]
    fn promote_preserves_recipe_when_candidate_is_the_canonical_dir() {
        // Regression: a baseline like `filesystem` has no upstream
        // tarball, so begin_target resolves its bare seed straight to
        // <canonical>/recipes/<name> and the winning attempt's
        // recipe_path IS the canonical destination. Promotion must be a
        // no-op copy -- the old delete-then-copy wiped the source (same
        // dir) and left an empty recipe that still appeared in
        // registry.toml, breaking registry load.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let in_place = canon.join("recipes/filesystem");
        fs::create_dir_all(in_place.join("patches")).unwrap();
        fs::write(
            in_place.join("recipe.toml"),
            "[recipe]\nname = \"filesystem\"\nversion = \"1.0\"\nrelease = 1\n",
        )
        .unwrap();
        fs::write(in_place.join("patches/p.patch"), "--- a\n+++ b\n").unwrap();

        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "filesystem", &in_place);

        let outcome = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();

        // Files survived and were counted; nothing was deleted.
        assert_eq!(outcome.files_copied, 2);
        let r = fs::read_to_string(in_place.join("recipe.toml")).unwrap();
        assert!(r.contains("name = \"filesystem\""), "recipe.toml was wiped: {r}");
        assert!(in_place.join("patches/p.patch").is_file(), "patches lost");

        // Journal state still advances.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Approved
        );
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn promote_is_idempotent_on_registry_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        // Pre-populate registry.toml with the entry; promote should
        // detect it and not duplicate.
        fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"dev\"\n\n[[recipe]]\npath = \"recipes/m4\"\n",
        )
        .unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let outcome = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();
        assert!(!outcome.registry_updated, "should not have rewritten registry");

        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        // Exactly one occurrence of the path entry.
        assert_eq!(reg.matches("path = \"recipes/m4\"").count(), 1);
    }

    #[test]
    fn promote_rejects_non_pending_proposal() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        // Decide it out-of-band so promote sees a non-pending row.
        j.decide_proposal(&pid, ProposalState::Withdrawn, "test", None).unwrap();

        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { reason, .. } => {
                assert!(reason.contains("already withdrawn"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn promote_fails_loudly_when_canonical_root_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);

        let bogus = tmp.path().join("does-not-exist");
        let err = promote_proposal(&j, &bogus, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::ConfigInvalid { reason, .. } => {
                assert!(reason.contains("does not exist"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        // Journal is untouched on filesystem failure.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
        assert_ne!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn promote_fails_when_candidate_has_no_recipe_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let empty = tmp.path().join("candidates/empty/01YYY");
        fs::create_dir_all(&empty).unwrap();
        // No recipe.toml -- this should bounce.

        let j = Journal::open_in_memory().unwrap();
        let (pid, _tid, _aid, _cid) = seed_journal(&j, "empty", &empty);
        let err = promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap_err();
        match err {
            Error::Refused { reason, .. } => {
                assert!(reason.contains("no recipe.toml"), "got: {reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // ---- soname-abi floor gate ----

    /// Write a repo-shaped pkg-meta carrying floored soname requires and/or
    /// abi-bearing provides, for the closure store or the dev stage repo.
    fn write_repo_meta(
        root: &Path,
        recipe: &str,
        version: &str,
        requires: &[(&str, &str)],
        provides: &[(&str, Option<&str>)],
    ) {
        use pkg_format::{
            Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader,
            PayloadRef, ProvideAttrs, Signature,
        };
        let mut req = std::collections::BTreeMap::new();
        for (s, c) in requires {
            req.insert(Capability::soname(*s), (*c).to_string());
        }
        let mut prov = std::collections::BTreeMap::new();
        for (s, abi) in provides {
            prov.insert(
                Capability::soname(*s),
                ProvideAttrs { abi: abi.map(str::to_string) },
            );
        }
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.into(),
                subpkg: "lib".into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps { requires: req, provides: prov, conflicts: Default::default() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join("lib")
            .join(version)
            .join("1")
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    /// Write a provider pkg-meta whose soname provide carries no abi
    /// attribute but ships the versioned realname as a regular file, so the
    /// interface token is recoverable only via the realname fallback.
    fn write_repo_meta_realname(root: &Path, recipe: &str, version: &str, realname: &str) {
        use pkg_format::{
            Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
            PayloadRef, ProvideAttrs, RegularFile, Signature,
        };
        // soname is the realname minus its last two dotted components
        // (age.revision): libgpg-error.so.0.38.0 -> libgpg-error.so.0.
        let parts: Vec<&str> = realname.split('.').collect();
        let soname = parts[..parts.len() - 2].join(".");
        let mut prov = std::collections::BTreeMap::new();
        prov.insert(Capability::soname(&soname), ProvideAttrs::default());
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.into(),
                subpkg: "lib".into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps { requires: Default::default(), provides: prov, conflicts: Default::default() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/lib64/{realname}"),
                ..Default::default()
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join("lib")
            .join(version)
            .join("1")
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    // ---- resolution gate ----

    /// Write a repo-shaped pkg-meta with arbitrary-namespace requires and
    /// provides, plus a file list -- the shapes the resolution gate reads.
    fn write_cap_meta(
        root: &Path,
        recipe: &str,
        subpkg: &str,
        version: &str,
        requires: &[(&str, &str)],
        provides: &[(&str, &str)],
        files: &[&str],
    ) {
        use pkg_format::{
            Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, Namespace,
            PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
        };
        let cap = |ns: &str, n: &str| Capability {
            namespace: Namespace::new(ns).unwrap(),
            name: n.to_string(),
        };
        let mut req = std::collections::BTreeMap::new();
        for (ns, n) in requires {
            req.insert(cap(ns, n), String::new());
        }
        let mut prov = std::collections::BTreeMap::new();
        for (ns, n) in provides {
            prov.insert(cap(ns, n), ProvideAttrs { abi: None });
        }
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps { requires: req, provides: prov, conflicts: Default::default() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: files
                .iter()
                .map(|p| {
                    FileEntry::Regular(RegularFile {
                        path: (*p).to_string(),
                        mode: 0o755,
                        sha256: "0".repeat(64),
                        size: 1,
                        ..Default::default()
                    })
                })
                .collect(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join(subpkg)
            .join(version)
            .join("1")
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    /// A gnupg candidate whose `bin` requires `perl:<module>`, against a
    /// stage repo that provides only `perl:Carp`.
    fn seed_resolution_case(
        tmp: &Path,
        j: &Journal,
        module: &str,
    ) -> (PathBuf, PathBuf, DataDirs, ProposalId, TargetId) {
        let canon = setup_canonical_root(tmp);
        let cand = write_candidate(tmp, "gnupg");
        let (pid, tid, _a, _c) = seed_journal(j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.join("data"));
        write_cap_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "bin",
            "2.5.20",
            &[("perl", module)],
            &[],
            &["/usr/bin/gpg"],
        );
        let stage = tmp.join("stage");
        write_cap_meta(&stage, "perl", "data", "5.44.0", &[], &[("perl", "Carp")], &[]);
        (canon, stage, dirs, pid, tid)
    }

    #[test]
    fn accept_refused_when_a_required_capability_has_no_provider() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, tid) = seed_resolution_case(tmp.path(), &j, "Git::I18N");
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let err = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "unsatisfiable-requires");
                assert!(reason.contains("perl:Git::I18N"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(!canon.join("recipes/gnupg").exists());
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn accept_allowed_when_the_stage_repo_provides_it() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _tid) = seed_resolution_case(tmp.path(), &j, "Carp");
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted);
    }

    /// The candidate satisfies itself: a `bin` subpackage requiring what the
    /// same package's `data` subpackage provides must not be refused. This is
    /// the git/texinfo shape.
    #[test]
    fn a_candidates_own_other_subpackage_satisfies_it() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _tid) = seed_resolution_case(tmp.path(), &j, "Gnupg::Own");
        write_cap_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "data",
            "2.5.20",
            &[],
            &[("perl", "Gnupg::Own")],
            &[],
        );
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted);
    }

    /// An interp require is satisfied by a bindir basename, not a provides
    /// entry -- the resolver's rule, which the gate has to mirror exactly.
    #[test]
    fn an_interp_require_resolves_against_a_shipped_bindir_file() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "gnupg");
        let (pid, _tid, _a, _c) = seed_journal(&j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        write_cap_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "bin",
            "2.5.20",
            &[("interp", "perl")],
            &[],
            &[],
        );
        let stage = tmp.path().join("stage");
        write_cap_meta(&stage, "perl", "bin", "5.44.0", &[], &[], &["/usr/bin/perl"]);
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "perl ships /usr/bin/perl -> interp:perl resolves");
    }

    /// The candidate's own shipped files answer its own absolute-interp
    /// require. The gate reads them out of the one shared read of its store
    /// copy now, not a second head-scan of the same package dir, and those
    /// two readers must agree -- see
    /// `abi_index::the_head_scan_and_the_full_parse_index_the_same_paths`.
    #[test]
    fn a_candidates_own_shipped_file_answers_its_absolute_interp() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "gnupg");
        let (pid, _tid, _a, _c) = seed_journal(&j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        let store = dirs.closure_store("stage1");
        write_cap_meta(
            &store,
            "gnupg",
            "bin",
            "2.5.20",
            &[("interp", "/opt/venv/bin/python3")],
            &[],
            &["/opt/venv/bin/python3"],
        );
        let stage = tmp.path().join("stage");
        write_cap_meta(&stage, "perl", "data", "5.44.0", &[], &[("perl", "Carp")], &[]);
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "the candidate ships the interpreter it names");
    }

    /// Build-provenance namespaces are not runtime edges; the resolver skips    /// Build-provenance namespaces are not runtime edges; the resolver skips
    /// them outside a build closure and so must the gate.
    #[test]
    fn a_build_provenance_require_is_not_gated() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "gnupg");
        let (pid, _tid, _a, _c) = seed_journal(&j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        write_cap_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "bin",
            "2.5.20",
            &[("pkgconfig", "nothing-provides-this"), ("perlapi", "5.44.0")],
            &[],
            &[],
        );
        let stage = tmp.path().join("stage");
        write_cap_meta(&stage, "perl", "data", "5.44.0", &[], &[("perl", "Carp")], &[]);
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted);
    }

    // ---- builder-identity gate ----

    /// Build a closure store holding one output of `recipe` whose provenance
    /// record names `builder_version`. `stub` false writes the pkg-meta with
    /// no provenance.toml beside it.
    fn store_with_builder(
        dir: &std::path::Path,
        recipe: &str,
        builder_version: &str,
        stub: bool,
    ) -> CandidateStore {
        let root = dir.to_path_buf();
        let meta = root
            .join("pkgs")
            .join(recipe)
            .join("bin/1.0/1/x86_64/pkg-meta");
        fs::create_dir_all(meta.parent().unwrap()).unwrap();
        fs::write(&meta, "placeholder\n").unwrap();
        if stub {
            let sha = "ab".repeat(32);
            let record = format!(
                "[buildroot]\n\
                 kind = \"buildroot-attestation\"\n\
                 schema = 6\n\
                 build_id = \"b\"\n\
                 registry = \"base\"\n\
                 registry_sha = \"\"\n\
                 buildroot_repo = \"Sandcastle-Base\"\n\
                 source_date_epoch = 0\n\
                 published = 0\n\
                 env_fingerprint = \"sha256:0\"\n\
                 winning_probe = \"make\"\n\
                 builder = \"ur\"\n\
                 builder_version = \"{builder_version}\"\n\
                 \n\
                 [recipe]\n\
                 name = \"{recipe}\"\n\
                 version = \"1.0\"\n\
                 release = 1\n\
                 source_sha256 = \"00\"\n"
            );
            let blob = repo_layout::provenance_path(&root, &sha).unwrap();
            fs::create_dir_all(blob.parent().unwrap()).unwrap();
            fs::write(&blob, record).unwrap();
            fs::write(
                meta.with_file_name("provenance.toml"),
                pkg_format::provenance::stub_bytes("b", &format!("sha256:{sha}")),
            )
            .unwrap();
        }
        CandidateStore {
            manifests: Vec::new(),
            unreadable: false,
            root,
        }
    }

    #[test]
    fn a_clean_builder_version_passes_the_identity_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let store = store_with_builder(tmp.path(), "zstd", "0.0.28", true);
        refuse_on_dirty_builder(true, "zstd", Some(&store))
            .expect("a tagged builder is reconstructible");
    }

    /// The case the gate exists for: 201 of the 386 packages published in the
    /// week to 2026-09-15 named a builder like this one.
    #[test]
    fn a_dirty_builder_version_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let store = store_with_builder(tmp.path(), "zstd", "0.0.28-12-gabc1234-dirty", true);
        let err = refuse_on_dirty_builder(true, "zstd", Some(&store)).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "builder-identity");
                assert!(reason.contains("0.0.28-12-gabc1234-dirty"), "names it: {reason}");
                assert!(reason.contains("clean, tagged tree"), "says the fix: {reason}");
            }
            other => panic!("wrong error: {other:?}"),
        }
    }

    /// A pre-schema-6 record carries no builder at all, which is just as
    /// unidentifiable as a dirty one.
    #[test]
    fn an_empty_builder_version_refuses_too() {
        let tmp = tempfile::tempdir().unwrap();
        let store = store_with_builder(tmp.path(), "zstd", "", true);
        let err = refuse_on_dirty_builder(true, "zstd", Some(&store)).unwrap_err();
        assert!(
            format!("{err:?}").contains("pre-schema-6"),
            "distinguishes absent from dirty: {err:?}"
        );
    }

    /// The documented gap: no provenance stub means the gate cannot tell, and
    /// it degrades the way every other store-reading gate does rather than
    /// refusing a build it has no evidence about.
    #[test]
    fn a_store_with_no_provenance_stub_is_a_no_op() {
        let tmp = tempfile::tempdir().unwrap();
        let store = store_with_builder(tmp.path(), "zstd", "irrelevant", false);
        refuse_on_dirty_builder(true, "zstd", Some(&store))
            .expect("no record to read is not evidence of a dirty build");
        refuse_on_dirty_builder(true, "zstd", None)
            .expect("no store at all is the same no-op");
    }

    /// The switch is real: off means off, even for a build that would refuse.
    #[test]
    fn the_identity_gate_can_be_turned_off() {
        let tmp = tempfile::tempdir().unwrap();
        let store = store_with_builder(tmp.path(), "zstd", "0.0.28-12-gabc1234-dirty", true);
        refuse_on_dirty_builder(false, "zstd", Some(&store))
            .expect("disabled gate does not refuse");
    }

    /// A store whose pkg-meta will not parse must refuse, not pass. Silence
    /// is the one failure mode a gate may never treat as success.
    #[test]
    fn an_unreadable_closure_store_refuses_rather_than_passing() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _tid) = seed_resolution_case(tmp.path(), &j, "Carp");
        // Corrupt the candidate's manifest in place.
        let meta = dirs
            .closure_store("stage1")
            .join("pkgs/gnupg/bin/2.5.20/1/x86_64/pkg-meta");
        fs::write(&meta, "this is not a pkg-meta\n").unwrap();
        // Refused with no stage roots too: not only the requires gate reads it.
        for stage_roots in [std::slice::from_ref(&stage), &[]] {
            let gate = AbiGate { data_dirs: Some(&dirs), stage_roots, ..Default::default() };
            let err = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap_err();
            match err {
                Error::Refused { gate: field, reason } => {
                    assert_eq!(field, "unreadable-manifests");
                    assert!(reason.contains("none of it parses"), "{reason}");
                    assert!(reason.contains("not a missing build"), "{reason}");
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
    }

    #[test]
    fn a_store_without_a_build_passes_the_unreadable_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let none = CandidateStore { root: tmp.path().to_path_buf(), manifests: Vec::new(), unreadable: false };
        refuse_on_unreadable_manifests("zlib", Some(&none)).unwrap();
        refuse_on_unreadable_manifests("zlib", None).unwrap();
    }

    /// An unpopulated stage stack means "no repo yet", not "nothing exists".
    /// Refusing there would wedge a fresh instance on its first promote.
    #[test]
    fn an_empty_stage_repo_does_not_refuse() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _s, dirs, pid, _tid) = seed_resolution_case(tmp.path(), &j, "Git::I18N");
        let empty = tmp.path().join("empty-stage");
        fs::create_dir_all(empty.join("pkgs")).unwrap();
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&empty),
            ..Default::default()
        };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted);
    }

    /// Seed a gnupg candidate that floors libgpg-error.so.0 >= 42.1, plus a
    /// dev stage repo providing that soname at `dev_abi`. Returns the pieces
    /// the gate needs.
    fn seed_abi_floor_case(
        tmp: &Path,
        j: &Journal,
        dev_abi: Option<&str>,
    ) -> (PathBuf, PathBuf, DataDirs, ProposalId, TargetId) {
        let canon = setup_canonical_root(tmp);
        let cand = write_candidate(tmp, "gnupg");
        let (pid, tid, _a, _c) = seed_journal(j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.join("data"));
        // seed_journal files into closure "stage1"; its store holds the build.
        write_repo_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "2.5.20",
            &[("libgpg-error.so.0", ">=42.1")],
            &[],
        );
        let stage = tmp.join("stage");
        write_repo_meta(&stage, "libgpg-error", "1.61", &[], &[("libgpg-error.so.0", dev_abi)]);
        (canon, stage, dirs, pid, tid)
    }

    #[test]
    fn accept_refused_when_dev_interface_below_floor() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, tid) = seed_abi_floor_case(tmp.path(), &j, Some("38.0"));
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: std::slice::from_ref(&stage), upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let err = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "soname-abi");
                assert!(reason.contains("libgpg-error.so.0"), "{reason}");
                assert!(reason.contains("42.1"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Nothing promoted; target unchanged (refused before any advance).
        assert!(!canon.join("recipes/gnupg").exists());
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Pending
        );
    }

    #[test]
    fn accept_allowed_when_dev_interface_meets_floor() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, tid) = seed_abi_floor_case(tmp.path(), &j, Some("42.1"));
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: std::slice::from_ref(&stage), upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "dev meets the floor -> gnupg promotes");
        assert!(canon.join("recipes/gnupg").exists());
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn accept_allowed_when_dev_provider_is_bare() {
        // dev provides the soname from a bare build (realname == soname, no
        // token) -- the soname is the whole ABI contract, so the floor is
        // satisfied. This is the OpenSSL/dbus-broker case: a floor derived
        // from a foreign lineage's versioned realname must not wedge our bare
        // from-source build.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _tid) = seed_abi_floor_case(tmp.path(), &j, None);
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: std::slice::from_ref(&stage), upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "bare provider satisfies the soname contract");
    }

    #[test]
    fn accept_refused_when_dev_realname_token_below_floor() {
        // dev's libgpg-error has no abi *attribute* (a pre-attr build) but its
        // realname (libgpg-error.so.0.38.0) still exposes interface 38.0 via
        // the file manifest -- below gnupg's >=42.1 floor, so promotion is
        // refused. Proves the realname fallback keeps real protection.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "gnupg");
        let (pid, tid, _a, _c) = seed_journal(&j, "gnupg", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        write_repo_meta(
            &dirs.closure_store("stage1"),
            "gnupg",
            "2.5.20",
            &[("libgpg-error.so.0", ">=42.1")],
            &[],
        );
        let stage = tmp.path().join("stage");
        write_repo_meta_realname(&stage, "libgpg-error", "1.51", "libgpg-error.so.0.38.0");
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: std::slice::from_ref(&stage), upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let err = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: field, .. } if field == "soname-abi"));
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn accept_allowed_when_candidate_provides_its_own_floor() {
        // A version-bumped library (pcre2) whose own tools floor its NEW
        // interface (15.0) must promote even though dev still has the previous
        // build (14.0): the candidate's own lib provides 15.0, and a package
        // satisfies the sonames it ships itself. Without the self-provides
        // union this would be falsely refused against dev's older copy.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "pcre2");
        let (pid, tid, _a, _c) = seed_journal(&j, "pcre2", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        write_repo_meta(
            &dirs.closure_store("stage1"),
            "pcre2",
            "10.45",
            &[("libpcre2-8.so.0", ">=15.0")],
            &[("libpcre2-8.so.0", Some("15.0"))],
        );
        // dev still ships the previous pcre2, providing only interface 14.0.
        let stage = tmp.path().join("stage");
        write_repo_meta(&stage, "pcre2", "10.44", &[], &[("libpcre2-8.so.0", Some("14.0"))]);
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: std::slice::from_ref(&stage), upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "candidate satisfies the floor on a soname it provides");
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn gate_skipped_without_filesystem_context() {
        // No data_dirs / stage_root -> gate no-ops (the unconfigured path),
        // so promotion proceeds on the earlier gates alone.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _stage, _dirs, pid, _tid) = seed_abi_floor_case(tmp.path(), &j, Some("38.0"));
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, AbiGate::default()).unwrap();
        assert!(out.target_promoted, "unconfigured gate must not block");
    }

    #[test]
    fn accept_allowed_when_overlay_root_meets_floor() {
        // The bug this closes: a `common` target floors on a `common`-provided
        // library. The provider lives in the target-registry stage repo
        // (Common), not the global one (Base). A single-root gate reading only
        // Base would falsely report "no provider"; the overlay stack finds it.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _ignored, dirs, pid, tid) = seed_abi_floor_case(tmp.path(), &j, Some("38.0"));
        let common = tmp.path().join("Common");
        let base = tmp.path().join("Base");
        // Provider only in Common; Base has nothing for this soname.
        write_repo_meta(&common, "libgpg-error", "1.61", &[], &[("libgpg-error.so.0", Some("42.1"))]);
        let roots = [common, base];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap();
        assert!(out.target_promoted, "overlay provider satisfies the floor");
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn accept_refused_message_names_overlay_repos() {
        // No provider in either overlay root -> refused, and the message names
        // the repos it consulted (Common+Base), not the fossil word "dev".
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _ignored, dirs, pid, _tid) = seed_abi_floor_case(tmp.path(), &j, Some("38.0"));
        let roots = [tmp.path().join("Common"), tmp.path().join("Base")];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let err = accept_or_flush(&j, &canon, &pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "soname-abi");
                assert!(reason.contains("Common+Base offers no provider"), "{reason}");
                assert!(reason.contains("into Common+Base first"), "{reason}");
                assert!(!reason.contains("dev "), "stale 'dev' repo name leaked: {reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// One accepted provider in the closure store, one candidate that needs
    /// it, and a stage repo that does not have it.
    fn seed_accepted_sibling_case(
        tmp: &Path,
        j: &Journal,
    ) -> (PathBuf, PathBuf, DataDirs, ProposalId) {
        let canon = setup_canonical_root(tmp);
        let cid = j
            .insert_closure(&NewClosure { name: "netbatch".into(), spec_path: "/s".into() })
            .unwrap();
        enable_stage_mode(j, "netbatch");
        let dirs = DataDirs::at(tmp.join("data"));
        let store = dirs.closure_store("netbatch");
        let prov = write_candidate(tmp, "perl-carp");
        let cons = write_candidate(tmp, "gnupg");
        let (prov_pid, _) = seed_member(j, &cid, "perl-carp", &prov, "u");
        let (cons_pid, _) = seed_member(j, &cid, "gnupg", &cons, "u");
        write_cap_meta(&store, "gnupg", "bin", "2.5.20", &[("perl", "Carp")], &[], &["/usr/bin/gpg"]);
        write_cap_meta(&store, "perl-carp", "data", "5.44.0", &[], &[("perl", "Carp")], &[]);
        // A populated stage repo that provides something else: an empty
        // overlay makes the gate no-op, which would prove nothing.
        let stage = tmp.join("stage");
        write_cap_meta(&stage, "perl", "data", "5.44.0", &[], &[("perl", "Exporter")], &[]);
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            ..Default::default()
        };
        assert!(
            accept_or_flush(j, &canon, &prov_pid, "tui", None, None, gate).unwrap().staged,
            "the provider must be Accepted for the consumer to lean on it"
        );
        (canon, stage, dirs, cons_pid)
    }

    /// The accepted-sibling half of the resolution gate belongs to the
    /// closure, not the candidate, so a caller sweeping a closure builds it
    /// once and hands it in. The prebuilt answer must be the answer the
    /// per-candidate store read gives: a preview that disagrees with the
    /// accept is worse than no preview.
    #[test]
    fn a_prebuilt_sibling_index_answers_what_the_store_read_would() {
        for prebuilt in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let j = Journal::open_in_memory().unwrap();
            let (canon, stage, dirs, cons_pid) = seed_accepted_sibling_case(tmp.path(), &j);
            let mut index = crate::abi_index::ResolutionIndex::default();
            index.absorb_recipe(&dirs.closure_store("netbatch"), "perl-carp");
            let gate = AbiGate {
                data_dirs: Some(&dirs),
                stage_roots: std::slice::from_ref(&stage),
                accepted_siblings: prebuilt.then_some(&index),
                ..Default::default()
            };
            let out = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate)
                .unwrap_or_else(|e| panic!("prebuilt={prebuilt}: {e}"));
            assert!(out.staged, "prebuilt={prebuilt}");
        }
    }

    /// And it is the index, not a second store read, that the gate believes:
    /// hand it one that holds nothing and the candidate is refused. Without
    /// this the prebuilt path could quietly fall back to the per-candidate
    /// walk and the whole point of handing it in would be lost.
    #[test]
    fn an_empty_prebuilt_sibling_index_is_what_the_gate_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, cons_pid) = seed_accepted_sibling_case(tmp.path(), &j);
        let empty = crate::abi_index::ResolutionIndex::default();
        let gate = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            accepted_siblings: Some(&empty),
            ..Default::default()
        };
        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "unsatisfiable-requires");
                assert!(reason.contains("perl:Carp"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A degraded stage stack is not a recipe defect. With the dispatcher
    /// topology unreadable the floor chain is missing, so libc and the shell
    /// interpreter are absent by construction -- the refusal has to point at
    /// the dispatcher, not at a recipe that is very likely correct.
    /// Regression: a stale designer token made the topology fetch 401, and the
    /// refusal that followed told the operator to go fix figlet's requires.
    #[test]
    fn a_degraded_stage_stack_blames_the_dispatcher_not_the_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, cons_pid) = seed_accepted_sibling_case(tmp.path(), &j);
        let empty = crate::abi_index::ResolutionIndex::default();
        let answered = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: std::slice::from_ref(&stage),
            accepted_siblings: Some(&empty),
            ..Default::default()
        };
        let degraded = AbiGate {
            topology_unavailable: true,
            ..answered
        };

        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, degraded).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "unsatisfiable-requires");
                assert!(reason.contains("dispatcher topology"), "{reason}");
                assert!(!reason.contains("fix the recipe"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Same unmet capability, but the topology answered: a single root is
        // then a genuinely floorless target, and the recipe advice is right.
        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, answered).unwrap_err();
        match err {
            Error::Refused { reason, .. } => {
                assert!(reason.contains("fix the recipe"), "{reason}");
                assert!(!reason.contains("dispatcher topology"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn accepted_sibling_satisfies_a_soname_floor_within_the_batch() {
        // The live case that surfaced this: a closure in stage mode where
        // libmnl (provider) is accepted first, then ethtool (consumer,
        // floor libmnl.so.0 >= 2.0) is accepted. The provider is held in
        // the closure store, never the stage repo, so without counting
        // accepted siblings the consumer can never be accepted -- and the
        // batch can never flush, because flushing needs both.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "netbatch".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "netbatch");
        let dirs = DataDirs::at(tmp.path().join("data"));
        let store = dirs.closure_store("netbatch");

        let prov = write_candidate(tmp.path(), "libmnl");
        let cons = write_candidate(tmp.path(), "ethtool");
        let (prov_pid, _prov_tid) = seed_member(&j, &cid, "libmnl", &prov, "u");
        let (cons_pid, cons_tid) = seed_member(&j, &cid, "ethtool", &cons, "u");
        write_repo_meta(&store, "libmnl", "1.0.5", &[], &[("libmnl.so.0", Some("2.0"))]);
        write_repo_meta(&store, "ethtool", "6.15", &[("libmnl.so.0", ">=2.0")], &[]);

        // An empty stage repo: nothing has been promoted into Common+Base.
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let roots = [stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        // Consumer first: refused, because no provider exists anywhere yet.
        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, .. } => assert_eq!(field, "soname-abi"),
            other => panic!("unexpected: {other:?}"),
        }

        // Stage the provider, then the consumer clears the floor.
        let p = accept_or_flush(&j, &canon, &prov_pid, "tui", None, None, gate).unwrap();
        assert!(p.staged);
        let c = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap();
        assert!(c.staged);
        assert_eq!(
            j.get_target(&cons_tid).unwrap().unwrap().state,
            TargetState::Accepted
        );

        // And the batch flushes both.
        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["ethtool", "libmnl"]);
    }

    /// The soname gate's accepted-sibling read, handed in prebuilt: same
    /// verdict as reading the store per candidate, and it is the map the gate
    /// believes -- an empty one refuses. This gate runs first, so its read is
    /// the one a closure-wide sweep pays for every candidate it checks.
    #[test]
    fn a_prebuilt_sibling_soname_map_answers_what_the_store_read_would() {
        for prebuilt in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let canon = setup_canonical_root(tmp.path());
            let j = Journal::open_in_memory().unwrap();
            let cid = j
                .insert_closure(&NewClosure { name: "netbatch".into(), spec_path: "/s".into() })
                .unwrap();
            enable_stage_mode(&j, "netbatch");
            let dirs = DataDirs::at(tmp.path().join("data"));
            let store = dirs.closure_store("netbatch");
            let prov = write_candidate(tmp.path(), "libmnl");
            let cons = write_candidate(tmp.path(), "ethtool");
            let (prov_pid, _) = seed_member(&j, &cid, "libmnl", &prov, "u");
            let (cons_pid, cons_tid) = seed_member(&j, &cid, "ethtool", &cons, "u");
            write_repo_meta(&store, "libmnl", "1.0.5", &[], &[("libmnl.so.0", Some("2.0"))]);
            write_repo_meta(&store, "ethtool", "6.15", &[("libmnl.so.0", ">=2.0")], &[]);
            let stage = tmp.path().join("stage");
            std::fs::create_dir_all(&stage).unwrap();
            let roots = [stage];

            let plain = AbiGate {
                data_dirs: Some(&dirs),
                stage_roots: &roots,
                ..Default::default()
            };
            assert!(
                accept_or_flush(&j, &canon, &prov_pid, "tui", None, None, plain).unwrap().staged
            );

            let map = crate::abi_index::latest_soname_provides(&store, "libmnl");
            let gate = AbiGate {
                accepted_sibling_sonames: prebuilt.then_some(&map),
                ..plain
            };
            assert!(
                accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate)
                    .unwrap_or_else(|e| panic!("prebuilt={prebuilt}: {e}"))
                    .staged,
                "prebuilt={prebuilt}"
            );
            assert_eq!(
                j.get_target(&cons_tid).unwrap().unwrap().state,
                TargetState::Accepted
            );
        }
    }

    #[test]
    fn an_empty_prebuilt_sibling_soname_map_is_what_the_gate_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure { name: "netbatch".into(), spec_path: "/s".into() })
            .unwrap();
        enable_stage_mode(&j, "netbatch");
        let dirs = DataDirs::at(tmp.path().join("data"));
        let store = dirs.closure_store("netbatch");
        let prov = write_candidate(tmp.path(), "libmnl");
        let cons = write_candidate(tmp.path(), "ethtool");
        let (prov_pid, _) = seed_member(&j, &cid, "libmnl", &prov, "u");
        let (cons_pid, _) = seed_member(&j, &cid, "ethtool", &cons, "u");
        write_repo_meta(&store, "libmnl", "1.0.5", &[], &[("libmnl.so.0", Some("2.0"))]);
        write_repo_meta(&store, "ethtool", "6.15", &[("libmnl.so.0", ">=2.0")], &[]);
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let roots = [stage];
        let plain = AbiGate {
            data_dirs: Some(&dirs),
            stage_roots: &roots,
            ..Default::default()
        };
        assert!(accept_or_flush(&j, &canon, &prov_pid, "tui", None, None, plain).unwrap().staged);

        let empty = std::collections::BTreeMap::new();
        let gate = AbiGate { accepted_sibling_sonames: Some(&empty), ..plain };
        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, .. } => assert_eq!(field, "soname-abi"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A soname-bumping provider and its `abi-rebuild-of:` consumer, both
    /// built into the closure store, against a stage repo that has neither.
    fn seed_cascade_consumer_case(
        tmp: &Path,
        j: &Journal,
        staged: bool,
    ) -> (PathBuf, PathBuf, DataDirs, ClosureId, (ProposalId, TargetId), (ProposalId, TargetId)) {
        let canon = setup_canonical_root(tmp);
        let cid = j
            .insert_closure(&NewClosure { name: "edsbatch".into(), spec_path: "/s".into() })
            .unwrap();
        if staged {
            enable_stage_mode(j, "edsbatch");
        }
        let dirs = DataDirs::at(tmp.join("data"));
        let store = dirs.closure_store("edsbatch");
        let prov = write_candidate(tmp, "evolution-data-server");
        let cons = write_candidate(tmp, "gnome-shell");
        let prov_ids = seed_member(j, &cid, "evolution-data-server", &prov, "u");
        let cons_ids = seed_member(
            j,
            &cid,
            "gnome-shell",
            &cons,
            "abi-rebuild-of: evolution-data-server@3.62.1",
        );
        write_repo_meta(
            &store,
            "evolution-data-server",
            "3.62.1",
            &[],
            &[("libedataserver-1.2.so.28", Some("28.0"))],
        );
        write_repo_meta(&store, "gnome-shell", "48.8", &[("libedataserver-1.2.so.28", ">=28.0")], &[]);
        // Populated with something else: an empty overlay turns the requires gate off.
        let stage = tmp.join("stage");
        write_repo_meta(&stage, "zlib", "1.3.1", &[], &[("libz.so.1", Some("1.3"))]);
        (canon, stage, dirs, cid, prov_ids, cons_ids)
    }

    #[test]
    fn a_cascade_consumer_is_accepted_before_its_dependency_and_lands_with_it() {
        // eds 3.62.1 (2026-10-10): abi-cascade refused eds until gnome-shell was
        // accepted, and soname-abi refused gnome-shell until eds was -- no order
        // could accept either. The flush already holds the consumer for its
        // dependency, so the dependency's build may satisfy it.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, cid, (prov_pid, _), (cons_pid, cons_tid)) =
            seed_cascade_consumer_case(tmp.path(), &j, true);
        let roots = [stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..Default::default() };

        assert!(accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap().staged);
        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert!(out.flushed.is_empty(), "the consumer must not land alone: {out:?}");
        assert_eq!(out.held.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), ["gnome-shell"]);

        assert!(accept_or_flush(&j, &canon, &prov_pid, "tui", None, None, gate).unwrap().staged);
        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["evolution-data-server", "gnome-shell"]);
        assert_eq!(j.get_target(&cons_tid).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn outside_stage_mode_the_cascade_consumer_waits_for_its_dependency() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, _cid, (prov_pid, _), (cons_pid, cons_tid)) =
            seed_cascade_consumer_case(tmp.path(), &j, false);
        let roots = [stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..Default::default() };

        let c = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap();
        assert!(c.staged && !c.target_promoted, "{c:?}");
        assert!(!canon.join("recipes/gnome-shell").exists());

        let p = accept_or_flush(&j, &canon, &prov_pid, "tui", None, None, gate).unwrap();
        assert!(p.target_promoted, "{p:?}");
        assert_eq!(p.also_flushed, vec!["gnome-shell"]);
        assert_eq!(j.get_target(&cons_tid).unwrap().unwrap().state, TargetState::Promoted);
    }

    #[test]
    fn an_abandoned_cascade_dependency_satisfies_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, _cid, (_, prov_tid), (cons_pid, _)) =
            seed_cascade_consumer_case(tmp.path(), &j, true);
        j.abandon_target(&prov_tid, "tui", "not shipping 3.62").unwrap();
        let roots = [stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..Default::default() };

        let err = accept_or_flush(&j, &canon, &cons_pid, "tui", None, None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, .. } => assert_eq!(field, "soname-abi"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    // ---- staged promotion (docs/design/staged-promotion.md) ----

    /// Put the closure a seeded target belongs to into stage mode.
    fn enable_stage_mode(j: &Journal, closure: &str) {
        let c = j.set_closure_stage_mode(closure, true).unwrap();
        assert!(c.stage_mode);
    }

    #[test]
    fn stage_mode_accept_runs_gates_but_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);
        enable_stage_mode(&j, "stage1");

        let outcome =
            promote_proposal(&j, &canon, &pid, "tui", Some("LGTM"), AbiGate::default()).unwrap();

        assert!(outcome.staged);
        assert!(outcome.proposal_approved);
        assert!(!outcome.target_promoted);
        assert_eq!(outcome.files_copied, 0);
        assert!(!outcome.registry_updated);

        // Nothing reached canonical.
        assert!(!canon.join("recipes/m4").exists());
        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        assert!(!reg.contains("recipes/m4"), "registry was:\n{reg}");

        // The review decision is still durable.
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Approved
        );
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Accepted
        );
    }

    #[test]
    fn stage_mode_still_refuses_a_candidate_that_fails_a_gate() {
        // The gates are pre-stage checks, not pre-flush checks: a
        // candidate with no license scan cannot even be staged.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal_unscanned(&j, "m4", &candidate);
        enable_stage_mode(&j, "stage1");

        assert!(promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).is_err());
        // Refused before phase one: nothing staged, decision not recorded.
        assert_ne!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Accepted
        );
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Pending
        );
    }

    #[test]
    fn flush_closure_writes_the_whole_batch_and_promotes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "batch".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let mut tids = Vec::new();
        for name in ["m4", "zlib", "bzip2"] {
            let cand = write_candidate(tmp.path(), name);
            let (pid, tid) = seed_member(&j, &cid, name, &cand, "u");
            enable_stage_mode(&j, "batch");
            promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();
            tids.push(tid);
        }
        // All staged, nothing canonical yet.
        assert!(!canon.join("recipes/m4").exists());

        let out = flush_closure(&j, &canon, &cid, None).unwrap();

        assert_eq!(out.flushed, vec!["bzip2", "m4", "zlib"]);
        assert!(out.held.is_empty());
        assert!(out.registry_updated);
        let reg = fs::read_to_string(canon.join("registry.toml")).unwrap();
        for name in ["m4", "zlib", "bzip2"] {
            assert!(canon.join("recipes").join(name).join("recipe.toml").is_file());
            assert!(reg.contains(&format!("path = \"recipes/{name}\"")), "{reg}");
        }
        for tid in &tids {
            assert_eq!(
                j.get_target(tid).unwrap().unwrap().state,
                TargetState::Promoted
            );
        }
        // The rollback staging dir is gone on success.
        let leftovers: Vec<_> = fs::read_dir(&canon)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".flush-rollback-"))
            .collect();
        assert!(leftovers.is_empty(), "rollback dir survived a clean flush");
    }

    #[test]
    fn flush_closure_holds_a_member_edited_after_accept_and_its_consumer() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "drift".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "drift");
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let sib = write_candidate(tmp.path(), "zlib");
        let (dep_pid, _) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (con_pid, _) = seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");
        let (sib_pid, _) = seed_member(&j, &cid, "zlib", &sib, "u");
        for pid in [&con_pid, &dep_pid, &sib_pid] {
            promote_proposal(&j, &canon, pid, "tui", None, AbiGate::default()).unwrap();
        }
        fs::write(dep.join("patches/fix-1.patch"), "--- a/x\n+++ b/x\nEVIL\n").unwrap();

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["zlib"]);
        let held: Vec<&str> = out.held.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(held, vec!["libxcrypt", "perl"]);
        assert!(out.held[0].reason.contains("edited since it built"), "{:?}", out.held);
        assert!(!canon.join("recipes/libxcrypt").exists());
        assert!(!canon.join("recipes/perl").exists());
    }

    #[test]
    fn a_cascade_flush_refuses_a_consumer_edited_after_accept() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "drift".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let (dep_pid, _) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (con_pid, _) = seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");
        promote_proposal(&j, &canon, &con_pid, "tui", None, AbiGate::default()).unwrap();
        fs::write(con.join("patches/fix-1.patch"), "--- a/x\n+++ b/x\nEVIL\n").unwrap();

        let err =
            promote_proposal(&j, &canon, &dep_pid, "tui", None, AbiGate::default()).unwrap_err();
        assert!(err.to_string().contains("'perl'"), "{err}");
        assert!(!canon.join("recipes/libxcrypt").exists());
        assert!(!canon.join("recipes/perl").exists());
    }

    #[test]
    fn flush_closure_is_a_noop_when_nothing_is_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let candidate = write_candidate(tmp.path(), "m4");
        let (_pid, _tid, _aid, cid) = seed_journal(&j, "m4", &candidate);

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out, FlushOutcome::default());
    }

    #[test]
    fn flush_closure_orders_cascade_dependency_before_its_consumer() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "cascade");
        // "perl" sorts before "libxcrypt" by name, so a name-only sort
        // would land the consumer first.
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        let (dep_pid, _dep_tid) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (con_pid, _con_tid) =
            seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        // The consumer clears review first; the cascade gate then lets
        // the dependency through. Both stage.
        promote_proposal(&j, &canon, &con_pid, "tui", None, AbiGate::default()).unwrap();
        promote_proposal(&j, &canon, &dep_pid, "tui", None, AbiGate::default()).unwrap();

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["libxcrypt", "perl"]);
        assert!(out.held.is_empty());
    }

    #[test]
    fn accepting_a_cascade_dependency_lands_the_whole_set_or_none_of_it() {
        // The cascade used to write its members one at a time, each with
        // its own state advance and no rollback record, so a failure on
        // the second consumer left canonical half-written against a
        // half-advanced journal. It shares the batch writer now.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let good = write_candidate(tmp.path(), "perl");
        let doomed = write_candidate(tmp.path(), "shadow");
        let (dep_pid, dep_tid) = seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (good_pid, good_tid) =
            seed_member(&j, &cid, "perl", &good, "abi-rebuild-of: libxcrypt@4.5.2");
        let (doomed_pid, doomed_tid) =
            seed_member(&j, &cid, "shadow", &doomed, "abi-rebuild-of: libxcrypt@4.5.2");

        // Both consumers clear review first; neither lands, because the
        // dependency has to reach canonical ahead of them.
        for pid in [&good_pid, &doomed_pid] {
            let out = promote_proposal(&j, &canon, pid, "auke", None, AbiGate::default()).unwrap();
            assert!(out.staged, "a consumer waits for its dependency");
        }
        // Now break the last member's candidate, and accept the
        // dependency -- which is what drives the whole set's write.
        fs::remove_dir_all(&doomed).unwrap();
        let err =
            promote_proposal(&j, &canon, &dep_pid, "auke", None, AbiGate::default()).unwrap_err();
        assert!(format!("{err}").contains("shadow"), "{err}");

        // The consumers keep the acceptances they already had; the
        // dependency's approve, which drove the failed write, is taken back.
        for (name, tid, state) in [
            ("libxcrypt", &dep_tid, TargetState::Proposed),
            ("perl", &good_tid, TargetState::Accepted),
            ("shadow", &doomed_tid, TargetState::Accepted),
        ] {
            assert!(
                !canon.join("recipes").join(name).exists(),
                "{name} reached canonical from a set that failed"
            );
            assert_eq!(
                j.get_target(tid).unwrap().unwrap().state,
                state,
                "{name} advanced from a set that failed"
            );
        }
        assert!(
            !fs::read_to_string(canon.join("registry.toml")).unwrap().contains("perl"),
            "registry.toml kept an entry for a member that never landed"
        );
    }

    #[test]
    fn a_batch_promotes_a_baseline_whose_candidate_is_its_canonical_dir() {
        // A baseline like `filesystem` builds in place, so the rollback
        // ledger must not move its destination aside -- that would move
        // the candidate the copy is about to read.
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let in_place = canon.join("recipes/filesystem");
        fs::create_dir_all(&in_place).unwrap();
        fs::write(
            in_place.join("recipe.toml"),
            "[recipe]\nname = \"filesystem\"\nversion = \"1.0\"\nrelease = 1\n",
        )
        .unwrap();

        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "base".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "base");
        let other = write_candidate(tmp.path(), "zlib");
        let (fs_pid, fs_tid) = seed_member(&j, &cid, "filesystem", &in_place, "u");
        let (zlib_pid, _) = seed_member(&j, &cid, "zlib", &other, "u");
        for pid in [&fs_pid, &zlib_pid] {
            promote_proposal(&j, &canon, pid, "auke", None, AbiGate::default()).unwrap();
        }

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["filesystem", "zlib"]);
        assert!(
            fs::read_to_string(in_place.join("recipe.toml"))
                .unwrap()
                .contains("filesystem"),
            "the in-place candidate was moved aside and lost"
        );
        assert_eq!(
            j.get_target(&fs_tid).unwrap().unwrap().state,
            TargetState::Promoted
        );
    }

    #[test]
    fn flush_closure_holds_a_consumer_whose_dependency_is_not_in_the_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "cascade".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "cascade");
        let dep = write_candidate(tmp.path(), "libxcrypt");
        let con = write_candidate(tmp.path(), "perl");
        seed_member(&j, &cid, "libxcrypt", &dep, "u");
        let (con_pid, con_tid) =
            seed_member(&j, &cid, "perl", &con, "abi-rebuild-of: libxcrypt@4.5.2");

        // Only the consumer is accepted; its dependency stays Proposed.
        promote_proposal(&j, &canon, &con_pid, "tui", None, AbiGate::default()).unwrap();

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert!(out.flushed.is_empty());
        assert_eq!(out.held.len(), 1);
        assert_eq!(out.held[0].name, "perl");
        assert!(out.held[0].reason.contains("libxcrypt"), "{:?}", out.held[0]);
        assert!(!canon.join("recipes/perl").exists());
        assert_eq!(
            j.get_target(&con_tid).unwrap().unwrap().state,
            TargetState::Accepted
        );
    }

    #[test]
    fn flush_closure_rolls_back_the_whole_batch_on_a_mid_batch_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "batch".into(),
                spec_path: "/s".into(),
            })
            .unwrap();
        enable_stage_mode(&j, "batch");
        let mut tids = Vec::new();
        for name in ["aaa", "zzz"] {
            let cand = write_candidate(tmp.path(), name);
            let (pid, tid) = seed_member(&j, &cid, name, &cand, "u");
            promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();
            tids.push((name, tid, cand));
        }
        // "aaa" flushes first; then destroy "zzz"'s candidate so its
        // write fails mid-batch. A pre-0018 NULL digest keeps the drift
        // re-check from holding it before the write starts.
        fs::remove_dir_all(&tids[1].2).unwrap();
        backdate_before_0018(&j, "target_id", &tids[1].1);

        // "aaa" already has a canonical copy from an earlier promotion,
        // so rollback must restore that content, not just delete it.
        let dest_aaa = canon.join("recipes/aaa");
        fs::create_dir_all(&dest_aaa).unwrap();
        fs::write(dest_aaa.join("recipe.toml"), "# previous canonical\n").unwrap();
        let registry_before = fs::read_to_string(canon.join("registry.toml")).unwrap();

        let err = flush_closure(&j, &canon, &cid, None).unwrap_err();
        assert!(format!("{err}").contains("zzz"), "{err}");

        // Canonical tree is exactly as it was.
        assert_eq!(
            fs::read_to_string(dest_aaa.join("recipe.toml")).unwrap(),
            "# previous canonical\n"
        );
        assert!(!canon.join("recipes/zzz").exists());
        assert_eq!(
            fs::read_to_string(canon.join("registry.toml")).unwrap(),
            registry_before
        );
        // Journal is untouched: both members stay staged, retryable.
        for (_, tid, _) in &tids {
            assert_eq!(
                j.get_target(tid).unwrap().unwrap().state,
                TargetState::Accepted
            );
        }
    }

    #[test]
    fn stage_mode_toggle_off_leaves_staged_targets_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let candidate = write_candidate(tmp.path(), "m4");
        let j = Journal::open_in_memory().unwrap();
        let (pid, tid, _aid, _cid) = seed_journal(&j, "m4", &candidate);
        enable_stage_mode(&j, "stage1");
        promote_proposal(&j, &canon, &pid, "tui", None, AbiGate::default()).unwrap();

        let c = j.set_closure_stage_mode("stage1", false).unwrap();
        assert!(!c.stage_mode);

        // A mode change is never a canonical write.
        assert!(!canon.join("recipes/m4").exists());
        assert_eq!(
            j.get_target(&tid).unwrap().unwrap().state,
            TargetState::Accepted
        );
    }

    #[test]
    fn set_closure_stage_mode_is_idempotent_and_404s_on_unknown() {
        let j = Journal::open_in_memory().unwrap();
        j.insert_closure(&NewClosure {
            name: "c".into(),
            spec_path: "/s".into(),
        })
        .unwrap();
        assert!(j.set_closure_stage_mode("c", true).unwrap().stage_mode);
        assert!(j.set_closure_stage_mode("c", true).unwrap().stage_mode);
        assert!(!j.set_closure_stage_mode("c", false).unwrap().stage_mode);
        assert!(j.set_closure_stage_mode("nope", true).is_err());
    }

    // ---- rustlib stranding gate ----

    /// Write a repo-shaped pkg-meta carrying rustlib provides/requires, for
    /// the closure store or a stage repo. `provides` are (crate, Some(hash))
    /// -- `None` writes the hashless provide the drift stack skips.
    fn write_rustlib_meta(
        root: &Path,
        recipe: &str,
        version: &str,
        requires: &[(&str, &str)],
        provides: &[(&str, Option<&str>)],
    ) {
        use pkg_format::{
            Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader,
            PayloadRef, ProvideAttrs, Signature,
        };
        let mut req = std::collections::BTreeMap::new();
        for (c, tok) in requires {
            req.insert(Capability::rustlib(*c), (*tok).to_string());
        }
        let mut prov = std::collections::BTreeMap::new();
        for (c, hash) in provides {
            prov.insert(
                Capability::rustlib(*c),
                ProvideAttrs { abi: hash.map(str::to_string) },
            );
        }
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.into(),
                subpkg: "rustlib".into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps { requires: req, provides: prov, conflicts: Default::default() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join("rustlib")
            .join(version)
            .join("1")
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    /// rust-serde is up for promotion providing `serde` at `candidate_hash`;
    /// the stage repo holds a previous rust-serde plus two consumers linking
    /// `serde` at `repo_hash`.
    fn seed_rustlib_case(
        tmp: &Path,
        j: &Journal,
        candidate_hash: &str,
        repo_hash: &str,
    ) -> (PathBuf, PathBuf, DataDirs, ProposalId, ClosureId) {
        let canon = setup_canonical_root(tmp);
        let cand = write_candidate(tmp, "rust-serde");
        let (pid, _tid, _a, cid) = seed_journal(j, "rust-serde", &cand);
        let dirs = DataDirs::at(tmp.join("data"));
        write_rustlib_meta(
            &dirs.closure_store("stage1"),
            "rust-serde",
            "1.0.231",
            &[],
            &[("serde", Some(candidate_hash))],
        );
        let stage = tmp.join("stage");
        write_rustlib_meta(&stage, "rust-serde", "1.0.228", &[], &[("serde", Some(repo_hash))]);
        write_rustlib_meta(&stage, "rust-serde_json", "1.0.149", &[("serde", repo_hash)], &[]);
        write_rustlib_meta(&stage, "rust-toml", "0.9.2", &[("serde", repo_hash)], &[]);
        (canon, stage, dirs, pid, cid)
    }

    #[test]
    fn promoting_a_rehashed_crate_is_refused_and_names_who_it_would_strand() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        let err = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "rustlib-abi");
                assert!(reason.contains("rust-serde_json"), "{reason}");
                assert!(reason.contains("rust-toml"), "{reason}");
                assert!(reason.contains("serde@aaaa"), "{reason}");
                assert!(reason.contains("serde@bbbb"), "{reason}");
                assert!(reason.contains("exact hash match"), "{reason}");
                assert!(reason.contains("rust_plan"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(!canon.join("recipes/rust-serde").exists(), "nothing promoted");
    }

    #[test]
    fn the_provider_itself_is_not_counted_as_its_own_victim() {
        // rust-serde's own previous build in the repo links the old hash of
        // some other crate it depends on; that is not a stranding.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        // Make the repo's own rust-serde link the old hash too.
        write_rustlib_meta(&stage, "rust-serde", "1.0.228", &[("serde", "aaaa")], &[("serde", Some("aaaa"))]);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let err = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap_err();
        let Error::Refused { reason, .. } = err else { panic!() };
        assert!(!reason.contains("rust-serde ("), "self-link must not be listed: {reason}");
        assert!(reason.contains("rust-toml"), "{reason}");
    }

    /// The prebuilt overlay index is a cache of the per-candidate walk, so
    /// the gate must reach the same verdict either way. A cache that can
    /// disagree with what it replaces would let the preview grey a button
    /// the accept would have allowed, or worse, the reverse.
    #[test]
    fn a_prebuilt_rustlib_overlay_gives_the_same_verdict_as_scanning() {
        for (old, new, expect_refusal) in [("aaaa", "bbbb", true), ("aaaa", "aaaa", false)] {
            let tmp = tempfile::tempdir().unwrap();
            let j = Journal::open_in_memory().unwrap();
            let (canon, stage, dirs, pid, _cid) =
                seed_rustlib_case(tmp.path(), &j, new, old);
            let roots = vec![stage];

            let scanned = check_promotion_gates(
                &j,
                &canon,
                &pid,
                None,
                AbiGate {
                    data_dirs: Some(&dirs),
                    stage_roots: &roots,
                    upper_roots: &[],
                    topology_unavailable: false,
                    malware_journal_dir: None,
                    cve_journal: None,
                    malware_enabled: true,
            refuse_dirty_builder: true,
                    rustlib_overlay: None,
                    soname_overlay: None,
                    resolution_index: None,
                    accepted_siblings: None,
                    accepted_sibling_sonames: None,
                },
            );
            let index = crate::abi_index::overlay_rustlib_index(&roots);
            let cached = check_promotion_gates(
                &j,
                &canon,
                &pid,
                None,
                AbiGate {
                    data_dirs: Some(&dirs),
                    stage_roots: &roots,
                    upper_roots: &[],
                    topology_unavailable: false,
                    malware_journal_dir: None,
                    cve_journal: None,
                    malware_enabled: true,
            refuse_dirty_builder: true,
                    rustlib_overlay: Some(&index),
                    soname_overlay: None,
                    resolution_index: None,
                    accepted_siblings: None,
                    accepted_sibling_sonames: None,
                },
            );
            match (scanned, cached) {
                (Err(a), Err(b)) => {
                    assert!(expect_refusal, "unexpected refusal: {a}");
                    assert_eq!(a.to_string(), b.to_string(), "cache changed the reason");
                }
                (Ok(_), Ok(_)) => assert!(!expect_refusal, "expected a refusal, both passed"),
                (a, b) => panic!("cache disagreed with the scan: {a:?} vs {b:?}"),
            }
        }
    }

    #[test]
    fn an_unchanged_hash_promotes_freely() {
        // Re-promoting a crate whose metadata hash did not move strands
        // nobody -- the gate must not fire on every rust recipe.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "aaaa", "aaaa");
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap();
        assert!(out.target_promoted);
        assert!(canon.join("recipes/rust-serde/recipe.toml").is_file());
    }

    /// The target row for `name` in `cid`, inserting one if the fixture only
    /// created it as a repo manifest.
    fn target_in(j: &Journal, cid: &ClosureId, name: &str) -> TargetId {
        if let Some(t) = j.target_by_name_in_closure(cid, name).unwrap() {
            return t.id;
        }
        j.insert_target(&NewTarget {
            closure_id: cid.clone(),
            name: name.into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: None,
        })
        .unwrap()
    }

    #[test]
    fn a_second_semver_line_does_not_strand_the_first_lines_consumers() {
        // rust-webpki-roots-0_26 shipping alongside rust-webpki-roots 1.x is an
        // ADDITION: both provide base `webpki_roots`, but the 1.x recipe still
        // supplies the exact hash ureq linked, so nothing is stranded. Keying
        // the gate on the capability base alone made every new line unacceptable.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "rust-serde-0_9");
        let (pid, _t, _a, _c) = seed_journal(&j, "rust-serde-0_9", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        write_rustlib_meta(
            &dirs.closure_store("stage1"),
            "rust-serde-0_9",
            "0.9.15",
            &[],
            &[("serde", Some("bbbb"))],
        );
        let stage = tmp.path().join("stage");
        // The established line stays put, still providing what rust-toml links.
        write_rustlib_meta(&stage, "rust-serde", "1.0.228", &[], &[("serde", Some("aaaa"))]);
        write_rustlib_meta(&stage, "rust-toml", "0.9.2", &[("serde", "aaaa")], &[]);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        let out = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap();
        assert!(out.target_promoted);
    }

    #[test]
    fn losing_the_sole_provider_of_a_token_still_refuses() {
        // The mirror of the above: when the promoted recipe IS the only thing
        // supplying that hash, the consumer really does lose its provider.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let err = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: "rustlib-abi", .. }));
    }

    #[test]
    fn a_plan_sibling_awaiting_review_is_not_stranded() {
        // The 0.0.10 case: rust-triggers-runner and its consumers are all
        // members of one plan, which is held until every member is decided and
        // then flushes as a set. Requiring the consumers be ACCEPTED first
        // imposed a reverse-topological accept order on a set that lands
        // atomically -- and told the operator to re-plan a closure that already
        // contained the rebuilds.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let plan = "rustplan:deadbeef";
        for name in ["rust-serde", "rust-serde_json", "rust-toml"] {
            let t = target_in(&j, &cid, name);
            j.set_target_plan_id(&t, plan).unwrap();
        }
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        // The gate passes, and the set is held for an explicit flush rather
        // than landing member-by-member -- both halves of the mechanism.
        let out = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap();
        assert!(!out.target_promoted, "a plan member lands only on flush");
        assert!(out.staged_reason.is_some(), "expected a staged hold reason");
    }

    #[test]
    fn an_abandoned_plan_sibling_is_still_stranded() {
        // An abandoned member never lands, so the consumer it would have
        // rebuilt is left behind for real. Plan membership is not a blanket
        // exemption.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let plan = "rustplan:deadbeef";
        for name in ["rust-serde", "rust-serde_json", "rust-toml"] {
            let t = target_in(&j, &cid, name);
            j.set_target_plan_id(&t, plan).unwrap();
            if name == "rust-toml" {
                j.abandon_target(&t, "tui", "not shipping this one").unwrap();
            }
        }
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        let err = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap_err();
        let Error::Refused { reason, .. } = err else { panic!() };
        assert!(reason.contains("rust-toml"), "{reason}");
        assert!(!reason.contains("rust-serde_json"), "live sibling must be exempt: {reason}");
    }

    #[test]
    fn a_candidate_with_no_rustlib_provides_is_not_gated() {
        // The gate is for crate libraries. A plain C library sharing a repo
        // with rust packages must pass straight through.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "zlib");
        let (pid, _t, _a, _c) = seed_journal(&j, "zlib", &cand);
        let dirs = DataDirs::at(tmp.path().join("data"));
        let stage = tmp.path().join("stage");
        write_rustlib_meta(&stage, "rust-toml", "0.9.2", &[("serde", "aaaa")], &[]);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap();
        assert!(out.target_promoted);
    }

    #[test]
    fn a_consumer_accepted_in_this_closure_is_not_stranded() {
        // Staged promotion flushes the set atomically, so a consumer rebuilt
        // and accepted here lands with the provider -- it is not stranded,
        // and this is the path out of the refusal.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };

        // Accept both consumers into this closure first.
        for name in ["rust-serde_json", "rust-toml"] {
            let c = write_candidate(tmp.path(), name);
            let (cpid, _ctid) = seed_member(&j, &cid, name, &c, "abi-rebuild-of: rust-serde@1.0.231");
            promote_proposal(&j, &canon, &cpid, "tui", None, gate).unwrap();
        }
        let out = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap();
        assert!(out.target_promoted, "the set flushes once the consumers are accepted");
    }

    #[test]
    fn abi_override_bypasses_the_rustlib_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        let out =
            accept_or_flush(&j, &canon, &pid, "tui", None, Some("consumers re-planned next"), gate)
                .unwrap();
        assert!(out.target_promoted);
    }

    #[test]
    fn the_gate_is_skipped_without_a_stage_repo() {
        // Same shape as the refusal case but with no stage roots configured:
        // no repo to read, so no consumers, so no refusal. Matches how the
        // soname gate and the cascade seeding no-op when unconfigured.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _stage, dirs, pid, _cid) = seed_rustlib_case(tmp.path(), &j, "bbbb", "aaaa");
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &[], upper_roots: &[], topology_unavailable: false, malware_journal_dir: None, cve_journal: None, malware_enabled: true,
            refuse_dirty_builder: true, rustlib_overlay: None, soname_overlay: None, resolution_index: None, accepted_siblings: None, accepted_sibling_sonames: None };
        assert!(promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap().target_promoted);
    }

    // ---- soname stranding gate ----

    /// The accountsservice incident: 26.27.3 is up for promotion providing
    /// libaccountsservice.so.1; the published 23.13.9 provided .so.0 and gdm
    /// still links it. `consumer_root` is where gdm lives -- the provider's own
    /// repo, or one layered over it.
    fn seed_soname_drop(
        tmp: &Path,
        j: &Journal,
        consumer_root: &Path,
    ) -> (PathBuf, PathBuf, DataDirs, ProposalId, ClosureId) {
        let canon = setup_canonical_root(tmp);
        let cand = write_candidate(tmp, "accountsservice");
        let (pid, _tid, _a, cid) = seed_journal(j, "accountsservice", &cand);
        let dirs = DataDirs::at(tmp.join("data"));
        write_repo_meta(
            &dirs.closure_store("stage1"),
            "accountsservice",
            "26.27.3",
            &[],
            &[("libaccountsservice.so.1", None)],
        );
        let stage = tmp.join("stage");
        write_repo_meta(&stage, "accountsservice", "23.13.9", &[], &[("libaccountsservice.so.0", None)]);
        write_repo_meta(consumer_root, "gdm", "48.0", &[("libaccountsservice.so.0", ">=0.0")], &[]);
        (canon, stage, dirs, pid, cid)
    }

    #[test]
    fn dropping_a_soname_a_consumer_still_links_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let stage = tmp.path().join("stage");
        let (canon, stage, dirs, pid, _cid) = seed_soname_drop(tmp.path(), &j, &stage);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..AbiGate::default() };

        let err = promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap_err();
        match err {
            Error::Refused { gate: field, reason } => {
                assert_eq!(field, "soname-drop");
                assert!(reason.contains("gdm (links libaccountsservice.so.0)"), "{reason}");
                assert!(reason.contains("--abi-override"), "{reason}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(!canon.join("recipes/accountsservice").exists(), "nothing promoted");
    }

    #[test]
    fn a_consumer_in_a_layer_above_is_found_through_upper_roots() {
        // Provider in Base, consumer in Common. stage_roots looks down from
        // Base and cannot see Common; only upper_roots reaches it.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let common = tmp.path().join("Common");
        let (canon, stage, dirs, pid, _cid) = seed_soname_drop(tmp.path(), &j, &common);
        let roots = vec![stage];
        let upper = vec![common];

        let blind = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..AbiGate::default() };
        assert!(check_promotion_gates(&j, &canon, &pid, None, blind).is_ok());

        let gate = AbiGate { upper_roots: &upper, ..blind };
        let err = check_promotion_gates(&j, &canon, &pid, None, gate).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: "soname-drop", .. }), "{err:?}");
    }

    #[test]
    fn an_unreviewed_cve_group_refuses_a_new_version_but_not_a_rebuild() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let canon = setup_canonical_root(tmp.path());
        let cand = write_candidate(tmp.path(), "curl");
        let (pid, _tid, _a, _cid) = seed_journal(&j, "curl", &cand);
        let cve = tmp.path().join("cve.sqlite");
        autobuilder_cve::open_or_init(&cve)
            .unwrap()
            .execute(
                "INSERT INTO cve_groups (id, source_name, version, purl, cve_ids, osv_ids,
                     max_severity, max_cvss, summary, status, scanned_at)
                 VALUES ('01J0000000000000000000000G', 'curl', '1.0', 'pkg:generic/curl@1.0',
                     '[\"CVE-1\"]', '[\"OSV-1\"]', 'High', 7.5, '', 'NeedsReview',
                     '2026-01-01T00:00:00.000Z')",
                [],
            )
            .unwrap();
        let gate = AbiGate { cve_journal: Some(&cve), ..AbiGate::default() };

        let err = check_promotion_gates(&j, &canon, &pid, None, gate).unwrap_err();
        assert!(matches!(err, Error::Refused { gate: "cve_groups", .. }), "{err:?}");

        let promoted = canon.join("recipes/curl");
        fs::create_dir_all(&promoted).unwrap();
        fs::copy(cand.join("recipe.toml"), promoted.join("recipe.toml")).unwrap();
        assert!(check_promotion_gates(&j, &canon, &pid, None, gate).is_ok());
    }

    #[test]
    fn a_soname_another_package_still_provides_is_not_stranded() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let stage = tmp.path().join("stage");
        let (canon, stage, dirs, pid, _cid) = seed_soname_drop(tmp.path(), &j, &stage);
        write_repo_meta(&stage, "accountsservice-compat", "23.13.9", &[], &[("libaccountsservice.so.0", None)]);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..AbiGate::default() };
        assert!(promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap().target_promoted);
    }

    #[test]
    fn a_rebuilt_consumer_accepted_first_clears_the_soname_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let stage = tmp.path().join("stage");
        let (canon, stage, dirs, pid, cid) = seed_soname_drop(tmp.path(), &j, &stage);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..AbiGate::default() };
        let c = write_candidate(tmp.path(), "gdm");
        let (cpid, _ctid) =
            seed_member(&j, &cid, "gdm", &c, "abi-rebuild-of: accountsservice@26.27.3");
        promote_proposal(&j, &canon, &cpid, "tui", None, gate).unwrap();
        assert!(promote_proposal(&j, &canon, &pid, "tui", None, gate).unwrap().target_promoted);
    }

    #[test]
    fn abi_override_bypasses_the_soname_drop_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let stage = tmp.path().join("stage");
        let (canon, stage, dirs, pid, _cid) = seed_soname_drop(tmp.path(), &j, &stage);
        let roots = vec![stage];
        let gate = AbiGate { data_dirs: Some(&dirs), stage_roots: &roots, ..AbiGate::default() };
        let out = accept_or_flush(&j, &canon, &pid, "tui", None, Some("gdm rebuilt in common"), gate)
            .unwrap();
        assert!(out.target_promoted);
    }

    #[test]
    fn overlay_rustlib_links_spans_roots_and_dedups() {
        let tmp = tempfile::tempdir().unwrap();
        let common = tmp.path().join("Common");
        let base = tmp.path().join("Base");
        write_rustlib_meta(&common, "rust-toml", "0.9.2", &[("serde", "aaaa")], &[]);
        // Same consumer, same token, in both roots -> one link.
        write_rustlib_meta(&base, "rust-toml", "0.9.2", &[("serde", "aaaa")], &[]);
        write_rustlib_meta(&base, "pkg-cli", "1.0", &[("serde", "cccc"), ("libc", "dddd")], &[]);
        let roots = vec![common, base];
        let bases = ["serde".to_string()].into_iter().collect();
        let links = crate::abi_index::overlay_rustlib_scan(&roots, &bases).0;
        let got: Vec<(String, String)> =
            links.iter().map(|l| (l.consumer.clone(), l.token.clone())).collect();
        assert_eq!(
            got,
            vec![
                ("pkg-cli".to_string(), "cccc".to_string()),
                ("rust-toml".to_string(), "aaaa".to_string()),
            ],
            "deduped across roots, and `libc` filtered out as an unwanted base"
        );
    }

    #[test]
    fn latest_rustlib_provides_skips_a_hashless_provide() {
        // A crate provide with no `abi` attr cannot drift-match, so it must
        // not be read as a hash -- doing so would refuse every promotion.
        let tmp = tempfile::tempdir().unwrap();
        write_rustlib_meta(tmp.path(), "rust-serde", "1.0.231", &[], &[("serde", None)]);
        assert!(crate::abi_index::latest_rustlib_provides(tmp.path(), "rust-serde").is_empty());
        write_rustlib_meta(tmp.path(), "rust-cfg-if", "1.0.4", &[], &[("cfg-if", Some("beef"))]);
        assert_eq!(
            crate::abi_index::latest_rustlib_provides(tmp.path(), "rust-cfg-if").get("cfg-if"),
            Some(&"beef".to_string())
        );
    }

    // ---- planned sets land all-or-none ----

    /// Three targets stamped into one plan, all Proposed. Returns the
    /// closure and the per-name proposal ids in filing order.
    fn seed_plan(
        tmp: &Path,
        j: &Journal,
        plan: &str,
        names: &[&str],
    ) -> (PathBuf, ClosureId, Vec<ProposalId>) {
        let canon = setup_canonical_root(tmp);
        let cid = j
            .insert_closure(&NewClosure { name: "rustplan".into(), spec_path: "/s".into() })
            .unwrap();
        let mut pids = Vec::new();
        for name in names {
            let cand = write_candidate(tmp, name);
            let (pid, tid) = seed_member(j, &cid, name, &cand, "u");
            j.set_target_plan_id(&tid, plan).unwrap();
            pids.push(pid);
        }
        (canon, cid, pids)
    }

    #[test]
    fn a_plan_member_never_lands_alone_even_without_stage_mode() {
        // The plan is the unit, not the closure's stage_mode toggle: a
        // member accepted in a plain closure stages rather than promoting.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, _cid, pids) =
            seed_plan(tmp.path(), &j, "rustplan:abc", &["rust-serde", "rust-toml"]);
        let out = promote_proposal(&j, &canon, &pids[0], "tui", None, AbiGate::default()).unwrap();
        assert!(out.staged);
        assert!(!out.target_promoted);
        assert!(!canon.join("recipes/rust-serde").exists());
        let reason = out.staged_reason.unwrap();
        assert!(reason.contains("1/2 accepted"), "{reason}");
        assert!(reason.contains("rust-toml"), "{reason}");
    }

    #[test]
    fn an_incomplete_plan_flushes_nothing_and_says_what_it_waits_on() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, cid, pids) =
            seed_plan(tmp.path(), &j, "rustplan:abc", &["rust-serde", "rust-toml", "rust-syn"]);
        promote_proposal(&j, &canon, &pids[0], "tui", None, AbiGate::default()).unwrap();

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert!(out.flushed.is_empty(), "a partial plan must write nothing");
        assert_eq!(out.held.len(), 1);
        assert_eq!(out.held[0].name, "rust-serde");
        assert!(out.held[0].reason.contains("all-or-none"), "{:?}", out.held[0]);
        assert!(!canon.join("recipes/rust-serde").exists());
    }

    #[test]
    fn a_complete_plan_flushes_as_one_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, cid, pids) =
            seed_plan(tmp.path(), &j, "rustplan:abc", &["rust-serde", "rust-toml", "rust-syn"]);
        for pid in &pids {
            assert!(promote_proposal(&j, &canon, pid, "tui", None, AbiGate::default())
                .unwrap()
                .staged);
        }
        // Nothing has reached canonical while the set was assembling.
        assert!(!canon.join("recipes/rust-toml").exists());

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert!(out.held.is_empty(), "{:?}", out.held);
        assert_eq!(out.flushed.len(), 3);
        for n in ["rust-serde", "rust-toml", "rust-syn"] {
            assert!(canon.join(format!("recipes/{n}/recipe.toml")).is_file(), "{n}");
        }
    }

    #[test]
    fn an_abandoned_member_does_not_hold_its_plan() {
        // Withdrawing a crate is a decision, not an omission -- otherwise a
        // plan with one dropped member could never land at all.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, cid, pids) =
            seed_plan(tmp.path(), &j, "rustplan:abc", &["rust-serde", "rust-toml"]);
        promote_proposal(&j, &canon, &pids[0], "tui", None, AbiGate::default()).unwrap();
        let toml_t = j.target_by_name_in_closure(&cid, "rust-toml").unwrap().unwrap();
        j.advance_target_state(&toml_t.id, TargetState::Abandoned).unwrap();

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["rust-serde".to_string()]);
        assert!(out.held.is_empty(), "{:?}", out.held);
    }

    #[test]
    fn one_plan_does_not_hold_another_or_an_unplanned_target() {
        // A closure can hold several plans plus ordinary targets. Only the
        // incomplete plan is held.
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let (canon, cid, pids) = seed_plan(tmp.path(), &j, "rustplan:aaa", &["rust-serde"]);
        // A second, incomplete plan.
        for name in ["rust-clap", "rust-anstream"] {
            let cand = write_candidate(tmp.path(), name);
            let (_p, tid) = seed_member(&j, &cid, name, &cand, "u");
            j.set_target_plan_id(&tid, "rustplan:bbb").unwrap();
        }
        let clap = j.target_by_name_in_closure(&cid, "rust-clap").unwrap().unwrap();
        j.advance_target_state(&clap.id, TargetState::Accepted).unwrap();
        // An ordinary unplanned target.
        let plain = write_candidate(tmp.path(), "zlib");
        let (plain_pid, _t) = seed_member(&j, &cid, "zlib", &plain, "u");

        promote_proposal(&j, &canon, &pids[0], "tui", None, AbiGate::default()).unwrap();
        // The unplanned one promotes on accept, as it always did.
        let plain_out =
            promote_proposal(&j, &canon, &plain_pid, "tui", None, AbiGate::default()).unwrap();
        assert!(plain_out.target_promoted, "an unplanned target is unaffected");

        let out = flush_closure(&j, &canon, &cid, None).unwrap();
        assert_eq!(out.flushed, vec!["rust-serde".to_string()], "plan aaa is complete");
        assert_eq!(out.held.len(), 1);
        assert_eq!(out.held[0].name, "rust-clap");
        assert!(out.held[0].reason.contains("rustplan:bbb"), "{:?}", out.held[0]);
    }

    #[test]
    fn incomplete_plans_ignores_unplanned_and_reports_the_waiting_names() {
        let mk = |name: &str, plan: Option<&str>, state: TargetState| Target {
            id: TargetId::from("01JZZZZZZZZZZZZZZZZZZZZZZZ"),
            closure_id: ClosureId::from("01JZZZZZZZZZZZZZZZZZZZZZZZ"),
            name: name.into(),
            upstream: "u".into(),
            topo_rank: 0,
            state,
            attempts_used: 0,
            blocked_on: None,
            recipe_path: None,
            created_at: String::new(),
            updated_at: String::new(),
            origin: crate::model::Origin::Operator,
            cause: None,
            plan_id: plan.map(str::to_string),
        };
        let all = vec![
            mk("a", Some("p"), TargetState::Accepted),
            mk("b", Some("p"), TargetState::Building),
            mk("c", Some("p"), TargetState::Abandoned),
            mk("d", None, TargetState::Pending),
            mk("e", Some("q"), TargetState::Promoted),
        ];
        let out = incomplete_plans(&all);
        assert_eq!(out.len(), 1, "only plan p is incomplete: {out:?}");
        let r = &out["p"];
        assert!(r.contains("1/2 accepted"), "{r}");
        assert!(r.contains("waiting on b"), "{r}");
        assert!(!r.contains("\"c\""), "abandoned members are not waited on: {r}");
    }
}

#[cfg(test)]
mod malware_gate_tests {
    use super::*;
    use tempfile::tempdir;

    fn candidate(root: &std::path::Path, name: &str, version: &str) -> PathBuf {
        let dir = root.join("candidate");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\n"),
        )
        .unwrap();
        dir
    }

    fn journal_at(root: &std::path::Path) -> PathBuf {
        let d = root.join("malware");
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The whole point of threading the directory through `AbiGate`:
    /// with `None` the gate is skipped, so an instance that has not
    /// enabled the criterion promotes exactly as before.
    #[test]
    fn no_journal_dir_skips_the_gate() {
        let tmp = tempdir().unwrap();
        let cand = candidate(tmp.path(), "m4", "1.4.19");
        assert!(refuse_without_malware_scan(None, "m4", &cand).is_ok());
    }

    /// The per-repo opt-out reaches the gate: a repo whose
    /// `watch_malware` is false promotes without a scan, even though
    /// the journal is configured and the package has none.
    #[test]
    fn a_repo_opted_out_of_the_criterion_is_not_gated() {
        let tmp = tempdir().unwrap();
        let jd = journal_at(tmp.path());
        let cand = candidate(tmp.path(), "m4", "1.4.19");

        // Criterion on: refused for want of a scan.
        assert!(refuse_without_malware_scan(Some(&jd), "m4", &cand).is_err());
        // Criterion off for this repo: the gate does not apply. This is
        // the same call the promote chain makes, with the journal dir
        // filtered out by `malware_enabled`.
        assert!(refuse_without_malware_scan(None, "m4", &cand).is_ok());
    }

    /// Once enabled, a package with no scan does not promote. Absence
    /// of evidence is not evidence of absence.
    #[test]
    fn an_unscanned_package_is_refused() {
        let tmp = tempdir().unwrap();
        let jd = journal_at(tmp.path());
        let cand = candidate(tmp.path(), "m4", "1.4.19");

        let e = refuse_without_malware_scan(Some(&jd), "m4", &cand).unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("no malware scan recorded"), "unexpected: {msg}");
    }

    #[test]
    fn a_clean_scan_promotes_and_an_unresolved_one_does_not() {
        let tmp = tempdir().unwrap();
        let jd = journal_at(tmp.path());
        let cand = candidate(tmp.path(), "m4", "1.4.19");
        let work = tmp.path().join("work");

        // Nothing suspicious -> Clean -> promotes.
        crate::malware_scan::scan_recipe_sources(&jd, &cand, &work, "m4", "1.4.19", "sha-a", crate::source_scan::SourceFetch::default())
            .unwrap();
        assert!(refuse_without_malware_scan(Some(&jd), "m4", &cand).is_ok());

        // A promoted rule plus matching content -> NeedsReview -> refused.
        let cand2 = tmp.path().join("candidate2");
        std::fs::create_dir_all(cand2.join("payload")).unwrap();
        std::fs::write(
            cand2.join("recipe.toml"),
            "[recipe]\nname = \"evil\"\nversion = \"1.0\"\nrelease = 1\n\n\
             [[source]]\npath = \"payload\"\n",
        )
        .unwrap();
        std::fs::write(
            cand2.join("payload/build-to-host.m4"),
            b"tr \"a\" \"b\" < $p | xz -d | bash\n",
        )
        .unwrap();
        {
            let conn =
                autobuilder_malware::open_or_init(&crate::malware_scan::journal_path(&jd)).unwrap();
            autobuilder_malware::rule_promote(&conn, "buildhook.exec-decoded", "curator").unwrap();
        }
        crate::malware_scan::scan_recipe_sources(&jd, &cand2, &work, "evil", "1.0", "sha-b", crate::source_scan::SourceFetch::default())
            .unwrap();

        let e = refuse_without_malware_scan(Some(&jd), "evil", &cand2).unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("needs review"), "unexpected: {msg}");
        assert!(msg.contains("Critical"), "severity not surfaced: {msg}");
    }

    /// A rejected scan blocks permanently and says why, so the operator
    /// is not left guessing at a bare refusal.
    #[test]
    fn a_rejected_scan_blocks_with_its_rationale() {
        let tmp = tempdir().unwrap();
        let jd = journal_at(tmp.path());
        let cand = candidate(tmp.path(), "m4", "1.4.19");
        let work = tmp.path().join("work");

        let out =
            crate::malware_scan::scan_recipe_sources(&jd, &cand, &work, "m4", "1.4.19", "sha-a", crate::source_scan::SourceFetch::default())
                .unwrap();
        let conn =
            autobuilder_malware::open_or_init(&crate::malware_scan::journal_path(&jd)).unwrap();
        autobuilder_malware::decide(
            &conn,
            &out.scan_id,
            autobuilder_malware::MalwareStatus::Rejected,
            "confirmed backdoor in the build macro",
            "curator",
        )
        .unwrap();

        let e = refuse_without_malware_scan(Some(&jd), "m4", &cand).unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("REJECTED"), "unexpected: {msg}");
        assert!(msg.contains("confirmed backdoor"), "rationale lost: {msg}");
    }
}
