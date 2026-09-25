//! Shared decision core: the human-gated approval verbs, decoupled
//! from any wire format.
//!
//! Both adapters call into here:
//!
//! - [`crate::mcp`] -- JSON-RPC over stdio (designer-mcp).
//! - [`crate::http`] -- HTTP over a Unix socket (designer-api),
//!   fronted by dispatch-web for the web approval SPA.
//!
//! Each verb takes already-parsed, typed arguments plus the actor
//! string and returns a typed outcome; the adapters own argument
//! parsing and response serialization. The orchestration that is
//! more than a single journal call (promote-on-approve, the
//! propose-rule-and-resolve sequence, the post-resolve target
//! snapshot, designer wake) lives here once so the two adapters
//! cannot drift. See `docs/design/rbac.md`.

use std::path::{Path, PathBuf};

use crate::config::RegistrySet;
use crate::error::Error;
use crate::id::{BlockId, CurationRuleId, ProposalId, RuleId, SuggestionId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{
    BlockKind, ProposalState, RuleApplicationOutcome, RuleKind, RuleState, TargetState,
};
use crate::rows::{
    Block, CurationRule, KnowledgeRule, NewCurationRule, NewKnowledgeRule, NewTestVerdict, Proposal,
    SeedSuggestion, Target, TestVerdict,
};
use crate::wake;

/// The decision-relevant subset of an adapter context: a journal
/// handle, the optional designer pidfile to wake on a successful
/// write, an optional [`DataDirs`] for verbs that materialize files
/// (suggestion accept), and the canonical recipe root for the
/// promote-on-approve ceremony.
pub struct DecisionCtx<'a> {
    pub journal: &'a Journal,
    pub pid_path: Option<PathBuf>,
    pub data_dirs: Option<&'a DataDirs>,
    /// Resolved registry map. The approve verb walks the proposal's
    /// closure to its `registry` (or the default) and promotes into
    /// that registry's canonical root, so a multi-registry instance
    /// routes per-closure. An empty set means nothing is configured
    /// and approve refuses, same as the old unset-root contract.
    pub registry_set: RegistrySet,
    /// Canonical `dev` stage repo root (`Config::scratch_stage_repo_root`),
    /// for the soname-abi promotion gate to read what dev provides.
    pub scratch_stage_repo_root: Option<PathBuf>,
    /// The dispatcher's authoritative topology (`GET /api/v1/layout`),
    /// fetched by the adapter edge and handed in so the overlay-stack
    /// resolution stays pure. The soname-abi (and promoted-member deference)
    /// gates resolve their overlay stack from this snapshot's floor chain --
    /// the same substrate the build sees. `None` (dispatcher unreachable)
    /// leaves only the target's own scratch root; there is no longer a
    /// designer-local consume-graph fallback.
    pub topology: Option<TopologyView>,
    /// Malware journal directory for the fourth ingest criterion's
    /// promotion gate (`Config::malware_journal_dir`). Handed in by the
    /// edge that loads config, never resolved from the environment in
    /// here -- library code that reads the real data root makes the
    /// test suite write to it. `None` -> the gate is skipped, matching
    /// how the abi gate no-ops without `data_dirs`.
    pub malware_journal_dir: Option<PathBuf>,
    /// Who a promotion commit names, when the target registry commits.
    /// `None` on a path that does not commit -- an MCP caller with no
    /// token identity, or an instance with `[git] mode = "off"`.
    pub commit_as: Option<CommitAs>,
}

/// The two identities a promotion commit carries: the approver, from
/// the verified token, and this designer instance.
#[derive(Debug, Clone)]
pub struct CommitAs {
    pub approver: registry_git::Identity,
    pub approver_sub: String,
    pub committer: registry_git::Identity,
}

/// A lightweight, deserialized slice of the dispatcher's `/api/v1/layout`
/// snapshot: the repo nodes' name, on-disk root, and floor edge. The decide
/// edges fetch this once and hand it to [`DecisionCtx`]; the gate walks it as
/// pure computation, so overlay resolution reads the authoritative topology
/// (floor chain included) rather than the designer's own consume-graph model,
/// which is empty on a floors-only node. Extra layout fields are ignored.
/// See `docs/design/topology-store.md`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct TopologyView {
    #[serde(default)]
    pub repos: Vec<TopologyRepo>,
    /// The registries the dispatcher knows, which is the authoritative
    /// list; see [`crate::config::Config::registry_set_with`].
    #[serde(default)]
    pub registries: Vec<TopologyRegistry>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct TopologyRegistry {
    pub name: String,
    pub local_path: PathBuf,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct TopologyRepo {
    pub name: String,
    pub root: PathBuf,
    #[serde(default)]
    pub buildroot_repo: Option<String>,
    /// Registries this repo realizes, and whether it is the primary
    /// realizer. Together with [`TopologyWatch`] these answer "is this
    /// registry's malware criterion switched on", which the promotion
    /// gate asks before refusing a candidate.
    #[serde(default)]
    pub realizes: Option<String>,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub watch: TopologyWatch,
}

/// Per-repo criterion/watcher switches from the layout snapshot.
///
/// `malware` defaults to TRUE so a dispatcher too old to report the
/// field, or a snapshot that omits it, leaves the criterion ON. An
/// opt-out that applied itself by absence would be the wrong direction
/// for a security gate.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TopologyWatch {
    #[serde(default = "topology_watch_default")]
    pub malware: bool,
}

impl Default for TopologyWatch {
    fn default() -> Self {
        Self { malware: true }
    }
}

fn topology_watch_default() -> bool {
    true
}

/// Whether the malware criterion applies to `registry`, per the repo
/// that primarily realizes it.
///
/// Unknown registry, no primary realizer, or no topology at all -> the
/// criterion applies. Fail toward scanning: a gate that switches itself
/// off because a lookup missed is worse than one that occasionally
/// scans something it need not.
pub fn malware_enabled_for_registry(view: Option<&TopologyView>, registry: &str) -> bool {
    view.and_then(|v| primary_repo_for_registry(v, registry))
        .map(|r| r.watch.malware)
        .unwrap_or(true)
}

/// The repo that primarily realizes `registry`, per the dispatcher's
/// layout snapshot.
///
/// This binding is recorded repo-side (`realizes` + `primary`) and the
/// dispatcher is its only authority. Designer's own `[[registries]]`
/// block carries at most a hand-maintained mirror, and deployments
/// routinely omit it entirely, so no resolver may treat the config as
/// the primary source for "which stage repo does my registry publish
/// into".
pub(crate) fn primary_repo_for_registry<'a>(
    view: &'a TopologyView,
    registry: &str,
) -> Option<&'a TopologyRepo> {
    view.repos
        .iter()
        .find(|r| r.primary && r.realizes.as_deref().is_some_and(|reg| reg == registry))
}

/// The transitive floor chain of `target_repo` as on-disk roots, nearest
/// first, read from the dispatcher topology `view`: the repo it floors on,
/// then that repo's floor, down to a floorless foundation. This is the same
/// walk as the dispatcher's `config::floor_chain_roots`, over the
/// authoritative snapshot. `target_repo`'s own root is excluded (the caller
/// supplies it). Cycle-guarded: a self/loop floor stops rather than spins.
pub(crate) fn floor_chain_roots(view: &TopologyView, target_repo: &str) -> Vec<PathBuf> {
    let by_name = |n: &str| view.repos.iter().find(|r| r.name == n);
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur = by_name(target_repo).and_then(|r| r.buildroot_repo.clone());
    while let Some(name) = cur {
        if !seen.insert(name.clone()) {
            break;
        }
        let Some(repo) = by_name(&name) else {
            break;
        };
        out.push(repo.root.clone());
        cur = repo.buildroot_repo.clone();
    }
    out
}

/// The same transitive floor walk as [`floor_chain_roots`], but yielding the
/// repo *names* (nearest first). The closure-pin resolver maps each name back
/// to the designer registry that publishes to it (by declared `stage_repo`) to
/// read its canonical recipe N-V-Rs; `target_repo`'s own name is excluded.
pub(crate) fn floor_chain_names(view: &TopologyView, target_repo: &str) -> Vec<String> {
    let by_name = |n: &str| view.repos.iter().find(|r| r.name == n);
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur = by_name(target_repo).and_then(|r| r.buildroot_repo.clone());
    while let Some(name) = cur {
        if !seen.insert(name.clone()) {
            break;
        }
        let Some(repo) = by_name(&name) else {
            break;
        };
        out.push(repo.name.clone());
        cur = repo.buildroot_repo.clone();
    }
    out
}

/// A closure's registry stack: its target registry plus the transitive floor
/// chain the dispatcher topology reports. Callers that hold a live topology
/// snapshot pass it; `topology: None` degrades the stack to the target
/// registry alone, which is what every path did between the consume graph's
/// retirement and the floor chain being folded back in here.
#[derive(Clone, Copy)]
pub struct RegistryStack<'a> {
    pub set: &'a RegistrySet,
    pub topology: Option<&'a TopologyView>,
}

impl<'a> RegistryStack<'a> {
    /// Target-registry-only stack, for callers with no dispatcher handle.
    pub fn new(set: &'a RegistrySet) -> Self {
        Self { set, topology: None }
    }

    pub fn with_topology(set: &'a RegistrySet, topology: Option<&'a TopologyView>) -> Self {
        Self { set, topology }
    }

    /// Canonical recipe roots a closure in `closure_registry` (`None` -> the
    /// default registry) resolves build_deps against: its transitive floor
    /// chain deepest-first, then the target registry itself. Callers that key
    /// by package name and overwrite therefore get nearest-wins precedence.
    ///
    /// Each floor-chain repo maps back to the designer registry that publishes
    /// to it via its declared `stage_repo`; a floor layer with no local recipe
    /// root (a synced federated repo on a consumer node) contributes nothing,
    /// so the stack stays target-only there. A closure whose registry declares
    /// no stage repo has no floor anchor and likewise resolves to its own root.
    pub fn recipe_roots(&self, closure_registry: Option<&str>) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = Vec::new();
        let target_repo = self.set.stage_repo_for(closure_registry);
        if let (Some(view), Some(target)) = (self.topology, target_repo) {
            for repo in floor_chain_names(view, target).iter().rev() {
                if let Some(root) = self.set.recipe_root_by_stage_repo(repo) {
                    roots.push(root.to_path_buf());
                }
            }
        }
        if let Some(root) = self.set.recipe_root_for(closure_registry) {
            roots.push(root.to_path_buf());
        }
        roots
    }
}

impl DecisionCtx<'_> {
    fn wake(&self) -> bool {
        match &self.pid_path {
            Some(p) => wake::wake_designer(p.as_path()),
            None => false,
        }
    }
}

/// Wire-agnostic decision failure. The HTTP adapter maps the variant
/// to a status code via [`DecisionError::http_status`]; the MCP
/// adapter renders it as a tool-error string via `Display`, which
/// preserves the historical messages verbatim.
#[derive(Debug)]
pub enum DecisionError {
    /// Invalid argument, bad target state, or unmet precondition.
    BadRequest(String),
    /// The addressed row does not exist.
    NotFound(String),
    /// Journal / IO failure, or a multi-step ceremony that failed
    /// partway.
    Internal(String),
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecisionError::BadRequest(m)
            | DecisionError::NotFound(m)
            | DecisionError::Internal(m) => f.write_str(m),
        }
    }
}

impl DecisionError {
    pub fn http_status(&self) -> u16 {
        match self {
            DecisionError::BadRequest(_) => 400,
            DecisionError::NotFound(_) => 404,
            DecisionError::Internal(_) => 500,
        }
    }
}

impl From<Error> for DecisionError {
    fn from(e: Error) -> Self {
        match e {
            // The journal raises ConfigInvalid for caller-side
            // conditions like an unknown id or a row that is no longer
            // in the expected state (e.g. a block already resolved by
            // the runner, or a stale double-click). That is a 400, not
            // a server fault.
            Error::ConfigInvalid { .. } => DecisionError::BadRequest(e.to_string()),
            other => DecisionError::Internal(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalVerb {
    Approve,
    Reject,
    Withdraw,
}

impl ProposalVerb {
    pub fn parse(s: &str) -> Result<Self, DecisionError> {
        match s {
            "approve" => Ok(ProposalVerb::Approve),
            "reject" => Ok(ProposalVerb::Reject),
            "withdraw" => Ok(ProposalVerb::Withdraw),
            other => Err(DecisionError::BadRequest(format!(
                "decision must be one of 'approve' / 'reject' / 'withdraw'; got {other:?}"
            ))),
        }
    }
}

pub struct ProposalOutcome {
    pub proposal: Proposal,
    pub promote: Option<crate::promote::PromoteOutcome>,
    pub designer_woken: bool,
    /// What dropping the option did to the rest of the closure. `None`
    /// on approve, and on a withdrawal that dropped nothing. A
    /// withdrawal can take back another curator's acceptance and can
    /// leave a promoted dependent stale, so every surface reports it
    /// rather than returning a bare 200.
    pub cascade: Option<crate::closure::CascadeOutcome>,
}

/// The stage-repo overlay stack the soname-abi gate reads for a proposal
/// promoting into `registry_name`: the registry's own stage repo first, then
/// its transitive floor chain from the dispatcher topology, rooted beside the
/// global `scratch_stage_repo_root`. Falls back to that single root when the
/// topology is unreachable or the registry declares no `stage_repo` overlay (a
/// legacy single-registry deployment). Empty when no stage root is configured
/// at all -- the gate then no-ops, same as before.
pub(crate) fn abi_gate_stage_roots(
    set: &RegistrySet,
    registry_name: &str,
    scratch_stage_repo_root: Option<&Path>,
    topology: Option<&TopologyView>,
) -> Vec<PathBuf> {
    closure_stage_roots(set, Some(registry_name), scratch_stage_repo_root, topology)
}

/// Stage-repo overlay roots for a closure in `closure_registry` (`None` = the
/// default registry). Floor-chain-only: when the dispatcher `topology` is
/// reachable, this is the target repo's own stage root followed by its
/// transitive floor chain -- the same substrate the build resolves against, so
/// the soname-abi gate checks exactly what the build sees. When the topology is
/// unavailable (or the target is floorless) only the target's own
/// `scratch_stage_repo_root` remains -- the consume-graph offline fallback was
/// retired with the registry consume graph, so the gate depends on the topology
/// fetch. Empty when no stage root is configured at all.
///
/// The promoted-member deference gates (pin-drop, store-eviction, peer hold)
/// read this: a `common` closure's promoted member lands in the Common stage
/// repo, so checking only the global Base root would never see it and the
/// member would shadow base forever.
pub(crate) fn closure_stage_roots(
    set: &RegistrySet,
    closure_registry: Option<&str>,
    scratch_stage_repo_root: Option<&Path>,
    topology: Option<&TopologyView>,
) -> Vec<PathBuf> {
    // Floor-chain-primary: when the dispatcher topology is reachable, resolve
    // the overlay stack from the target repo's transitive floor chain -- the
    // same dependency substrate the build resolves against, so the gate checks
    // exactly what the build sees (the dispatcher overlay is floor-chain-always
    // too). The target's own stage root first, then the chain.
    //
    // The target repo name comes from the topology's repo-side `realizes` /
    // `primary` binding, which is authoritative. Designer's own declared
    // `stage_repo` is the offline mirror, and the scratch root's directory
    // name the last resort. Asking the config first was the bug: a deployment
    // with no `[[registries]]` block yielded no target, hence no roots, hence
    // an empty overlay stack -- and `roots.iter().any(..)` over an empty stack
    // is false, so every promoted member read as never-landed and shadowed
    // base forever.
    let target = closure_target_repo(set, closure_registry, scratch_stage_repo_root, topology);
    // The target repo's own stage root, plus its transitive floor chain from the
    // dispatcher topology. When the topology is unavailable (the layout API was
    // unreachable) or the target is floorless, only the target's own stage root
    // -- the consume-graph offline fallback was retired with the registry
    // consume graph, so the gate now depends on the topology fetch.
    //
    // The global `scratch_stage_repo_root` names only the *default* registry's
    // repo, so it is the own-root fallback, not the answer: a common-registry
    // proposal must read /data/repo/Common, and taking the global root would
    // read Base's contents twice (once as "own", once from the floor chain) and
    // never consult Common at all.
    let own = topology
        .zip(target.as_deref())
        .and_then(|(view, name)| view.repos.iter().find(|r| r.name == name))
        .map(|r| r.root.clone())
        .or_else(|| {
            set.name_for(closure_registry)
                .and_then(|n| set.stage_repo_root_for(n))
                .map(PathBuf::from)
        })
        .or_else(|| scratch_stage_repo_root.map(Path::to_path_buf));
    let mut roots: Vec<PathBuf> = own.into_iter().collect();
    if let (Some(view), Some(target)) = (topology, target.as_deref()) {
        roots.extend(floor_chain_roots(view, target));
    }
    roots
}

/// The stage repo a closure in `closure_registry` publishes into, by the
/// precedence [`closure_stage_roots`] documents.
fn closure_target_repo(
    set: &RegistrySet,
    closure_registry: Option<&str>,
    scratch_stage_repo_root: Option<&Path>,
    topology: Option<&TopologyView>,
) -> Option<String> {
    let registry = closure_registry.or_else(|| set.default_name());
    topology
        .zip(registry)
        .and_then(|(view, reg)| primary_repo_for_registry(view, reg))
        .map(|r| r.name.clone())
        .or_else(|| set.stage_repo_for(closure_registry).map(str::to_string))
        .or_else(|| {
            scratch_stage_repo_root
                .and_then(Path::file_name)
                .map(|s| s.to_string_lossy().into_owned())
        })
}

/// Every stage repo that floors on the closure's target repo, directly or
/// transitively: the layers whose packages can link what the target ships.
/// [`closure_stage_roots`] looks down for providers; a dropped soname strands
/// consumers, and those sit here or in the target itself. Empty without a
/// topology, which is the one place the layering is known.
pub(crate) fn closure_upper_roots(
    set: &RegistrySet,
    closure_registry: Option<&str>,
    scratch_stage_repo_root: Option<&Path>,
    topology: Option<&TopologyView>,
) -> Vec<PathBuf> {
    let Some(view) = topology else {
        return Vec::new();
    };
    let Some(target) = closure_target_repo(set, closure_registry, scratch_stage_repo_root, topology)
    else {
        return Vec::new();
    };
    view.repos
        .iter()
        .filter(|r| r.name != target && floor_chain_names(view, &r.name).contains(&target))
        .map(|r| r.root.clone())
        .collect()
}

/// What an approve resolves before it may run the promote ceremony:
/// the registry's canonical root plus the ABI gate's inputs. Held as
/// owned values so the real approve and the read-only preview build
/// their `AbiGate` from one resolution instead of two that can disagree.
struct ApproveContext {
    root: PathBuf,
    /// Name of the registry `root` belongs to: the commit's intent rows
    /// record it, so a recovery sweep knows which repository to read.
    registry: String,
    stage_roots: Vec<PathBuf>,
    /// Stage repos layered over this registry's; see
    /// [`crate::promote::AbiGate::upper_roots`].
    upper_roots: Vec<PathBuf>,
    /// The topology fetch failed, so `stage_roots` lost its floor chain.
    /// Carried to the gate so an unmet require blames the dispatcher, not
    /// the candidate. See [`crate::promote::AbiGate::topology_unavailable`].
    topology_unavailable: bool,
    malware_enabled: bool,
}

impl ApproveContext {
    /// The gate built from a [`GateInputs`] borrow, for the callers that take
    /// one: same three overlays as `abi_gate`, plus the accepted-sibling index.
    fn abi_gate_with_siblings<'a>(
        &'a self,
        ctx: &'a DecisionCtx<'a>,
        inputs: &'a GateInputs<'a>,
    ) -> crate::promote::AbiGate<'a> {
        crate::promote::AbiGate {
            accepted_siblings: inputs.accepted_siblings,
            accepted_sibling_sonames: inputs.accepted_sibling_sonames,
            ..self.abi_gate(
                ctx,
                Some(inputs.rustlib),
                Some(inputs.soname),
                Some(inputs.resolution),
            )
        }
    }

    fn abi_gate<'a>(
        &'a self,
        ctx: &'a DecisionCtx<'a>,
        rustlib_overlay: Option<&'a crate::abi_index::RustlibScan>,
        soname_overlay: Option<&'a crate::abi_index::SonameOverlay>,
        resolution_index: Option<&'a crate::abi_index::ResolutionIndex>,
    ) -> crate::promote::AbiGate<'a> {
        crate::promote::AbiGate {
            data_dirs: ctx.data_dirs,
            stage_roots: &self.stage_roots,
            upper_roots: &self.upper_roots,
            topology_unavailable: self.topology_unavailable,
            malware_journal_dir: ctx.malware_journal_dir.as_deref(),
            malware_enabled: self.malware_enabled,
            // Deliberately not a per-registry knob like `malware_enabled`: a
            // builder nobody can check out is not a property of the registry
            // the package lands in. See `promote::refuse_on_dirty_builder`.
            refuse_dirty_builder: true,
            rustlib_overlay,
            soname_overlay,
            resolution_index,
            // The single-candidate default: the store-reading gates read the
            // closure store themselves. `abi_gate_with_siblings` overrides
            // both for a caller sweeping a whole closure.
            accepted_siblings: None,
            accepted_sibling_sonames: None,
        }
    }
}

/// Amortizes the stage-repo walk across a run of [`preview_proposal_gates`]
/// calls.
///
/// The rustlib stranding gate and the soname-abi gate each read every package
/// directory in every stage root, and those walks are the same for every
/// candidate resolving to the same overlay stack -- only the filtering
/// differs. Previewing a 56-member closure without the rustlib half did the
/// walk 56 times and took 18 seconds; the soname half was the same shape and
/// cost a 34-member closure 40 seconds. With both cached, one walk each.
///
/// Keyed on the stage roots themselves rather than the registry name, so a
/// multi-registry instance whose closures resolve to different overlay stacks
/// gets one entry per stack and never crosses them.
///
/// Long-lived: the review surface re-fetches the preview on the designer
/// overview, the closure page, and every target page an operator clicks into,
/// and a request-scoped cache made every one of those re-walk the tree. Held
/// across requests, an entry survives only while [`stack_stamp`] says its
/// repos have not moved -- see [`Self::revalidate`], which the sweep calls
/// once before it starts.
///
/// The accept path reads it too, on the same terms. A promotion is the
/// decision this cache exists to *predict*, so predicting it off a stale
/// snapshot would be the one unsafe use -- but [`stack_stamp`] is what makes
/// an entry survive at all, and it is the stage repos' own commit point. An
/// entry that outlives a publish does not exist to be read. Approving writes
/// the canonical recipe tree and the journal; it does not roll stage-repo TUF
/// metadata, so consecutive approves share one walk instead of paying ~20s and
/// a gigabyte of reads each -- the review surface's own `proposal-gates`
/// request has usually built the entry already.
#[derive(Default)]
pub struct GatePreviewCache {
    stacks: Vec<CachedStack>,
    /// The `Accepted` members' store index, per closure, for the length of one
    /// sweep. Unlike `stacks` this is NOT kept across requests and has no
    /// stamp: it is derived from journal rows a decision can change, and the
    /// journal lock is what makes it coherent -- a sweep holds it for its
    /// whole run. [`Self::revalidate`] clears it, which is why that is called
    /// once at the head of a sweep rather than per candidate.
    accepted: std::collections::HashMap<crate::id::ClosureId, AcceptedSiblings>,
}

/// What the `Accepted` members of a closure contribute to the gate chain,
/// read from that closure's store. Two gates ask, so it is read once: the
/// soname gate asks what interfaces they provide, the resolution gate asks
/// what capabilities they satisfy.
#[derive(Default)]
pub(crate) struct AcceptedSiblings {
    resolution: crate::abi_index::ResolutionIndex,
    sonames: std::collections::BTreeMap<String, Option<String>>,
}

struct CachedStack {
    roots: Vec<PathBuf>,
    /// The stamp the walk ran against, or `None` when it cannot be trusted to
    /// outlive this sweep -- an unsigned root, or a publish that landed while
    /// the walk was running. Such an entry answers the sweep that built it and
    /// is then dropped.
    stamp: Option<StackStamp>,
    indexes: crate::abi_index::OverlayIndexes,
}

/// How many overlay stacks to keep. Stacks come from registries and their
/// floor chains, so a real instance has a handful; the cap only exists so a
/// daemon that runs for weeks cannot accumulate them without bound.
const MAX_CACHED_STACKS: usize = 8;

impl GatePreviewCache {
    /// Drop every entry whose stage repos have moved since it was walked, and
    /// every entry that was never safe to keep.
    ///
    /// Called once per sweep rather than once per candidate: the sweep holds
    /// this cache for its whole run, and a publish that lands mid-sweep is no
    /// more visible to a fresh walk than to a cached one -- the walk itself is
    /// not atomic either.
    pub fn revalidate(&mut self) {
        // Journal-derived and good for this sweep only; see the field.
        self.accepted.clear();
        self.stacks.retain(|s| {
            s.stamp
                .as_ref()
                .is_some_and(|stamp| stack_stamp(&s.roots).as_ref() == Some(stamp))
        });
    }

    /// How many stage-repo walks are being held. Tests only, and only to
    /// tell "amortized" from "walked again" -- no caller has any business
    /// knowing the shape of the cache.
    #[cfg(test)]
    pub(crate) fn cached_stacks(&self) -> usize {
        self.stacks.len()
    }

    /// The `Accepted` members of one closure, indexed from its store, built
    /// once per sweep instead of once per candidate.
    ///
    /// A staged flush lands the accepted set together with the candidate, so
    /// those members are providers the resolution gate must count -- and the
    /// set is the closure's, not the candidate's. Reading it per candidate is
    /// what made a closure-wide preview quadratic: ~42 accepted members, each
    /// a package dir the locale subpackages fan out to hundreds of files,
    /// re-read for every candidate that reaches the gate.
    ///
    /// `names` must already exclude the candidate; the caller drops the memo
    /// entirely for a candidate that is itself `Accepted`, which is the only
    /// case where the excluded set differs between members. `store` is that
    /// closure's store root.
    pub(crate) fn accepted_siblings(
        &mut self,
        closure_id: &crate::id::ClosureId,
        store: &Path,
        names: &[String],
    ) -> &AcceptedSiblings {
        self.accepted.entry(closure_id.clone()).or_insert_with(|| {
            let mut out = AcceptedSiblings::default();
            for name in names {
                out.resolution.absorb_recipe(store, name);
                // First provider wins, matching the per-candidate read this
                // replaces: `names` is in the closure's own target order.
                for (soname, abi) in crate::abi_index::latest_soname_provides(store, name) {
                    out.sonames.entry(soname).or_insert(abi);
                }
            }
            out
        })
    }

    /// Every input the gate chain takes off a cache, in one borrow: the three
    /// stage-repo overlays plus, when the caller is sweeping a closure, its
    /// accepted members' store index. One method because they come out of two
    /// different fields and the gate needs them at once.
    pub(crate) fn gate_inputs(
        &mut self,
        roots: &[PathBuf],
        siblings: Option<(&crate::id::ClosureId, &Path, &[String])>,
    ) -> GateInputs<'_> {
        let at = self.stack_at(roots);
        if let Some((closure_id, store, names)) = siblings {
            self.accepted_siblings(closure_id, store, names);
        }
        let accepted = siblings.and_then(|(id, _, _)| self.accepted.get(id));
        let idx = &self.stacks[at].indexes;
        GateInputs {
            rustlib: &idx.rustlib,
            soname: &idx.soname,
            resolution: &idx.resolution,
            accepted_siblings: accepted.map(|a| &a.resolution),
            accepted_sibling_sonames: accepted.map(|a| &a.sonames),
        }
    }

    /// The cached stack for `roots`, walking it if this is the first ask.
    fn stack_at(&mut self, roots: &[PathBuf]) -> usize {
        match self.stacks.iter().position(|s| s.roots == roots) {
            Some(i) => i,
            None => {
                // Stamp before and after: a publish that commits while the
                // walk runs leaves an entry that is fine as this sweep's
                // answer but must not be served to the next one.
                let before = stack_stamp(roots);
                let indexes = crate::abi_index::overlay_indexes(roots);
                let stamp = before.filter(|b| stack_stamp(roots).as_ref() == Some(b));
                if self.stacks.len() >= MAX_CACHED_STACKS {
                    self.stacks.remove(0);
                }
                self.stacks.push(CachedStack { roots: roots.to_vec(), stamp, indexes });
                self.stacks.len() - 1
            }
        }
    }
}

/// What one candidate's gate chain reads that does not depend on the
/// candidate. Borrowed from a [`GatePreviewCache`], so it lives as long as
/// the sweep holds that cache.
pub(crate) struct GateInputs<'a> {
    pub rustlib: &'a crate::abi_index::RustlibScan,
    pub soname: &'a crate::abi_index::SonameOverlay,
    pub resolution: &'a crate::abi_index::ResolutionIndex,
    /// `None` when the caller is checking a single candidate: the gate then
    /// reads the closure store itself, which is one pass and needs no memo.
    pub accepted_siblings: Option<&'a crate::abi_index::ResolutionIndex>,
    /// The same members' soname provides, on the same terms.
    pub accepted_sibling_sonames: Option<&'a std::collections::BTreeMap<String, Option<String>>>,
}

/// A stage-repo overlay stack's on-disk identity, cheap enough to take on
/// every request.
///
/// Every visible change to a signed stage repo commits by re-rolling
/// `metadata/timestamp.json` and `metadata/targets.json`: repo-server's
/// `publish_layer` writes pkg-meta first and rolls the TUF metadata last
/// (the `timestamp.json` rename is its commit point), `retract` re-rolls the
/// same pair, and `gc` never touches `pkgs/`. Publishes are serialized under
/// the repo's advisory lock, so the pair moving is exactly "this repo now
/// answers differently".
///
/// `None` when any root is not a signed repo. Such a root has no commit point
/// to observe, so nothing about it is ever cached across requests -- the
/// conservative direction, and the one a fresh instance and the tests take.
#[derive(PartialEq, Eq)]
struct StackStamp(Vec<(u128, u64)>);

fn stack_stamp(roots: &[PathBuf]) -> Option<StackStamp> {
    let mut out = Vec::with_capacity(roots.len() * 2);
    for root in roots {
        let meta = root.join("metadata");
        out.push(file_stamp(&meta.join("timestamp.json"))?);
        out.push(file_stamp(&meta.join("targets.json"))?);
    }
    Some(StackStamp(out))
}

fn file_stamp(path: &Path) -> Option<(u128, u64)> {
    let md = std::fs::metadata(path).ok()?;
    let mtime = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((mtime, md.len()))
}

fn approve_context(
    ctx: &DecisionCtx<'_>,
    id: &ProposalId,
) -> Result<ApproveContext, DecisionError> {
    let (root, registry_name) =
        crate::promote::resolve_registry_for_proposal(ctx.journal, &ctx.registry_set, id).map_err(
            |e| match e {
                Error::ConfigInvalid { .. } => DecisionError::BadRequest(format!(
                    "approve refused: {e}; either configure it in \
                     /var/lib/dispatcher/designer/config.toml and restart, or use \
                     decision='reject' / \
                     'withdraw' which don't write to the canonical tree"
                )),
                other => DecisionError::Internal(format!("promote: {other}")),
            },
        )?;
    let stage_roots = abi_gate_stage_roots(
        &ctx.registry_set,
        &registry_name,
        ctx.scratch_stage_repo_root.as_deref(),
        ctx.topology.as_ref(),
    );
    let upper_roots = closure_upper_roots(
        &ctx.registry_set,
        Some(&registry_name),
        ctx.scratch_stage_repo_root.as_deref(),
        ctx.topology.as_ref(),
    );
    Ok(ApproveContext {
        root,
        registry: registry_name.clone(),
        stage_roots,
        upper_roots,
        topology_unavailable: ctx.topology.is_none(),
        malware_enabled: malware_enabled_for_registry(ctx.topology.as_ref(), &registry_name),
    })
}

/// What the resolution gate's accepted-sibling index is built from: the
/// candidate's closure, that closure's store, and the `Accepted` member names
/// the candidate may lean on.
///
/// `None` -- and so no memo, the gate reading the store for itself -- when the
/// closure or the data dirs are unresolvable, and when the candidate is itself
/// `Accepted`. That last case is the only one where the set differs per
/// candidate (each member excludes itself), and it does not arise for a
/// pending proposal, whose target is still `Proposed`.
fn accepted_siblings_key(
    ctx: &DecisionCtx<'_>,
    id: &ProposalId,
) -> Result<Option<(crate::id::ClosureId, PathBuf, Vec<String>)>, DecisionError> {
    let Some(dirs) = ctx.data_dirs else {
        return Ok(None);
    };
    let Some(proposal) = ctx.journal.get_proposal(id)? else {
        return Ok(None);
    };
    let Some(target) = ctx.journal.get_target(&proposal.target_id)? else {
        return Ok(None);
    };
    if target.state == crate::model::TargetState::Accepted {
        return Ok(None);
    }
    let Some(closure) = ctx.journal.get_closure(&target.closure_id)? else {
        return Ok(None);
    };
    let names: Vec<String> = ctx
        .journal
        .all_targets_in_closure(&target.closure_id)?
        .into_iter()
        .filter(|t| t.name != target.name && t.state == crate::model::TargetState::Accepted)
        .map(|t| t.name)
        .collect();
    Ok(Some((target.closure_id, dirs.closure_store(&closure.name), names)))
}

/// One gate's refusal, as the review surface reports it.
///
/// `field` is the gate's own label (`malware_scans`, `license_scans`,
/// `rustlib-abi`, `abi-cascade`, ...) -- short enough to be the whole
/// indicator in a dense table. `reason` is the operator-facing sentence
/// the accept would have failed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRefusal {
    pub field: String,
    pub reason: String,
}

/// Would approving this proposal be refused, and on what?
///
/// Runs [`crate::promote::check_promotion_gates`] -- the same chain, in
/// the same order, that `decide_proposal(Approve)` runs -- and writes
/// nothing. `Ok(None)` means accept would get past every gate; the
/// refusal it would hit first comes back as `Some`.
///
/// Deliberately does NOT take an `abi_override`: the preview answers for
/// the button the operator is looking at, and that button has no
/// override on it.
pub fn preview_proposal_gates(
    ctx: &DecisionCtx<'_>,
    id: &ProposalId,
    cache: &mut GatePreviewCache,
) -> Result<Option<GateRefusal>, DecisionError> {
    let resolved = approve_context(ctx, id)?;
    let siblings = accepted_siblings_key(ctx, id)?;
    let inputs = cache.gate_inputs(
        &resolved.stage_roots,
        siblings.as_ref().map(|(id, store, names)| (id, store.as_path(), names.as_slice())),
    );
    let gate = resolved.abi_gate_with_siblings(ctx, &inputs);
    match crate::promote::check_promotion_gates(ctx.journal, &resolved.root, id, None, gate) {
        Ok(_) => Ok(None),
        // Every gate refusal is a ConfigInvalid carrying its own field
        // label. Anything else is a missing row or an IO fault -- still
        // a reason accepting would not work, so it is reported rather
        // than swallowed, under a label that says so.
        Err(Error::ConfigInvalid { field, reason }) => Ok(Some(GateRefusal {
            field: field.to_string(),
            reason,
        })),
        Err(other) => Ok(Some(GateRefusal {
            field: "error".into(),
            reason: other.to_string(),
        })),
    }
}

/// `cache` amortizes the accept path's stage-repo walk exactly as the preview
/// does; a caller with nowhere to keep one passes `&mut Default::default()`
/// and pays for a fresh walk, which is what every caller used to do.
pub fn decide_proposal(
    ctx: &DecisionCtx<'_>,
    id: &ProposalId,
    verb: ProposalVerb,
    actor: &str,
    note: Option<&str>,
    cache: &mut GatePreviewCache,
) -> Result<ProposalOutcome, DecisionError> {
    match verb {
        ProposalVerb::Approve => {
            // The only safe approve is the full promote ceremony
            // (canonical-tree copy + registry append + journal decide
            // + target advance); a bare decide_proposal(Approved)
            // would drift from the canonical tree. Refuse when no
            // canonical root is configured -- same contract as the TUI.
            let resolved = approve_context(ctx, id)?;
            // One walk, and only when the stage repos have moved since the
            // last one: the three gates below read three indexes off the same
            // walk, and that walk is ~20s and a gigabyte of pkg-meta on a real
            // Common. `revalidate` is what keeps it honest -- see
            // GatePreviewCache.
            cache.revalidate();
            // One candidate, but two gates asking the same question of the
            // same accepted members -- and under staged promotion that set
            // grows with every approve, so by the end of a review run it is
            // the closure. `revalidate` above just cleared the memo, and the
            // journal lock is held for this whole decision, so what is built
            // here is exactly as fresh as the read it replaces.
            let siblings = accepted_siblings_key(ctx, id)?;
            let inputs = cache.gate_inputs(
                &resolved.stage_roots,
                siblings
                    .as_ref()
                    .map(|(id, store, names)| (id, store.as_path(), names.as_slice())),
            );
            let gate = resolved.abi_gate_with_siblings(ctx, &inputs);
            let mode = ctx.registry_set.git_mode_for(Some(resolved.registry.as_str()));
            let git = ctx.commit_as.as_ref().map(|c| crate::promote::GitCommit {
                mode,
                registry: &resolved.registry,
                approver: &c.approver,
                approver_sub: &c.approver_sub,
                committer: &c.committer,
            });
            let ctx_promote = match git.as_ref() {
                Some(g) => crate::promote::PromoteCtx { gate, git: Some(g) },
                None => crate::promote::PromoteCtx::from(gate),
            };
            let promote = crate::promote::promote_proposal(
                ctx.journal,
                &resolved.root,
                id,
                actor,
                note,
                ctx_promote,
            )
            .map_err(|e| DecisionError::Internal(format!("promote: {e}")))?;
            let designer_woken = ctx.wake();
            let proposal = ctx
                .journal
                .get_proposal(id)?
                .ok_or_else(|| DecisionError::Internal("proposal disappeared after promote".into()))?;
            Ok(ProposalOutcome {
                proposal,
                promote: Some(promote),
                designer_woken,
                cascade: None,
            })
        }
        ProposalVerb::Reject | ProposalVerb::Withdraw => {
            let state = if verb == ProposalVerb::Reject {
                ProposalState::Rejected
            } else {
                ProposalState::Withdrawn
            };
            let proposal = ctx.journal.decide_proposal(id, state, actor, note)?;
            // Dropping the option is the substantive half. Without
            // this the proposal row changes and nothing else does: the
            // closure keeps naming the withdrawn N-V-R in its pin map,
            // and later members build, gate, and stage against a
            // provider that no longer has a valid source. See
            // docs/design/closure-resolution.md.
            let cascade = drop_option_for_target(
                ctx.journal,
                ctx.data_dirs,
                &ctx.registry_set,
                ctx.scratch_stage_repo_root.as_deref(),
                ctx.topology.as_ref(),
                &proposal.target_id,
            );
            let designer_woken = ctx.wake();
            Ok(ProposalOutcome {
                proposal,
                promote: None,
                designer_woken,
                cascade,
            })
        }
    }
}

/// Retract a no-longer-vouched-for build from the closure overlay and
/// cascade to whoever already consumed it.
///
/// Runs after a withdrawal, the decision that parks a target in
/// `proposed` with nothing standing behind its build. A rejection does
/// not reach here in practice: `Journal::decide_proposal` returns a
/// rejected target to `pending` in the same transaction, so it is
/// heading for a rebuild whose next pass overwrites the pin -- the
/// same self-healing window a supersede gets. The state check below is
/// what draws that line.
///
/// `reconcile_store` drops the pin and evicts the copy; the cascade
/// then reopens `Proposed` dependents, reverts `Accepted` ones, and
/// surfaces `Promoted` ones for a human.
///
/// Every surface that withdraws must call this: the durable write is
/// the journal verb, but the correctness half is here, so a caller
/// that reaches `Journal::decide_proposal` directly leaves the pin
/// standing. The HTTP API and the MCP tool come through
/// [`decide_proposal`]; the TUI review loop calls this itself.
///
/// Returns what the cascade did, for the caller to report; `None` when
/// nothing was dropped.
///
/// Wholly best-effort, and it never fails the caller. The withdrawal
/// itself has already committed by the time this runs, and a withdrawal
/// cannot be re-driven -- a second attempt fails with "already decided"
/// -- so surfacing a mid-cascade error as the operator's error would
/// leave a half-applied drop with no way to finish it. Both halves are
/// level-triggered instead: `overlay_contribution` recomputes the pin
/// from journal state on every write, and the next reconcile or
/// abandonment re-runs the cascade. Failures are logged, not raised.
pub(crate) fn drop_option_for_target(
    journal: &Journal,
    data_dirs: Option<&DataDirs>,
    registry_set: &RegistrySet,
    scratch_stage_repo_root: Option<&Path>,
    topology: Option<&TopologyView>,
    target_id: &TargetId,
) -> Option<crate::closure::CascadeOutcome> {
    let target = journal.get_target(target_id).ok().flatten()?;
    // A target still heading for a rebuild keeps its pin through the
    // transient window; only a parked one has actually dropped out.
    if target.state != TargetState::Proposed {
        return None;
    }
    if journal.target_has_live_proposal(target_id).unwrap_or(true) {
        return None;
    }
    if let (Some(dirs), Ok(Some(closure))) = (data_dirs, journal.get_closure(&target.closure_id)) {
        let roots = closure_stage_roots(
            registry_set,
            closure.registry.as_deref(),
            scratch_stage_repo_root,
            topology,
        );
        if let Err(e) = crate::reap::reconcile_store(dirs, journal, &closure.name, &roots) {
            eprintln!(
                "designer: could not reconcile {} after dropping {}: {e}",
                closure.name, target.name
            );
        }
    }
    match crate::closure::cascade_abandoned_dependents(journal, &target.closure_id, &target.name) {
        Ok(out) => Some(out),
        Err(e) => {
            eprintln!(
                "designer: dropped option {} but could not cascade to its dependents: {e}",
                target.name
            );
            None
        }
    }
}

/// The curator's disposition of a package-test regression. Mirrors the
/// CVE waive/reject vocabulary; both record a verdict, neither gates
/// promotion (testing is advisory -- see docs/design/package-testing.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestVerdictVerb {
    Waive,
    Reject,
}
impl TestVerdictVerb {
    pub fn parse(s: &str) -> Result<Self, DecisionError> {
        match s {
            "waive" => Ok(TestVerdictVerb::Waive),
            "reject" => Ok(TestVerdictVerb::Reject),
            other => Err(DecisionError::BadRequest(format!(
                "decision must be one of 'waive' / 'reject'; got {other:?}"
            ))),
        }
    }
    fn status_str(self) -> &'static str {
        match self {
            TestVerdictVerb::Waive => "Waived",
            TestVerdictVerb::Reject => "Rejected",
        }
    }
}

#[derive(Debug)]
pub struct TestVerdictOutcome {
    pub verdict: TestVerdict,
    pub designer_woken: bool,
}

/// Record a curator's waive/reject of a test regression for one target.
/// The candidate N-V-R is derived from the target's latest build_metric
/// (never the request body) so the verdict is scoped to the build it
/// dispositioned; the registry comes from the target's closure. A
/// rationale is mandatory (matches the CVE disposition). This does not
/// mutate the target or gate promotion -- it is advisory.
pub fn decide_test_verdict(
    ctx: &DecisionCtx<'_>,
    target_id: &TargetId,
    verb: TestVerdictVerb,
    actor: &str,
    rationale: &str,
) -> Result<TestVerdictOutcome, DecisionError> {
    let rationale = rationale.trim();
    if rationale.is_empty() {
        return Err(DecisionError::BadRequest("rationale is required".into()));
    }
    let target = ctx
        .journal
        .get_target(target_id)?
        .ok_or_else(|| DecisionError::NotFound(format!("target not found: {target_id}")))?;
    let closure = ctx
        .journal
        .get_closure(&target.closure_id)?
        .ok_or_else(|| DecisionError::Internal("target's closure disappeared".into()))?;
    let candidate = ctx
        .journal
        .build_metrics_for_closure(&target.closure_id)?
        .into_iter()
        .find(|m| m.recipe_name == target.name)
        .ok_or_else(|| {
            DecisionError::BadRequest(format!(
                "no recorded test result for target {:?}; nothing to disposition",
                target.name
            ))
        })?;
    let verdict = ctx.journal.record_test_verdict(&NewTestVerdict {
        target_id: target_id.clone(),
        recipe_name: target.name,
        version: candidate.version,
        release: candidate.release,
        registry: closure.registry,
        status: verb.status_str().to_string(),
        rationale: rationale.to_string(),
        decided_by: actor.to_string(),
    })?;
    let designer_woken = ctx.wake();
    Ok(TestVerdictOutcome {
        verdict,
        designer_woken,
    })
}

pub enum BlockInstruction {
    Retry,
    TryMutation {
        mutation: String,
    },
    Abandon {
        reason: String,
    },
    ProposeRule {
        slug: String,
        description: String,
        condition: String,
        mutation: String,
        budget_class: Option<String>,
    },
}

pub struct BlockResolveOutcome {
    pub block: Block,
    pub target_snapshot: Option<Target>,
    pub proposed_rule_id: Option<RuleId>,
    pub designer_woken: bool,
}

pub fn resolve_block(
    ctx: &DecisionCtx<'_>,
    id: &BlockId,
    instruction: BlockInstruction,
    actor: &str,
) -> Result<BlockResolveOutcome, DecisionError> {
    let mut proposed_rule_id = None;
    let block = match instruction {
        BlockInstruction::Retry => ctx.journal.resolve_block(id, actor, "retry")?,
        BlockInstruction::TryMutation { mutation } => {
            let resolution = format!("try_mutation: {mutation}");
            ctx.journal.resolve_block(id, actor, &resolution)?
        }
        BlockInstruction::Abandon { reason } => {
            let block = ctx.journal.abandon_target_for_block(id, actor, &reason)?;
            // Abandoning a patch_hint block scores its emitting rule
            // harmful: the diagnosis didn't lead anywhere. (A Retry
            // instead leaves the neutral rule_application for the
            // next attempt's verdict to refine -- pass -> helped,
            // fail -> harmful.) The target is parked while blocked,
            // so its only unsettled application is the one the hint
            // recorded when it fired.
            if block.kind == BlockKind::PatchHint {
                if let Some(tid) = block.target_id.as_ref() {
                    if let Some((app_id, rule_id, _parent_log_path)) =
                        ctx.journal.find_unsettled_rule_application_for_target(tid)?
                    {
                        let _ = ctx.journal.refine_rule_application(
                            &app_id,
                            &rule_id,
                            RuleApplicationOutcome::Harmful,
                        );
                    }
                }
            }
            block
        }
        BlockInstruction::ProposeRule {
            slug,
            description,
            condition,
            mutation,
            budget_class,
        } => {
            // Record a candidate rule for future review AND apply its
            // mutation now so the immediate benefit isn't lost. Same
            // target side effect as try_mutation.
            let new_rule_id = ctx
                .journal
                .insert_rule(&NewKnowledgeRule {
                    slug: slug.clone(),
                    description,
                    condition,
                    mutation: mutation.clone(),
                    budget_class,
                    kind: None,
                    derived_from_block_id: Some(id.clone()),
                })
                .map_err(|e| DecisionError::Internal(format!("insert candidate rule: {e}")))?;
            proposed_rule_id = Some(new_rule_id.clone());
            let resolution = format!(
                "propose_rule: candidate {} ({slug:?}) -- mutation {mutation}",
                new_rule_id.as_str(),
            );
            ctx.journal.resolve_block(id, actor, &resolution)?
        }
    };
    let target_snapshot = match &block.target_id {
        Some(tid) => ctx.journal.get_target(tid)?,
        None => None,
    };
    let designer_woken = ctx.wake();
    Ok(BlockResolveOutcome {
        block,
        target_snapshot,
        proposed_rule_id,
        designer_woken,
    })
}

pub struct SuggestionAcceptOutcome {
    pub accept: crate::flow::AcceptOutcome,
    pub designer_woken: bool,
}

pub fn accept_suggestion(
    ctx: &DecisionCtx<'_>,
    id: &SuggestionId,
    actor: &str,
    note: Option<&str>,
    force: bool,
) -> Result<SuggestionAcceptOutcome, DecisionError> {
    let accept = crate::flow::apply_accept(ctx.journal, ctx.data_dirs, id, actor, note, force)?;
    let designer_woken = ctx.wake();
    Ok(SuggestionAcceptOutcome {
        accept,
        designer_woken,
    })
}

pub struct SuggestionRejectOutcome {
    pub suggestion: SeedSuggestion,
    pub designer_woken: bool,
}

pub fn reject_suggestion(
    ctx: &DecisionCtx<'_>,
    id: &SuggestionId,
    actor: &str,
    note: Option<&str>,
) -> Result<SuggestionRejectOutcome, DecisionError> {
    let suggestion = ctx.journal.reject_suggestion(id, actor, note)?;
    let designer_woken = ctx.wake();
    Ok(SuggestionRejectOutcome {
        suggestion,
        designer_woken,
    })
}

pub struct RuleOutcome {
    pub rule: KnowledgeRule,
    pub designer_woken: bool,
}

/// Author a candidate rule directly. Validates that the condition is
/// JSON and the mutation body matches the declared kind, so a typo
/// lands as an error instead of a rule that never fires. No wake
/// (a candidate rule is inert until promoted).
pub fn propose_rule(
    ctx: &DecisionCtx<'_>,
    slug: String,
    description: String,
    kind: RuleKind,
    condition: String,
    mutation: String,
    budget_class: Option<String>,
) -> Result<KnowledgeRule, DecisionError> {
    serde_json::from_str::<serde_json::Value>(&condition)
        .map_err(|e| DecisionError::BadRequest(format!("condition: parse: {e}")))?;
    match kind {
        RuleKind::Classification => {
            crate::runner::parse_emit_suggestion(&mutation).map_err(|e| {
                DecisionError::BadRequest(format!("classification mutation body: {e}"))
            })?;
        }
        RuleKind::Mutation => {
            let deps_ok = crate::runner::parse_rule_mutation_build_deps(&mutation).is_ok();
            let serial_ok = crate::runner::parse_rule_mutation_set_serial(&mutation).is_ok();
            let hardening_ok = crate::runner::parse_rule_mutation_set_hardening(&mutation).is_ok();
            let probe_args_ok = crate::runner::parse_rule_mutation_probe_args(&mutation).is_ok();
            if !deps_ok && !serial_ok && !hardening_ok && !probe_args_ok {
                return Err(DecisionError::BadRequest(
                    "mutation body: unrecognized shape; expected \
                     {add_build_deps: [...]}, {set_overrides_build_serial: bool}, \
                     {set_overrides_build_hardening: bool}, \
                     or {add_probe_args: {<probe>: [...]}}"
                        .to_string(),
                ));
            }
        }
    }
    let id = ctx
        .journal
        .insert_rule(&NewKnowledgeRule {
            slug,
            description,
            condition,
            mutation,
            budget_class,
            kind: Some(kind),
            derived_from_block_id: None,
        })
        .map_err(|e| DecisionError::Internal(format!("insert: {e}")))?;
    ctx.journal
        .get_rule(&id)?
        .ok_or_else(|| DecisionError::Internal("rule disappeared between insert and read".into()))
}

pub fn promote_rule(
    ctx: &DecisionCtx<'_>,
    id: &RuleId,
    actor: &str,
) -> Result<RuleOutcome, DecisionError> {
    let rule = ctx.journal.promote_rule(id, actor)?;
    let designer_woken = ctx.wake();
    Ok(RuleOutcome {
        rule,
        designer_woken,
    })
}

pub fn retire_rule(
    ctx: &DecisionCtx<'_>,
    id: &RuleId,
    actor: &str,
    reason: &str,
) -> Result<RuleOutcome, DecisionError> {
    let rule = ctx.journal.retire_rule(id, actor, reason)?;
    let designer_woken = ctx.wake();
    Ok(RuleOutcome {
        rule,
        designer_woken,
    })
}

/// Graduate a curated classification rule into a mutation rule.
/// Refuses non-classification or non-curated rules and validates the
/// new mutation body before the journal write.
pub fn graduate_rule(
    ctx: &DecisionCtx<'_>,
    id: &RuleId,
    actor: &str,
    new_mutation: &str,
) -> Result<RuleOutcome, DecisionError> {
    let row = ctx
        .journal
        .get_rule(id)?
        .ok_or_else(|| DecisionError::NotFound(format!("rule {} not found", id.as_str())))?;
    if row.kind != RuleKind::Classification {
        return Err(DecisionError::BadRequest(format!(
            "rule_graduate refuses non-classification rule {} (kind={})",
            id.as_str(),
            row.kind.as_str()
        )));
    }
    if row.state != RuleState::Curated {
        return Err(DecisionError::BadRequest(format!(
            "rule_graduate refuses rule {} in state {} (only curated rules graduate)",
            id.as_str(),
            row.state.as_str()
        )));
    }
    crate::runner::parse_rule_mutation_build_deps(new_mutation)
        .map_err(|e| DecisionError::BadRequest(format!("new_mutation body: {e}")))?;
    ctx.journal
        .graduate_classification_rule(id, new_mutation, actor)
        .map_err(|e| DecisionError::Internal(format!("graduate: {e}")))?;
    let rule = ctx
        .journal
        .get_rule(id)?
        .ok_or_else(|| DecisionError::Internal("rule disappeared between update and read".into()))?;
    let designer_woken = ctx.wake();
    Ok(RuleOutcome {
        rule,
        designer_woken,
    })
}

pub struct CurationAddOutcome {
    pub rule: CurationRule,
    pub retroactive_rejected_count: u64,
    pub designer_woken: bool,
}

pub fn add_curation_rule(
    ctx: &DecisionCtx<'_>,
    new: NewCurationRule,
) -> Result<CurationAddOutcome, DecisionError> {
    let (id, retroactive_rejected_count) = ctx.journal.insert_curation_rule(&new)?;
    let rule = ctx
        .journal
        .get_curation_rule(&id)?
        .ok_or_else(|| DecisionError::Internal("rule disappeared between insert and read".into()))?;
    let designer_woken = ctx.wake();
    Ok(CurationAddOutcome {
        rule,
        retroactive_rejected_count,
        designer_woken,
    })
}

pub struct CurationRetireOutcome {
    pub rule: CurationRule,
    pub designer_woken: bool,
}

pub fn retire_curation_rule(
    ctx: &DecisionCtx<'_>,
    id: &CurationRuleId,
    actor: &str,
    note: &str,
) -> Result<CurationRetireOutcome, DecisionError> {
    let rule = ctx.journal.retire_curation_rule(id, actor, note)?;
    let designer_woken = ctx.wake();
    Ok(CurationRetireOutcome {
        rule,
        designer_woken,
    })
}

#[cfg(test)]
mod malware_flag_tests {
    use super::*;

    fn repo(name: &str, realizes: Option<&str>, primary: bool, malware: bool) -> TopologyRepo {
        TopologyRepo {
            name: name.into(),
            root: PathBuf::from("/r").join(name),
            buildroot_repo: None,
            realizes: realizes.map(str::to_string),
            primary,
            watch: TopologyWatch { malware },
        }
    }

    #[test]
    fn the_primary_realizers_flag_decides() {
        let view = TopologyView {
            repos: vec![
                repo("Base", Some("base"), true, false),
                repo("Common", Some("common"), true, true),
            ],
            registries: Vec::new(),
        };
        assert!(!malware_enabled_for_registry(Some(&view), "base"));
        assert!(malware_enabled_for_registry(Some(&view), "common"));
    }

    /// Every miss fails toward scanning. A gate that switches itself off
    /// because a lookup came up empty is worse than one that
    /// occasionally scans something it need not have.
    #[test]
    fn every_unknown_leaves_the_criterion_on() {
        let view = TopologyView {
            repos: vec![
                // Realizes the registry but is NOT primary: not the
                // repo whose flag speaks for it.
                repo("Mirror", Some("base"), false, false),
            ],
            registries: Vec::new(),
        };
        assert!(malware_enabled_for_registry(Some(&view), "base"));
        assert!(malware_enabled_for_registry(Some(&view), "no-such-registry"));
        assert!(malware_enabled_for_registry(None, "base"));
        assert!(malware_enabled_for_registry(
            Some(&TopologyView::default()),
            "base"
        ));
    }

    /// A dispatcher too old to report `watch` must not read as opted
    /// out -- absence is not a decision.
    #[test]
    fn a_snapshot_without_the_field_stays_on() {
        let view: TopologyView = serde_json::from_str(
            r#"{"repos":[{"name":"Base","root":"/r/Base","realizes":"base","primary":true}]}"#,
        )
        .unwrap();
        assert!(malware_enabled_for_registry(Some(&view), "base"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    /// A stage root shaped like a signed repo: one recipe under `pkgs/` and
    /// the TUF pair whose re-roll is a publish's commit point.
    fn signed_root(at: &Path) -> PathBuf {
        let root = at.to_path_buf();
        std::fs::create_dir_all(root.join("pkgs")).unwrap();
        let meta = root.join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("timestamp.json"), b"{}").unwrap();
        std::fs::write(meta.join("targets.json"), b"{}").unwrap();
        root
    }

    #[test]
    fn a_cached_stack_survives_revalidation_while_its_repos_hold_still() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = vec![signed_root(&tmp.path().join("Base"))];

        let mut cache = GatePreviewCache::default();
        cache.gate_inputs(&roots, None);
        assert_eq!(cache.stacks.len(), 1);

        cache.revalidate();
        assert_eq!(cache.stacks.len(), 1, "nothing moved, so the walk should still be there");
    }

    #[test]
    fn a_rolled_timestamp_drops_the_cached_stack() {
        let tmp = tempfile::tempdir().unwrap();
        let root = signed_root(&tmp.path().join("Base"));
        let roots = vec![root.clone()];

        let mut cache = GatePreviewCache::default();
        cache.gate_inputs(&roots, None);

        // A publish's visibility commit. Longer bytes, so the stamp differs
        // even where mtime granularity would not show it.
        std::fs::write(root.join("metadata").join("timestamp.json"), b"{\"version\":2}").unwrap();
        cache.revalidate();
        assert!(cache.stacks.is_empty(), "a rolled repo must not answer from cache");
    }

    #[test]
    fn a_rolled_targets_file_drops_the_cached_stack() {
        let tmp = tempfile::tempdir().unwrap();
        let root = signed_root(&tmp.path().join("Base"));
        let roots = vec![root.clone()];

        let mut cache = GatePreviewCache::default();
        cache.gate_inputs(&roots, None);

        std::fs::write(root.join("metadata").join("targets.json"), b"{\"signed\":{}}").unwrap();
        cache.revalidate();
        assert!(cache.stacks.is_empty());
    }

    #[test]
    fn a_root_with_no_signed_metadata_is_amortized_but_never_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("bare");
        std::fs::create_dir_all(root.join("pkgs")).unwrap();
        let roots = vec![root];

        let mut cache = GatePreviewCache::default();
        cache.gate_inputs(&roots, None);
        assert_eq!(cache.stacks.len(), 1, "one walk still serves the whole sweep");

        cache.revalidate();
        assert!(cache.stacks.is_empty(), "no commit point to watch, so nothing to trust");
    }

    #[test]
    fn one_root_moving_drops_a_stack_that_spans_several() {
        let tmp = tempfile::tempdir().unwrap();
        let own = signed_root(&tmp.path().join("Common"));
        let floor = signed_root(&tmp.path().join("Base"));
        let roots = vec![own, floor.clone()];

        let mut cache = GatePreviewCache::default();
        cache.gate_inputs(&roots, None);

        std::fs::write(floor.join("metadata").join("timestamp.json"), b"{\"version\":2}").unwrap();
        cache.revalidate();
        assert!(cache.stacks.is_empty(), "a floor publish changes what the stack answers");
    }

    /// The sibling index is journal-derived, so it must not outlive the sweep
    /// that built it: an accept between two requests changes the set, and
    /// there is no stamp on the filesystem that would say so.
    #[test]
    fn the_accepted_sibling_index_lives_for_one_sweep_only() {
        let tmp = tempfile::tempdir().unwrap();
        let store = signed_root(&tmp.path().join("store"));
        let cid = crate::id::ClosureId::from("01ABCDEFGHJKMNPQRSTVWXYZ00");

        let mut cache = GatePreviewCache::default();
        cache.accepted_siblings(&cid, &store, &["nothing-here".to_string()]);
        assert_eq!(cache.accepted.len(), 1);

        cache.revalidate();
        assert!(
            cache.accepted.is_empty(),
            "a new sweep must re-ask the journal which members are accepted"
        );
    }

    /// Within one sweep it is built once, which is the whole point: 42
    /// accepted members re-read per candidate is what made the preview
    /// quadratic.
    #[test]
    fn the_accepted_sibling_index_is_built_once_per_sweep() {
        let tmp = tempfile::tempdir().unwrap();
        let store = signed_root(&tmp.path().join("store"));
        let cid = crate::id::ClosureId::from("01ABCDEFGHJKMNPQRSTVWXYZ00");

        let mut cache = GatePreviewCache::default();
        cache.accepted_siblings(&cid, &store, &["a".to_string()]);
        // A second ask with a different member list must not rebuild: every
        // candidate in a closure resolves to the same set, so a differing
        // list would mean the caller keyed it wrong.
        cache.accepted_siblings(&cid, &store, &["b".to_string()]);
        assert_eq!(cache.accepted.len(), 1);
    }

    #[test]
    fn the_stack_cache_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cache = GatePreviewCache::default();
        for i in 0..(MAX_CACHED_STACKS + 3) {
            let roots = vec![signed_root(&tmp.path().join(format!("r{i}")))];
            cache.gate_inputs(&roots, None);
        }
        assert_eq!(cache.stacks.len(), MAX_CACHED_STACKS);
    }

    /// A closure member with a recipe on disk, so the cascade can read
    /// its `[build_deps].needed`.
    fn drop_member(
        j: &Journal,
        root: &Path,
        cid: &crate::id::ClosureId,
        name: &str,
        needs: &[&str],
    ) -> TargetId {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let needed = needs.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\n\
                 [build_deps]\nneeded = [{needed}]\n"
            ),
        )
        .unwrap();
        j.insert_target(&crate::rows::NewTarget {
            closure_id: cid.clone(),
            name: name.to_string(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some(dir.display().to_string()),
        })
        .unwrap()
    }

    fn propose_for(j: &Journal, t: &TargetId) -> ProposalId {
        let a = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.propose_promotion(&crate::rows::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        })
        .unwrap()
    }

    #[test]
    fn withdrawing_drops_the_option_and_cascades_to_a_staged_dependent() {
        // The gcr incident end to end, through the verb every surface
        // calls. Withdrawing must do more than flip the proposal row:
        // gnome-shell is staged against gcr, one flush from canonical,
        // and must be un-staged and requeued. See
        // docs/design/closure-resolution.md.
        let tmp = tempfile::tempdir().unwrap();
        let j = journal();
        let cid = j
            .insert_closure(&crate::rows::NewClosure {
                name: "dev-bumps".into(),
                spec_path: String::new(),
            })
            .unwrap();
        let gcr = drop_member(&j, tmp.path(), &cid, "gcr", &[]);
        let shell = drop_member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"]);

        let gcr_prop = propose_for(&j, &gcr);
        j.advance_target_state(&gcr, TargetState::Proposed).unwrap();
        let shell_prop = propose_for(&j, &shell);
        j.advance_target_state(&shell, TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&shell_prop, "auke", None).unwrap();

        let out = decide_proposal(
            &ctx(&j),
            &gcr_prop,
            ProposalVerb::Withdraw,
            "sofar",
            Some("bad source"),
            &mut Default::default(),
        )
        .unwrap();

        assert!(
            !j.target_has_live_proposal(&gcr).unwrap(),
            "nothing vouches for gcr's build any more"
        );
        let cascade = out.cascade.expect("the withdrawal reports what it did");
        assert_eq!(cascade.reverted, vec!["gnome-shell".to_string()]);
        assert_eq!(
            j.get_target(&shell).unwrap().unwrap().state,
            TargetState::Pending,
            "un-staged and requeued, not left one flush from canonical",
        );
        assert_eq!(
            j.get_proposal(&shell_prop).unwrap().unwrap().state,
            ProposalState::Withdrawn,
        );
    }

    #[test]
    fn withdrawing_does_not_cascade_while_the_target_still_has_a_live_proposal() {
        // A supersede also withdraws a proposal, but the target is
        // heading for a rebuild whose next pass overwrites the pin.
        // Cascading there would churn every sibling on every iteration.
        let tmp = tempfile::tempdir().unwrap();
        let j = journal();
        let cid = j
            .insert_closure(&crate::rows::NewClosure {
                name: "dev-bumps".into(),
                spec_path: String::new(),
            })
            .unwrap();
        let gcr = drop_member(&j, tmp.path(), &cid, "gcr", &[]);
        let shell = drop_member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"]);
        let first = propose_for(&j, &gcr);
        j.advance_target_state(&gcr, TargetState::Proposed).unwrap();
        // A second, still-pending proposal stands behind the build.
        propose_for(&j, &gcr);
        j.advance_target_state(&shell, TargetState::Proposed).unwrap();

        let out = decide_proposal(&ctx(&j), &first, ProposalVerb::Withdraw, "sofar", None, &mut Default::default())
            .unwrap();

        assert!(out.cascade.is_none(), "nothing was dropped");
        assert_eq!(
            j.get_target(&shell).unwrap().unwrap().state,
            TargetState::Proposed,
            "the dependent is untouched while the option still stands",
        );
    }

    #[test]
    fn rejecting_does_not_drop_the_option() {
        // A rejection returns the target to `pending` in the same
        // transaction, so it is heading for a rebuild and keeps its pin
        // through the window -- the same deal a supersede gets.
        let tmp = tempfile::tempdir().unwrap();
        let j = journal();
        let cid = j
            .insert_closure(&crate::rows::NewClosure {
                name: "dev-bumps".into(),
                spec_path: String::new(),
            })
            .unwrap();
        let gcr = drop_member(&j, tmp.path(), &cid, "gcr", &[]);
        let shell = drop_member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"]);
        let p = propose_for(&j, &gcr);
        j.advance_target_state(&gcr, TargetState::Proposed).unwrap();
        j.advance_target_state(&shell, TargetState::Proposed).unwrap();

        let out = decide_proposal(&ctx(&j), &p, ProposalVerb::Reject, "sofar", None, &mut Default::default())
            .unwrap();

        assert!(out.cascade.is_none());
        assert_eq!(j.get_target(&gcr).unwrap().unwrap().state, TargetState::Pending);
        assert_eq!(
            j.get_target(&shell).unwrap().unwrap().state,
            TargetState::Proposed
        );
    }

    #[test]
    fn abi_gate_stage_roots_falls_back_to_single_root_without_overlay() {
        // A legacy single-registry set declares no stage_repo overlay, so the
        // gate reads exactly the global scratch_stage_repo_root.
        let set = RegistrySet::single("base", "/data/recipes/base");
        let global = Path::new("/data/repo/Base");
        assert_eq!(
            abi_gate_stage_roots(&set, "base", Some(global), None),
            vec![PathBuf::from("/data/repo/Base")]
        );
        // No root configured at all -> empty (gate no-ops).
        assert!(abi_gate_stage_roots(&set, "base", None, None).is_empty());
    }

    #[test]
    fn abi_gate_stage_roots_offline_ignores_the_consume_graph() {
        // common consumes base in the designer config, but the offline
        // consume-graph fallback was retired: with no dispatcher topology the
        // gate reads exactly the global scratch_stage_repo_root, not the
        // consume-graph overlay. The floor chain (topology) is now the only
        // overlay source.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            crate::config::RegistryRoot {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        let set = cfg.registry_set();
        assert_eq!(
            abi_gate_stage_roots(&set, "common", Some(Path::new("/data/repo/Common")), None),
            vec![PathBuf::from("/data/repo/Common")]
        );
    }

    #[test]
    fn abi_gate_prefers_the_floor_chain_over_the_consume_graph_when_topology_is_available() {
        // common consumes base (a real consume graph). With the dispatcher
        // topology reachable the gate resolves the floor chain --
        // Common floors on Base floors on BR -- matching what the build sees.
        // The retired consume-graph fallback no longer contributes offline.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            crate::config::RegistryRoot {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        let set = cfg.registry_set();
        let topo = TopologyView {
            repos: vec![
                TopologyRepo {
                    name: "Common".into(),
                    root: "/data/repo/Common".into(),
                    buildroot_repo: Some("Base".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Base".into(),
                    root: "/data/repo/Base".into(),
                    buildroot_repo: Some("BR".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo { name: "BR".into(), root: "/data/repo/BR".into(), buildroot_repo: None, realizes: None, primary: false, watch: TopologyWatch::default() },
            ],
            registries: Vec::new(),
        };
        let common_root = Path::new("/data/repo/Common");
        // Offline: no topology, no consume-graph fallback -> just the own root.
        assert_eq!(
            abi_gate_stage_roots(&set, "common", Some(common_root), None),
            vec![PathBuf::from("/data/repo/Common")]
        );
        // Topology reachable: floor-chain-primary -> Common (own) + Base + BR.
        assert_eq!(
            abi_gate_stage_roots(&set, "common", Some(common_root), Some(&topo)),
            vec![
                PathBuf::from("/data/repo/Common"),
                PathBuf::from("/data/repo/Base"),
                PathBuf::from("/data/repo/BR"),
            ]
        );
    }

    #[test]
    fn abi_gate_falls_back_to_the_floor_chain_when_the_consume_graph_is_empty() {
        // A floors-only node: `dev` realizes/consumes nothing in the designer
        // config, so the consume-graph stack is empty. The gate must instead
        // walk the dispatcher topology's floor chain from `dev`'s stage repo
        // (stage-dev -> Common -> Base -> Buildroot-2.5) -- the exact iw/libnl
        // shape, where libnl lives in Base, unreachable via the consume graph.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![crate::config::RegistryRoot {
            name: "dev".into(),
            root: "/data/recipes/dev".into(),
            stage_repo: Some("stage-dev".into()),
            git: None,
            ..Default::default()
        }];
        let set = cfg.registry_set();
        let topo = TopologyView {
            repos: vec![
                TopologyRepo {
                    name: "stage-dev".into(),
                    root: "/data/repo/stage-dev".into(),
                    buildroot_repo: Some("Common".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Common".into(),
                    root: "/data/repo/Common".into(),
                    buildroot_repo: Some("Base".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Base".into(),
                    root: "/data/repo/Base".into(),
                    buildroot_repo: Some("Buildroot-2.5".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Buildroot-2.5".into(),
                    root: "/data/repo/Buildroot-2.5".into(),
                    buildroot_repo: None,
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
            ],
            registries: Vec::new(),
        };
        let dev_root = Path::new("/data/repo/stage-dev");
        // Without topology: only stage-dev (the bug).
        assert_eq!(
            abi_gate_stage_roots(&set, "dev", Some(dev_root), None),
            vec![PathBuf::from("/data/repo/stage-dev")]
        );
        // With topology: the target plus its whole floor chain.
        assert_eq!(
            abi_gate_stage_roots(&set, "dev", Some(dev_root), Some(&topo)),
            vec![
                PathBuf::from("/data/repo/stage-dev"),
                PathBuf::from("/data/repo/Common"),
                PathBuf::from("/data/repo/Base"),
                PathBuf::from("/data/repo/Buildroot-2.5"),
            ]
        );
    }

    #[test]
    fn abi_gate_own_root_comes_from_the_topology_not_the_global_scratch_root() {
        // The live shape: scratch_stage_repo_root is the *default* registry's
        // root (/data/repo/Base) for every registry. A common-registry proposal
        // must still read /data/repo/Common as its own root -- taking the global
        // root yielded Base+Base+Buildroot and never consulted Common.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            crate::config::RegistryRoot {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        let set = cfg.registry_set();
        let topo = TopologyView {
            repos: vec![
                TopologyRepo {
                    name: "Common".into(),
                    root: "/data/repo/Common".into(),
                    buildroot_repo: Some("Base".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Base".into(),
                    root: "/data/repo/Base".into(),
                    buildroot_repo: Some("Buildroot-3.4".into()),
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
                TopologyRepo {
                    name: "Buildroot-3.4".into(),
                    root: "/data/repo/Buildroot-3.4".into(),
                    buildroot_repo: None,
                    realizes: None,
                    primary: false,
                    watch: TopologyWatch::default(),
                },
            ],
            registries: Vec::new(),
        };
        let global = Path::new("/data/repo/Base");
        assert_eq!(
            abi_gate_stage_roots(&set, "common", Some(global), Some(&topo)),
            vec![
                PathBuf::from("/data/repo/Common"),
                PathBuf::from("/data/repo/Base"),
                PathBuf::from("/data/repo/Buildroot-3.4"),
            ]
        );
        // The default registry is unaffected: its own root is Base either way.
        assert_eq!(
            abi_gate_stage_roots(&set, "base", Some(global), Some(&topo)),
            vec![PathBuf::from("/data/repo/Base"), PathBuf::from("/data/repo/Buildroot-3.4")]
        );
    }

    #[test]
    fn floor_chain_roots_walks_and_cycle_guards() {
        let topo = TopologyView {
            repos: vec![
                TopologyRepo { name: "A".into(), root: "/r/A".into(), buildroot_repo: Some("B".into()), realizes: None, primary: false, watch: TopologyWatch::default() },
                TopologyRepo { name: "B".into(), root: "/r/B".into(), buildroot_repo: Some("A".into()), realizes: None, primary: false, watch: TopologyWatch::default() },
            ],
            registries: Vec::new(),
        };
        // A -> B -> A: each visited once, then the guard stops.
        assert_eq!(
            floor_chain_roots(&topo, "A"),
            vec![PathBuf::from("/r/B"), PathBuf::from("/r/A")]
        );
        // Unknown target -> empty.
        assert!(floor_chain_roots(&topo, "Z").is_empty());
    }

    #[test]
    fn closure_stage_roots_resolves_none_to_default_registry() {
        // The promoted-member gates pass the closure's registry as Option: None
        // must resolve to the default registry (base) and yield its stage repo.
        // Offline (no topology) the consume graph no longer contributes an
        // overlay, so an explicit registry yields just its own global root.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            crate::config::RegistryRoot {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        let set = cfg.registry_set();
        let global = Some(Path::new("/data/repo/Base"));
        assert_eq!(
            closure_stage_roots(&set, None, global, None),
            vec![PathBuf::from("/data/repo/Base")],
            "None -> default registry (base) stage repo"
        );
        assert_eq!(
            closure_stage_roots(&set, Some("common"), global, None),
            vec![PathBuf::from("/data/repo/Base")],
            "offline, no consume-graph overlay -> just the global root"
        );
        // Legacy single-registry: no overlay declared -> the single global root.
        let plain = crate::config::Config::default_for_init().registry_set();
        assert_eq!(
            closure_stage_roots(&plain, Some("common"), global, None),
            vec![PathBuf::from("/data/repo/Base")]
        );
    }

    #[test]
    fn closure_stage_roots_resolves_the_target_repo_from_the_topology() {
        // The deployed shape: designer declares no `[[registries]]` at all and
        // no `scratch_stage_repo_root`, so the config can name no stage repo.
        // The dispatcher's layout still binds dev -> stage-dev (realizes +
        // primary) and floors it on Common -> Base, and that is the whole
        // answer. Before topology-primary resolution this returned an empty
        // vec, and `roots.iter().any(..)` over empty is false -- so every
        // promoted member read as never-landed, kept its pin forever, and the
        // peer-hold gate waited on artifacts that had already shipped.
        let view: TopologyView = serde_json::from_str(
            r#"{"repos":[
                {"name":"stage-dev","root":"/data/repo/stage-dev","realizes":"dev",
                 "primary":true,"buildroot_repo":"Common"},
                {"name":"Common","root":"/data/state/upstream/Common","buildroot_repo":"Base"},
                {"name":"Base","root":"/data/state/upstream/Base"}
            ]}"#,
        )
        .unwrap();
        let bare = crate::config::Config::default_for_init().registry_set();
        assert_eq!(
            closure_stage_roots(&bare, Some("dev"), None, Some(&view)),
            vec![
                PathBuf::from("/data/repo/stage-dev"),
                PathBuf::from("/data/state/upstream/Common"),
                PathBuf::from("/data/state/upstream/Base"),
            ],
            "topology alone resolves the target repo and its whole floor chain"
        );
        // Same inputs, no topology: nothing to resolve from, empty stack. This
        // is the state that deadlocked dev-bumps.
        assert!(
            closure_stage_roots(&bare, Some("dev"), None, None).is_empty(),
            "no topology and no config mapping -> nothing to check against"
        );
        // A registry the topology does not realize falls back to the config
        // mirror rather than silently borrowing another repo's root.
        let mut cfg = crate::config::Config::default_for_init();
        cfg.registries = vec![crate::config::RegistryRoot {
            name: "common".into(),
            root: "/data/recipes/common".into(),
            stage_repo: Some("Common".into()),
            git: None,
            ..Default::default()
        }];
        assert_eq!(
            closure_stage_roots(&cfg.registry_set(), Some("common"), None, Some(&view)),
            vec![
                PathBuf::from("/data/state/upstream/Common"),
                PathBuf::from("/data/state/upstream/Base"),
            ],
            "unrealized registry -> declared stage_repo, still floor-chained"
        );
    }

    #[test]
    fn closure_upper_roots_are_every_repo_layered_over_the_target() {
        let view: TopologyView = serde_json::from_str(
            r#"{"repos":[
                {"name":"Buildroot","root":"/r/Buildroot"},
                {"name":"Base","root":"/r/Base","realizes":"base","primary":true,
                 "buildroot_repo":"Buildroot"},
                {"name":"Common","root":"/r/Common","realizes":"common","primary":true,
                 "buildroot_repo":"Base"},
                {"name":"Desktop","root":"/r/Desktop","buildroot_repo":"Common"}
            ]}"#,
        )
        .unwrap();
        let set = crate::config::Config::default_for_init().registry_set();
        assert_eq!(
            closure_upper_roots(&set, Some("base"), None, Some(&view)),
            vec![PathBuf::from("/r/Common"), PathBuf::from("/r/Desktop")],
            "transitive: Desktop links Base through Common"
        );
        assert_eq!(
            closure_upper_roots(&set, Some("common"), None, Some(&view)),
            vec![PathBuf::from("/r/Desktop")]
        );
        assert!(closure_upper_roots(&set, Some("base"), None, None).is_empty());
    }

    #[test]
    fn primary_repo_for_registry_ignores_non_primary_realizers() {
        let view: TopologyView = serde_json::from_str(
            r#"{"repos":[
                {"name":"mirror","root":"/m","realizes":"dev","primary":false},
                {"name":"stage-dev","root":"/s","realizes":"dev","primary":true}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            primary_repo_for_registry(&view, "dev").map(|r| r.name.as_str()),
            Some("stage-dev"),
            "a non-primary realizer must never win the binding"
        );
        assert!(primary_repo_for_registry(&view, "absent").is_none());
    }

    fn ctx(j: &Journal) -> DecisionCtx<'_> {
        DecisionCtx {
            journal: j,
            pid_path: None,
            data_dirs: None,
            registry_set: RegistrySet::default(),
            scratch_stage_repo_root: None,
            topology: None,
            malware_journal_dir: None,
            commit_as: None,
        }
    }

    fn propose_mutation(
        j: &Journal,
        slug: &str,
        mutation: &str,
    ) -> Result<KnowledgeRule, DecisionError> {
        propose_rule(
            &ctx(j),
            slug.to_string(),
            "desc".to_string(),
            RuleKind::Mutation,
            "{}".to_string(),
            mutation.to_string(),
            None,
        )
    }

    #[test]
    fn propose_rule_accepts_each_recognized_mutation_shape() {
        let j = journal();
        assert!(propose_mutation(&j, "r-deps", r#"{"add_build_deps": ["readline"]}"#).is_ok());
        assert!(propose_mutation(&j, "r-serial", r#"{"set_overrides_build_serial": true}"#).is_ok());
        assert!(
            propose_mutation(&j, "r-hard", r#"{"set_overrides_build_hardening": true}"#).is_ok()
        );
        assert!(
            propose_mutation(&j, "r-probe", r#"{"add_probe_args": {"cmake": ["-DX=ON"]}}"#).is_ok()
        );
    }

    #[test]
    fn propose_rule_rejects_an_unrecognized_mutation_shape() {
        let j = journal();
        let err = propose_mutation(&j, "r-bad", r#"{"nonsense": 1}"#).unwrap_err();
        assert!(matches!(err, DecisionError::BadRequest(_)), "{err:?}");
    }

    #[test]
    fn graduate_rule_promotes_a_curated_classification_rule_without_waking() {
        let j = journal();
        let id = j
            .insert_rule(&NewKnowledgeRule {
                slug: "cls".into(),
                description: "d".into(),
                condition: "{}".into(),
                mutation: r#"{"emit_suggestion": {"name_template": "readline"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        j.promote_rule(&id, "auke").unwrap();

        let out = graduate_rule(&ctx(&j), &id, "auke", r#"{"add_build_deps": ["readline"]}"#)
            .expect("a curated classification rule graduates");
        // pid_path is None, so the wake side effect must report not-woken.
        assert!(!out.designer_woken);
    }

    #[test]
    fn graduate_rule_refuses_a_non_curated_rule() {
        let j = journal();
        // Inserted rules start as candidates, not curated.
        let id = j
            .insert_rule(&NewKnowledgeRule {
                slug: "cand".into(),
                description: "d".into(),
                condition: "{}".into(),
                mutation: r#"{"emit_suggestion": {"name_template": "x"}}"#.into(),
                budget_class: None,
                kind: Some(RuleKind::Classification),
                derived_from_block_id: None,
            })
            .unwrap();
        let res = graduate_rule(&ctx(&j), &id, "auke", r#"{"add_build_deps": ["x"]}"#);
        assert!(matches!(res, Err(DecisionError::BadRequest(_))));
    }

    // ---- test verdicts ----

    fn seed_target_with_metric(j: &Journal) -> TargetId {
        let c = j
            .insert_closure_with_state(
                &crate::rows::NewClosure { name: "edge".into(), spec_path: String::new() },
                crate::model::ClosureState::Active,
                None,
                Some("dev"),
            )
            .unwrap();
        let t = j
            .insert_target(&crate::rows::NewTarget {
                closure_id: c.clone(),
                name: "zlib".into(),
                upstream: "https://example.com/zlib.tar.gz".into(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        j.record_build_metric(&crate::rows::NewBuildMetric {
            closure_id: c,
            recipe_name: "zlib".into(),
            version: "1.3".into(),
            release: 4,
            arch: "x86_64".into(),
            passed: 8,
            failed: 3,
            skipped: 0,
            errored: 0,
            xfailed: 0,
            status: "ran".into(),
            extra_json: None,
        })
        .unwrap();
        t
    }

    #[test]
    fn test_verdict_verb_parses_known_and_rejects_unknown() {
        assert_eq!(TestVerdictVerb::parse("waive").unwrap(), TestVerdictVerb::Waive);
        assert_eq!(TestVerdictVerb::parse("reject").unwrap(), TestVerdictVerb::Reject);
        assert!(matches!(
            TestVerdictVerb::parse("approve"),
            Err(DecisionError::BadRequest(_))
        ));
    }

    #[test]
    fn decide_test_verdict_records_and_derives_nvr_and_registry() {
        let j = journal();
        let t = seed_target_with_metric(&j);
        let out = decide_test_verdict(&ctx(&j), &t, TestVerdictVerb::Waive, "auke", "flaky upstream")
            .expect("waive records");
        assert_eq!(out.verdict.status, "Waived");
        // N-V-R derived from the candidate build_metric, not the body.
        assert_eq!(out.verdict.version, "1.3");
        assert_eq!(out.verdict.release, 4);
        // Registry derived from the target's closure.
        assert_eq!(out.verdict.registry.as_deref(), Some("dev"));
        assert_eq!(out.verdict.decided_by, "auke");
        // pid_path None -> not woken.
        assert!(!out.designer_woken);
        // Persisted + readable as the latest verdict.
        assert_eq!(
            j.latest_test_verdict_for_target(&t).unwrap().unwrap().id,
            out.verdict.id
        );
    }

    #[test]
    fn decide_test_verdict_does_not_mutate_the_target() {
        let j = journal();
        let t = seed_target_with_metric(&j);
        let before = j.get_target(&t).unwrap().unwrap().state;
        decide_test_verdict(&ctx(&j), &t, TestVerdictVerb::Reject, "auke", "must fix").unwrap();
        let after = j.get_target(&t).unwrap().unwrap().state;
        assert_eq!(before, after, "a test verdict is advisory, never touches target state");
    }

    #[test]
    fn decide_test_verdict_requires_a_rationale() {
        let j = journal();
        let t = seed_target_with_metric(&j);
        let err = decide_test_verdict(&ctx(&j), &t, TestVerdictVerb::Waive, "auke", "   ")
            .unwrap_err();
        assert!(matches!(err, DecisionError::BadRequest(_)), "{err:?}");
    }

    #[test]
    fn decide_test_verdict_refuses_a_target_with_no_recorded_check() {
        let j = journal();
        let c = j
            .insert_closure(&crate::rows::NewClosure {
                name: "edge".into(),
                spec_path: String::new(),
            })
            .unwrap();
        let t = j
            .insert_target(&crate::rows::NewTarget {
                closure_id: c,
                name: "zlib".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        let err = decide_test_verdict(&ctx(&j), &t, TestVerdictVerb::Waive, "auke", "x")
            .unwrap_err();
        assert!(matches!(err, DecisionError::BadRequest(_)), "{err:?}");
    }

    #[test]
    fn decide_test_verdict_unknown_target_is_not_found() {
        let j = journal();
        let err = decide_test_verdict(
            &ctx(&j),
            &TargetId::from("nonexistent"),
            TestVerdictVerb::Waive,
            "auke",
            "x",
        )
        .unwrap_err();
        assert!(matches!(err, DecisionError::NotFound(_)), "{err:?}");
    }
}
