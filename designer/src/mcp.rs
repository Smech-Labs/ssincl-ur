//! Minimal MCP server: JSON-RPC 2.0 over stdio, line-delimited per
//! the MCP stdio transport (`2025-03-26`).
//!
//! Read-tool subset only. Three tools today:
//!
//! - `closure_list` -- every closure with per-state target counts.
//! - `target_inspect` -- one target row + its attempt ladder.
//! - `block_inspect` -- one block row + a snapshot of the parent
//!   target if any.
//!
//! The wire layer (line loop, envelope, error codes) lives in the
//! shared `mcp-stdio` crate. [`handle_request`] is pure: it takes a
//! [`Context`] + one decoded [`Request`] and returns the response
//! line (or `None` for notifications); [`serve_stdio`] plugs it into
//! `mcp_stdio::serve_stdio`.

use std::path::PathBuf;
use std::sync::Arc;

use mcp_stdio::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, Request};
use serde_json::{Value, json};

use crate::error::Error;
use crate::id::{AttemptId, BlockId, ClosureId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::model::{
    BlockState, ClosureState, ProposalState, RuleState, SuggestionState, TargetState,
};
use crate::wake;

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "designer-mcp";
pub const SERVER_VERSION: &str = version_stamp::VERSION;

/// Optional dispatcher handle for tools that re-dispatch builds
/// (today: `attempt_replay`). When `None`, those tools return a
/// tool error explaining the dispatcher isn't configured. Carries
/// the stage-repo name separately so the tool doesn't have to
/// re-read config.
/// A live topology fetcher: resolves the dispatcher's current layout
/// snapshot, or `None` when it is unreachable. Held by designer-api,
/// which has no long-lived dispatcher handle, so tools reach the floor
/// chain through this instead. Shared across the worker pool.
pub type TopologyFetch = Arc<dyn Fn() -> Option<crate::decision::TopologyView> + Send + Sync>;

/// A live build-floor fetcher: the dispatcher's floor as a build publishing
/// to the named stage repo sees it, `None` meaning designer's own scratch
/// stage repo. Held by designer-api for the same reason as [`TopologyFetch`].
pub type FloorFetch =
    Arc<dyn Fn(Option<&str>) -> Result<crate::dispatcher::BuildFloor, String> + Send + Sync>;

pub struct DispatcherCtx {
    pub client: crate::dispatcher::DispatcherClient,
    pub stage_repo: String,
}

/// What designer-mcp's handlers see: a journal handle, an
/// optional designer pidfile (decide-class tools signal it on
/// successful writes), an optional [`crate::layout::DataDirs`]
/// for tools that need to write under `data/designer/` (e.g.
/// `suggestion_accept`), and an optional dispatcher client for
/// re-dispatch-class tools (`attempt_replay`).
pub struct Context<'a> {
    pub journal: &'a Journal,
    pub pid_path: Option<PathBuf>,
    pub data_dirs: Option<crate::layout::DataDirs>,
    pub dispatcher: Option<DispatcherCtx>,
    /// designer-api's route to the same snapshot. It builds no
    /// `DispatcherCtx` (the token is re-resolved per call, so a handle
    /// captured at startup would 401 after a rotation), so without this
    /// every tool reaching for the topology over HTTP silently got
    /// `None` and fell back to the consume graph.
    pub topology_fetch: Option<TopologyFetch>,
    pub floor_fetch: Option<FloorFetch>,
    /// Root of the canonical recipe registry. Read-only over MCP:
    /// `redo` clones a canonical recipe into a fresh candidate and
    /// `proposal_inspect` names the registry for its diff. The MCP
    /// surface never *writes* here -- promotion (approve) is human-
    /// only and lives on the dispatch-web -> designer-api path.
    /// Mirrors `Config::canonical_recipes_root`. In a multi-registry
    /// instance this carries the *default* registry's root, used by
    /// the read-only `redo` / diff tools as their canonical baseline.
    pub canonical_recipes_root: Option<PathBuf>,
    /// Resolved registry map. Only the human-gated approve verb (over
    /// the designer-api/HTTP path) routes per-closure with it; the MCP
    /// surface never promotes, but `decision_ctx` still forwards it so
    /// the shared decision core has a uniform contract.
    pub registry_set: crate::config::RegistrySet,
    /// On-disk stage repo root (`Config::scratch_stage_repo_root`).
    /// Lets `attempt_inspect` / `proposal_inspect` attach the binary
    /// (pkg-meta + contents) half of the review diff. `None` keeps the
    /// recipe diff working and omits the binary half.
    pub scratch_stage_repo_root: Option<PathBuf>,
    /// Dispatcher per-job scratch publish root (`<...>/repo/scratch`),
    /// where a not-yet-promoted build's pkg-meta lives keyed by job_id.
    pub scratch_root: Option<PathBuf>,
    /// Per-registry on-disk stage repo roots (registry name -> root), so
    /// a proposal's inspect diff reads its baseline pkg-meta from the
    /// registry it lands in (repo/Common for a common closure), not the
    /// default (`scratch_stage_repo_root`). Empty for a single-registry
    /// instance -- the baseline then always uses `scratch_stage_repo_root`.
    pub stage_repo_roots: Vec<(String, PathBuf)>,
}

impl<'a> Context<'a> {
    /// Read-only context for tests / read-only tools.
    pub fn read_only(journal: &'a Journal) -> Self {
        Self {
            journal,
            pid_path: None,
            data_dirs: None,
            dispatcher: None,
            topology_fetch: None,
            floor_fetch: None,
            canonical_recipes_root: None,
            registry_set: crate::config::RegistrySet::default(),
            scratch_stage_repo_root: None,
            scratch_root: None,
            stage_repo_roots: Vec::new(),
        }
    }

    /// Full context with a pidfile path; decide-class handlers use
    /// this to wake designer.
    pub fn with_pidfile(journal: &'a Journal, pid_path: impl Into<PathBuf>) -> Self {
        Self {
            journal,
            pid_path: Some(pid_path.into()),
            data_dirs: None,
            dispatcher: None,
            topology_fetch: None,
            floor_fetch: None,
            canonical_recipes_root: None,
            registry_set: crate::config::RegistrySet::default(),
            scratch_stage_repo_root: None,
            scratch_root: None,
            stage_repo_roots: Vec::new(),
        }
    }

    /// Attach a canonical recipe registry root so read-only tools
    /// (`redo`, `proposal_inspect`) can resolve canonical recipes.
    /// The MCP surface never writes here; promotion is human-only.
    pub fn with_canonical_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.canonical_recipes_root = Some(root.into());
        self
    }

    /// Attach the resolved registry map (drives per-closure routing
    /// in the shared decision core's approve verb).
    pub fn with_registry_set(mut self, set: crate::config::RegistrySet) -> Self {
        self.registry_set = set;
        self
    }

    /// Attach the stage repo root so the read-only inspect tools can
    /// compute the pkg-meta + contents half of the review diff.
    pub fn with_stage_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.scratch_stage_repo_root = Some(root.into());
        self
    }

    /// Attach the dispatcher per-job scratch root so the inspect tools
    /// can resolve the "new" side of a not-yet-promoted build's diff.
    pub fn with_scratch_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.scratch_root = Some(root.into());
        self
    }

    /// Attach the per-registry stage repo roots so the inspect diff
    /// reads a proposal's baseline pkg-meta from the registry it lands
    /// in, not the default stage repo.
    pub fn with_stage_repo_roots(mut self, roots: Vec<(String, PathBuf)>) -> Self {
        self.stage_repo_roots = roots;
        self
    }

    /// Attach a DataDirs handle so tools that materialize files
    /// (recipe mutation, etc.) know where to write.
    pub fn with_data_dirs(mut self, dirs: crate::layout::DataDirs) -> Self {
        self.data_dirs = Some(dirs);
        self
    }

    /// Attach a DispatcherClient + stage repo so re-dispatch-class
    /// tools can submit new builds. `None` is the default; missing
    /// dispatcher surfaces as a tool error when the tool is
    /// invoked.
    pub fn with_topology_fetch(mut self, f: TopologyFetch) -> Self {
        self.topology_fetch = Some(f);
        self
    }

    pub fn with_floor_fetch(mut self, f: FloorFetch) -> Self {
        self.floor_fetch = Some(f);
        self
    }

    pub fn with_dispatcher(mut self, d: DispatcherCtx) -> Self {
        self.dispatcher = Some(d);
        self
    }

    /// Best-effort dispatcher topology for the registry-stack resolvers (the
    /// build_dep suggestion filter behind `redo` / `candidate_submit` /
    /// `rust_plan`). No dispatcher configured, or an unreachable one, yields
    /// `None` and the stack degrades to the target registry alone.
    pub fn topology(&self) -> Option<crate::decision::TopologyView> {
        match &self.dispatcher {
            Some(d) => d.client.layout().ok(),
            None => self.topology_fetch.as_ref().and_then(|f| f()),
        }
    }

    /// Project the decision-relevant fields into a [`DecisionCtx`]
    /// for the shared decision core.
    pub fn decision_ctx(&self) -> crate::decision::DecisionCtx<'_> {
        crate::decision::DecisionCtx {
            journal: self.journal,
            pid_path: self.pid_path.clone(),
            data_dirs: self.data_dirs.as_ref(),
            registry_set: self.registry_set.clone(),
            // MCP rejects Approve (promotion is human-only over HTTP), so the
            // soname-abi gate never runs here; no stage repo needed. Same
            // reasoning for the malware gate.
            scratch_stage_repo_root: None,
            topology: None,
            malware_journal_dir: None,
            // Same reason again: no approve here, so nothing commits,
            // and an MCP session has no token identity to author with.
            commit_as: None,
        }
    }
}

/// Read JSON-RPC messages from stdin, write responses to stdout,
/// until stdin closes. Notifications generate no response. Anything
/// the server cannot parse becomes a JSON-RPC parse-error envelope
/// on stdout (no exit on malformed input). The line loop is
/// `mcp_stdio::serve_stdio`.
pub fn serve_stdio(ctx: &Context<'_>) -> Result<(), Error> {
    Ok(mcp_stdio::serve_stdio(|req| handle_request(ctx, req))?)
}

/// Dispatch one decoded JSON-RPC request and return the response
/// line. Notifications (no `id`) get `None`, per the shared
/// transport's contract.
pub fn handle_request(ctx: &Context<'_>, req: Request) -> Option<String> {
    let id = req.id?;

    let outcome = match req.method.as_str() {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(ctx, &req.params),
        "ping" => Ok(json!({})),
        "" => Err((INVALID_REQUEST, "missing method".to_string())),
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other:?}"))),
    };

    Some(match outcome {
        Ok(result) => mcp_stdio::success_response(&id, result),
        Err((code, message)) => mcp_stdio::error_response(Some(&id), code, &message),
    })
}

pub(crate) fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
        "capabilities": { "tools": {} },
    })
}

pub(crate) fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "closure_list",
                "description":
                    "List every closure in the journal with per-state target counts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "target_inspect",
                "description":
                    "Inspect a target by ULID; returns the row plus its attempt ladder (oldest-first).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_inspect",
                "description":
                    "Inspect a block by ULID; returns the row plus a snapshot of the parent target if any.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_status",
                "description":
                    "Inspect one closure by name; returns the row, per-state target counts, and a digest of every open block.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_inspect",
                "description":
                    "Inspect one attempt by ULID; returns every column on the row.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_log_tail",
                "description":
                    "Read the last `bytes` of an attempt's log file (capped at 262144). Returns the empty string when no log_path is recorded yet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "bytes": { "type": "integer", "minimum": 1, "maximum": 262144 }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_list",
                "description":
                    "List proposals filtered by state ('pending', 'approved', 'rejected', 'withdrawn', or 'all'). Defaults to 'pending'.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "state": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_inspect",
                "description":
                    "Inspect a proposal by ULID; returns the row plus snapshots of its target and winning attempt.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "source_diff",
                "description":
                    "Diff the upstream source tarball(s) between a proposal's (or target's) candidate recipe and its canonical baseline -- the version-bump supply-chain review surface where xz-backdoor-shaped changes hide (regenerated autotools goo, unexpected file moves). Provide exactly one of 'proposal_id' or 'target_id'. Without 'path', returns a per-source DIFFSTAT (file statuses incl. renames, +/- line and byte counts, binary flags) so you can triage which files merit a closer look. With 'path' (and exactly one changed source), returns that one file's unified diff. Sources are paired by [[source]] name; a source whose sha is unchanged, or that has no canonical baseline, is reported in 'notes' rather than diffed (a brand-new recipe with no canonical baseline diffs nothing). A tarball missing from the dispatcher's cache surfaces as a distinct 'source-not-cached' error (re-fetch via a rebuild), never an empty diff. Read-only. Requires the server started with a dispatcher and a canonical_recipes_root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "proposal_id": { "type": "string" },
                        "target_id": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_test_diff",
                "description":
                    "Diff per-package test-suite (make check / cargo test / ctest / meson test) results between two closures, to catch recipe changes that silently broke a package's tests. Provide two closure names: 'baseline' and 'current'. Returns a per-package delta keyed by name+arch -- pass/fail/skip counts on each side, the signed change, and a 'kind' (regression = failures up or passes down; improvement = the reverse; new / removed; unchanged). 'summary' totals the regressions/improvements. Reads the local build_metrics mirror (advisory data, never a gate); a package built in only one closure shows as new/removed. Read-only. See docs/design/package-testing.md.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "baseline": { "type": "string" },
                        "current": { "type": "string" }
                    },
                    "required": ["baseline", "current"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_list",
                "description":
                    "List blocks filtered by state ('open', 'resolved', 'withdrawn', or 'all'). Defaults to 'open'.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "state": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "suggestion_list",
                "description":
                    "List seed suggestions filtered by state ('pending', 'accepted', 'rejected', 'snoozed', or 'all'). Defaults to 'pending'.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "state": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "proposal_decide",
                "description":
                    "Decide a pending proposal. Over MCP, `decision` is one of 'reject' or 'withdraw' only. `reject` returns the parent target to building so designer's loop tries another mutation; `withdraw` retires the proposal without rebuilding. `approve` (promotion: canonical-tree copy + registry append + target advance to promoted) is a HUMAN-ONLY action and is NOT callable over MCP -- it lives solely on the RBAC-gated dispatch-web approval surface (Role::Curator), so no agent can land a recipe in the canonical tree. After writing the decision, designer is best-effort woken via SIGUSR1.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":       { "type": "string" },
                        "decision": { "type": "string", "enum": ["reject", "withdraw"] },
                        "decided_by": { "type": "string" },
                        "note":     { "type": "string" }
                    },
                    "required": ["id", "decision", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "block_resolve",
                "description":
                    "Resolve an open block. `instruction` is one of 'retry' (operator edited code, just retry), 'try_mutation' (apply the JSON/TOML in `mutation`, then retry), 'abandon' (mark target abandoned with `reason`), 'propose_rule' (record a fresh candidate knowledge rule AND apply its mutation to this target -- requires rule_slug, rule_description, rule_condition, rule_mutation). retry / try_mutation / propose_rule return the target to building; abandon moves it to abandoned. After writing the resolution, designer is best-effort woken via SIGUSR1.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":                 { "type": "string" },
                        "instruction":        { "type": "string", "enum": ["retry", "try_mutation", "abandon", "propose_rule"] },
                        "resolved_by":        { "type": "string" },
                        "mutation":           { "type": "string" },
                        "reason":             { "type": "string" },
                        "rule_slug":          { "type": "string" },
                        "rule_description":   { "type": "string" },
                        "rule_condition":     { "type": "string" },
                        "rule_mutation":      { "type": "string" },
                        "rule_budget_class":  { "type": "string", "enum": ["default", "known_pattern", "known_pattern_2x", "expensive_build"] }
                    },
                    "required": ["id", "instruction", "resolved_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_create",
                "description":
                    "Create a new, empty closure. With `paused: true` (the default for mass imports) it starts in the paused state, so the runner ignores it until `closure_resume` is called -- file every target with `redo`/`candidate_submit` first, then resume once. This avoids the create-then-pause race where the runner grabs the first submitted target before the pause lands. With `paused: false` the closure starts active immediately. Either way you MUST create the closure here before filing any target into it: `redo`/`candidate_submit` no longer auto-create a missing closure -- they error pointing back at this tool. Refuses if a closure with this name already exists (abandon it first to recreate). `note` is recorded on the closure row. `registry` (optional) names the canonical registry every target in this closure promotes and lands into -- it must match a `[[registry]]` entry in the server's config; omit it to use the instance's default registry. The registry is fixed at the closure level, so a target's registry is inherited from its closure (there is no per-seed registry argument). Creating a closure files no targets; it only allocates the named container.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":     { "type": "string" },
                        "paused":   { "type": "boolean" },
                        "note":     { "type": "string" },
                        "registry": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_pause",
                "description":
                    "Pause an active closure. The runner skips paused closures when picking the next target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "note": { "type": "string" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_resume",
                "description":
                    "Resume a paused closure. The runner picks up its targets on the next iteration.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_abandon",
                "description":
                    "Mark a closure abandoned. The `reason` is recorded on the closure row. REFUSES while the closure still holds staged (`accepted`) members: those are reviewed and built but not yet written to canonical, and abandoning would discard them silently. Flush the closure to land them, or withdraw them with `target_abandon` first; `force: true` discards them deliberately. Targets in any other state are not touched. Still-pending seed suggestions for the closure are auto-rejected (decided_by 'system:closure-terminal') so they stop blocking re-emission of the same dep name in a future closure.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":   { "type": "string" },
                        "reason": { "type": "string" },
                        "force":  { "type": "boolean" }
                    },
                    "required": ["name", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "closure_reap",
                "description":
                    "Reclaim a terminal closure's on-disk iteration artifacts (per-attempt candidate recipe dirs and build logs), then stamp `reaped_at`. Refuses non-terminal closures (abandon or complete first) and closures with a building target. Journal rows are kept, so history and the failure corpus survive; this frees disk only. Idempotent.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "target_abandon",
                "description":
                    "Mark one target abandoned. Resolves any open block on the target with the given `reason`; refuses to act on targets already in terminal state (abandoned / promoted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":     { "type": "string" },
                        "reason": { "type": "string" },
                        "resolved_by": { "type": "string" }
                    },
                    "required": ["id", "reason", "resolved_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "target_retry",
                "description":
                    "Operator-initiated retry: any open block is resolved with 'retry'; the target returns to building so designer's loop picks it up. Refuses to act on targets in a terminal state (promoted / abandoned).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":          { "type": "string" },
                        "resolved_by": { "type": "string" }
                    },
                    "required": ["id", "resolved_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "target_revert_accept",
                "description":
                    "Take back a staged acceptance: the target returns from `accepted` to `proposed`, its approved proposal is withdrawn, and a fresh pending proposal is filed against the same winning attempt so it re-enters review. Nothing canonical is written or unwritten -- a staged accept never reached the canonical tree. Use this, not `target_abandon`, when the accept was premature but the target should still exist: abandoning is terminal and `target_retry` then refuses, stranding the target. Refuses any state but `accepted`; `promoted` is a rollback, which this is not.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":          { "type": "string" },
                        "reverted_by": { "type": "string" },
                        "note":        { "type": "string" }
                    },
                    "required": ["id", "reverted_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "redo",
                "description":
                    "Re-file an existing canonical recipe as a fresh build target. Clones the recipe from `registry`'s `recipes/<name>/` into a new candidate under data/designer/candidates/<name>/<ulid>/, bumps its [recipe].release by +1 (unless no_release_bump=true), and files it into the named closure, which must already exist -- create it first with closure_create (paused by default); redo no longer auto-creates a missing closure and will error if you skip that step. If a same-name target already exists in the closure -- including a terminal `promoted` one -- it is reopened against the new candidate instead of inserted (the (closure_id, name) key is unique). The release bump is what actually forces a rebuild: convergence skips an already-built N-V-R, so without it the target would no-op. The canonical recipe is never modified -- only the candidate clone is bumped (canonical changes stay human-gated via proposal_decide approve). Optional description/homepage/summary overwrite the candidate's [recipe] metadata (description one line, summary multi-line; omitted fields keep the recipe's existing values). All metadata is END-USER text answering 'what does this package do' -- functionality only; provenance, GPG/sha verification notes, TOFU dates, and dep-rationale belong in [[source]] comments or the commit message (docs/design/recipes.md L10/L11). build_deps.needed entries not already in the closure are auto-seeded as suggestions. Designer is best-effort woken via SIGUSR1. Attribution (both optional, and one fact -- a re-file overwrites both): `origin` is who filed this (operator | upstream-watcher | cve-watcher | abi | converger; an unknown value is a hard error, never a silent relabel to operator), `cause` is the machine-shaped fact behind it that the promotion proposal's rationale prints -- CVE ids (\"CVE-2026-0001,CVE-2026-0134 [KEV]\"), the ABI capability vector (\"libhogweed.so.6 -> libhogweed.so.8 from nettle\"), or the consumer a dep was expanded for (\"of gnutls\"). Omit both for a hand-filed operator recipe. Requires the server to be started with a data dir and a configured canonical_recipes_root.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name":            { "type": "string" },
                        "registry":        { "type": "string" },
                        "closure":         { "type": "string" },
                        "no_release_bump": { "type": "boolean" },
                        "description":     { "type": "string" },
                        "homepage":        { "type": "string" },
                        "summary":         { "type": "string" },
                        "origin":          { "type": "string" },
                        "cause":           { "type": "string" }
                    },
                    "required": ["name", "registry", "closure"],
                    "additionalProperties": false
                }
            },
            {
                "name": "candidate_submit",
                "description":
                    "File an externally-produced candidate recipe as a build target (the upstream-watcher version-bump handoff). Give the recipe as EITHER `files` (recommended, and what designer-mcp sends) -- the recipe dir's contents as [{name, text}] or [{name, b64}] for non-UTF-8, relative names like \"patches/0001-x.patch\", and recipe.toml is required -- OR `recipe_path`, an absolute dir on THE SERVER'S filesystem. Exactly one. Prefer `files`: designer-api runs with ProtectHome/PrivateTmp/ProtectSystem=strict, so a `recipe_path` under /home or /tmp is invisible to it and fails as \"recipe.toml not found\" no matter how readable it is to you; only a producer running as the dispatch user can use it. designer-mcp reads `recipe_path` on the CALLER's side and converts it to `files` automatically, so callers keep passing `recipe_path`. Either way the recipe is cloned into a fresh candidate under data/designer/candidates/<name>/<ulid>/ verbatim -- no release bump, the producer already stamped the version/release it wants built. The [recipe].name must match `name`. Files the clone into the named closure, which must already exist -- create it first with closure_create (paused by default); candidate_submit no longer auto-creates a missing closure and will error if you skip that step. A same-name target is reopened against the new candidate. Designer-side idempotency: if the closure's same-name target already carries a candidate with the same version+release, nothing is cloned or reopened and the existing target is returned with deduped=true -- safe for producers that re-submit after losing their own dedup state. `upstream` (optional) records free-text provenance on the target row. Attribution (both optional, and one fact -- a re-file overwrites both): `origin` is who filed this (operator | upstream-watcher | cve-watcher | abi | converger; an unknown value is a hard error, never a silent relabel to operator), `cause` is the machine-shaped fact behind it that the promotion proposal's rationale prints -- CVE ids (\"CVE-2026-0001,CVE-2026-0134 [KEV]\"), the ABI capability vector (\"libhogweed.so.6 -> libhogweed.so.8 from nettle\"), or the consumer a dep was expanded for (\"of gnutls\"). Omit both for a hand-filed operator recipe. The submitted dir is read-only input; promotion into the canonical tree stays human-gated via proposal_decide. build_deps.needed entries not already in the closure are auto-seeded as suggestions. Designer is best-effort woken via SIGUSR1. Requires the server to be started with a data dir.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "closure":     { "type": "string" },
                        "name":        { "type": "string" },
                        "recipe_path": { "type": "string" },
                        "files":       { "type": "array" },
                        "upstream":    { "type": "string" },
                        "origin":      { "type": "string" },
                        "cause":       { "type": "string" }
                    },
                    "required": ["closure", "name"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rust_plan",
                "description":
                    "Plan a Rust application into a closure of compiled crate-library packages (Model R). Resolves `app_dir` (an absolute path to an unpacked app source tree with Cargo.toml + Cargo.lock) via `cargo metadata --filter-platform` at plan time -- cargo does the cross-crate feature unification and target-cfg filtering, so each dependency is planned with its exact unified feature set (dissolving manual feature-qualification). Generates one `rust-<crate>` recipe per registry dependency (dev-deps excluded; git+ deps rejected, workspace path deps planned as internal crates below). DRY RUN BY DEFAULT: without `apply=true` nothing is written, no closure is created, and the result is `changes` -- every planned crate classified against `registry` as new / new-line / version-up / release-up / downgrade / unchanged / superseded, plus a `digest`. Read it, then re-call with `apply=true` (optionally `expect_digest=<digest>`, which refuses if the registry moved since the dry run). Applying files every filed crate into `closure` in topo order and creates the closure PAUSED and pinned to `registry` if it does not exist -- so nothing builds until you call `closure_resume` (which then builds dependencies-first by topo rank). Crates the registry already carries on the same semver line at an equal-or-newer version are NOT filed (cargo's lock is a lower bound); coexisting semver lines get distinct `rust-<crate>-<maj>_<min>` names. `rebuild_all=true` overrides that skip for the equal-version case: every crate the registry carries at exactly this version is re-filed at `release+1` as `release-up` instead of `unchanged`. That is the rustc-epoch lever -- after a toolchain bump every crate's `-C metadata` ABI token is stale, but the graph stays internally consistent (each crate still requires the hashes the others still provide), so no ABI detector can see it and every N-V-R comparison is equal. Plan every app lock that shares the registry into ONE closure so a crate shared by several locks is filed once; run the largest lock first, since a later plan of a crate already filed at the same N-V-R dedups to the earlier one. `superseded` crates stay skipped even under `rebuild_all` (the registry is newer than this lock pins, so re-filing would downgrade) -- they belong to whichever lock does pin them. Dry-run it first: `rebuild_all` on a large workspace files hundreds of targets. The root binary tool is filed too when `app_url`+`app_sha256` are supplied (its source is operator-provided, not crates.io) and is exempt from the supersede skip; otherwise only the dependency libraries are planned. Path dependencies inside the app's own workspace are planned as INTERNAL crates: they share that one `app_url` tarball and carry `[build] subdir = <workspace-relative dir>` plus an explicit `[rust] crate_type`, so a workspace hub (a tool plus its sibling libraries) plans in one call. A lib+bin root splits into two packages -- the binary under its `[[bin]]` target name and `rust-<crate>` for the library half it links. `app_homepage` fills in the project URL those crates do not declare, and `app_version` stamps the release version on every package sourced from the tarball -- pass it whenever the workspace carries a placeholder `[workspace.package] version` (a project that bakes its version from the git tag does), or the whole hub classifies as a downgrade against the last release. `git+` deps, and path deps outside the workspace, are still hard errors: there is no tarball to build them from. `arch` defaults to x86_64. Recipes are generated fresh each call and cloned into candidates/; promotion into the canonical tree stays human-gated. `origin`/`cause` attribute the ROOT binary target (see candidate_submit); the dependency crates are always attributed as converger dep-expansion of the root. Requires cargo on PATH and a data dir.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "app_dir":        { "type": "string" },
                        "closure":        { "type": "string" },
                        "registry":       { "type": "string" },
                        "arch":           { "type": "string" },
                        "release":        { "type": "integer" },
                        "app_url":        { "type": "string" },
                        "app_sha256":     { "type": "string" },
                        "app_homepage":   { "type": "string" },
                        "app_version":    { "type": "string" },
                        "upstream":       { "type": "string" },
                        "origin":         { "type": "string" },
                        "cause":          { "type": "string" },
                        "apply":          { "type": "boolean" },
                        "rebuild_all":    { "type": "boolean" },
                        "expect_digest":  { "type": "string" },
                        "show_unchanged": { "type": "boolean" }
                    },
                    "required": ["app_dir", "closure", "registry"],
                    "additionalProperties": false
                }
            },
            {
                "name": "suggestion_accept",
                "description":
                    "Accept a pending seed suggestion. If the suggestion's source_attempt_id points at an attempt whose target has a recipe_path, designer clones that recipe into a fresh candidate dir with the suggestion's name appended to [build_deps].needed, updates the target's recipe_path, and (if the target is non-terminal) transitions it back to building so the next iteration picks up the mutated recipe. Wakes designer. Set force=true to override an auto-curation rejection (state=rejected, decided_by='auto-curation:<rule>'); the rule itself stays active.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "decided_by": { "type": "string" },
                        "note":       { "type": "string" },
                        "force":      { "type": "boolean" }
                    },
                    "required": ["id", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "suggestion_reject",
                "description":
                    "Reject a pending seed suggestion. No recipe mutation. Records the decision and decided_by; designer keeps iterating without this seed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "decided_by": { "type": "string" },
                        "note":       { "type": "string" }
                    },
                    "required": ["id", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_list",
                "description":
                    "List knowledge rules filtered by state ('candidate', 'curated', 'retired', or 'all'). Defaults to 'candidate'.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "state": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_inspect",
                "description":
                    "Inspect a knowledge rule by ULID; returns the row plus its success / failure counters and audit fields.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_propose",
                "description":
                    "Author a new candidate knowledge rule directly (no block context required). The `kind` argument selects 'mutation' (autonomous recipe rewrite) or 'classification' (surfaces a finding for review). Body shape:\n - mutation, one of:\n   - `{\"add_build_deps\": [\"name\"]}` adds build deps.\n   - `{\"set_overrides_build_serial\": true}` stamps `[build] serial` (repro-retry).\n   - `{\"set_overrides_build_hardening\": false}` stamps `[build] hardening` (toolchain-core FORTIFY/CET opt-out; keeps the ISA/opt baseline).\n   - `{\"add_probe_args\": {\"cmake\": [\"-DBUILD_SHARED_LIBS=ON\"]}}` appends probe args (configure / cmake / meson flags); `set_probe_args` replaces instead. Probe key matches the probe name (autotools / cmake / meson / ...).\n - classification, two forms:\n   - `{\"emit_suggestion\": {\"name_template\": \"...\", ...}}` proposes a dependency for review.\n   - `{\"emit_patch_hint\": {\"summary\": \"...\", \"detail\": \"...\"}}` opens a PatchHint block pointing the session at a source-level fix (e.g. a Makefile patch). `summary`/`detail` are `${capN}`/`${name}` templated against the condition's match captures. Use when the failure has a known, actionable source/Makefile remedy.\nReturns the inserted rule row (state=candidate). Promote via rule_promote when ready for the runner to fire it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "slug":         { "type": "string" },
                        "description":  { "type": "string" },
                        "kind":         { "type": "string", "enum": ["mutation", "classification"] },
                        "condition":    { "type": "string" },
                        "mutation":     { "type": "string" },
                        "budget_class": { "type": "string", "enum": ["default", "known_pattern", "known_pattern_2x", "expensive_build"] }
                    },
                    "required": ["slug", "description", "kind", "condition", "mutation"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_promote",
                "description":
                    "Promote a candidate rule to curated. Records promoted_by + promoted_at. Refuses any other origin state so re-promotion is a clean error.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":           { "type": "string" },
                        "promoted_by":  { "type": "string" }
                    },
                    "required": ["id", "promoted_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_graduate",
                "description":
                    "Promote a curated classification rule to a mutation rule. Required `new_mutation` is the replacement mutation body in the mutation-rule shape (typically `{\"add_build_deps\": [\"name\"]}`); the existing classification `emit_suggestion` body is replaced. The rule must currently be kind=classification and state=curated -- candidate or retired rules are refused. The condition is preserved unchanged. Once graduated, the runner stops emitting suggestions for this rule and begins mutating recipes directly when the condition matches.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":            { "type": "string" },
                        "graduated_by":  { "type": "string" },
                        "new_mutation":  { "type": "string" }
                    },
                    "required": ["id", "graduated_by", "new_mutation"],
                    "additionalProperties": false
                }
            },
            {
                "name": "rule_retire",
                "description":
                    "Retire a candidate or curated rule. Records retired_by, retired_at, retire_reason for audit. Idempotent-as-error: re-retiring a retired rule is a tool error.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":          { "type": "string" },
                        "retired_by":  { "type": "string" },
                        "reason":      { "type": "string" }
                    },
                    "required": ["id", "retired_by", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "curation_rule_add",
                "description":
                    "Insert an active deny-rule that auto-rejects matching seed suggestions at insert time, and apply it retroactively to all currently-pending suggestions in the same transaction. Returns the new rule plus retroactive_rejected_count. match_type is 'exact', 'prefix', or 'substring'; pattern is a literal string (no regex). kind defaults to 'deny' (only kind in v0).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "slug":       { "type": "string" },
                        "match_type": { "type": "string" },
                        "pattern":    { "type": "string" },
                        "reason":     { "type": "string" },
                        "created_by": { "type": "string" },
                        "kind":       { "type": "string" }
                    },
                    "required": ["slug", "match_type", "pattern", "reason", "created_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "curation_rule_list",
                "description":
                    "List curation rules filtered by state ('active', 'retired', or 'all'). Defaults to 'active'.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "state": { "type": "string" } },
                    "additionalProperties": false
                }
            },
            {
                "name": "curation_rule_inspect",
                "description":
                    "Inspect a curation rule by ULID; returns the full row including audit fields.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "curation_rule_retire",
                "description":
                    "Retire an active curation rule. Records retired_by, retired_at, retired_note. Does NOT un-reject prior matches -- use suggestion_accept(force=true) on individual rows if needed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "retired_by": { "type": "string" },
                        "note":       { "type": "string" }
                    },
                    "required": ["id", "retired_by", "note"],
                    "additionalProperties": false
                }
            },
            {
                "name": "seed_attach_upstream",
                "description":
                    "Resolve an UpstreamUrlMissing block: fetch + verify the source tarball, write a stub recipe under data/designer/candidates/<name>/<ulid>/, point target.recipe_path at it, set target.upstream to the URL, resolve the open block on the target (returning it to building), and wake designer. Refuses if the target is missing, in a terminal state, or already has a recipe_path. license_hint is required (SPDX expression) and lands verbatim in the generated recipe.toml -- there is no 'UNKNOWN' placeholder; supply a real value sourced from upstream's COPYING / LICENSE / README. verify is 'auto' (sibling .sha256 / SHA256SUMS), 'gpg' (detached signature; requires `pubkey` arg with the maintainer's ASCII-armored public key -- it lands inside the candidate dir as upstream-key.asc so re-verification is self-contained), or 'none'; when sha256 is supplied it takes precedence. sig_url defaults to <upstream_url>.sig when verify='gpg'. Designer-mcp must be started with a data dir.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_id":    { "type": "string" },
                        "upstream_url": { "type": "string" },
                        "decided_by":   { "type": "string" },
                        "license_hint": { "type": "string" },
                        "sha256":       { "type": "string" },
                        "verify":       { "type": "string" },
                        "pubkey":       { "type": "string" },
                        "sig_url":      { "type": "string" },
                        "version":      { "type": "string" },
                        "description":  { "type": "string" }
                    },
                    "required": ["target_id", "upstream_url", "decided_by", "license_hint"],
                    "additionalProperties": false
                }
            },
            {
                "name": "attempt_replay",
                "description":
                    "Re-dispatch the same recipe as an existing attempt. Inserts a fresh child attempt (parent_id = the original), submits a scratch build to the dispatcher, and returns the new run_id. Does not change the target's state -- the runner's main loop isn't aware of the replayed dispatch's verdict (operator inspects via the dispatcher's own audit surface). Returns a tool error when the dispatcher isn't configured.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "journal_query",
                "description":
                    "Read-only SQL escape hatch over the journal. Statements that mutate (INSERT / UPDATE / DELETE / DDL / etc.) are rejected by sqlite's readonly guard. Result is { columns, rows, row_count, truncated }; rows is capped at `limit` (default 100, max 1000).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql":   { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                    },
                    "required": ["sql"],
                    "additionalProperties": false
                }
            },
            {
                "name": "build_floor",
                "description":
                    "What every build already stages before its own [build_deps]: the dispatcher's curated [floor].base and the tools each winning probe adds ([probe_tools]). Check a dep here before adding it. Rules: a floor TOOL (autoconf, automake, libtool, gettext, bison, flex, m4, perl, python, cmake, meson, ninja, pkgconf...) never goes in [build_deps] needed or host_only. A bare floor entry stages only host subpackages (bin/data/lib), never dev, so a floor LIBRARY (zlib, openssl, ncurses, expat...) is still named in `needed` when the source compiles against its headers -- it is noise only when `chain_subpkgs` shows nothing the floor does not already stage. Probe tools arrive with the winning probe and are not restated either. Known exception: an autoreconf'd tree using PKG_CHECK_MODULES needs pkg.m4, which only pkgconf's dev stages, so list `pkgconf` in host_only there. Returns { buildroot_repo, wholesale, base: [{entry, package, subpkgs}], chain_subpkgs: {package: [subpkg]}, probe_tools: {probe: [package]}, host_subpkgs }. 'repo' is the stage repo a build publishes to (a non-default registry's closure); omitted means designer's scratch stage repo. recipe_lint runs the same check (deps-restates-floor).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "recipe_lint",
                "description":
                    "Check a recipe.toml against the canonical F1-F6 format (docs/design/recipes.md): section + key order, single-space '=', one-per-line [*_deps], comments preserved. Provide exactly one of 'text' (inline recipe.toml) or 'path' (a recipe.toml file, or a recipe dir whose recipe.toml is read). Read-only: returns { source, clean, diff, canonical } and never writes. When 'path' is given, also runs the semantic + cross-file lint and adds { diagnostics: [{severity, code, message}], lint_clean } -- missing/orphan patch blobs, version/url drift, TODO placeholders, upstream-key.asc hygiene, missing homepage/description, description content (errors gate, warnings advise). [recipe].description and summary are END-USER text answering 'what does this package do' -- functionality only; provenance, GPG/sha verification notes, TOFU dates, and dep-rationale belong in [[source]] comments or the commit message, never in description. Cross-file checks need a directory, so 'text' input returns format fields only. Mirrors `designer lint`.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn tools_call(ctx: &Context<'_>, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let journal = ctx.journal;
    let payload = match name {
        "closure_list" => tool_closure_list(ctx),
        "target_inspect" => tool_target_inspect(journal, &args),
        "block_inspect" => tool_block_inspect(journal, &args),
        "closure_status" => tool_closure_status(journal, &args),
        "attempt_inspect" => tool_attempt_inspect(ctx, &args),
        "attempt_log_tail" => tool_attempt_log_tail(journal, &args),
        "proposal_list" => tool_proposal_list(journal, &args),
        "proposal_inspect" => tool_proposal_inspect(ctx, &args),
        "source_diff" => tool_source_diff(ctx, &args),
        "closure_test_diff" => tool_closure_test_diff(journal, &args),
        "block_list" => tool_block_list(journal, &args),
        "suggestion_list" => tool_suggestion_list(journal, &args),
        "proposal_decide" => tool_proposal_decide(ctx, &args),
        "block_resolve" => tool_block_resolve(ctx, &args),
        "closure_create" => tool_closure_create(ctx, &args),
        "closure_pause" => tool_closure_pause(ctx, &args),
        "closure_resume" => tool_closure_resume(ctx, &args),
        "closure_abandon" => tool_closure_abandon(ctx, &args),
        "closure_reap" => tool_closure_reap(ctx, &args),
        "target_abandon" => tool_target_abandon(ctx, &args),
        "target_retry" => tool_target_retry(ctx, &args),
        "target_revert_accept" => tool_target_revert_accept(ctx, &args),
        "redo" => tool_redo(ctx, &args),
        "candidate_submit" => tool_candidate_submit(ctx, &args),
        "rust_plan" => tool_rust_plan(ctx, &args),
        "suggestion_accept" => tool_suggestion_accept(ctx, &args),
        "suggestion_reject" => tool_suggestion_reject(ctx, &args),
        "rule_list" => tool_rule_list(journal, &args),
        "rule_inspect" => tool_rule_inspect(journal, &args),
        "rule_promote" => tool_rule_promote(ctx, &args),
        "rule_propose" => tool_rule_propose(ctx, &args),
        "rule_graduate" => tool_rule_graduate(ctx, &args),
        "rule_retire" => tool_rule_retire(ctx, &args),
        "curation_rule_add" => tool_curation_rule_add(ctx, &args),
        "curation_rule_list" => tool_curation_rule_list(journal, &args),
        "curation_rule_inspect" => tool_curation_rule_inspect(journal, &args),
        "curation_rule_retire" => tool_curation_rule_retire(ctx, &args),
        "seed_attach_upstream" => tool_seed_attach_upstream(ctx, &args),
        "attempt_replay" => tool_attempt_replay(ctx, &args),
        "journal_query" => tool_journal_query(journal, &args),
        "recipe_lint" => tool_recipe_lint(&args),
        "build_floor" => tool_build_floor(ctx, &args),
        other => {
            return Err((METHOD_NOT_FOUND, format!("unknown tool: {other:?}")));
        }
    };
    Ok(match payload {
        Ok(v) => json!({
            "content": [
                {
                    "type": "text",
                    "text": serde_json::to_string_pretty(&v).unwrap_or_default()
                }
            ],
            "isError": false
        }),
        Err(msg) => json!({
            "content": [ { "type": "text", "text": msg } ],
            "isError": true
        }),
    })
}

pub(crate) fn tool_closure_list(ctx: &Context<'_>) -> Result<Value, String> {
    let journal = ctx.journal;
    let conn = journal.conn();
    let mut stmt = conn
        .prepare(
            "SELECT id, name, spec_path, state, created_at, updated_at, reaped_at \
             FROM closures ORDER BY name ASC",
        )
        .map_err(|e| format!("sqlite: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, ClosureId>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })
        .map_err(|e| format!("sqlite: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite: {e}"))?;

    let mut out: Vec<Value> = Vec::with_capacity(rows.len());
    for (id, name, spec_path, state, created_at, updated_at, reaped_at) in rows {
        let counts = target_counts_by_state(journal, &id).map_err(|e| e.to_string())?;
        // Reclaimable disk: only meaningful (and only walked) when a
        // reap could run -- terminal state and not yet reaped.
        let reclaimable = match ctx.data_dirs.as_ref() {
            Some(dirs) => crate::reap::plan(dirs, journal, &name)
                .map(|p| json!(p.bytes))
                .unwrap_or(Value::Null),
            None => Value::Null,
        };
        out.push(json!({
            "id": id,
            "name": name,
            "spec_path": spec_path,
            "state": state,
            "created_at": created_at,
            "updated_at": updated_at,
            "reaped_at": reaped_at,
            "target_counts": counts,
            "reclaimable_bytes": reclaimable,
        }));
    }
    Ok(json!({ "closures": out }))
}

fn target_counts_by_state(
    journal: &Journal,
    closure_id: &ClosureId,
) -> Result<Value, Error> {
    let mut counts = serde_json::Map::new();
    for state in [
        TargetState::Pending,
        TargetState::Building,
        TargetState::Proposed,
        TargetState::Accepted,
        TargetState::Promoted,
        TargetState::Blocked,
        TargetState::Abandoned,
    ] {
        let rows = journal.list_targets_by_state(closure_id, state)?;
        counts.insert(state.as_str().to_string(), json!(rows.len()));
    }
    Ok(Value::Object(counts))
}

pub(crate) fn tool_target_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = TargetId::from(id_str);
    let target = journal
        .get_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("target {id_str:?} not found"))?;
    let attempts = journal
        .list_attempts_for_target(&id)
        .map_err(|e| format!("sqlite: {e}"))?;

    let attempt_ladder: Vec<Value> = attempts
        .into_iter()
        .map(|a| {
            json!({
                "id": a.id,
                "parent_id": a.parent_id,
                "recipe_path": a.recipe_path,
                "mutation": a.mutation,
                "run_id": a.run_id,
                "started_at": a.started_at,
                "finished_at": a.finished_at,
                "verdict": a.verdict.map(|v| v.as_str()),
                "error_excerpt": a.error_excerpt,
                "log_path": a.log_path,
                "budget_class": a.budget_class,
                "created_at": a.created_at,
            })
        })
        .collect();

    Ok(json!({
        "id": target.id,
        "closure_id": target.closure_id,
        "name": target.name,
        "upstream": target.upstream,
        "topo_rank": target.topo_rank,
        "state": target.state.as_str(),
        "attempts_used": target.attempts_used,
        "blocked_on": target.blocked_on,
        "recipe_path": target.recipe_path,
        "created_at": target.created_at,
        "updated_at": target.updated_at,
        // Who filed this and why -- the same pair the promotion
        // proposal's rationale leads with.
        "origin": target.origin.as_str(),
        "cause": target.cause,
        // The planned set this target lands with, when a planner filed it.
        // Members of one plan promote all-or-none.
        "plan_id": target.plan_id,
        "attempts": attempt_ladder,
    }))
}

pub(crate) fn tool_block_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing 'id' argument".to_string())?;
    let id = BlockId::from(id_str);
    let block = journal
        .get_block(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("block {id_str:?} not found"))?;

    let target_snapshot = match &block.target_id {
        Some(tid) => journal
            .get_target(tid)
            .map_err(|e| format!("sqlite: {e}"))?
            .map(|t| {
                json!({
                    "id": t.id,
                    "name": t.name,
                    "state": t.state.as_str(),
                    "closure_id": t.closure_id,
                })
            }),
        None => None,
    };

    Ok(json!({
        "id": block.id,
        "target_id": block.target_id,
        "closure_id": block.closure_id,
        "kind": block.kind.as_str(),
        "summary": block.summary,
        "detail": block.detail,
        "attempts_ladder": block.attempts_ladder,
        "state": block.state.as_str(),
        "created_at": block.created_at,
        "resolved_at": block.resolved_at,
        "resolved_by": block.resolved_by,
        "resolution": block.resolution,
        "waiting_for_target_id": block.waiting_for_target_id,
        "target_snapshot": target_snapshot,
    }))
}

/// Argument helpers. Tools that take an optional `state` string
/// accept the literal `"all"` to skip the filter; missing means
/// the tool-specific default state.
fn arg_string(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing {key:?} argument"))
}

fn opt_arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Who filed this candidate and why, off a filing tool's arguments.
/// Producers self-identify with `origin` (the wire form:
/// "upstream-watcher", "cve-watcher", "abi", "converger") plus a
/// `cause` carrying the fact behind it -- CVE ids, the ABI capability
/// vector, the consumer a dep was expanded for. Both optional; an
/// operator call omits them and gets `operator` with no cause.
///
/// An unrecognized `origin` is a hard error. It used to fall back to
/// `operator`, which meant cve-watcher's candidates -- which pass
/// "cve-watcher", a value the enum did not have -- were silently
/// relabeled as hand-written operator recipes, and every CVE proposal
/// lied about where it came from for as long as that went unnoticed.
/// A tool error is loud on the very first submission instead.
fn arg_attribution(tool: &str, args: &Value) -> Result<crate::model::Attribution, String> {
    let origin = match args.get("origin").and_then(Value::as_str) {
        Some(raw) => raw.parse::<crate::model::Origin>().map_err(|_| {
            format!(
                "{tool}: unknown origin {raw:?} -- expected one of \
                 operator, upstream-watcher, cve-watcher, abi, converger"
            )
        })?,
        None => crate::model::Origin::Operator,
    };
    Ok(match args.get("cause").and_then(Value::as_str) {
        Some(cause) => crate::model::Attribution::new(origin, cause),
        None => crate::model::Attribution::of(origin),
    })
}

/// Read-only recipe linter. Accepts exactly one of `text` (inline
/// recipe.toml) or `path` (a recipe.toml file, or a recipe dir whose
/// recipe.toml is read). Returns the lint verdict plus the canonical
/// rendering; never writes.
fn tool_recipe_lint(args: &Value) -> Result<Value, String> {
    // dir is Some only for `path` input -- the semantic + cross-file
    // checks read the recipe directory's sidecars (patches/,
    // upstream-key.asc), which inline `text` has no directory for.
    let (src, source, dir) = match (opt_arg_string(args, "text"), opt_arg_string(args, "path")) {
        (Some(t), None) => (t, "text".to_string(), None),
        (None, Some(p)) => {
            let pb = std::path::Path::new(&p);
            let (file, dir) = if pb.is_dir() {
                (pb.join("recipe.toml"), pb.to_path_buf())
            } else {
                let dir = pb
                    .parent()
                    .map(std::path::Path::to_path_buf)
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                (pb.to_path_buf(), dir)
            };
            let s = std::fs::read_to_string(&file)
                .map_err(|e| format!("read {}: {e}", file.display()))?;
            (s, file.display().to_string(), Some(dir))
        }
        (Some(_), Some(_)) => {
            return Err("provide exactly one of 'text' or 'path', not both".to_string());
        }
        (None, None) => return Err("provide one of 'text' or 'path'".to_string()),
    };
    let report = crate::recipe_fmt::lint_recipe(&src).map_err(|e| e.to_string())?;
    let canonical = crate::recipe_fmt::format_recipe(&src).map_err(|e| e.to_string())?;
    let mut result = json!({
        "source": source,
        "clean": report.clean,
        "diff": report.diff,
        "canonical": canonical,
    });
    if let Some(dir) = dir {
        let diags = crate::recipe_lint::lint_recipe_dir(&dir).map_err(|e| e.to_string())?;
        let lint_clean = !diags.iter().any(|d| d.is_error());
        let arr: Vec<Value> = diags
            .iter()
            .map(|d| {
                json!({
                    "severity": d.severity.as_str(),
                    "code": d.code,
                    "message": d.message,
                })
            })
            .collect();
        result["diagnostics"] = json!(arr);
        result["lint_clean"] = json!(lint_clean);
    }
    Ok(result)
}

pub(crate) fn tool_closure_status(journal: &Journal, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let closure = journal
        .closure_by_name(&name)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("closure {name:?} not found"))?;
    let counts = target_counts_by_state(journal, &closure.id).map_err(|e| e.to_string())?;
    // Open blocks attached to this closure or any of its targets.
    let conn = journal.conn();
    let mut stmt = conn
        .prepare(
            "SELECT b.id, b.target_id, b.kind, b.summary, b.created_at, t.name \
             FROM blocks b \
             LEFT JOIN targets t ON t.id = b.target_id \
             WHERE b.state = 'open' \
               AND (b.closure_id = ?1 OR t.closure_id = ?1) \
             ORDER BY b.created_at ASC",
        )
        .map_err(|e| format!("sqlite: {e}"))?;
    let open_blocks: Vec<Value> = stmt
        .query_map(rusqlite::params![&closure.id], |row| {
            Ok(json!({
                "id": row.get::<_, BlockId>(0)?,
                "target_id": row.get::<_, Option<TargetId>>(1)?,
                "kind": row.get::<_, String>(2)?,
                "summary": row.get::<_, String>(3)?,
                "created_at": row.get::<_, String>(4)?,
                "target_name": row.get::<_, Option<String>>(5)?,
            }))
        })
        .map_err(|e| format!("sqlite: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite: {e}"))?;
    let targets = journal
        .all_targets_in_closure(&closure.id)
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "id": closure.id,
        "name": closure.name,
        "spec_path": closure.spec_path,
        "state": closure.state.as_str(),
        "stage_mode": closure.stage_mode,
        "created_at": closure.created_at,
        "updated_at": closure.updated_at,
        "target_counts": counts,
        "plans": plan_progress(&targets),
        "open_blocks": open_blocks,
    }))
}

/// Per-plan acceptance progress for a closure's targets. A plan lands
/// all-or-none, so "38/44 decided" is the number that says whether a flush
/// would write anything -- a per-state count over the whole closure does not,
/// since a closure can hold several plans plus unplanned targets.
fn plan_progress(targets: &[crate::rows::Target]) -> Vec<Value> {
    use std::collections::BTreeMap;
    let mut by_plan: BTreeMap<&str, (usize, usize, usize, Vec<&str>)> = BTreeMap::new();
    for t in targets {
        let Some(plan) = t.plan_id.as_deref() else {
            continue;
        };
        let e = by_plan.entry(plan).or_default();
        if matches!(t.state, crate::model::TargetState::Abandoned) {
            e.2 += 1;
            continue;
        }
        e.0 += 1;
        if matches!(
            t.state,
            crate::model::TargetState::Accepted | crate::model::TargetState::Promoted
        ) {
            e.1 += 1;
        } else {
            e.3.push(t.name.as_str());
        }
    }
    by_plan
        .into_iter()
        .map(|(plan, (members, decided, abandoned, waiting))| {
            json!({
                "plan_id": plan,
                "members": members,
                "decided": decided,
                "abandoned": abandoned,
                "complete": waiting.is_empty(),
                "waiting_on": waiting,
            })
        })
        .collect()
}

pub(crate) fn tool_closure_test_diff(journal: &Journal, args: &Value) -> Result<Value, String> {
    use std::collections::BTreeMap;
    let baseline_name = arg_string(args, "baseline")?;
    let current_name = arg_string(args, "current")?;
    let resolve = |name: &str| -> Result<_, String> {
        journal
            .closure_by_name(name)
            .map_err(|e| format!("sqlite: {e}"))?
            .ok_or_else(|| format!("closure {name:?} not found"))
    };
    let baseline = resolve(&baseline_name)?;
    let current = resolve(&current_name)?;

    // Key by name+arch: a package may build for more than one arch, and
    // each arch's suite is its own result.
    let index = |c_id| -> Result<BTreeMap<(String, String), crate::rows::BuildMetric>, String> {
        let mut m = BTreeMap::new();
        for row in journal
            .build_metrics_for_closure(c_id)
            .map_err(|e| format!("sqlite: {e}"))?
        {
            m.insert((row.recipe_name.clone(), row.arch.clone()), row);
        }
        Ok(m)
    };
    let base = index(&baseline.id)?;
    let curr = index(&current.id)?;

    let counts_json = |m: &crate::rows::BuildMetric| {
        json!({
            "version": m.version,
            "release": m.release,
            "passed": m.passed,
            "failed": m.failed,
            "skipped": m.skipped,
            "errored": m.errored,
            "xfailed": m.xfailed,
            "status": m.status,
            "recorded_at": m.recorded_at,
        })
    };

    let mut keys: Vec<(String, String)> = base.keys().chain(curr.keys()).cloned().collect();
    keys.sort();
    keys.dedup();

    let (mut regressions, mut improvements, mut new_pkgs, mut removed) = (0, 0, 0, 0);
    let mut packages = Vec::new();
    for (name, arch) in keys {
        let b = base.get(&(name.clone(), arch.clone()));
        let c = curr.get(&(name.clone(), arch.clone()));
        let kind = match (b, c) {
            (None, Some(_)) => {
                new_pkgs += 1;
                "new"
            }
            (Some(_), None) => {
                removed += 1;
                "removed"
            }
            (Some(bm), Some(cm)) => {
                // A test regression is more failures or fewer passes.
                if cm.failed > bm.failed || cm.passed < bm.passed {
                    regressions += 1;
                    "regression"
                } else if cm.failed < bm.failed || cm.passed > bm.passed {
                    improvements += 1;
                    "improvement"
                } else {
                    "unchanged"
                }
            }
            (None, None) => unreachable!("key came from one of the maps"),
        };
        // Skip the noise floor: only surface packages that moved.
        if kind == "unchanged" {
            continue;
        }
        packages.push(json!({
            "name": name,
            "arch": arch,
            "kind": kind,
            "baseline": b.map(counts_json),
            "current": c.map(counts_json),
        }));
    }

    Ok(json!({
        "baseline": baseline.name,
        "current": current.name,
        "summary": {
            "regressions": regressions,
            "improvements": improvements,
            "new": new_pkgs,
            "removed": removed,
            "changed_total": packages.len(),
        },
        "packages": packages,
    }))
}

/// Project a [`Context`]'s recipe + stage roots into [`DiffRoots`],
/// resolving the destination (registry name, canonical root, publish
/// stage repo, baseline stage root) for `closure_registry` through the
/// multi-registry `registry_set`. Mirrors designer-api's `diff_roots_for`
/// so the MCP inspect diff names the registry a promotion lands in and
/// reads its baseline pkg-meta from the right stage repo. A single-
/// registry instance (empty `registry_set`) keeps the default-root
/// behaviour, with registry / stage-repo names taken from the path
/// basenames (cosmetic).
fn diff_roots<'a>(
    ctx: &'a Context<'a>,
    closure_registry: Option<&str>,
) -> crate::proposal_diff::DiffRoots<'a> {
    let basename = |p: &'a std::path::Path| p.file_name().and_then(|s| s.to_str());
    let mut roots = crate::proposal_diff::DiffRoots {
        canonical_root: ctx.canonical_recipes_root.as_deref(),
        stage_root: ctx.scratch_stage_repo_root.as_deref(),
        scratch_root: ctx.scratch_root.as_deref(),
        closures_dir: ctx.data_dirs.as_ref().map(|d| d.closures.as_path()),
        registry_name: ctx.canonical_recipes_root.as_deref().and_then(basename),
        stage_repo_name: ctx.scratch_stage_repo_root.as_deref().and_then(basename),
    };
    if ctx.registry_set.is_empty() {
        return roots;
    }
    if let Some(name) = ctx.registry_set.name_for(closure_registry) {
        roots.registry_name = Some(name);
        if let Some(root) = ctx.registry_set.root_by_name(name) {
            roots.canonical_root = Some(root);
        }
        if let Some(root) = ctx
            .stage_repo_roots
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.as_path())
        {
            roots.stage_root = Some(root);
        }
    }
    if let Some(stage_repo) = ctx.registry_set.stage_repo_for(closure_registry) {
        roots.stage_repo_name = Some(stage_repo);
    }
    roots
}

/// The `registry` column of the closure owning `target_id`, if any.
fn closure_registry_for_target(journal: &Journal, target_id: &TargetId) -> Option<String> {
    let target = journal.get_target(target_id).ok().flatten()?;
    let closure = journal.get_closure(&target.closure_id).ok().flatten()?;
    closure.registry
}

pub(crate) fn tool_attempt_inspect(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let id_str = arg_string(args, "id")?;
    let id = AttemptId::from(id_str.as_str());
    let a = journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let closure_registry = closure_registry_for_target(journal, &a.target_id);
    let roots = diff_roots(ctx, closure_registry.as_deref());
    let diff = match crate::proposal_diff::build_attempt_diff(journal, &roots, &id) {
        Ok(d) => serde_json::to_value(&d).unwrap_or(Value::Null),
        Err(e) => json!({ "error": e }),
    };
    Ok(json!({
        "id": a.id,
        "target_id": a.target_id,
        "parent_id": a.parent_id,
        "recipe_path": a.recipe_path,
        "mutation": a.mutation,
        "rule_id": a.rule_id,
        "run_id": a.run_id,
        "started_at": a.started_at,
        "finished_at": a.finished_at,
        "verdict": a.verdict.map(|v| v.as_str()),
        "error_excerpt": a.error_excerpt,
        "log_path": a.log_path,
        "budget_class": a.budget_class,
        "created_at": a.created_at,
        "diff": diff,
    }))
}

pub(crate) fn tool_attempt_log_tail(journal: &Journal, args: &Value) -> Result<Value, String> {
    use std::io::{Read, Seek, SeekFrom};
    const DEFAULT_BYTES: u64 = 4096;
    const MAX_BYTES: u64 = 262_144;

    let id_str = arg_string(args, "id")?;
    let id = AttemptId::from(id_str.as_str());
    // The HTTP route forwards its `?bytes=` query as a string.
    let bytes_req: u64 = args
        .get("bytes")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or(DEFAULT_BYTES)
        .min(MAX_BYTES);
    let attempt = journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let Some(log_path) = attempt.log_path.as_deref() else {
        return Ok(json!({
            "id": attempt.id,
            "log_path": null,
            "bytes_returned": 0,
            "truncated": false,
            "text": "",
            "note": "attempt has no log_path recorded",
        }));
    };
    let mut file = match std::fs::File::open(log_path) {
        Ok(f) => f,
        Err(e) => {
            return Ok(json!({
                "id": attempt.id,
                "log_path": log_path,
                "bytes_returned": 0,
                "truncated": false,
                "text": "",
                "note": format!("open: {e}"),
            }));
        }
    };
    let size = file.metadata().map_err(|e| format!("metadata: {e}"))?.len();
    let start = size.saturating_sub(bytes_req);
    file.seek(SeekFrom::Start(start)).map_err(|e| format!("seek: {e}"))?;
    let mut buf = Vec::with_capacity((size - start) as usize);
    file.read_to_end(&mut buf).map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&buf).to_string();
    Ok(json!({
        "id": attempt.id,
        "log_path": log_path,
        "bytes_returned": buf.len(),
        "truncated": start > 0,
        "text": text,
    }))
}

/// Resolve an optional state-filter argument. Returns `None` for
/// the `"all"` sentinel (caller iterates every state); returns
/// `Some(default)` when the argument is absent. Any other string
/// is parsed via `FromStr` and surfaced as a tool error on failure.
fn resolve_state_filter<T>(args: &Value, default: T) -> Result<Option<T>, String>
where
    T: std::str::FromStr<Err = String>,
{
    match opt_arg_string(args, "state") {
        None => Ok(Some(default)),
        Some(s) if s == "all" => Ok(None),
        Some(s) => s.parse::<T>().map(Some).map_err(|msg| format!("state: {msg}")),
    }
}

pub(crate) fn tool_proposal_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<ProposalState>(args, ProposalState::Pending)?;
    let rows = match filter {
        Some(s) => journal
            .list_proposals_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [
                ProposalState::Pending,
                ProposalState::Approved,
                ProposalState::Rejected,
                ProposalState::Withdrawn,
            ] {
                all.extend(
                    journal
                        .list_proposals_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let proposals: Vec<Value> = rows
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "target_id": p.target_id,
                "winning_attempt_id": p.winning_attempt_id,
                "rationale": p.rationale,
                "state": p.state.as_str(),
                "created_at": p.created_at,
                "decided_at": p.decided_at,
                "decided_by": p.decided_by,
                "decision_note": p.decision_note,
            })
        })
        .collect();
    Ok(json!({ "proposals": proposals }))
}

pub(crate) fn tool_proposal_inspect(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let id_str = arg_string(args, "id")?;
    let id = ProposalId::from(id_str.as_str());
    let p = journal
        .get_proposal(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("proposal {id_str:?} not found"))?;
    let target = journal
        .get_target(&p.target_id)
        .map_err(|e| format!("sqlite: {e}"))?;
    let attempt = journal
        .get_attempt(&p.winning_attempt_id)
        .map_err(|e| format!("sqlite: {e}"))?;
    let closure_registry = closure_registry_for_target(journal, &p.target_id);
    let roots = diff_roots(ctx, closure_registry.as_deref());
    let diff = match crate::proposal_diff::build_proposal_diff(journal, &roots, &id) {
        Ok(d) => serde_json::to_value(&d).unwrap_or(Value::Null),
        Err(e) => json!({ "error": e }),
    };
    Ok(json!({
        "id": p.id,
        "target_id": p.target_id,
        "winning_attempt_id": p.winning_attempt_id,
        "rationale": p.rationale,
        "state": p.state.as_str(),
        "created_at": p.created_at,
        "decided_at": p.decided_at,
        "decided_by": p.decided_by,
        "decision_note": p.decision_note,
        "target_snapshot": target.map(|t| json!({
            "id": t.id,
            "name": t.name,
            "state": t.state.as_str(),
            "closure_id": t.closure_id,
        })),
        "winning_attempt_snapshot": attempt.map(|a| json!({
            "id": a.id,
            "verdict": a.verdict.map(|v| v.as_str()),
            "recipe_path": a.recipe_path,
            "run_id": a.run_id,
            "finished_at": a.finished_at,
        })),
        "diff": diff,
    }))
}

pub(crate) fn tool_build_floor(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let repo = args.get("repo").and_then(Value::as_str);
    let floor = match (&ctx.dispatcher, &ctx.floor_fetch) {
        (Some(d), _) => d
            .client
            .build_floor(Some(repo.unwrap_or(&d.stage_repo)))
            .map_err(|e| e.to_string())?,
        (None, Some(fetch)) => fetch(repo)?,
        (None, None) => {
            return Err("no dispatcher configured; the build floor is unavailable".to_string());
        }
    };
    serde_json::to_value(floor).map_err(|e| e.to_string())
}

pub(crate) fn tool_source_diff(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let journal = ctx.journal;
    let proposal_id = args.get("proposal_id").and_then(|v| v.as_str());
    let target_id = args.get("target_id").and_then(|v| v.as_str());
    let path = args.get("path").and_then(|v| v.as_str());

    let (package, candidate_dir) = match (proposal_id, target_id) {
        (Some(pid), None) => {
            let id = ProposalId::from(pid);
            let p = journal
                .get_proposal(&id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("proposal {pid:?} not found"))?;
            let target = journal
                .get_target(&p.target_id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("target {:?} not found", p.target_id))?;
            let attempt = journal
                .get_attempt(&p.winning_attempt_id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("winning attempt {:?} not found", p.winning_attempt_id))?;
            (target.name, attempt.recipe_path)
        }
        (None, Some(tid)) => {
            let id = TargetId::from(tid);
            let target = journal
                .get_target(&id)
                .map_err(|e| format!("sqlite: {e}"))?
                .ok_or_else(|| format!("target {tid:?} not found"))?;
            let cand = target
                .recipe_path
                .ok_or_else(|| format!("target {tid:?} has no candidate recipe_path yet"))?;
            (target.name, cand)
        }
        _ => {
            return Err("provide exactly one of 'proposal_id' or 'target_id'".to_string());
        }
    };

    let Some(dispatcher) = ctx.dispatcher.as_ref() else {
        return Err(
            "designer-mcp was started without a dispatcher; source_diff disabled".to_string(),
        );
    };
    let canonical_root = ctx.canonical_recipes_root.as_deref().ok_or_else(|| {
        "source_diff: canonical_recipes_root is unconfigured on the server".to_string()
    })?;

    let new_recipe = std::path::PathBuf::from(&candidate_dir).join("recipe.toml");
    let new_sources = crate::promote::remote_sources(&new_recipe).map_err(|e| e.to_string())?;

    let old_recipe = canonical_root
        .join("recipes")
        .join(&package)
        .join("recipe.toml");
    let has_baseline = old_recipe.exists();
    let old_sources = if has_baseline {
        crate::promote::remote_sources(&old_recipe).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    let mut notes: Vec<String> = Vec::new();
    if !has_baseline {
        notes.push(format!(
            "no canonical baseline for {package:?}; a new recipe has nothing to diff against"
        ));
    }
    // Pair sources by name; collect the ones whose sha actually moved.
    let mut changed: Vec<(String, String, String)> = Vec::new();
    for (name, new_sha) in &new_sources {
        match old_sources.iter().find(|(n, _)| n == name) {
            None => {
                if has_baseline {
                    notes.push(format!("source {name:?} has no canonical baseline; not diffed"));
                }
            }
            Some((_, old_sha)) if old_sha == new_sha => {
                notes.push(format!("source {name:?} unchanged ({new_sha})"));
            }
            Some((_, old_sha)) => changed.push((name.clone(), old_sha.clone(), new_sha.clone())),
        }
    }

    let mut sources: Vec<Value> = Vec::new();
    if let Some(path) = path {
        if changed.len() != 1 {
            return Err(format!(
                "path diff needs exactly one changed source; {} changed ({}). Re-run without \
                 'path' for the diffstat.",
                changed.len(),
                changed
                    .iter()
                    .map(|(n, _, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let (name, old_sha, new_sha) = &changed[0];
        let file = dispatcher
            .client
            .source_diff_file(old_sha, new_sha, path)
            .map_err(|e| e.to_string())?;
        sources.push(json!({
            "name": name,
            "old_sha": old_sha,
            "new_sha": new_sha,
            "file": serde_json::to_value(&file).unwrap_or(Value::Null),
        }));
    } else {
        for (name, old_sha, new_sha) in &changed {
            let stat = dispatcher
                .client
                .source_diff_stat(old_sha, new_sha)
                .map_err(|e| e.to_string())?;
            sources.push(json!({
                "name": name,
                "old_sha": old_sha,
                "new_sha": new_sha,
                "stat": serde_json::to_value(&stat).unwrap_or(Value::Null),
            }));
        }
    }

    Ok(json!({
        "package": package,
        "old_recipe": has_baseline.then(|| old_recipe.display().to_string()),
        "new_recipe": new_recipe.display().to_string(),
        "sources": sources,
        "notes": notes,
    }))
}

pub(crate) fn tool_block_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<BlockState>(args, BlockState::Open)?;
    let rows = match filter {
        Some(s) => journal
            .list_blocks_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [BlockState::Open, BlockState::Resolved, BlockState::Withdrawn] {
                all.extend(
                    journal
                        .list_blocks_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let blocks: Vec<Value> = rows
        .into_iter()
        .map(|b| {
            json!({
                "id": b.id,
                "target_id": b.target_id,
                "closure_id": b.closure_id,
                "kind": b.kind.as_str(),
                "summary": b.summary,
                "state": b.state.as_str(),
                "created_at": b.created_at,
                "waiting_for_target_id": b.waiting_for_target_id,
            })
        })
        .collect();
    Ok(json!({ "blocks": blocks }))
}

pub(crate) fn tool_suggestion_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<SuggestionState>(args, SuggestionState::Pending)?;
    let rows = match filter {
        Some(s) => journal
            .list_suggestions_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [
                SuggestionState::Pending,
                SuggestionState::Accepted,
                SuggestionState::Rejected,
                SuggestionState::Snoozed,
            ] {
                all.extend(
                    journal
                        .list_suggestions_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let suggestions: Vec<Value> = rows
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "name": s.name,
                "version": s.version,
                "detail": s.detail,
                "source_kind": s.source_kind.as_str(),
                "source_attempt_id": s.source_attempt_id,
                "confidence": s.confidence.as_str(),
                "state": s.state.as_str(),
                "created_at": s.created_at,
                "decided_at": s.decided_at,
                "decided_by": s.decided_by,
                "decision_note": s.decision_note,
            })
        })
        .collect();
    Ok(json!({ "suggestions": suggestions }))
}

fn tool_proposal_decide(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decision = arg_string(args, "decision")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let id = ProposalId::from(id_str.as_str());
    let verb = crate::decision::ProposalVerb::parse(&decision).map_err(|e| e.to_string())?;

    // Promotion (approve) lands a recipe in the canonical tree and is
    // a human-only privilege. It is reachable solely through the
    // RBAC-gated dispatch-web -> designer-api path (Role::Curator,
    // actor stamped from the verified token sub). The MCP transport
    // is the agent surface and carries no caller identity, so it must
    // never promote: an agent may only `reject` or `withdraw`, neither
    // of which writes outside data/designer/. The promote ceremony
    // lives in the HTTP handler (src/http.rs) and the decision core.
    if verb == crate::decision::ProposalVerb::Approve {
        return Err(
            "approve refused: promoting a proposal into the canonical recipe tree is a \
             human-only action and is not available over MCP. Approve through the dispatch-web \
             approval surface (RBAC Curator). Agents may only 'reject' or 'withdraw'."
                .to_string(),
        );
    }

    // No cache to share and none needed: the accept path is refused above, and
    // reject/withdraw never walk a stage repo.
    let out = crate::decision::decide_proposal(
        &ctx.decision_ctx(),
        &id,
        verb,
        &decided_by,
        note.as_deref(),
        &mut Default::default(),
    )
    .map_err(|e| e.to_string())?;
    let after = &out.proposal;
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "target_id": after.target_id,
        "decided_at": after.decided_at,
        "decided_by": after.decided_by,
        "decision_note": after.decision_note,
        "designer_woken": out.designer_woken,
        // What dropping the option did to the rest of the closure. A
        // withdrawal can take back a curator's acceptance and can leave
        // a promoted dependent stale; reporting a bare decided-row
        // would hide both.
        "reopened_dependents": out.cascade.as_ref().map(|c| c.reopened.clone()).unwrap_or_default(),
        "reverted_dependents": out.cascade.as_ref().map(|c| c.reverted.clone()).unwrap_or_default(),
        "stale_promoted_dependents":
            out.cascade.as_ref().map(|c| c.stale_promoted.clone()).unwrap_or_default(),
    }))
}

fn tool_block_resolve(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let instruction = arg_string(args, "instruction")?;
    let resolved_by = arg_string(args, "resolved_by")?;
    let id = BlockId::from(id_str.as_str());

    // Argument parsing (including the per-instruction required-arg
    // errors) is the adapter's job; the typed instruction then drives
    // the shared decision core.
    let parsed = match instruction.as_str() {
        "retry" => crate::decision::BlockInstruction::Retry,
        "try_mutation" => {
            let mutation = opt_arg_string(args, "mutation")
                .ok_or_else(|| "instruction 'try_mutation' requires a `mutation` arg".to_string())?;
            crate::decision::BlockInstruction::TryMutation { mutation }
        }
        "abandon" => {
            let reason = opt_arg_string(args, "reason")
                .ok_or_else(|| "instruction 'abandon' requires a `reason` arg".to_string())?;
            crate::decision::BlockInstruction::Abandon { reason }
        }
        "propose_rule" => crate::decision::BlockInstruction::ProposeRule {
            slug: arg_string(args, "rule_slug")
                .map_err(|_| "instruction 'propose_rule' requires `rule_slug`".to_string())?,
            description: arg_string(args, "rule_description")
                .map_err(|_| "instruction 'propose_rule' requires `rule_description`".to_string())?,
            condition: arg_string(args, "rule_condition")
                .map_err(|_| "instruction 'propose_rule' requires `rule_condition`".to_string())?,
            mutation: arg_string(args, "rule_mutation")
                .map_err(|_| "instruction 'propose_rule' requires `rule_mutation`".to_string())?,
            budget_class: opt_arg_string(args, "rule_budget_class"),
        },
        other => {
            return Err(format!(
                "instruction must be one of 'retry' / 'try_mutation' / 'abandon' / 'propose_rule'; got {other:?}"
            ));
        }
    };
    let out = crate::decision::resolve_block(&ctx.decision_ctx(), &id, parsed, &resolved_by)
        .map_err(|e| e.to_string())?;
    let after = &out.block;
    let target_after = out.target_snapshot.as_ref().map(|t| {
        json!({
            "id": t.id,
            "name": t.name,
            "state": t.state.as_str(),
        })
    });
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "target_id": after.target_id,
        "resolved_at": after.resolved_at,
        "resolved_by": after.resolved_by,
        "resolution": after.resolution,
        "target_snapshot": target_after,
        "proposed_rule_id": out.proposed_rule_id,
        "designer_woken": out.designer_woken,
    }))
}

fn wake_designer_if_configured(ctx: &Context<'_>) -> bool {
    match &ctx.pid_path {
        Some(p) => wake::wake_designer(p.as_path()),
        None => false,
    }
}

fn closure_json(c: &crate::rows::Closure) -> Value {
    json!({
        "id": c.id,
        "name": c.name,
        "spec_path": c.spec_path,
        "state": c.state.as_str(),
        "created_at": c.created_at,
        "updated_at": c.updated_at,
        "note": c.note,
        "reaped_at": c.reaped_at,
        "registry": c.registry,
    })
}

fn target_json(t: &crate::rows::Target) -> Value {
    json!({
        "id": t.id,
        "closure_id": t.closure_id,
        "name": t.name,
        "state": t.state.as_str(),
        "attempts_used": t.attempts_used,
        "blocked_on": t.blocked_on,
        "updated_at": t.updated_at,
    })
}

fn tool_closure_create(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let paused = args.get("paused").and_then(Value::as_bool).unwrap_or(true);
    let note = opt_arg_string(args, "note");
    let registry = opt_arg_string(args, "registry");

    let known: Vec<&str> = ctx.registry_set.roots().map(|(n, _)| n).collect();
    match &registry {
        Some(r) if !ctx.registry_set.contains(r) => {
            return Err(format!(
                "registry {r:?} is not configured on this server (known: {known:?}); \
                 create it in the dispatcher topology, or omit `registry` to use the default"
            ));
        }
        None if !ctx.registry_set.is_empty() && ctx.registry_set.default_name().is_none() => {
            return Err(format!(
                "no default registry (the configured one is no longer in the dispatcher \
                 topology); pass `registry`, one of {known:?}"
            ));
        }
        _ => {}
    }

    if ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?
        .is_some()
    {
        return Err(format!(
            "closure {name:?} already exists; abandon it first to recreate"
        ));
    }

    let state = if paused {
        ClosureState::Paused
    } else {
        ClosureState::Active
    };
    ctx.journal
        .insert_closure_with_state(
            &crate::rows::NewClosure { name: name.clone(), spec_path: String::new() },
            state,
            note.as_deref(),
            registry.as_deref(),
        )
        .map_err(|e| format!("{e}"))?;

    let after = ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?
        .ok_or_else(|| format!("closure {name:?} vanished after insert"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_closure_pause(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let note = opt_arg_string(args, "note");
    let after = ctx
        .journal
        .set_closure_state(
            &name,
            ClosureState::Paused,
            &[ClosureState::Active],
            note.as_deref(),
        )
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_closure_resume(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let after = ctx
        .journal
        .set_closure_state(
            &name,
            ClosureState::Active,
            &[ClosureState::Paused],
            None,
        )
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_closure_abandon(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let reason = arg_string(args, "reason")?;
    let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let after = ctx
        .journal
        .abandon_closure(&name, &reason, force)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "closure": closure_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_closure_reap(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "closure_reap requires a data dir; none configured".to_string())?;
    let out =
        crate::reap::reap_closure(dirs, ctx.journal, &name).map_err(|e| format!("{e}"))?;
    let after = ctx
        .journal
        .closure_by_name(&name)
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "closure": after.as_ref().map(closure_json),
        "bytes_freed": out.bytes_freed,
        "candidate_dirs_removed": out.candidate_dirs_removed,
        "logs_removed": out.logs_removed,
        "already_reaped": out.already_reaped,
    }))
}

pub(crate) fn tool_target_abandon(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let resolved_by = arg_string(args, "resolved_by")?;
    target_abandon_as(ctx, args, &resolved_by)
}

// The actor is the caller's identity: an argument over MCP, the
// verified token sub over designer-api. Split so the cascade below
// has one implementation rather than one per surface.
pub(crate) fn target_abandon_as(
    ctx: &Context<'_>,
    args: &Value,
    resolved_by: &str,
) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let reason = arg_string(args, "reason")?;
    let id = TargetId::from(id_str.as_str());
    let after = ctx
        .journal
        .abandon_target(&id, resolved_by, &reason)
        .map_err(|e| format!("{e}"))?;

    // Evict the withdrawn member's build from the closure store first,
    // so a reopened dependent rebuilds without re-linking it, then
    // cascade: reopen Proposed dependents, surface Promoted ones.
    if let Some(dirs) = ctx.data_dirs.as_ref() {
        if let Ok(Some(closure)) = ctx.journal.get_closure(&after.closure_id) {
            let roots = crate::decision::closure_stage_roots(
                &ctx.registry_set,
                closure.registry.as_deref(),
                ctx.scratch_stage_repo_root.as_deref(),
                None,
            );
            let _ = crate::reap::reconcile_store(dirs, ctx.journal, &closure.name, &roots);
        }
    }
    let cascade =
        crate::closure::cascade_abandoned_dependents(ctx.journal, &after.closure_id, &after.name)
            .map_err(|e| format!("{e}"))?;

    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "reopened_dependents": cascade.reopened,
        "reverted_dependents": cascade.reverted,
        "stale_promoted_dependents": cascade.stale_promoted,
        "designer_woken": woken,
    }))
}

fn tool_target_retry(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let resolved_by = arg_string(args, "resolved_by")?;
    let id = TargetId::from(id_str.as_str());
    let after = ctx
        .journal
        .retry_target(&id, &resolved_by)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_target_revert_accept(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let reverted_by = arg_string(args, "reverted_by")?;
    let note = args.get("note").and_then(Value::as_str);
    let id = TargetId::from(id_str.as_str());
    // No store eviction here, unlike target_abandon: reverting an
    // acceptance un-decides the build, it does not drop the target's
    // option. The attempt still stands, so the target keeps
    // contributing its N-V-R to the closure pin map.
    let (after, proposal) = ctx
        .journal
        .revert_acceptance(&id, &reverted_by, note)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target": target_json(&after),
        "proposal_id": proposal.as_str(),
        "designer_woken": woken,
    }))
}

fn tool_redo(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let name = arg_string(args, "name")?;
    let registry = arg_string(args, "registry")?;
    let closure = arg_string(args, "closure")?;
    let attribution = arg_attribution("redo", args)?;
    let bump_release = args.get("no_release_bump").and_then(Value::as_bool) != Some(true);
    let meta = crate::closure::RedoMeta {
        description: args
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        homepage: args.get("homepage").and_then(Value::as_str).map(str::to_string),
        summary: args.get("summary").and_then(Value::as_str).map(str::to_string),
    };

    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "redo: designer-mcp was started without a data dir".to_string())?;
    let recipes_root = ctx
        .canonical_recipes_root
        .as_deref()
        .ok_or_else(|| "redo: canonical_recipes_root is unconfigured on the server".to_string())?;

    // Registries are siblings under the recipes root's parent
    // (canonical_recipes_root = <.../recipes>/<registry>); resolve the
    // named registry's recipe dir for this package.
    let registry_root = recipes_root
        .parent()
        .ok_or_else(|| format!("redo: {} has no parent dir", recipes_root.display()))?
        .join(&registry);
    let src = registry_root.join("recipes").join(&name);
    if !src.join("recipe.toml").is_file() {
        return Err(format!(
            "redo: {}/recipe.toml not found (registry={registry:?}, name={name:?})",
            src.display()
        ));
    }

    let topology = ctx.topology();
    let stack =
        crate::decision::RegistryStack::with_topology(&ctx.registry_set, topology.as_ref());
    let outcome =
        crate::closure::redo_into_closure(
            dirs,
            ctx.journal,
            &closure,
            &name,
            &src,
            None,
            bump_release,
            &meta,
            &attribution,
            Some(&stack),
        )
            .map_err(|e| e.to_string())?;
    let woken = wake_designer_if_configured(ctx);

    Ok(json!({
        "closure": closure,
        "closure_id": outcome.closure_id,
        "target_id": outcome.target_id,
        "name": name,
        "registry": registry,
        "candidate_dir": outcome.candidate_dir.display().to_string(),
        "release_bumped_to": outcome.bumped,
        "reopened": outcome.reopened,
        "prior_state": outcome.prior_state,
        "build_deps_seeded": outcome.build_deps_seeded,
        "designer_woken": woken,
    }))
}

/// A directory that only exists to be cloned out of. Submitted content
/// is written here, `submit_candidate_into_closure` copies it into the
/// target's real candidate dir, and this goes away.
struct ScratchCandidate(std::path::PathBuf);

impl Drop for ScratchCandidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write submitted recipe content into a fresh directory under
/// designer's own candidate staging area. That location is the one
/// `submit_candidate_into_closure`'s data-root guard exempts, and for
/// the same reason it exempts the web new-recipe stub: a directory
/// designer just wrote is by construction an isolated copy and cannot
/// alias a recipe in the canonical tree.
///
/// Every rejection here is loud. Silently dropping a `.patch` would
/// file a candidate that builds something other than what was
/// submitted, which is worse than refusing the submit.
fn stage_submitted_files(
    dirs: &crate::layout::DataDirs,
    name: &str,
    files: &[Value],
) -> Result<ScratchCandidate, String> {
    use base64::Engine as _;
    use std::path::{Component, Path};

    let dir = dirs
        .candidates
        .join(name)
        .join(format!("submit-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("candidate_submit: create {}: {e}", dir.display()))?;
    // From here on the dir is owned by the guard, so an early return cleans up.
    let guard = ScratchCandidate(dir.clone());

    let mut saw_recipe = false;
    for f in files {
        let fname = f
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "candidate_submit: every files[] entry needs a name".to_string())?;
        let rel = Path::new(fname);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!("candidate_submit: unsafe path {fname:?}"));
        }
        let text = f.get("text").and_then(Value::as_str);
        let b64 = f.get("b64").and_then(Value::as_str);
        let bytes = match (text, b64) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b)
                .map_err(|e| format!("candidate_submit: {fname} has invalid base64: {e}"))?,
            (Some(_), Some(_)) => {
                return Err(format!("candidate_submit: {fname} has both text and b64"));
            }
            (None, None) => {
                return Err(format!("candidate_submit: {fname} has neither text nor b64"));
            }
        };
        if rel == Path::new("recipe.toml") {
            saw_recipe = true;
        }
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("candidate_submit: create {}: {e}", parent.display()))?;
        }
        std::fs::write(&dest, &bytes)
            .map_err(|e| format!("candidate_submit: write {}: {e}", dest.display()))?;
    }
    if !saw_recipe {
        return Err("candidate_submit: files[] must include recipe.toml".to_string());
    }
    Ok(guard)
}

pub(crate) fn tool_candidate_submit(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let closure = arg_string(args, "closure")?;
    let name = arg_string(args, "name")?;
    let attribution = arg_attribution("candidate_submit", args)?;

    let dirs = ctx.data_dirs.as_ref().ok_or_else(|| {
        "candidate_submit: designer-mcp was started without a data dir".to_string()
    })?;

    // The recipe arrives as content or as a server-side path, never both.
    // Content is the agent-facing form: designer-api's sandbox hides the
    // caller's filesystem, so a path only works for a producer already
    // running as the dispatch user. See docs/components/designer.md.
    let inline = args.get("files").and_then(Value::as_array);
    let path_arg = args.get("recipe_path").and_then(Value::as_str);
    // Held to the end of the call: dropping it deletes the staged dir.
    let _scratch;
    let (src, default_upstream) = match (inline, path_arg) {
        (Some(_), Some(_)) => {
            return Err(
                "candidate_submit: pass files or recipe_path, not both".to_string()
            );
        }
        (None, None) => {
            return Err(
                "candidate_submit: needs files (the recipe dir's contents) or recipe_path"
                    .to_string(),
            );
        }
        (Some(files), None) => {
            _scratch = stage_submitted_files(dirs, &name, files)?;
            (
                _scratch.0.clone(),
                format!("(candidate_submit of {name} content)"),
            )
        }
        (None, Some(recipe_path)) => {
            let src = std::path::PathBuf::from(recipe_path);
            if !src.is_absolute() {
                return Err(format!(
                    "candidate_submit: recipe_path {recipe_path:?} must be absolute (the server does not share the producer's cwd)"
                ));
            }
            if !src.join("recipe.toml").is_file() {
                return Err(format!(
                    "candidate_submit: {recipe_path}/recipe.toml not found -- designer-api reads this path in its own mount namespace, and /home and /tmp are not in it; submit the recipe as `files` instead"
                ));
            }
            (src, format!("(candidate_submit of {recipe_path})"))
        }
    };
    let src = src.as_path();
    let upstream = args
        .get("upstream")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(default_upstream);

    let topology = ctx.topology();
    let stack =
        crate::decision::RegistryStack::with_topology(&ctx.registry_set, topology.as_ref());
    let outcome = crate::closure::submit_candidate_into_closure(
        dirs,
        ctx.journal,
        &closure,
        &name,
        src,
        &upstream,
        &attribution,
        Some(&stack),
    )
    .map_err(|e| e.to_string())?;
    let woken = if outcome.deduped {
        false
    } else {
        wake_designer_if_configured(ctx)
    };

    Ok(json!({
        "closure": closure,
        "closure_id": outcome.closure_id,
        "target_id": outcome.target_id,
        "name": name,
        "candidate_dir": outcome.candidate_dir.display().to_string(),
        "deduped": outcome.deduped,
        "reopened": outcome.reopened,
        "prior_state": outcome.prior_state,
        "build_deps_seeded": outcome.build_deps_seeded,
        "designer_woken": woken,
    }))
}

pub(crate) fn tool_rust_plan(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let app_dir = arg_string(args, "app_dir")?;
    let closure = arg_string(args, "closure")?;
    let registry = arg_string(args, "registry")?;
    let arch = args.get("arch").and_then(Value::as_str).unwrap_or("x86_64");
    let triple = format!("{arch}-unknown-linux-gnu");
    let upstream = args
        .get("upstream")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("(rust_plan of {app_dir})"));

    let dirs = ctx
        .data_dirs
        .as_ref()
        .ok_or_else(|| "rust_plan: designer-mcp was started without a data dir".to_string())?;

    let app = std::path::Path::new(&app_dir);
    if !app.is_absolute() {
        return Err(format!("rust_plan: app_dir {app_dir:?} must be absolute"));
    }
    if !app.join("Cargo.toml").is_file() {
        return Err(format!("rust_plan: {app_dir}/Cargo.toml not found"));
    }

    // The root binary is filed only when its (crates.io-external) source is
    // supplied; url and sha must come together.
    let app_url = args.get("app_url").and_then(Value::as_str);
    let app_sha = args.get("app_sha256").and_then(Value::as_str);
    let app_source = match (app_url, app_sha) {
        (Some(u), Some(h)) => Some((u, h)),
        (None, None) => None,
        _ => return Err("rust_plan: app_url and app_sha256 must be given together".to_string()),
    };

    // Re-running the planner bumps the release so a fresh run gets a new N-V-R,
    // sidestepping any stale same-version packages in the shared stage repo.
    let release = args.get("release").and_then(Value::as_u64).unwrap_or(1) as u32;

    let attribution = arg_attribution("rust_plan", args)?;
    let mut plan = crate::rust_lock::plan_app(app, &triple).map_err(|e| e.to_string())?;

    // Name every crate line against the registry this closure files into,
    // before anything is rendered or reported. An unconditional `rust-<crate>`
    // collapses coexisting semver lines onto one name and files downgrades of
    // shared packages; the registry already knows what each line is called.
    let names = match ctx.registry_set.root_by_name(&registry) {
        Some(root) => crate::rust_lock::CrateNames::load(root),
        None => crate::rust_lock::CrateNames::empty(),
    };
    crate::rust_lock::apply_registry_names(&mut plan, &names);
    // Workspace members declare no homepage (nothing publishes them), so the
    // operator supplies the project's URL once for the whole plan.
    if let Some(hp) = args.get("app_homepage").and_then(Value::as_str) {
        crate::rust_lock::apply_internal_homepage(&mut plan, hp);
    }
    // The workspace version is a build-time placeholder in any project that
    // stamps its real version from the git tag, so the operator names the
    // release the tarball actually is. Before plan_diff: the diff classifies
    // what would be written, and this changes it.
    if let Some(v) = args.get("app_version").and_then(Value::as_str) {
        crate::rust_lock::apply_app_version(&mut plan, v);
    }

    // Classify before anything is written. A plan is a diff you read: filing
    // N targets sight-unseen is how a bad plan becomes N withdrawn proposals.
    let rebuild_all = args.get("rebuild_all").and_then(Value::as_bool).unwrap_or(false);
    let diff =
        crate::rust_lock::plan_diff(&plan, &names, app_source.is_some(), release, rebuild_all);
    let digest = diff.digest();
    let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let show_unchanged = args.get("show_unchanged").and_then(Value::as_bool).unwrap_or(false);

    if !apply {
        return Ok(json!({
            "closure": closure,
            "registry": registry,
            "apply": false,
            "digest": digest,
            "planned": diff.entries.len(),
            "would_file": diff.filed(),
            "root_filed": app_source.is_some(),
            "counts": diff.counts(),
            "changes": plan_changes_json(&diff, show_unchanged),
            "note": "DRY RUN -- nothing was written and no closure was created. Read `changes`, then re-call with apply=true (pass digest as expect_digest to refuse if the registry moved since). `unchanged`/`superseded` crates are not filed: cargo's lock is a lower bound, so the closure resolves them from canonical. `new-line` adds a second coexisting package for a crate the registry already carries on another semver line. `feature-up` re-cuts a same-version crate whose canonical build lacks features this lock needs, and `abi-up` re-files every registry package that links one -- crate libraries transitively, binaries too -- since the feature change moves its ABI token.",
        }));
    }

    check_expect_digest(args, &digest)?;

    // Staging must live outside the data root (submit rejects in-data-root
    // recipe paths); the generated recipes are transient -- they get cloned
    // into candidates/ on submit.
    let staging = std::env::temp_dir().join(format!("designer-rustplan-{closure}"));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;

    let topology = ctx.topology();
    let stack =
        crate::decision::RegistryStack::with_topology(&ctx.registry_set, topology.as_ref());
    let (outcomes, applied, carried) = crate::rust_lock::submit_plan(
        dirs,
        ctx.journal,
        &stack,
        &plan,
        &names,
        &closure,
        &registry,
        &staging,
        app_source,
        release,
        &upstream,
        &attribution,
        rebuild_all,
    )
    .map_err(|e| e.to_string())?;
    let woken = wake_designer_if_configured(ctx);

    Ok(json!({
        "closure": closure,
        "registry": registry,
        "apply": true,
        "digest": applied.digest(),
        "planned": applied.entries.len(),
        "submitted": outcomes.len(),
        "root_filed": app_source.is_some(),
        "counts": applied.counts(),
        "changes": plan_changes_json(&applied, show_unchanged),
        "carried": carried,
        "note": "closure created PAUSED; call closure_resume to build (dependencies-first by topo rank). `carried` names were built on the closure's existing same-version candidate, keeping its hand fixes; their release is that candidate's, not the one in `changes`.",
        "designer_woken": woken,
    }))
}

/// Refuse an apply whose caller is quoting a digest the plan no longer has.
/// Absent `expect_digest` the apply proceeds -- the guard is opt-in, so an
/// operator who just read the dry run can pin it, and a one-shot apply of a
/// plan against a registry nobody else is touching need not.
fn check_expect_digest(args: &Value, digest: &str) -> Result<(), String> {
    match args.get("expect_digest").and_then(Value::as_str) {
        Some(expect) if expect != digest => Err(format!(
            "rust_plan: expect_digest {expect} does not match this plan's digest {digest} -- the \
             registry moved since the dry run, so the diff you approved is not the one that would \
             land. Re-run without apply and read the diff again."
        )),
        _ => Ok(()),
    }
}

/// The per-crate change list. `unchanged` entries are counted but not listed
/// unless asked for: a re-plan of a settled closure is ~200 of them and they
/// bury the handful of lines that matter.
fn plan_changes_json(diff: &crate::rust_lock::PlanDiff, show_unchanged: bool) -> Vec<Value> {
    diff.entries
        .iter()
        .filter(|e| show_unchanged || e.change != crate::rust_lock::PlanChange::Unchanged)
        .map(|e| {
            let mut o = json!({
                "name": e.name,
                "crate": e.crate_name,
                "version": e.version,
                "change": e.change.as_str(),
                "filed": e.change.is_filed(),
            });
            if e.change.is_filed() {
                o["release"] = json!(e.release);
            }
            if let Some(v) = &e.registry_version {
                o["registry_version"] = json!(v);
                o["registry_release"] = json!(e.registry_release);
            }
            if e.is_root {
                o["root"] = json!(true);
            }
            o
        })
        .collect()
}

fn rule_json(r: &crate::rows::KnowledgeRule) -> Value {
    json!({
        "id": r.id,
        "slug": r.slug,
        "state": r.state.as_str(),
        "kind": r.kind.as_str(),
        "description": r.description,
        "condition": r.condition,
        "mutation": r.mutation,
        "budget_class": r.budget_class,
        "successes": r.successes,
        "failures": r.failures,
        "derived_from_block_id": r.derived_from_block_id,
        "created_at": r.created_at,
        "promoted_at": r.promoted_at,
        "promoted_by": r.promoted_by,
        "retired_at": r.retired_at,
        "retired_by": r.retired_by,
        "retire_reason": r.retire_reason,
    })
}

pub(crate) fn tool_rule_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<RuleState>(args, RuleState::Candidate)?;
    let rows = match filter {
        Some(s) => journal
            .list_rules_by_state(s)
            .map_err(|e| format!("sqlite: {e}"))?,
        None => {
            let mut all = Vec::new();
            for s in [RuleState::Candidate, RuleState::Curated, RuleState::Retired] {
                all.extend(
                    journal
                        .list_rules_by_state(s)
                        .map_err(|e| format!("sqlite: {e}"))?,
                );
            }
            all.sort_by(|a, b| a.created_at.cmp(&b.created_at));
            all
        }
    };
    let rules: Vec<Value> = rows.iter().map(rule_json).collect();
    Ok(json!({ "rules": rules }))
}

pub(crate) fn tool_rule_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = crate::id::RuleId::from(id_str.as_str());
    let rule = journal
        .get_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("rule {id_str:?} not found"))?;
    Ok(rule_json(&rule))
}

fn tool_rule_propose(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let slug = arg_string(args, "slug")?;
    let description = arg_string(args, "description")?;
    let kind_str = arg_string(args, "kind")?;
    let kind = kind_str
        .parse::<crate::model::RuleKind>()
        .map_err(|msg| format!("kind: {msg}"))?;
    let condition = arg_string(args, "condition")?;
    let mutation = arg_string(args, "mutation")?;
    let budget_class = opt_arg_string(args, "budget_class");
    // Validate the condition / mutation body shape matches the
    // declared kind so a typo lands as a tool error instead of a
    // candidate rule that never fires.
    serde_json::from_str::<Value>(&condition).map_err(|e| format!("condition: parse: {e}"))?;
    match kind {
        crate::model::RuleKind::Classification => {
            // Two recognized classification body shapes:
            //   {emit_suggestion: {...}}  -> proposes a dependency
            //   {emit_patch_hint: {...}}  -> opens a PatchHint block
            let suggestion_ok = crate::runner::parse_emit_suggestion(&mutation).is_ok();
            let patch_hint_ok = crate::runner::parse_emit_patch_hint(&mutation).is_ok();
            if !suggestion_ok && !patch_hint_ok {
                return Err(
                    "classification mutation body: unrecognized shape; expected \
                     {emit_suggestion: {name_template: ...}} or \
                     {emit_patch_hint: {summary: ...}}"
                        .to_string(),
                );
            }
        }
        crate::model::RuleKind::Mutation => {
            // Accept any recognized mutation body shape:
            //   {add_build_deps: [...]} / {set: {build_deps: [...]}}
            //   {set_overrides_build_serial: bool}
            //   {set_overrides_build_hardening: bool}
            //   {add_probe_args: {<probe>: [...]}} / {set_probe_args: ...}
            let deps_ok = crate::runner::parse_rule_mutation_build_deps(&mutation).is_ok();
            let serial_ok = crate::runner::parse_rule_mutation_set_serial(&mutation).is_ok();
            let hardening_ok = crate::runner::parse_rule_mutation_set_hardening(&mutation).is_ok();
            let probe_args_ok = crate::runner::parse_rule_mutation_probe_args(&mutation).is_ok();
            if !deps_ok && !serial_ok && !hardening_ok && !probe_args_ok {
                return Err(
                    "mutation body: unrecognized shape; expected \
                     {add_build_deps: [...]}, {set_overrides_build_serial: bool}, \
                     {set_overrides_build_hardening: bool}, \
                     or {add_probe_args: {<probe>: [...]}}"
                        .to_string(),
                );
            }
        }
    }
    let id = ctx
        .journal
        .insert_rule(&crate::rows::NewKnowledgeRule {
            slug,
            description,
            condition,
            mutation,
            budget_class,
            kind: Some(kind),
            derived_from_block_id: None,
        })
        .map_err(|e| format!("insert: {e}"))?;
    let row = ctx
        .journal
        .get_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| "rule disappeared between insert and read".to_string())?;
    Ok(json!({
        "rule": rule_json(&row),
    }))
}

fn tool_rule_graduate(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let graduated_by = arg_string(args, "graduated_by")?;
    let new_mutation = arg_string(args, "new_mutation")?;
    let id = crate::id::RuleId::from(id_str.as_str());
    let row = ctx
        .journal
        .get_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("rule {id_str} not found"))?;
    if row.kind != crate::model::RuleKind::Classification {
        return Err(format!(
            "rule_graduate refuses non-classification rule {} (kind={})",
            id_str,
            row.kind.as_str()
        ));
    }
    if row.state != crate::model::RuleState::Curated {
        return Err(format!(
            "rule_graduate refuses rule {} in state {} (only curated rules graduate)",
            id_str,
            row.state.as_str()
        ));
    }
    // Validate the new mutation body parses as a mutation-shape
    // before the journal write. A typo here would leave a kind=mutation
    // rule whose body the runner can't parse -- it would be retired by
    // the next failures-outpace-successes pass, but the operator
    // wouldn't see why.
    crate::runner::parse_rule_mutation_build_deps(&new_mutation)
        .map_err(|e| format!("new_mutation body: {e}"))?;
    ctx.journal
        .graduate_classification_rule(&id, &new_mutation, &graduated_by)
        .map_err(|e| format!("graduate: {e}"))?;
    let after = ctx
        .journal
        .get_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| "rule disappeared between update and read".to_string())?;
    Ok(json!({
        "rule": rule_json(&after),
    }))
}

fn tool_rule_promote(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let promoted_by = arg_string(args, "promoted_by")?;
    let id = crate::id::RuleId::from(id_str.as_str());
    let after = ctx
        .journal
        .promote_rule(&id, &promoted_by)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "rule": rule_json(&after),
        "designer_woken": woken,
    }))
}

fn tool_rule_retire(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let retired_by = arg_string(args, "retired_by")?;
    let reason = arg_string(args, "reason")?;
    let id = crate::id::RuleId::from(id_str.as_str());
    let after = ctx
        .journal
        .retire_rule(&id, &retired_by, &reason)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "rule": rule_json(&after),
        "designer_woken": woken,
    }))
}

fn curation_rule_json(r: &crate::rows::CurationRule) -> Value {
    json!({
        "id": r.id,
        "slug": r.slug,
        "kind": r.kind.as_str(),
        "match_type": r.match_type.as_str(),
        "pattern": r.pattern,
        "reason": r.reason,
        "state": r.state.as_str(),
        "created_at": r.created_at,
        "created_by": r.created_by,
        "retired_at": r.retired_at,
        "retired_by": r.retired_by,
        "retired_note": r.retired_note,
    })
}

fn tool_curation_rule_add(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let slug = arg_string(args, "slug")?;
    let match_type_str = arg_string(args, "match_type")?;
    let pattern = arg_string(args, "pattern")?;
    let reason = arg_string(args, "reason")?;
    let created_by = arg_string(args, "created_by")?;
    let kind_str = opt_arg_string(args, "kind").unwrap_or_else(|| "deny".into());
    let match_type = match_type_str
        .parse::<crate::model::CurationMatchType>()
        .map_err(|msg| format!("match_type: {msg}"))?;
    let kind = kind_str
        .parse::<crate::model::CurationRuleKind>()
        .map_err(|msg| format!("kind: {msg}"))?;
    let (id, retroactive) = ctx
        .journal
        .insert_curation_rule(&crate::rows::NewCurationRule {
            slug,
            kind,
            match_type,
            pattern,
            reason,
            created_by,
        })
        .map_err(|e| format!("{e}"))?;
    let rule = ctx
        .journal
        .get_curation_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| "rule disappeared between insert and read".to_string())?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "rule": curation_rule_json(&rule),
        "retroactive_rejected_count": retroactive,
        "designer_woken": woken,
    }))
}

pub(crate) fn tool_curation_rule_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let filter = resolve_state_filter::<crate::model::CurationRuleState>(
        args,
        crate::model::CurationRuleState::Active,
    )?;
    let rows = journal
        .list_curation_rules(filter)
        .map_err(|e| format!("sqlite: {e}"))?;
    let rules: Vec<Value> = rows.iter().map(curation_rule_json).collect();
    Ok(json!({ "rules": rules }))
}

pub(crate) fn tool_curation_rule_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = crate::id::CurationRuleId::from(id_str.as_str());
    let rule = journal
        .get_curation_rule(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("curation_rule {id_str:?} not found"))?;
    Ok(curation_rule_json(&rule))
}

fn tool_curation_rule_retire(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let retired_by = arg_string(args, "retired_by")?;
    let note = arg_string(args, "note")?;
    let id = crate::id::CurationRuleId::from(id_str.as_str());
    let after = ctx
        .journal
        .retire_curation_rule(&id, &retired_by, &note)
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "rule": curation_rule_json(&after),
        "designer_woken": woken,
    }))
}

/// Resolve an UpstreamUrlMissing block by attaching a recipe to
/// the target: fetch + verify the source via pkg-fetch, write a
/// stub recipe, point `targets.recipe_path` at it, and resolve
/// the open block (which the journal's resolve_block transitions
/// the target back to Building).
pub(crate) fn tool_seed_attach_upstream(
    ctx: &Context<'_>,
    args: &Value,
) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    seed_attach_upstream_as(ctx, args, &decided_by)
}

pub(crate) fn seed_attach_upstream_as(
    ctx: &Context<'_>,
    args: &Value,
    decided_by: &str,
) -> Result<Value, String> {
    let target_id_str = arg_string(args, "target_id")?;
    let upstream_url = arg_string(args, "upstream_url")?;
    let license_hint = arg_string(args, "license_hint")?;
    if license_hint.trim().is_empty() {
        return Err(
            "license_hint is required (SPDX expression); \
             the scaffolder refuses to write a recipe with no \
             license_hint and won't accept an 'UNKNOWN' placeholder"
                .to_string(),
        );
    }
    let sha256 = opt_arg_string(args, "sha256");
    let verify_str = opt_arg_string(args, "verify").unwrap_or_else(|| "auto".into());
    let sig_url_arg = opt_arg_string(args, "sig_url");
    let pubkey_arg = opt_arg_string(args, "pubkey");
    let version = opt_arg_string(args, "version");
    let description = opt_arg_string(args, "description").unwrap_or_default();

    let verify = match verify_str.as_str() {
        "auto" => crate::recipe_gen::VerifyMode::Auto,
        "none" => crate::recipe_gen::VerifyMode::None,
        "gpg" => {
            let pubkey = pubkey_arg.as_deref().ok_or_else(|| {
                "verify='gpg' requires the `pubkey` arg with the maintainer's \
                 ASCII-armored public key (-----BEGIN PGP PUBLIC KEY BLOCK-----). \
                 The key gets stored inside the recipe directory as \
                 upstream-key.asc so re-verification stays self-contained."
                    .to_string()
            })?;
            crate::recipe_gen::VerifyMode::Gpg {
                pubkey_armored: pubkey,
                sig_url: sig_url_arg.as_deref(),
            }
        }
        other => {
            return Err(format!(
                "verify must be 'auto', 'gpg', or 'none'; got {other:?}"
            ));
        }
    };

    let target_id = crate::id::TargetId::from(target_id_str.as_str());
    let target = ctx
        .journal
        .get_target(&target_id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("target {target_id_str:?} not found"))?;

    if matches!(
        target.state,
        TargetState::Promoted | TargetState::Abandoned
    ) {
        return Err(format!(
            "target is in terminal state {:?}; refusing to attach",
            target.state.as_str()
        ));
    }
    if let Some(p) = target.recipe_path.as_deref() {
        return Err(format!(
            "target already has a recipe_path ({p}); refusing to overwrite. Withdraw or abandon first if you want to replace it."
        ));
    }

    let dirs = ctx.data_dirs.as_ref().ok_or_else(|| {
        "designer-mcp was not configured with a data dir; cannot attach recipe".to_string()
    })?;

    let outcome = crate::recipe_gen::fetch_and_write_stub(
        dirs,
        &crate::recipe_gen::FetchSpec {
            name: &target.name,
            url: &upstream_url,
            sha256: sha256.as_deref(),
            verify,
            version: version.as_deref(),
            description: &description,
            license_hint: &license_hint,
        },
    )
    .map_err(|e| format!("fetch+write: {e}"))?;

    let recipe_path_str = outcome.candidate_dir.display().to_string();
    let now = crate::journal::now_rfc3339_public();
    ctx.journal
        .conn()
        .execute(
            "UPDATE targets SET recipe_path = ?1, upstream = ?2, updated_at = ?3 WHERE id = ?4",
            rusqlite::params![&recipe_path_str, &upstream_url, &now, &target_id],
        )
        .map_err(|e| format!("update target: {e}"))?;

    // Record the pin-time signature attestation (GPG mode only). The
    // build path never re-checks it; the journal is the durable record.
    if let Some(att) = &outcome.attestation {
        ctx.journal
            .record_source_attestation(&crate::rows::SourceAttestationRow {
                sha256: att.sha256.clone(),
                source_name: att.source_name.clone(),
                verified_by: att.verified_by.clone(),
                key_fpr: att.key_fpr.clone(),
                sig_created: att.sig_created.clone(),
                target_id: Some(target_id_str.clone()),
            })
            .map_err(|e| format!("record attestation: {e}"))?;
    }

    // Resolve any open block on this target -- typically the
    // UpstreamUrlMissing one opened by surface_missing_recipe_path.
    // resolve_block returns the target to Building.
    let mut resolved_block_id: Option<crate::id::BlockId> = None;
    if let Some(bid) = target.blocked_on.as_ref() {
        if let Ok(Some(block)) = ctx.journal.get_block(bid) {
            if matches!(block.state, crate::model::BlockState::Open) {
                ctx.journal
                    .resolve_block(
                        bid,
                        decided_by,
                        "upstream URL attached via seed_attach_upstream",
                    )
                    .map_err(|e| format!("resolve_block: {e}"))?;
                resolved_block_id = Some(bid.clone());
            }
        }
    }

    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "target_id": target_id,
        "target_name": target.name,
        "recipe_path": recipe_path_str,
        "upstream_url": upstream_url,
        "sha256": outcome.sha256,
        "size": outcome.size,
        "resolved_block_id": resolved_block_id,
        "designer_woken": woken,
    }))
}

fn tool_attempt_replay(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = crate::id::AttemptId::from(id_str.as_str());
    let original = ctx
        .journal
        .get_attempt(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let Some(dispatcher) = ctx.dispatcher.as_ref() else {
        return Err(
            "designer-mcp was started without a dispatcher; attempt_replay disabled"
                .to_string(),
        );
    };

    // Insert the child attempt first so the journal records the
    // intent even if the dispatcher call fails (we then update
    // verdict=Error via attempt_finish).
    let replay_id = ctx
        .journal
        .insert_attempt(&crate::rows::NewAttempt {
            target_id: original.target_id.clone(),
            parent_id: Some(id.clone()),
            recipe_path: original.recipe_path.clone(),
            mutation: json!({
                "source": "attempt_replay",
                "of": id.as_str(),
            })
            .to_string(),
            rule_id: original.rule_id.clone(),
            budget_class: original.budget_class.clone(),
        })
        .map_err(|e| format!("insert child attempt: {e}"))?;

    let recipe_path = std::path::Path::new(&original.recipe_path);
    let run = match dispatcher.client.submit_scratch(
        recipe_path,
        &dispatcher.stage_repo,
        None,
        autobuilder_api::BuildMode::Release,
        // Manual MCP re-dispatch: attestations ride the autonomous
        // runner path (runner::collect_attestations); wiring this path
        // is a follow-up. See docs/design/upstream-signature-attestation.md.
        Vec::new(),
    ) {
        Ok(r) => r,
        Err(e) => {
            // Mark the inserted child attempt as Error so callers
            // see the dispatcher rejection in the journal too.
            let _ = ctx.journal.attempt_finish(
                &replay_id,
                crate::model::AttemptVerdict::Error,
                Some(&format!("{e}")),
                None,
            );
            return Err(format!("dispatcher submit: {e}"));
        }
    };
    // Best-effort job-id capture so a later promotion review can
    // find this replay's scratch outputs. A replay races the
    // dispatcher's job materialisation; an empty job list (or an
    // outright error) downgrades to None rather than failing the
    // whole replay.
    let job_id_opt = dispatcher
        .client
        .list_jobs_for_run(&run.id)
        .ok()
        .and_then(|jobs| jobs.into_iter().next().map(|j| j.id));
    ctx.journal
        .attempt_set_dispatch(
            &replay_id,
            run.id.as_str(),
            job_id_opt.as_ref().map(|j| j.as_str()),
        )
        .map_err(|e| format!("attempt_set_dispatch: {e}"))?;
    // Note: we deliberately don't wait_for_job_done -- replay is
    // fire-and-forget so the operator can chain multiple replays
    // without blocking on each one. attempt_log_tail / dispatcher
    // logs are the audit surface.
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "original_attempt_id": id,
        "replay_attempt_id": replay_id,
        "run_id": run.id.as_str(),
        "designer_woken": woken,
    }))
}

fn tool_suggestion_reject(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let id = crate::id::SuggestionId::from(id_str.as_str());
    let after = ctx
        .journal
        .reject_suggestion(&id, &decided_by, note.as_deref())
        .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "name": after.name,
        "decided_at": after.decided_at,
        "decided_by": after.decided_by,
        "decision_note": after.decision_note,
        "designer_woken": woken,
    }))
}

/// Accept a pending seed suggestion. If the suggestion's
/// source_attempt_id resolves to a target with a recipe_path,
/// clone that recipe into a fresh candidate dir with the
/// suggestion's name appended to [build_deps].needed; point the
/// target at the new dir; transition non-terminal targets back to
/// `building` so the next iteration tries again with the mutated
/// recipe.
///
/// Skips the recipe-mutation step (cleanly, with a note) when:
/// - the suggestion has no source_attempt_id (it came in via
///   `add-seed` / `notify-version` / operator typing),
/// - the source attempt's target has no recipe_path yet, or
/// - the context wasn't built with a DataDirs handle (which is
///   the production path; in-process tests opt in explicitly).
fn tool_suggestion_accept(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let force = args
        .get("force")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let id = crate::id::SuggestionId::from(id_str.as_str());
    let outcome = crate::flow::apply_accept(
        ctx.journal,
        ctx.data_dirs.as_ref(),
        &id,
        &decided_by,
        note.as_deref(),
        force,
    )
    .map_err(|e| format!("{e}"))?;
    let woken = wake_designer_if_configured(ctx);
    let after = &outcome.suggestion;
    Ok(json!({
        "id": after.id,
        "state": after.state.as_str(),
        "name": after.name,
        "decided_at": after.decided_at,
        "decided_by": after.decided_by,
        "decision_note": after.decision_note,
        "target_mutated_id": outcome.target_mutated_id,
        "new_recipe_path": outcome.new_recipe_path,
        "new_target_state": outcome.new_target_state.map(|s| s.as_str()),
        "mutation_skipped_reason": outcome.mutation_skipped_reason,
        "seeded_target_id": outcome.seeded_target_id,
        "seed_skipped_reason": outcome.seed_skipped_reason,
        "waiting_block_id": outcome.waiting_block_id,
        "wait_skipped_reason": outcome.wait_skipped_reason,
        // Back-compat alias: prior to the auto-seed slice, the
        // only skip reason was the mutation one.
        "skipped_reason": outcome.mutation_skipped_reason,
        "designer_woken": woken,
    }))
}

pub(crate) fn tool_journal_query(journal: &Journal, args: &Value) -> Result<Value, String> {
    const DEFAULT_LIMIT: usize = 100;
    const MAX_LIMIT: usize = 1000;

    let sql = arg_string(args, "sql")?;
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(1, MAX_LIMIT))
        .unwrap_or(DEFAULT_LIMIT);

    let mut stmt = journal
        .conn()
        .prepare(&sql)
        .map_err(|e| format!("prepare: {e}"))?;

    // Reject any statement that would write. sqlite's
    // sqlite3_stmt_readonly() returns false for DDL / DML and for
    // PRAGMAs that mutate; we surface this as a tool error so
    // callers see a clear "read-only" message rather than a
    // sqlite-side authorization or runtime failure.
    if !stmt.readonly() {
        return Err(
            "journal_query is read-only; statement would write to the journal"
                .to_string(),
        );
    }

    let column_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let col_count = column_names.len();

    let mut rows_out: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
    while let Some(row) = rows.next().map_err(|e| format!("step: {e}"))? {
        if rows_out.len() >= limit {
            // Probe one more to see if there's at least one more
            // row beyond the limit; if so, set truncated and stop.
            truncated = true;
            break;
        }
        let mut cells: Vec<Value> = Vec::with_capacity(col_count);
        for i in 0..col_count {
            cells.push(value_ref_to_json(row.get_ref(i).map_err(|e| {
                format!("get column {i}: {e}")
            })?));
        }
        rows_out.push(Value::Array(cells));
    }

    let row_count = rows_out.len();
    Ok(json!({
        "columns": column_names,
        "rows": rows_out,
        "row_count": row_count,
        "truncated": truncated,
        "limit": limit,
    }))
}

fn value_ref_to_json(v: rusqlite::types::ValueRef<'_>) -> Value {
    use rusqlite::types::ValueRef::*;
    match v {
        Null => Value::Null,
        Integer(i) => json!(i),
        Real(f) => json!(f),
        Text(b) => match std::str::from_utf8(b) {
            Ok(s) => Value::String(s.to_string()),
            // Fall back to a lossy debug form for non-UTF-8 text;
            // designer's journal never writes such, but the
            // escape hatch shouldn't crash if a future column
            // ever does.
            Err(_) => Value::String(format!("<non-utf8 {} bytes>", b.len())),
        },
        Blob(b) => json!({ "blob_bytes": b.len() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{ClosureId, TargetId};
    use crate::model::{BlockKind, TargetState};
    use crate::rows::{NewAttempt, NewBlock, NewClosure, NewTarget};
    use mcp_stdio::{
        METHOD_NOT_FOUND as JSONRPC_METHOD_NOT_FOUND, PARSE_ERROR as JSONRPC_PARSE_ERROR,
    };

    fn fresh() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    /// Run one raw line through the real shared transport so the
    /// tests cover parse-error and notification handling end to end.
    fn handle_line(ctx: &Context<'_>, line: &str) -> Option<String> {
        let mut out = Vec::new();
        let input = format!("{line}\n");
        mcp_stdio::serve(input.as_bytes(), &mut out, |req| handle_request(ctx, req))
            .expect("in-memory transport io cannot fail");
        if out.is_empty() {
            None
        } else {
            Some(String::from_utf8(out).unwrap().trim_end().to_string())
        }
    }

    fn seed_closure(j: &Journal, name: &str) -> ClosureId {
        j.insert_closure(&NewClosure {
            name: name.into(),
            spec_path: format!("data/designer/closures/{name}/closure.toml"),
        })
        .unwrap()
    }

    fn seed_target(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
        j.insert_target(&NewTarget {
            closure_id: c.clone(),
            name: name.into(),
            upstream: format!("https://example.com/{name}.tar.gz"),
            topo_rank: 0,
            recipe_path: Some(format!("/abs/{name}")),
        })
        .unwrap()
    }

    fn seed_metric(j: &Journal, c: &ClosureId, name: &str, passed: i64, failed: i64) {
        j.record_build_metric(&crate::rows::NewBuildMetric {
            closure_id: c.clone(),
            recipe_name: name.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            passed,
            failed,
            skipped: 0,
            errored: 0,
            xfailed: 0,
            status: "ran".into(),
            extra_json: None,
        })
        .unwrap();
    }

    #[test]
    fn closure_test_diff_classifies_movers_and_omits_unchanged() {
        let j = fresh();
        let base = seed_closure(&j, "base");
        let next = seed_closure(&j, "next");
        seed_metric(&j, &base, "zlib", 10, 0);
        seed_metric(&j, &next, "zlib", 8, 2); // regression
        seed_metric(&j, &base, "openssl", 5, 0);
        seed_metric(&j, &next, "openssl", 5, 0); // unchanged -> omitted
        seed_metric(&j, &next, "curl", 3, 0); // new

        let args = json!({ "baseline": "base", "current": "next" });
        let out = tool_closure_test_diff(&j, &args).expect("diff");

        assert_eq!(out["summary"]["regressions"], 1);
        assert_eq!(out["summary"]["new"], 1);
        assert_eq!(out["summary"]["removed"], 0);
        let pkgs = out["packages"].as_array().unwrap();
        // openssl (unchanged) is omitted: only zlib + curl moved.
        assert_eq!(pkgs.len(), 2);
        let zlib = pkgs.iter().find(|p| p["name"] == "zlib").unwrap();
        assert_eq!(zlib["kind"], "regression");
        assert_eq!(zlib["baseline"]["passed"], 10);
        assert_eq!(zlib["current"]["failed"], 2);
    }

    #[test]
    fn closure_test_diff_unknown_closure_errors() {
        let j = fresh();
        seed_closure(&j, "base");
        let args = json!({ "baseline": "base", "current": "ghost" });
        assert!(tool_closure_test_diff(&j, &args).is_err());
    }

    fn parse_response(line: &str) -> Value {
        serde_json::from_str(line).unwrap()
    }

    fn tool_text(resp: &Value) -> String {
        resp.pointer("/result/content/0/text")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn malformed_json_yields_parse_error_envelope() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), "not json").unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_PARSE_ERROR);
    }

    #[test]
    fn notification_yields_no_response() {
        let j = fresh();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn initialize_returns_server_info_and_protocol_version() {
        let j = fresh();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["id"], 1);
        assert_eq!(v["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(v["result"]["serverInfo"]["name"], SERVER_NAME);
        assert!(v["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn unknown_method_yields_method_not_found() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"wat"}"#).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn every_advertised_tool_has_object_input_schema() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let v = parse_response(&resp);
        for t in v["result"]["tools"].as_array().unwrap() {
            assert_eq!(t["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn closure_list_returns_per_state_counts() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let a = seed_target(&j, &c, "a");
        let b = seed_target(&j, &c, "b");
        let _d = seed_target(&j, &c, "d");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        j.advance_target_state(&b, TargetState::Proposed).unwrap();
        let resp = handle_line(
            &Context::read_only(&j),
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"closure_list"}}"#,
        )
        .unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        let closures = payload["closures"].as_array().unwrap();
        assert_eq!(closures.len(), 1);
        let entry = &closures[0];
        assert_eq!(entry["name"], "stage1-core");
        let counts = &entry["target_counts"];
        assert_eq!(counts["pending"], 1);
        assert_eq!(counts["building"], 1);
        assert_eq!(counts["proposed"], 1);
        assert_eq!(counts["promoted"], 0);
    }

    #[test]
    fn target_inspect_returns_ladder() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "m4");
        let a1 = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: r#"{"k":"v"}"#.into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(&a1, crate::model::AttemptVerdict::Pass, Some("ok"), None).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"target_inspect","arguments":{{"id":{:?}}}}}}}"#,
            t.as_str()
        );
        let resp = handle_line(&Context::read_only(&j), &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["name"], "m4");
        let attempts = payload["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0]["verdict"], "pass");
        assert_eq!(attempts[0]["error_excerpt"], "ok");
    }

    #[test]
    fn target_inspect_unknown_id_returns_tool_error_not_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"target_inspect","arguments":{"id":"01KAB000000000000000000000"}}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        // tools/call always returns a successful envelope; tool
        // errors live inside isError=true.
        assert!(v["error"].is_null());
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    #[test]
    fn block_inspect_includes_target_snapshot() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let t = seed_target(&j, &c, "flex");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "stack..".into(),
            attempts_ladder: r#"["01KZZ000000000000000000000"]"#.into(),
            waiting_for_target_id: None,
        }).unwrap();
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"block_inspect","arguments":{{"id":{:?}}}}}}}"#,
            b.as_str()
        );
        let resp = handle_line(&Context::read_only(&j), &req).unwrap();
        let v = parse_response(&resp);
        let payload: Value = serde_json::from_str(&tool_text(&v)).unwrap();
        assert_eq!(payload["kind"], "novel_failure");
        assert_eq!(payload["state"], "open");
        assert_eq!(payload["target_snapshot"]["name"], "flex");
        assert_eq!(payload["target_snapshot"]["state"], "blocked");
    }

    #[test]
    fn tools_call_missing_arguments_id_is_tool_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"target_inspect"}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("missing"));
    }

    #[test]
    fn tools_call_unknown_tool_returns_jsonrpc_error() {
        let j = fresh();
        let req = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"recipe_edit"}}"#;
        let resp = handle_line(&Context::read_only(&j), req).unwrap();
        let v = parse_response(&resp);
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
    }

    #[test]
    fn ping_returns_empty_object() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#).unwrap();
        let v = parse_response(&resp);
        assert!(v["result"].is_object());
    }

    // ---- rounded-out read surface ----

    fn call(j: &Journal, name: &str, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0", "id": 100,
            "method": "tools/call",
            "params": { "name": name, "arguments": args },
        });
        let resp = handle_line(&Context::read_only(j), &req.to_string()).unwrap();
        parse_response(&resp)
    }

    fn call_with_ctx(ctx: &Context<'_>, name: &str, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0", "id": 101,
            "method": "tools/call",
            "params": { "name": name, "arguments": args },
        });
        let resp = handle_line(ctx, &req.to_string()).unwrap();
        parse_response(&resp)
    }

    fn payload(v: &Value) -> Value {
        serde_json::from_str(&tool_text(v)).unwrap()
    }

    #[test]
    fn tools_list_advertises_full_surface() {
        let j = fresh();
        let resp = handle_line(&Context::read_only(&j), r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let v = parse_response(&resp);
        let names: Vec<&str> = v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "closure_list",
                "target_inspect",
                "block_inspect",
                "closure_status",
                "attempt_inspect",
                "attempt_log_tail",
                "proposal_list",
                "proposal_inspect",
                "source_diff",
                "closure_test_diff",
                "block_list",
                "suggestion_list",
                "proposal_decide",
                "block_resolve",
                "closure_create",
                "closure_pause",
                "closure_resume",
                "closure_abandon",
                "closure_reap",
                "target_abandon",
                "target_retry",
                "target_revert_accept",
                "redo",
                "candidate_submit",
                "rust_plan",
                "suggestion_accept",
                "suggestion_reject",
                "rule_list",
                "rule_inspect",
                "rule_propose",
                "rule_promote",
                "rule_graduate",
                "rule_retire",
                "curation_rule_add",
                "curation_rule_list",
                "curation_rule_inspect",
                "curation_rule_retire",
                "seed_attach_upstream",
                "attempt_replay",
                "journal_query",
                "build_floor",
                "recipe_lint",
            ]
        );
    }

    #[test]
    fn recipe_lint_text_reports_drift_and_canonical() {
        let j = fresh();
        let noncanonical = "[recipe]\ndescription = \"d\"\nname        = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[build_deps]\nneeded = [\"a\", \"b\"]\n";
        let v = call(&j, "recipe_lint", json!({ "text": noncanonical }));
        assert_eq!(v["result"]["isError"], json!(false));
        let p = payload(&v);
        assert_eq!(p["source"], json!("text"));
        assert_eq!(p["clean"], json!(false));
        assert!(p["diff"].as_str().unwrap().contains("+name = \"n\""), "{p}");
        let canonical = p["canonical"].as_str().unwrap();
        assert!(canonical.starts_with("[recipe]\nname = \"n\""), "{canonical}");
        assert!(canonical.contains("needed = [\n    \"a\",\n    \"b\",\n]"), "{canonical}");
    }

    #[test]
    fn recipe_lint_text_clean_on_canonical() {
        let j = fresh();
        let canonical = crate::recipe_fmt::format_recipe(
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n",
        )
        .unwrap();
        let v = call(&j, "recipe_lint", json!({ "text": canonical }));
        let p = payload(&v);
        assert_eq!(p["clean"], json!(true));
        assert_eq!(p["diff"], json!(""));
    }

    #[test]
    fn recipe_lint_requires_exactly_one_input() {
        let j = fresh();
        let neither = call(&j, "recipe_lint", json!({}));
        assert_eq!(neither["result"]["isError"], json!(true));
        let both = call(&j, "recipe_lint", json!({ "text": "x", "path": "y" }));
        assert_eq!(both["result"]["isError"], json!(true));
    }

    #[test]
    fn recipe_lint_path_reads_file() {
        let j = fresh();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("recipe.toml");
        std::fs::write(
            &p,
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\ndescription = \"a thing that does things\"\nhomepage = \"https://x/\"\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        // Pass the directory; the tool resolves recipe.toml within.
        let v = call(&j, "recipe_lint", json!({ "path": dir.path().to_str().unwrap() }));
        let payload = payload(&v);
        assert_eq!(payload["clean"], json!(true));
        assert!(payload["source"].as_str().unwrap().ends_with("recipe.toml"));
        // path input also carries the semantic lint; this recipe is clean.
        assert_eq!(payload["lint_clean"], json!(true));
        assert_eq!(payload["diagnostics"], json!([]));
    }

    #[test]
    fn recipe_lint_path_surfaces_diagnostics() {
        let j = fresh();
        let dir = tempfile::tempdir().unwrap();
        // Canonical format, but names a patch blob that is absent ->
        // a patch-missing ERROR diagnostic, lint_clean = false.
        std::fs::write(
            dir.path().join("recipe.toml"),
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\ndescription = \"a thing that does things\"\nhomepage = \"https://x/\"\nlicense_hint = \"MIT\"\n\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = \"0001-x.patch\"\nstrip = 1\nstage = \"build\"\n",
        )
        .unwrap();
        let v = call(&j, "recipe_lint", json!({ "path": dir.path().to_str().unwrap() }));
        let p = payload(&v);
        assert_eq!(p["clean"], json!(true)); // format is canonical
        assert_eq!(p["lint_clean"], json!(false)); // but a lint error
        let diags = p["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["code"], json!("patch-missing"));
        assert_eq!(diags[0]["severity"], json!("error"));
    }

    #[test]
    fn recipe_lint_text_has_no_diagnostics_field() {
        let j = fresh();
        let v = call(
            &j,
            "recipe_lint",
            json!({ "text": "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n" }),
        );
        let p = payload(&v);
        // text input has no directory, so cross-file lint is not run.
        assert!(p.get("diagnostics").is_none(), "{p}");
        assert!(p.get("lint_clean").is_none(), "{p}");
    }

    #[test]
    fn closure_status_returns_counts_and_open_blocks() {
        let j = fresh();
        let c = seed_closure(&j, "stage1-core");
        let a = seed_target(&j, &c, "a");
        let _b = seed_target(&j, &c, "b");
        j.advance_target_state(&a, TargetState::Building).unwrap();
        let _block = j.open_block(&NewBlock {
            target_id: Some(a.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let v = call(&j, "closure_status", json!({ "name": "stage1-core" }));
        let body = payload(&v);
        assert_eq!(body["name"], "stage1-core");
        assert_eq!(body["target_counts"]["pending"], 1);
        assert_eq!(body["target_counts"]["blocked"], 1);
        let open_blocks = body["open_blocks"].as_array().unwrap();
        assert_eq!(open_blocks.len(), 1);
        assert_eq!(open_blocks[0]["kind"], "novel_failure");
        assert_eq!(open_blocks[0]["target_name"], "a");
    }

    #[test]
    fn closure_status_unknown_name_is_tool_error() {
        let j = fresh();
        let v = call(&j, "closure_status", json!({ "name": "missing" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn attempt_inspect_returns_full_row() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: r#"{"k":"v"}"#.into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_set_dispatch(&a, "01KAB000000000000000000000", None).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, Some("ok"), Some("/log"))
            .unwrap();
        let v = call(&j, "attempt_inspect", json!({ "id": a.as_str() }));
        let body = payload(&v);
        assert_eq!(body["verdict"], "pass");
        assert_eq!(body["run_id"], "01KAB000000000000000000000");
        assert_eq!(body["log_path"], "/log");
        assert_eq!(body["budget_class"], "default");
        // The review diff rides along: no canonical root in this
        // read-only ctx -> "new", and the mutation chain is present.
        assert_eq!(body["diff"]["kind"], "new");
        assert_eq!(body["diff"]["target_name"], "m4");
        assert_eq!(body["diff"]["mutation_chain"].as_array().unwrap().len(), 1);
        assert!(body["diff"]["mutation_chain"][0]["mutation"]
            .as_str()
            .unwrap()
            .contains("\"k\":\"v\""));
    }

    #[test]
    fn attempt_log_tail_with_no_log_path_returns_note() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let v = call(&j, "attempt_log_tail", json!({ "id": a.as_str() }));
        let body = payload(&v);
        assert!(body["log_path"].is_null());
        assert_eq!(body["text"], "");
        assert_eq!(body["note"], "attempt has no log_path recorded");
    }

    #[test]
    fn attempt_log_tail_reads_last_bytes_of_real_file() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("attempt.log");
        let mut f = std::fs::File::create(&log).unwrap();
        // Write 10 KiB of distinct content; ask for last 256 bytes.
        for i in 0..10240u32 {
            write!(f, "{}", (b'A' + (i % 26) as u8) as char).unwrap();
        }
        drop(f);

        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_finish(
            &a,
            crate::model::AttemptVerdict::FailCompile,
            None,
            Some(log.to_str().unwrap()),
        ).unwrap();
        let v = call(
            &j,
            "attempt_log_tail",
            json!({ "id": a.as_str(), "bytes": 256 }),
        );
        let body = payload(&v);
        assert_eq!(body["bytes_returned"], 256);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["text"].as_str().unwrap().len(), 256);
    }

    #[test]
    fn proposal_list_defaults_to_pending() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t,
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        // Approve via the journal so we have one proposal in
        // non-pending state for the all-state test below.
        // (Re-create a second proposal that stays pending.)
        let _ = j.decide_proposal(&p, crate::model::ProposalState::Approved, "auke", None).unwrap();

        let v = call(&j, "proposal_list", json!({}));
        let body = payload(&v);
        assert_eq!(body["proposals"].as_array().unwrap().len(), 0);

        let v = call(&j, "proposal_list", json!({ "state": "all" }));
        let body = payload(&v);
        let names: Vec<&str> = body["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["state"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["approved"]);

        let v = call(&j, "proposal_list", json!({ "state": "approved" }));
        let body = payload(&v);
        assert_eq!(body["proposals"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn proposal_inspect_includes_target_and_attempt_snapshots() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a.clone(),
            rationale: "27 attempts; clean".into(),
        }).unwrap();
        let v = call(&j, "proposal_inspect", json!({ "id": p.as_str() }));
        let body = payload(&v);
        assert_eq!(body["state"], "pending");
        assert_eq!(body["target_snapshot"]["name"], "m4");
        assert_eq!(body["winning_attempt_snapshot"]["verdict"], "pass");
    }

    #[test]
    fn block_list_filters_state() {
        let j = fresh();
        let c = seed_closure(&j, "x");
        let t1 = seed_target(&j, &c, "a");
        let t2 = seed_target(&j, &c, "b");
        let b1 = j.open_block(&NewBlock {
            target_id: Some(t1),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "1".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let _b2 = j.open_block(&NewBlock {
            target_id: Some(t2),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "2".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        j.resolve_block(&b1, "auke", "fixed").unwrap();

        let v = call(&j, "block_list", json!({}));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 1);
        let v = call(&j, "block_list", json!({ "state": "resolved" }));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 1);
        let v = call(&j, "block_list", json!({ "state": "all" }));
        let body = payload(&v);
        assert_eq!(body["blocks"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn block_list_invalid_state_is_tool_error() {
        let j = fresh();
        let v = call(&j, "block_list", json!({ "state": "frozen" }));
        assert_eq!(v["result"]["isError"], true);
    }

    // ---- proposal_decide ----

    /// Set up a journal + filesystem suitable for the approve
    /// path: a candidate recipe dir with the minimum file set
    /// `promote_proposal` requires (a single `recipe.toml`), a
    /// canonical root with `registry.toml`, and a proposal pointing
    /// at the candidate. Returns the tempdir (keepalive), the
    /// canonical root, the proposal id, and the target id.
    fn seed_approve_setup(
        j: &Journal,
        name: &str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        crate::id::ProposalId,
        TargetId,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        // Candidate recipe dir.
        let cand = tmp.path().join("candidate").join(name);
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        std::fs::create_dir_all(cand.join("patches")).unwrap();
        // Canonical root.
        let canon = tmp.path().join("canonical");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        std::fs::write(
            canon.join("registry.toml"),
            "[registry]\nname = \"test\"\n",
        )
        .unwrap();
        // Journal rows.
        let c = seed_closure(j, "stage1");
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: name.into(),
                upstream: format!("https://example.com/{name}.tar.gz"),
                topo_rank: 0,
                recipe_path: Some(cand.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: cand.to_str().unwrap().into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "1 attempt".into(),
            })
            .unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (tmp, canon, p, t)
    }

    /// Reject/withdraw tests don't need a canonical tree; the
    /// pre-fix seed_proposal sufficed for those. Kept as the
    /// lightweight setup for the non-approve paths.
    fn seed_proposal(j: &Journal) -> (crate::id::ProposalId, TargetId) {
        let c = seed_closure(j, "stage1");
        let t = seed_target(j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None).unwrap();
        let p = j.propose_promotion(&crate::rows::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "1 attempt".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (p, t)
    }

    #[test]
    fn proposal_decide_approve_refused_over_mcp_even_when_promotable() {
        // Promotion is a human-only privilege (dispatch-web ->
        // designer-api, RBAC Curator). Even with the canonical root
        // fully wired so the promote ceremony *could* run, the MCP
        // surface must refuse approve and leave the journal and the
        // canonical tree untouched -- no agent may land a recipe.
        let j = fresh();
        let (_keepalive, canon, p, t) = seed_approve_setup(&j, "m4");
        let ctx = Context::read_only(&j).with_canonical_root(&canon);
        let v = call_with_ctx(
            &ctx,
            "proposal_decide",
            json!({
                "id": p.as_str(),
                "decision": "approve",
                "decided_by": "auke",
                "note": "LGTM",
            }),
        );
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("human-only"), "{}", tool_text(&v));
        // Nothing promoted: proposal stays Pending, target stays Proposed.
        let prop = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert!(prop.decided_at.is_none());
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Proposed);
        // No canonical-tree side effects.
        assert!(!canon.join("recipes/m4/recipe.toml").exists());
    }

    #[test]
    fn proposal_decide_approve_refused_without_canonical_root() {
        // Refusal is unconditional on server config: with no canonical
        // root configured the approve still fails with the human-only
        // message (not a canonical-root-missing message) and touches
        // nothing.
        let j = fresh();
        let (p, t) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "approve",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("human-only"), "{}", tool_text(&v));
        // Nothing touched: proposal stays Pending, target stays Proposed.
        let prop = j.get_proposal(&p).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert!(prop.decided_at.is_none());
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Proposed);
    }

    #[test]
    fn proposal_decide_reject_returns_target_to_pending() {
        let j = fresh();
        let (p, t) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
            "note": "needs cleanup",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "rejected");
        // Target returns to Pending after the reject; the
        // runner's pickup query expects Pending.
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
    }

    #[test]
    fn proposal_decide_invalid_decision_is_tool_error() {
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "merge",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("approve"));
    }

    #[test]
    fn proposal_decide_already_decided_is_tool_error() {
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let _ = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
        }));
        // Second decision on the already-decided proposal must fail.
        let v = call(&j, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "withdraw",
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn proposal_decide_with_pidfile_attempts_to_wake() {
        // End-to-end: write a pidfile for ourselves, install SIG_IGN
        // so the signal doesn't kill the test, decide a proposal,
        // and assert designer_woken=true. Reject wakes designer the
        // same way approve would; approve is not callable over MCP.
        let _lock = wake::test_flag_lock();
        wake::install_sigusr1_handler().unwrap();
        let j = fresh();
        let (p, _) = seed_proposal(&j);
        let pid_tmp = tempfile::tempdir().unwrap();
        let pid_path = pid_tmp.path().join("designer.pid");
        wake::write_pidfile(&pid_path).unwrap();

        let ctx = Context::with_pidfile(&j, &pid_path);
        let v = call_with_ctx(&ctx, "proposal_decide", json!({
            "id": p.as_str(),
            "decision": "reject",
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "rejected");
        assert_eq!(body["designer_woken"], true);
    }

    // ---- block_resolve ----

    fn seed_open_block(j: &Journal) -> (BlockId, TargetId) {
        let c = seed_closure(j, "stage1");
        let t = seed_target(j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "configure fails".into(),
            detail: "...".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        (b, t)
    }

    #[test]
    fn block_resolve_retry_returns_target_to_pending() {
        let j = fresh();
        let (b, t) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["resolution"], "retry");
        assert_eq!(body["target_snapshot"]["state"], "pending");
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
    }

    #[test]
    fn block_resolve_try_mutation_records_mutation_in_resolution() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "try_mutation",
            "resolved_by": "auke",
            "mutation": r#"{"set":{"build_deps":["readline"]}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert!(body["resolution"].as_str().unwrap().starts_with("try_mutation: "));
        assert!(body["resolution"].as_str().unwrap().contains("readline"));
        assert_eq!(body["target_snapshot"]["state"], "pending");
    }

    #[test]
    fn block_resolve_try_mutation_without_mutation_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "try_mutation",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("mutation"));
    }

    #[test]
    fn block_resolve_abandon_marks_target_abandoned() {
        let j = fresh();
        let (b, t) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "abandon",
            "resolved_by": "auke",
            "reason": "deprecated upstream",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["resolution"], "deprecated upstream");
        assert_eq!(body["target_snapshot"]["state"], "abandoned");
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Abandoned);
    }

    #[test]
    fn block_resolve_abandon_without_reason_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "abandon",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("reason"));
    }

    #[test]
    fn block_resolve_propose_rule_creates_candidate_and_resolves() {
        let j = fresh();
        let (b, t) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "propose_rule",
            "resolved_by": "auke",
            "rule_slug": "add-readline-to-build-deps",
            "rule_description": "autotools libreadline detection requires the header",
            "rule_condition": r#"{"verdict":"fail_compile","log_match":"readline/readline.h"}"#,
            "rule_mutation": r#"{"set":{"build_deps":["readline"]}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        let rule_id_str = body["proposed_rule_id"].as_str().expect("rule id");
        assert!(body["resolution"].as_str().unwrap().contains("propose_rule"));
        assert!(body["resolution"].as_str().unwrap().contains(rule_id_str));
        // Target back to Pending; runner picks it up next iteration.
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);
        // Rule was inserted as a candidate, linked to the block.
        let rule = j.get_rule(&crate::id::RuleId::from(rule_id_str)).unwrap().unwrap();
        assert_eq!(rule.slug, "add-readline-to-build-deps");
        assert_eq!(rule.state, crate::model::RuleState::Candidate);
        assert_eq!(rule.derived_from_block_id.as_ref(), Some(&b));
    }

    #[test]
    fn block_resolve_propose_rule_requires_all_rule_fields() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        // Missing rule_mutation.
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "propose_rule",
            "resolved_by": "auke",
            "rule_slug": "x",
            "rule_description": "y",
            "rule_condition": "z",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("rule_mutation"));
    }

    #[test]
    fn block_resolve_invalid_instruction_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "punt",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn block_resolve_already_resolved_is_tool_error() {
        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let _ = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let v = call(&j, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn block_resolve_with_pidfile_attempts_to_wake() {
        let _lock = wake::test_flag_lock();
        wake::install_sigusr1_handler().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("designer.pid");
        wake::write_pidfile(&pid_path).unwrap();

        let j = fresh();
        let (b, _) = seed_open_block(&j);
        let ctx = Context::with_pidfile(&j, &pid_path);
        let v = call_with_ctx(&ctx, "block_resolve", json!({
            "id": b.as_str(),
            "instruction": "retry",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["designer_woken"], true);
    }

    // ---- closure control ----

    #[test]
    fn closure_create_defaults_to_paused() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "import-batch" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "paused");
        assert_eq!(body["closure"]["name"], "import-batch");
        assert_eq!(j.closure_by_name("import-batch").unwrap().unwrap().state.as_str(), "paused");
    }

    #[test]
    fn closure_create_active_when_paused_false() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "live", "paused": false }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "active");
    }

    #[test]
    fn closure_create_records_note() {
        let j = fresh();
        let v = call(&j, "closure_create", json!({ "name": "n", "note": "mass import 2026-06-10" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["note"], "mass import 2026-06-10");
    }

    #[test]
    fn closure_create_records_known_registry() {
        let j = fresh();
        let ctx = Context::read_only(&j)
            .with_registry_set(crate::config::RegistrySet::single("staging", "/r/staging"));
        let v = call_with_ctx(&ctx, "closure_create", json!({ "name": "edge", "registry": "staging" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["registry"], "staging");
        assert_eq!(
            j.closure_by_name("edge").unwrap().unwrap().registry.as_deref(),
            Some("staging")
        );
    }

    #[test]
    fn diff_roots_resolve_baseline_from_per_closure_stage_repo() {
        use std::path::Path;
        let j = fresh();
        let mut cfg = crate::config::Config::default_for_init();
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
        let ctx = Context::read_only(&j)
            .with_canonical_root("/data/recipes/base")
            .with_stage_root("/data/repo/Base")
            .with_registry_set(cfg.registry_set())
            .with_stage_repo_roots(vec![
                ("base".into(), std::path::PathBuf::from("/data/repo/Base")),
                ("common".into(), std::path::PathBuf::from("/data/repo/Common")),
            ]);

        // A common closure's inspect diff names common and reads its
        // baseline pkg-meta from repo/Common, not the default repo/Base.
        let r = diff_roots(&ctx, Some("common"));
        assert_eq!(r.registry_name, Some("common"));
        assert_eq!(r.canonical_root, Some(Path::new("/data/recipes/common")));
        assert_eq!(r.stage_repo_name, Some("Common"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Common")));

        // No explicit registry -> the set default (first entry, base).
        let r = diff_roots(&ctx, None);
        assert_eq!(r.registry_name, Some("base"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Base")));

        // A single-registry instance (empty set) keeps the basename-
        // derived defaults regardless of the closure's registry.
        let ctx2 = Context::read_only(&j)
            .with_canonical_root("/r/dev")
            .with_stage_root("/repo/stage-dev");
        let r = diff_roots(&ctx2, Some("anything"));
        assert_eq!(r.registry_name, Some("dev"));
        assert_eq!(r.stage_repo_name, Some("stage-dev"));
        assert_eq!(r.stage_root, Some(Path::new("/repo/stage-dev")));
    }

    #[test]
    fn closure_create_rejects_unknown_registry() {
        let j = fresh();
        let ctx = Context::read_only(&j)
            .with_registry_set(crate::config::RegistrySet::single("dev", "/r/dev"));
        let v = call_with_ctx(&ctx, "closure_create", json!({ "name": "x", "registry": "ghost" }));
        assert!(tool_text(&v).contains("not configured"), "{}", tool_text(&v));
        // Nothing was created.
        assert!(j.closure_by_name("x").unwrap().is_none());
    }

    #[test]
    fn closure_create_rejects_existing_name() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_create", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_pause_active_to_paused() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_pause", json!({ "name": "stage1", "note": "lunch" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "paused");
        assert_eq!(body["closure"]["note"], "lunch");
    }

    #[test]
    fn closure_pause_when_already_paused_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_pause", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_resume_paused_to_active() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_resume", json!({ "name": "stage1" }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "active");
    }

    #[test]
    fn closure_resume_active_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_resume", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_abandon_records_reason_in_note() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "deprecated by stage1.5",
        }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "abandoned");
        assert_eq!(body["closure"]["note"], "deprecated by stage1.5");
    }

    #[test]
    fn closure_abandon_works_on_paused() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_pause", json!({ "name": "stage1" }));
        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "no longer needed",
        }));
        let body = payload(&v);
        assert_eq!(body["closure"]["state"], "abandoned");
    }

    #[test]
    fn closure_abandon_refuses_a_staged_member_and_says_how_to_proceed() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "completed work",
        }));
        assert_eq!(v["result"]["isError"], true);
        let text = tool_text(&v);
        assert!(text.contains("flagger"), "got {text}");
        assert!(text.contains("staged"), "got {text}");
        assert!(text.contains("force"), "got {text}");
        // Refused, so the closure is still workable.
        assert_eq!(
            j.closure_by_name("stage1").unwrap().unwrap().state,
            ClosureState::Active
        );
    }

    #[test]
    fn closure_abandon_force_discards_a_staged_member() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "flagger");
        j.advance_target_state(&t, TargetState::Accepted).unwrap();

        let v = call(&j, "closure_abandon", json!({
            "name": "stage1",
            "reason": "discarding",
            "force": true,
        }));
        assert_eq!(payload(&v)["closure"]["state"], "abandoned");
    }

    #[test]
    fn closure_abandon_already_abandoned_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "x" }));
        let v = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "again" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_reap_refuses_non_terminal() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);
        let v = call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn closure_reap_terminal_stamps_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "closure_abandon", json!({ "name": "stage1", "reason": "done" }));
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);

        let first = payload(&call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" })));
        assert_eq!(first["already_reaped"], false);
        assert!(first["closure"]["reaped_at"].is_string());

        let again = payload(&call_with_ctx(&ctx, "closure_reap", json!({ "name": "stage1" })));
        assert_eq!(again["already_reaped"], true);
    }

    #[test]
    fn closure_reap_without_data_dirs_is_tool_error() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let v = call(&j, "closure_reap", json!({ "name": "stage1" }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_abandon_without_open_block_just_transitions() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Building).unwrap();
        let v = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "upstream dead",
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "abandoned");
    }

    #[test]
    fn target_abandon_with_open_block_resolves_block_too() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let _ = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "upstream dead",
            "resolved_by": "auke",
        }));
        let block = j.get_block(&b).unwrap().unwrap();
        assert_eq!(block.state, BlockState::Resolved);
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Abandoned);
    }

    #[test]
    fn target_abandon_already_terminal_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Promoted).unwrap();
        let v = call(&j, "target_abandon", json!({
            "id": t.as_str(),
            "reason": "x",
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_retry_from_blocked_returns_to_pending() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let _b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::NovelFailure,
            summary: "x".into(),
            detail: "y".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "pending");
        assert!(body["target"]["blocked_on"].is_null());
    }

    #[test]
    fn target_retry_terminal_state_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Abandoned).unwrap();
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    // ---- target_revert_accept ----

    fn seed_staged_accept(j: &Journal, c: &ClosureId, name: &str) -> TargetId {
        let t = seed_target(j, c, name);
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "p".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let p = j.propose_promotion(&crate::NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        }).unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&p, "auke", None).unwrap();
        t
    }

    #[test]
    fn target_revert_accept_returns_target_to_proposed_with_a_live_proposal() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "gnome-shell");

        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
            "note": "built against a withdrawn gcr",
        }));
        let body = payload(&v);
        assert_eq!(body["target"]["state"], "proposed");
        let fresh_id = body["proposal_id"].as_str().unwrap();
        let prop = j.get_proposal(&ProposalId::from(fresh_id)).unwrap().unwrap();
        assert_eq!(prop.state, ProposalState::Pending);
        assert_eq!(prop.target_id, t);
    }

    #[test]
    fn target_revert_accept_note_is_optional() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "m4");
        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        assert_eq!(payload(&v)["target"]["state"], "proposed");
    }

    #[test]
    fn target_revert_accept_on_unaccepted_target_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_target(&j, &c, "m4");
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        let v = call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn target_revert_accept_then_retry_rebuilds() {
        // The pairing that target_abandon cannot offer: un-accept, then
        // rebuild. See docs/design/staged-promotion.md.
        let j = fresh();
        let c = seed_closure(&j, "dev-bumps");
        let t = seed_staged_accept(&j, &c, "gnome-shell");
        call(&j, "target_revert_accept", json!({
            "id": t.as_str(),
            "reverted_by": "sofar",
        }));
        let v = call(&j, "target_retry", json!({
            "id": t.as_str(),
            "resolved_by": "sofar",
        }));
        assert_eq!(payload(&v)["target"]["state"], "pending");
    }

    // ---- suggestion_accept / suggestion_reject ----

    fn seed_suggestion_with_attempt(
        j: &Journal,
        target_recipe_path: Option<String>,
        suggestion_name: &str,
    ) -> (crate::id::SuggestionId, crate::id::TargetId, crate::id::AttemptId) {
        let c = seed_closure(j, "stage1");
        let t = j.insert_target(&NewTarget {
            closure_id: c,
            name: "m4".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: target_recipe_path,
        }).unwrap();
        // Target into Blocked so we can verify the accept transitions
        // it to Building.
        let _b = j.open_block(&NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::DepInferenceUncertain,
            summary: "needs a dep".into(),
            detail: "...".into(),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        let a = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let sid = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: suggestion_name.into(),
            detail: "manifest-driven".into(),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: Some(a.clone()),
            confidence: crate::model::SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: None,
        }).unwrap();
        (sid, t, a)
    }

    fn make_test_recipe_on_disk(dir: &std::path::Path) {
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
    }

    fn ctx_with_dirs<'a>(j: &'a Journal, tmp: &tempfile::TempDir) -> (Context<'a>, crate::layout::DataDirs) {
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer-data"));
        crate::init_data_dir(&dirs).unwrap();
        let ctx = Context::read_only(j).with_data_dirs_inline(dirs.clone());
        (ctx, dirs)
    }

    // Local helper since Context::with_data_dirs takes self by value
    // but read_only doesn't chain easily across call_with_ctx; this
    // wires the same field directly for tests.
    impl<'a> Context<'a> {
        fn with_data_dirs_inline(mut self, dirs: crate::layout::DataDirs) -> Self {
            self.data_dirs = Some(dirs);
            self
        }
    }

    #[test]
    fn suggestion_accept_mutates_recipe_then_blocks_on_seeded_y() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, t, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
            "note": "looks right",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "accepted");
        assert_eq!(body["target_mutated_id"], serde_json::to_value(&t).unwrap());
        // Mutation puts X in Building, then the wait-block step
        // re-blocks it on Y.
        assert_eq!(body["new_target_state"], "blocked");
        assert!(body["waiting_block_id"].as_str().is_some(),
            "expected a wait block, got {body:?}");
        let new_path = body["new_recipe_path"].as_str().unwrap();
        let body_str = std::fs::read_to_string(
            std::path::Path::new(new_path).join("recipe.toml"),
        ).unwrap();
        assert!(body_str.contains("readline"));
        assert!(body_str.contains("zlib"));
        let target_after = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target_after.recipe_path.as_deref(), Some(new_path));
        assert_eq!(target_after.state, TargetState::Blocked);
        // Resolving Y to Proposed should auto-resume X.
        let seeded_id = crate::id::TargetId::from(
            body["seeded_target_id"].as_str().unwrap(),
        );
        j.advance_target_state(&seeded_id, TargetState::Proposed).unwrap();
        let target_after_y_proposed = j.get_target(&t).unwrap().unwrap();
        // WaitingOnTarget auto-resolve drops the parent to
        // Pending so the runner re-picks it up.
        assert_eq!(target_after_y_proposed.state, TargetState::Pending);
    }

    #[test]
    fn suggestion_accept_without_source_attempt_skips_mutation() {
        let j = fresh();
        let sid = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "operator-typed".into(),
            detail: "".into(),
            source_kind: crate::model::SuggestionSource::Operator,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: None,
        }).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "accepted");
        assert!(body["target_mutated_id"].is_null());
        assert_eq!(
            body["skipped_reason"],
            "suggestion has no resolvable source target; nothing to mutate"
        );
        assert_eq!(
            body["seed_skipped_reason"],
            "no parent target or closure_id; cannot infer closure for auto-seed"
        );
    }

    #[test]
    fn suggestion_accept_target_without_recipe_path_skips_mutation() {
        let j = fresh();
        // Target with no recipe_path -> mutation skipped.
        let (sid, _t, _a) = seed_suggestion_with_attempt(&j, None, "readline");
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "accepted");
        assert_eq!(body["skipped_reason"], "target has no recipe_path; cannot mutate");
    }

    #[test]
    fn suggestion_accept_without_data_dirs_skips_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, _t, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        // Context without data_dirs.
        let v = call(&j, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "accepted");
        assert_eq!(body["skipped_reason"], "caller did not supply a data dir; cannot mutate");
    }

    #[test]
    fn suggestion_accept_re_accept_is_tool_error() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, _t, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let _ = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn suggestion_accept_auto_seeds_y_in_x_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, x, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        // Recipe mutation happened, AND a fresh target for
        // readline was seeded in the same closure.
        let seeded_id_str = body["seeded_target_id"].as_str().expect("seeded");
        assert!(body["seed_skipped_reason"].is_null(), "got {:?}", body["seed_skipped_reason"]);
        let seeded_id = crate::id::TargetId::from(seeded_id_str);
        let seeded = j.get_target(&seeded_id).unwrap().unwrap();
        assert_eq!(seeded.name, "readline");
        let x_target = j.get_target(&x).unwrap().unwrap();
        assert_eq!(seeded.closure_id, x_target.closure_id);
        assert_eq!(seeded.state, TargetState::Pending);
        assert!(seeded.recipe_path.is_none(),
            "seeded target has no recipe yet; operator runs add-seed --from-url later");
    }

    #[test]
    fn suggestion_accept_skips_seed_when_name_already_target() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, x, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        // Pre-existing target by the same name in X's closure.
        let x_row = j.get_target(&x).unwrap().unwrap();
        let _ = j.insert_target(&crate::rows::NewTarget {
            closure_id: x_row.closure_id.clone(),
            name: "readline".into(),
            upstream: "operator-added".into(),
            topo_rank: 0,
            recipe_path: Some("/already/exists".into()),
        }).unwrap();

        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert!(body["seeded_target_id"].is_null());
        assert_eq!(
            body["seed_skipped_reason"],
            "target by this name already exists in the closure"
        );
    }

    #[test]
    fn suggestion_accept_skips_seed_for_terminal_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, x, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        let x_row = j.get_target(&x).unwrap().unwrap();
        j.set_closure_state(
            "stage1",
            ClosureState::Abandoned,
            &[ClosureState::Active, ClosureState::Paused],
            Some("done"),
        ).unwrap();
        let _ = x_row;

        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert!(body["seeded_target_id"].is_null());
        assert_eq!(
            body["seed_skipped_reason"],
            "parent closure is in terminal state; refusing to auto-seed"
        );
    }

    #[test]
    fn suggestion_accept_seeds_even_without_recipe_path() {
        // Mutation skipped (no recipe_path), but auto-seed still
        // happens because we have a parent target -> closure.
        let j = fresh();
        let (sid, _x, _a) = seed_suggestion_with_attempt(&j, None, "readline");
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(
            body["mutation_skipped_reason"],
            "target has no recipe_path; cannot mutate"
        );
        assert!(body["seeded_target_id"].as_str().is_some(),
            "expected an auto-seeded target even without recipe mutation");
    }

    #[test]
    fn suggestion_accept_skips_wait_block_when_seed_skipped() {
        // No source_attempt -> no auto-seed -> no wait block.
        let j = fresh();
        let sid = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "operator-typed".into(),
            detail: "".into(),
            source_kind: crate::model::SuggestionSource::Operator,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: None,
        }).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        assert!(body["waiting_block_id"].is_null());
        assert_eq!(
            body["wait_skipped_reason"],
            "no auto-seeded target; nothing to wait on"
        );
    }

    #[test]
    fn suggestion_accept_skips_wait_block_when_y_already_proposed() {
        // Pre-existing "readline" target already in Proposed -- the
        // dedup short-circuits the seed; the wait block also skips
        // because there's nothing to wait on. (seeded_target_id is
        // None because we didn't insert a fresh Y; the wait block
        // step sees no seeded_target_id and reports that reason.)
        let tmp = tempfile::tempdir().unwrap();
        let src_recipe = tmp.path().join("m4-recipe");
        make_test_recipe_on_disk(&src_recipe);
        let j = fresh();
        let (sid, x, _a) = seed_suggestion_with_attempt(
            &j,
            Some(src_recipe.display().to_string()),
            "readline",
        );
        let x_row = j.get_target(&x).unwrap().unwrap();
        let pre = j.insert_target(&crate::rows::NewTarget {
            closure_id: x_row.closure_id.clone(),
            name: "readline".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs/readline".into()),
        }).unwrap();
        j.advance_target_state(&pre, TargetState::Proposed).unwrap();

        let (ctx, _dirs) = ctx_with_dirs(&j, &tmp);
        let v = call_with_ctx(&ctx, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        let body = payload(&v);
        // seed itself was skipped (name collision) -> wait block
        // sees no seeded_target_id and reports the corresponding
        // skip reason.
        assert!(body["seeded_target_id"].is_null());
        assert!(body["waiting_block_id"].is_null());
        assert_eq!(
            body["wait_skipped_reason"],
            "no auto-seeded target; nothing to wait on"
        );
    }

    #[test]
    fn suggestion_reject_records_decision_only() {
        let j = fresh();
        let (sid, t, _a) = seed_suggestion_with_attempt(&j, Some("/abs/m4".into()), "readline");
        let v = call(&j, "suggestion_reject", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
            "note": "optional only",
        }));
        let body = payload(&v);
        assert_eq!(body["state"], "rejected");
        assert_eq!(body["decision_note"], "optional only");
        // Target untouched -- still blocked from the seed setup.
        let target = j.get_target(&t).unwrap().unwrap();
        assert_eq!(target.state, TargetState::Blocked);
    }

    // ---- curation_rules ----

    #[test]
    fn curation_rule_add_inserts_active_rule() {
        let j = fresh();
        let v = call(&j, "curation_rule_add", json!({
            "slug": "deny-qt",
            "match_type": "prefix",
            "pattern": "qt",
            "reason": "no qt-rooted stack for now",
            "created_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["slug"], "deny-qt");
        assert_eq!(body["rule"]["state"], "active");
        assert_eq!(body["rule"]["match_type"], "prefix");
        assert_eq!(body["retroactive_rejected_count"], 0);
    }

    #[test]
    fn curation_rule_add_retroactively_rejects_existing_pending() {
        let j = fresh();
        // Insert two pending suggestions first.
        let qt = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "qtbase".into(),
            detail: "from m4".into(),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        }).unwrap();
        let _rl = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "readline".into(),
            detail: "from m4".into(),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        }).unwrap();
        let v = call(&j, "curation_rule_add", json!({
            "slug": "deny-qt",
            "match_type": "prefix",
            "pattern": "qt",
            "reason": "no qt",
            "created_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["retroactive_rejected_count"], 1);
        let got_qt = j.get_suggestion(&qt).unwrap().unwrap();
        assert_eq!(got_qt.state, SuggestionState::Rejected);
        assert_eq!(got_qt.decided_by.as_deref(), Some("auto-curation:deny-qt"));
    }

    #[test]
    fn curation_rule_add_rejects_unknown_match_type() {
        let j = fresh();
        let v = call(&j, "curation_rule_add", json!({
            "slug": "x",
            "match_type": "regex",
            "pattern": "qt.*",
            "reason": "nope",
            "created_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("match_type"));
    }

    #[test]
    fn curation_rule_list_defaults_to_active() {
        let j = fresh();
        // active
        let _ = call(&j, "curation_rule_add", json!({
            "slug": "a", "match_type": "exact", "pattern": "a",
            "reason": "x", "created_by": "auke",
        }));
        // active then retired
        let _ = call(&j, "curation_rule_add", json!({
            "slug": "b", "match_type": "exact", "pattern": "b",
            "reason": "x", "created_by": "auke",
        }));
        let b_id = j
            .list_curation_rules(None).unwrap()
            .into_iter().find(|r| r.slug == "b").unwrap().id;
        j.retire_curation_rule(&b_id, "auke", "later").unwrap();

        let v = call(&j, "curation_rule_list", json!({}));
        let body = payload(&v);
        let slugs: Vec<&str> = body["rules"].as_array().unwrap()
            .iter().map(|r| r["slug"].as_str().unwrap()).collect();
        assert_eq!(slugs, vec!["a"]);

        let v_all = call(&j, "curation_rule_list", json!({ "state": "all" }));
        let body_all = payload(&v_all);
        let slugs_all: Vec<&str> = body_all["rules"].as_array().unwrap()
            .iter().map(|r| r["slug"].as_str().unwrap()).collect();
        assert_eq!(slugs_all, vec!["a", "b"]);
    }

    #[test]
    fn curation_rule_inspect_returns_full_row() {
        let j = fresh();
        let _ = call(&j, "curation_rule_add", json!({
            "slug": "deny-qt", "match_type": "prefix", "pattern": "qt",
            "reason": "no qt", "created_by": "auke",
        }));
        let rules = j.list_curation_rules(None).unwrap();
        let id = &rules[0].id;
        let v = call(&j, "curation_rule_inspect", json!({ "id": id.as_str() }));
        let body = payload(&v);
        assert_eq!(body["slug"], "deny-qt");
        assert_eq!(body["pattern"], "qt");
    }

    #[test]
    fn curation_rule_retire_via_mcp_sets_retired_state() {
        let j = fresh();
        let _ = call(&j, "curation_rule_add", json!({
            "slug": "x", "match_type": "exact", "pattern": "x",
            "reason": "x", "created_by": "auke",
        }));
        let id = j.list_curation_rules(None).unwrap().into_iter().next().unwrap().id;
        let v = call(&j, "curation_rule_retire", json!({
            "id": id.as_str(),
            "retired_by": "auke",
            "note": "reconsidered",
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "retired");
        assert_eq!(body["rule"]["retired_note"], "reconsidered");
    }

    #[test]
    fn suggestion_accept_force_overrides_auto_rejection_via_mcp() {
        let j = fresh();
        // Active rule that will auto-reject "qtbase".
        let _ = call(&j, "curation_rule_add", json!({
            "slug": "deny-qt", "match_type": "prefix", "pattern": "qt",
            "reason": "no qt", "created_by": "auke",
        }));
        // Inserting a suggestion now lands as rejected.
        let sid = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "qtbase".into(),
            detail: "from m4".into(),
            source_kind: crate::model::SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            version: None,
            closure_id: None,
            derived_from_rule_id: None,
        }).unwrap();
        // Strict accept refuses.
        let v_strict = call(&j, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
        }));
        assert_eq!(v_strict["result"]["isError"], true);
        // force=true flips it.
        let v_force = call(&j, "suggestion_accept", json!({
            "id": sid.as_str(),
            "decided_by": "auke",
            "force": true,
            "note": "exception",
        }));
        let body = payload(&v_force);
        assert_eq!(body["state"], "accepted");
        assert_eq!(body["decision_note"], "exception");
    }

    // ---- redo ----

    /// Plant a canonical recipe at `<root>/<registry>/recipes/<name>/`
    /// and return the recipes-root (`<root>/<registry>`) that the tool
    /// is handed as `canonical_recipes_root`.
    fn plant_registry_recipe(
        root: &std::path::Path,
        registry: &str,
        name: &str,
        release: u32,
    ) -> std::path::PathBuf {
        let recipes_root = root.join(registry);
        let dir = recipes_root.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = {name:?}\nversion = \"1.0.0\"\nrelease = {release}\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        recipes_root
    }

    #[test]
    fn redo_files_target_and_bumps_release() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["reopened"], json!(false));
        assert_eq!(p["release_bumped_to"], json!(3));
        assert_eq!(p["registry"], json!("dev"));
        assert_eq!(p["name"], json!("widget"));

        // The pre-seeded closure now carries one pending target.
        let closure = j.closure_by_name("rebuild").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(target.state, TargetState::Pending);

        // The candidate clone exists and carries the bumped release;
        // the canonical recipe is untouched.
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("release = 3"), "{cand_toml}");
        let canon = std::fs::read_to_string(
            tmp.path().join("recipes/dev/recipes/widget/recipe.toml"),
        )
        .unwrap();
        assert!(canon.contains("release = 2"), "{canon}");
    }

    #[test]
    fn redo_applies_metadata_to_candidate_only() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
            "description": "doodad for widgeting things",
            "homepage": "https://widget.example.org/",
            "summary": "A widget does widget things.\nAll day long.\n",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);

        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("description = \"doodad for widgeting things\""), "{cand_toml}");
        assert!(cand_toml.contains("homepage = \"https://widget.example.org/\""), "{cand_toml}");
        assert!(cand_toml.contains("summary = \"\"\"\nA widget does widget things."), "{cand_toml}");
        assert!(cand_toml.contains("release = 3"), "{cand_toml}");

        // The canonical recipe is untouched -- promotion stays human-gated.
        let canon = std::fs::read_to_string(
            tmp.path().join("recipes/dev/recipes/widget/recipe.toml"),
        )
        .unwrap();
        assert!(!canon.contains("doodad"), "{canon}");
        assert!(!canon.contains("widget.example.org"), "{canon}");
    }

    #[test]
    fn redo_rejects_bad_metadata() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        for (key, bad) in [
            ("description", "two\nlines"),
            ("description", ""),
            ("homepage", "ftp://nope/"),
            ("summary", "tri \"\"\" ple"),
        ] {
            let v = call_with_ctx(&ctx, "redo", json!({
                "name": "widget",
                "registry": "dev",
                "closure": "rebuild",
                key: bad,
            }));
            assert_eq!(v["result"]["isError"], json!(true), "{key}={bad:?} must be rejected");
        }
    }

    #[test]
    fn redo_reopens_existing_target() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 1);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let args = json!({ "name": "widget", "registry": "dev", "closure": "rebuild" });
        let first = payload(&call_with_ctx(&ctx, "redo", args.clone()));
        assert_eq!(first["reopened"], json!(false));

        // Drive the freshly-filed target to a terminal promoted state,
        // then redo again: it must reopen rather than collide on the
        // (closure_id, name) unique key.
        let closure = j.closure_by_name("rebuild").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        j.advance_target_state(&target.id, TargetState::Promoted).unwrap();

        let second = payload(&call_with_ctx(&ctx, "redo", args));
        assert_eq!(second["reopened"], json!(true));
        assert_eq!(second["prior_state"], json!("promoted"));
        let reopened = j.get_target(&target.id).unwrap().unwrap();
        assert_eq!(reopened.state, TargetState::Pending);
    }

    #[test]
    fn redo_no_release_bump_keeps_release() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 5);

        seed_closure(&j, "rebuild");
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let p = payload(&call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
            "no_release_bump": true,
        })));
        assert_eq!(p["release_bumped_to"], json!(null));
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("release = 5"), "{cand_toml}");
    }

    #[test]
    fn redo_refuses_when_recipe_missing() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        // Registry exists but has no `widget` recipe.
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "gadget", 1);

        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("recipe.toml not found"), "{}", tool_text(&v));
    }

    #[test]
    fn redo_refuses_when_canonical_root_unconfigured() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        // data_dirs present, canonical root absent.
        let ctx = Context::read_only(&j).with_data_dirs_inline(dirs);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "rebuild",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("canonical_recipes_root"), "{}", tool_text(&v));
    }

    #[test]
    fn redo_refuses_unknown_closure() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let recipes_root = plant_registry_recipe(&tmp.path().join("recipes"), "dev", "widget", 2);

        // The recipe resolves but the closure was never created: redo
        // must refuse rather than silently auto-create an active closure.
        let ctx = Context::read_only(&j)
            .with_data_dirs_inline(dirs)
            .with_canonical_root(recipes_root);
        let v = call_with_ctx(&ctx, "redo", json!({
            "name": "widget",
            "registry": "dev",
            "closure": "never-made",
        }));
        assert_eq!(v["result"]["isError"], json!(true), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("does not exist"), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("closure_create"), "{}", tool_text(&v));
        assert!(j.closure_by_name("never-made").unwrap().is_none());
    }

    // ---- candidate_submit ----

    /// Plant an external candidate recipe dir (what upstream-watcher
    /// hands over) and return its absolute path.
    fn plant_candidate(
        root: &std::path::Path,
        name: &str,
        version: &str,
        release: u32,
    ) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = {name:?}\nversion = {version:?}\nrelease = {release}\nlicense_hint = \"MIT\"\n\n[[source]]\nurl = \"https://example.org/{name}-{version}.tar.gz\"\nsha256 = \"{}\"\n",
                "a".repeat(64)
            ),
        )
        .unwrap();
        dir
    }

    fn submit_ctx<'a>(j: &'a Journal, tmp: &std::path::Path) -> Context<'a> {
        let dirs = crate::layout::DataDirs::at(tmp.join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        Context::read_only(j).with_data_dirs_inline(dirs)
    }

    #[test]
    fn candidate_submit_files_target_without_release_bump() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);

        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
            "upstream": "https://example.org/widget/releases",
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["deduped"], json!(false));
        assert_eq!(p["reopened"], json!(false));

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(target.state, TargetState::Pending);
        assert_eq!(target.upstream, "https://example.org/widget/releases");

        // Cloned verbatim (release untouched), into designer's own
        // candidates area; the submitted dir is left alone.
        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        assert_ne!(cand, src);
        assert!(cand.starts_with(tmp.path().join("designer")));
        let cand_toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(cand_toml.contains("version = \"2.0.0\""), "{cand_toml}");
        assert!(cand_toml.contains("release = 1"), "{cand_toml}");
    }

    /// The agent-facing shape: the recipe arrives as content, because
    /// designer-api cannot open a path in the caller's filesystem
    /// (ProtectHome/PrivateTmp/ProtectSystem=strict). Content lands in a
    /// real candidate exactly as a path-submitted dir would.
    #[test]
    fn candidate_submit_files_a_target_from_inline_content() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());

        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "files": [
                { "name": "recipe.toml",
                  "text": "[recipe]\nname = \"widget\"\nversion = \"2.0.0\"\nrelease = 1\n" },
                { "name": "patches/0001-x.patch", "text": "--- a\n+++ b\n" },
                // 0xff 0xfe 0x00 -- not UTF-8, so it travels base64.
                { "name": "key.gpg", "b64": "//4A" },
            ],
        }));
        assert_eq!(v["result"]["isError"], json!(false), "{}", tool_text(&v));
        let p = payload(&v);
        assert_eq!(p["deduped"], json!(false));

        let cand = std::path::PathBuf::from(p["candidate_dir"].as_str().unwrap());
        assert!(cand.starts_with(tmp.path().join("designer")));
        let toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(toml.contains("version = \"2.0.0\""), "{toml}");
        // Nested sidecars and binary blobs survive the round trip.
        assert_eq!(
            std::fs::read_to_string(cand.join("patches/0001-x.patch")).unwrap(),
            "--- a\n+++ b\n"
        );
        assert_eq!(std::fs::read(cand.join("key.gpg")).unwrap(), [0xff, 0xfe, 0x00]);

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j.target_by_name_in_closure(&closure.id, "widget").unwrap().unwrap();
        assert_eq!(target.state, TargetState::Pending);

        // The staging dir the content was written to is gone; only the
        // clone survives.
        let staged: Vec<_> = std::fs::read_dir(tmp.path().join("designer/candidates/widget"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("submit-"))
            .collect();
        assert!(staged.is_empty(), "staging dir left behind: {staged:?}");
    }

    /// Inline content dedups on the same (name, version, release) as a
    /// path submit does -- which is why re-filing a fix for a candidate
    /// that already failed has to bump `release`.
    #[test]
    fn candidate_submit_inline_content_dedups_on_nvr() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let args = |release: u32| json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "files": [{ "name": "recipe.toml", "text": format!(
                "[recipe]\nname = \"widget\"\nversion = \"2.0.0\"\nrelease = {release}\n") }],
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args(1)));
        assert_eq!(first["deduped"], json!(false));
        let same = payload(&call_with_ctx(&ctx, "candidate_submit", args(1)));
        assert_eq!(same["deduped"], json!(true));
        // A revved release is a different candidate, and reopens.
        let revved = payload(&call_with_ctx(&ctx, "candidate_submit", args(2)));
        assert_eq!(revved["deduped"], json!(false));
        assert_eq!(revved["target_id"], first["target_id"]);
        assert_ne!(revved["candidate_dir"], first["candidate_dir"]);
    }

    #[test]
    fn candidate_submit_rejects_bad_content() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let recipe = json!({ "name": "recipe.toml", "text": "[recipe]\nname = \"widget\"\n" });
        let call = |extra: Value| {
            let mut a = json!({ "closure": "upstream-bumps", "name": "widget" });
            let o = a.as_object_mut().unwrap();
            for (k, v) in extra.as_object().unwrap() {
                o.insert(k.clone(), v.clone());
            }
            tool_text(&call_with_ctx(&ctx, "candidate_submit", a))
        };

        // Neither form, and both forms, are equally refused.
        assert!(call(json!({})).contains("needs files"), "{}", call(json!({})));
        let both = call(json!({ "files": [recipe.clone()], "recipe_path": "/x" }));
        assert!(both.contains("not both"), "{both}");
        // Content with no recipe.toml is not a recipe.
        let no_toml = call(json!({ "files": [{ "name": "patches/a.patch", "text": "x" }] }));
        assert!(no_toml.contains("must include recipe.toml"), "{no_toml}");
        // A name that would escape the staging dir.
        let escape = call(json!({ "files": [recipe.clone(), { "name": "../evil", "text": "x" }] }));
        assert!(escape.contains("unsafe path"), "{escape}");
        // A blob that is neither text nor b64, and one that is both.
        let empty = call(json!({ "files": [recipe.clone(), { "name": "a" }] }));
        assert!(empty.contains("neither text nor b64"), "{empty}");
        let ambiguous =
            call(json!({ "files": [recipe, { "name": "a", "text": "x", "b64": "eA==" }] }));
        assert!(ambiguous.contains("both text and b64"), "{ambiguous}");

        // Nothing was filed by any of them.
        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        assert!(j.target_by_name_in_closure(&closure.id, "widget").unwrap().is_none());
    }

    #[test]
    fn candidate_submit_same_nvr_dedups() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let args = json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args.clone()));
        assert_eq!(first["deduped"], json!(false));
        let second = payload(&call_with_ctx(&ctx, "candidate_submit", args));
        assert_eq!(second["deduped"], json!(true));
        assert_eq!(second["target_id"], first["target_id"]);
        assert_eq!(second["candidate_dir"], first["candidate_dir"]);
        assert_eq!(second["reopened"], json!(false));
        assert_eq!(second["designer_woken"], json!(false));

        // The dedup must not have reset the target's recipe_path to
        // a second clone.
        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        assert_eq!(
            target.recipe_path.as_deref(),
            first["candidate_dir"].as_str()
        );
    }

    #[test]
    fn candidate_submit_new_nvr_reopens_target() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        seed_closure(&j, "upstream-bumps");
        let ctx = submit_ctx(&j, tmp.path());
        let work = tmp.path().join("work");
        let src = plant_candidate(&work, "widget", "2.0.0", 1);
        let args = |path: &std::path::Path| json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": path.display().to_string(),
        });

        let first = payload(&call_with_ctx(&ctx, "candidate_submit", args(&src)));

        // A newer upstream version arrives: same name, new NVR.
        let src2 = plant_candidate(&work, "widget", "2.1.0", 1);
        let second = payload(&call_with_ctx(&ctx, "candidate_submit", args(&src2)));
        assert_eq!(second["deduped"], json!(false));
        assert_eq!(second["reopened"], json!(true));
        assert_eq!(second["prior_state"], json!("pending"));
        assert_eq!(second["target_id"], first["target_id"]);

        let closure = j.closure_by_name("upstream-bumps").unwrap().unwrap();
        let target = j
            .target_by_name_in_closure(&closure.id, "widget")
            .unwrap()
            .unwrap();
        let cand_toml = std::fs::read_to_string(
            std::path::Path::new(target.recipe_path.as_deref().unwrap()).join("recipe.toml"),
        )
        .unwrap();
        assert!(cand_toml.contains("version = \"2.1.0\""), "{cand_toml}");
    }

    #[test]
    fn candidate_submit_rejects_name_mismatch() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "gadget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("named \"widget\""), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_rejects_relative_path() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": "work/widget",
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("must be absolute"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_refuses_when_recipe_missing() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": tmp.path().join("nosuch").display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("recipe.toml not found"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_requires_data_dir() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);
        let ctx = Context::read_only(&j);
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "upstream-bumps",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true));
        assert!(tool_text(&v).contains("without a data dir"), "{}", tool_text(&v));
    }

    #[test]
    fn candidate_submit_refuses_unknown_closure() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let src = plant_candidate(&tmp.path().join("work"), "widget", "2.0.0", 1);

        // No seed_closure: the named campaign does not exist yet.
        let v = call_with_ctx(&ctx, "candidate_submit", json!({
            "closure": "never-made",
            "name": "widget",
            "recipe_path": src.display().to_string(),
        }));
        assert_eq!(v["result"]["isError"], json!(true), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("does not exist"), "{}", tool_text(&v));
        assert!(tool_text(&v).contains("closure_create"), "{}", tool_text(&v));
        assert!(j.closure_by_name("never-made").unwrap().is_none());
    }

    // ---- seed_attach_upstream ----

    /// Plant a synthetic tarball under a tempdir and return a
    /// `file://` URL pointing at it; lets seed_attach_upstream
    /// drive pkg-fetch without needing network.
    fn synthetic_tarball(tmp: &std::path::Path, name: &str) -> (String, std::path::PathBuf) {
        let path = tmp.join(format!("{name}.tar.gz"));
        // Real bytes don't matter for verify=none; pkg-fetch only
        // sha256s them and reports the size.
        std::fs::write(&path, b"synthetic tarball bytes for testing").unwrap();
        let url = format!("file://{}", path.display());
        (url, path)
    }

    fn ctx_with_data_dirs<'a>(j: &'a Journal, dirs: crate::layout::DataDirs) -> Context<'a> {
        // Test-only helper: thread DataDirs into a read-only ctx.
        // `with_data_dirs_inline` is defined in the same test
        // module's suggestion_accept fixtures; we reuse it here.
        Context::read_only(j).with_data_dirs_inline(dirs)
    }

    fn seed_target_blocked_on_upstream(
        j: &Journal,
        name: &str,
    ) -> (crate::id::TargetId, crate::id::BlockId) {
        let c = j.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "/tmp/stage1.toml".into(),
        }).unwrap();
        let t = j.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: name.into(),
            upstream: "(auto-seeded; no upstream URL yet)".into(),
            topo_rank: 0,
            recipe_path: None,
        }).unwrap();
        let b = j.open_block(&crate::rows::NewBlock {
            target_id: Some(t.clone()),
            closure_id: None,
            kind: BlockKind::UpstreamUrlMissing,
            summary: format!("seed {name} has no recipe_path"),
            detail: format!("Resolve via seed_attach_upstream with target_id={}", t.as_str()),
            attempts_ladder: "[]".into(),
            waiting_for_target_id: None,
        }).unwrap();
        (t, b)
    }

    #[test]
    fn seed_attach_upstream_happy_path_sets_recipe_resolves_block() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (target_id, block_id) = seed_target_blocked_on_upstream(&j, "tar");

        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "none",
        }));
        let body = payload(&v);

        // The tool reports the fetched bytes' hash + size and the
        // resolved block id.
        assert!(body["sha256"].as_str().unwrap().len() == 64);
        assert!(body["size"].as_u64().unwrap() > 0);
        assert_eq!(body["resolved_block_id"], serde_json::to_value(&block_id).unwrap());

        // Target row is now recipe-attached + back to Building.
        let target = j.get_target(&target_id).unwrap().unwrap();
        let recipe_path = target.recipe_path.as_deref().expect("recipe_path set");
        assert!(std::path::Path::new(recipe_path).exists());
        assert_eq!(target.upstream, tarball_url);
        // The block resolved -> target returns to Pending; the
        // runner's --watch loop picks it up next iteration and
        // advances to Building on its own.
        assert_eq!(target.state, TargetState::Pending);

        // Block was resolved.
        let block = j.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.state, crate::model::BlockState::Resolved);
        assert_eq!(block.resolved_by.as_deref(), Some("auke"));
    }

    #[test]
    fn seed_attach_upstream_refuses_when_license_hint_missing() {
        // license_hint is a required arg; the tool must refuse
        // when it is absent or whitespace-only. The scaffolder
        // would refuse too, but failing at the MCP boundary is
        // both faster and produces a clearer error than the
        // generic "fetch+write" wrapper message.
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (target_id, _block_id) = seed_target_blocked_on_upstream(&j, "tar");

        let ctx = ctx_with_data_dirs(&j, dirs);
        // Case 1: license_hint omitted entirely.
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("license_hint"), "{msg}");

        // Case 2: license_hint set to whitespace.
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "   ",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("license_hint"), "{msg}");
    }

    #[test]
    fn seed_attach_upstream_refuses_when_target_already_has_recipe_path() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let c = j.insert_closure(&crate::rows::NewClosure {
            name: "stage1".into(),
            spec_path: "x".into(),
        }).unwrap();
        let t = j.insert_target(&crate::rows::NewTarget {
            closure_id: c,
            name: "tar".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some("/abs/tar".into()),
        }).unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("already has a recipe_path"));
    }

    #[test]
    fn seed_attach_upstream_refuses_when_target_terminal() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (tarball_url, _) = synthetic_tarball(tmp.path(), "tar-1.35");
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        // Force terminal state.
        j.abandon_target(&t, "auke", "no longer needed").unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": tarball_url,
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("terminal state"));
    }

    #[test]
    fn license_attach_is_retired() {
        // The agent-callable attach path was the trust hole: a
        // submitting agent could fabricate an aggregate without
        // scanning anything. Scans are daemon-recorded now (runner
        // pre-build gate / `designer license-gaps --scan`); the
        // tool must stay gone.
        let j = fresh();
        let v = call(&j, "license_attach", json!({
            "recipe": "libbsd",
            "scan_id": "01KTDMPGCJ4BF90K8G4N2EREM7",
            "aggregate": "MIT",
            "decided_by": "auke",
        }));
        assert_eq!(v["error"]["code"], JSONRPC_METHOD_NOT_FOUND);
        assert!(
            v["error"]["message"].as_str().unwrap().contains("unknown tool"),
            "{v}"
        );
    }

    #[test]
    fn seed_attach_upstream_refuses_when_no_data_dir() {
        let j = fresh();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let v = call(&j, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("data dir"));
    }

    #[test]
    fn seed_attach_upstream_rejects_invalid_verify_mode() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "yolo",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("verify"));
    }

    #[test]
    fn seed_attach_upstream_unknown_target_is_tool_error() {
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    "01NOPE00000000000000000000",
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "none",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    #[test]
    fn seed_attach_upstream_verify_gpg_without_pubkey_refuses() {
        // verify="gpg" requires the `pubkey` arg -- the per-recipe
        // trust model means the agent supplies the maintainer's
        // ASCII-armored key inline. Without it, the tool must
        // refuse with a clearly-actionable message.
        let j = fresh();
        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();
        let (t, _) = seed_target_blocked_on_upstream(&j, "tar");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    t.as_str(),
            "upstream_url": "file:///does/not/matter",
            "decided_by":   "auke",
            "license_hint": "MIT",
            "verify":       "gpg",
            // no `pubkey` -- this is the refusal we're asserting.
        }));
        assert_eq!(v["result"]["isError"], true);
        let msg = tool_text(&v);
        assert!(msg.contains("pubkey"), "{msg}");
        assert!(msg.contains("upstream-key.asc"), "{msg}");
    }

    #[test]
    fn seed_attach_upstream_verify_gpg_with_pubkey_writes_recipe_with_key() {
        // End-to-end: agent supplies the maintainer's pubkey via
        // the `pubkey` MCP arg; the resulting candidate dir
        // contains the recipe AND the pubkey file. No global
        // keyring involved.
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder, StandaloneSignature};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::crypto::sym::SymmetricKeyAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::{CompressionAlgorithm, PublicKeyTrait, SecretKeyTrait};
        use smallvec::smallvec;

        // Mint a fresh keypair (no global keyring -- the pubkey
        // travels with this attach call only).
        let mut rng = rand::thread_rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::EdDSALegacy)
            .can_sign(true)
            .primary_user_id("mcp per-recipe test <t@example.invalid>".into())
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .build()
            .unwrap();
        let secret = params.generate(&mut rng).unwrap();
        let signed_secret = secret.sign(&mut rng, String::new).unwrap();
        let signed_public = signed_secret.public_key();
        let signed_public = signed_public
            .sign(&mut rng, &signed_secret, String::new)
            .unwrap();
        let armored_pub = signed_public
            .to_armored_string(ArmorOptions::default())
            .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dirs = crate::layout::DataDirs::at(tmp.path());
        crate::layout::init_data_dir(&dirs).unwrap();

        let body = b"GNU-style upstream tarball bytes\n";
        let src = tmp.path().join("foo-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let mut cfg = SignatureConfig::v4(
            SignatureType::Binary,
            signed_secret.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
            std::time::SystemTime::now().into(),
        ))];
        cfg.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::Issuer(signed_secret.key_id()))];
        let sig = cfg
            .sign(&signed_secret, String::new, std::io::Cursor::new(&body[..]))
            .unwrap();
        let sig_armored = StandaloneSignature::new(sig)
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        std::fs::write(tmp.path().join("foo-1.0.tar.gz.sig"), sig_armored).unwrap();

        let j = fresh();
        let (target_id, block_id) = seed_target_blocked_on_upstream(&j, "foo");
        let ctx = ctx_with_data_dirs(&j, dirs);
        let v = call_with_ctx(&ctx, "seed_attach_upstream", json!({
            "target_id":    target_id.as_str(),
            "upstream_url": format!("file://{}", src.display()),
            "decided_by":   "auke",
            "license_hint": "GPL-3.0-or-later",
            "verify":       "gpg",
            "pubkey":       armored_pub,
        }));
        let body_json = payload(&v);
        let recipe_path = body_json["recipe_path"]
            .as_str()
            .unwrap_or_else(|| panic!("expected recipe_path; got {v:?}"));
        // Pubkey lives in the recipe -- per-recipe trust.
        let key_in_recipe = std::path::Path::new(recipe_path).join("upstream-key.asc");
        assert!(
            key_in_recipe.exists(),
            "expected upstream-key.asc inside the candidate dir; not found"
        );
        let stored = std::fs::read_to_string(&key_in_recipe).unwrap();
        assert!(stored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        // Block resolved as a side effect.
        let block = j.get_block(&block_id).unwrap().unwrap();
        assert_eq!(block.state, crate::model::BlockState::Resolved);
    }

    // ---- knowledge_rules ----

    fn seed_candidate_rule(j: &Journal, slug: &str) -> crate::id::RuleId {
        j.insert_rule(&crate::rows::NewKnowledgeRule {
            slug: slug.into(),
            description: format!("{slug} description"),
            condition: r#"{"verdict":"fail_compile"}"#.into(),
            mutation: r#"{"set":{"build_deps":["readline"]}}"#.into(),
            budget_class: None,            kind: None,

            derived_from_block_id: None,
        }).unwrap()
    }

    #[test]
    fn rule_list_defaults_to_candidate_and_supports_all() {
        let j = fresh();
        let a = seed_candidate_rule(&j, "rule-a");
        let _b = seed_candidate_rule(&j, "rule-b");
        // Promote one to curated.
        let _ = j.promote_rule(&a, "auke").unwrap();

        let v = call(&j, "rule_list", json!({}));
        let body = payload(&v);
        let states: Vec<&str> = body["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, vec!["candidate"]);

        let v = call(&j, "rule_list", json!({"state":"curated"}));
        let body = payload(&v);
        assert_eq!(body["rules"].as_array().unwrap().len(), 1);

        let v = call(&j, "rule_list", json!({"state":"all"}));
        let body = payload(&v);
        assert_eq!(body["rules"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rule_list_invalid_state_is_tool_error() {
        let j = fresh();
        let v = call(&j, "rule_list", json!({"state":"draft"}));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_inspect_returns_full_row() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let v = call(&j, "rule_inspect", json!({"id": id.as_str()}));
        let body = payload(&v);
        assert_eq!(body["slug"], "rule-a");
        assert_eq!(body["state"], "candidate");
        assert_eq!(body["successes"], 0);
        assert_eq!(body["failures"], 0);
    }

    #[test]
    fn rule_inspect_unknown_is_tool_error() {
        let j = fresh();
        let v = call(&j, "rule_inspect", json!({"id": "01ZZ000000000000000000000Z"}));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_promote_candidate_to_curated() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let v = call(&j, "rule_promote", json!({
            "id": id.as_str(),
            "promoted_by": "auke",
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "curated");
        assert_eq!(body["rule"]["promoted_by"], "auke");
    }

    #[test]
    fn rule_promote_already_curated_is_tool_error() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let _ = call(&j, "rule_promote", json!({
            "id": id.as_str(), "promoted_by": "auke",
        }));
        let v = call(&j, "rule_promote", json!({
            "id": id.as_str(), "promoted_by": "auke",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_retire_records_audit() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let v = call(&j, "rule_retire", json!({
            "id": id.as_str(),
            "retired_by": "auke",
            "reason": "overlaps with rule-b",
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "retired");
        assert_eq!(body["rule"]["retired_by"], "auke");
        assert_eq!(body["rule"]["retire_reason"], "overlaps with rule-b");
    }

    #[test]
    fn rule_retire_already_retired_is_tool_error() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let _ = call(&j, "rule_retire", json!({
            "id": id.as_str(), "retired_by": "auke", "reason": "first",
        }));
        let v = call(&j, "rule_retire", json!({
            "id": id.as_str(), "retired_by": "auke", "reason": "second",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_propose_creates_classification_candidate() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "link-error-readline",
            "description": "linker can't find -lreadline",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"readline","confidence":"high"}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "candidate");
        assert_eq!(body["rule"]["kind"], "classification");
        assert_eq!(body["rule"]["slug"], "link-error-readline");
    }

    #[test]
    fn rule_propose_accepts_emit_patch_hint_body() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "repro-ar",
            "description": "non-deterministic ar archive",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_repro","log_scope":"build","match_kind":"regex","pattern":"(?P<ar>ar) (?P<flags>cru) "}"#,
            "mutation": r#"{"emit_patch_hint":{"summary":"'${ar}' uses '${flags}' without D","detail":"patch the Makefile"}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "candidate");
        assert_eq!(body["rule"]["kind"], "classification");
    }

    #[test]
    fn rule_propose_rejects_classification_with_neither_body() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "no-body",
            "description": "neither emit shape",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_repro"}"#,
            "mutation": r#"{"add_build_deps":["readline"]}"#,
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_propose_creates_mutation_candidate() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "add-readline",
            "description": "add readline as a build dep",
            "kind": "mutation",
            "condition": r#"{"verdict":"fail_compile","log_match":"readline/readline.h"}"#,
            "mutation": r#"{"add_build_deps":["readline"]}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["kind"], "mutation");
    }

    #[test]
    fn rule_propose_accepts_probe_args_body_under_mutation_kind() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "cmake-shared",
            "description": "build cmake projects as shared libs",
            "kind": "mutation",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"add_probe_args":{"cmake":["-DBUILD_SHARED_LIBS=ON"]}}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["kind"], "mutation");
    }

    #[test]
    fn rule_propose_rejects_classification_body_under_mutation_kind() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "mismatched",
            "description": "kind / body mismatch",
            "kind": "mutation",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"x"}}"#,
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_propose_rejects_unknown_kind() {
        let j = fresh();
        let v = call(&j, "rule_propose", json!({
            "slug": "x",
            "description": "x",
            "kind": "speculative",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"x"}}"#,
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_graduate_converts_curated_classification_to_mutation() {
        let j = fresh();
        // Author + promote a classification rule.
        let propose = call(&j, "rule_propose", json!({
            "slug": "link-readline",
            "description": "missing -lreadline",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_link","pattern":"cannot find -lreadline"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"readline"}}"#,
        }));
        let id = payload(&propose)["rule"]["id"].as_str().unwrap().to_string();
        let _ = call(&j, "rule_promote", json!({"id": id, "promoted_by": "auke"}));
        // Graduate to a mutation rule.
        let v = call(&j, "rule_graduate", json!({
            "id": id,
            "graduated_by": "auke",
            "new_mutation": r#"{"add_build_deps":["readline"]}"#,
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["kind"], "mutation");
        assert_eq!(body["rule"]["state"], "curated");
        assert!(body["rule"]["mutation"].as_str().unwrap().contains("add_build_deps"));
    }

    #[test]
    fn rule_graduate_refuses_candidate_rule() {
        let j = fresh();
        let propose = call(&j, "rule_propose", json!({
            "slug": "still-candidate",
            "description": "x",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"x"}}"#,
        }));
        let id = payload(&propose)["rule"]["id"].as_str().unwrap().to_string();
        let v = call(&j, "rule_graduate", json!({
            "id": id, "graduated_by": "auke",
            "new_mutation": r#"{"add_build_deps":["x"]}"#,
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_graduate_refuses_mutation_rule() {
        let j = fresh();
        let propose = call(&j, "rule_propose", json!({
            "slug": "already-mut",
            "description": "x",
            "kind": "mutation",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"add_build_deps":["x"]}"#,
        }));
        let id = payload(&propose)["rule"]["id"].as_str().unwrap().to_string();
        let _ = call(&j, "rule_promote", json!({"id": id, "promoted_by": "auke"}));
        let v = call(&j, "rule_graduate", json!({
            "id": id, "graduated_by": "auke",
            "new_mutation": r#"{"add_build_deps":["y"]}"#,
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_graduate_rejects_bad_new_mutation_body() {
        let j = fresh();
        let propose = call(&j, "rule_propose", json!({
            "slug": "to-graduate",
            "description": "x",
            "kind": "classification",
            "condition": r#"{"verdict":"fail_link"}"#,
            "mutation": r#"{"emit_suggestion":{"name_template":"x"}}"#,
        }));
        let id = payload(&propose)["rule"]["id"].as_str().unwrap().to_string();
        let _ = call(&j, "rule_promote", json!({"id": id, "promoted_by": "auke"}));
        let v = call(&j, "rule_graduate", json!({
            "id": id, "graduated_by": "auke",
            "new_mutation": "this is not json",
        }));
        assert_eq!(v["result"]["isError"], true);
    }

    #[test]
    fn rule_promote_then_retire_carries_audit() {
        let j = fresh();
        let id = seed_candidate_rule(&j, "rule-a");
        let _ = call(&j, "rule_promote", json!({"id": id.as_str(), "promoted_by": "auke"}));
        let v = call(&j, "rule_retire", json!({
            "id": id.as_str(), "retired_by": "auke", "reason": "regression",
        }));
        let body = payload(&v);
        assert_eq!(body["rule"]["state"], "retired");
        // Both promoted_at AND retired_at populated.
        assert!(body["rule"]["promoted_at"].as_str().is_some());
        assert!(body["rule"]["retired_at"].as_str().is_some());
    }

    // ---- journal_query ----

    #[test]
    fn journal_query_select_returns_rows() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT name, state FROM closures",
        }));
        let body = payload(&v);
        assert_eq!(body["columns"], json!(["name", "state"]));
        assert_eq!(body["row_count"], 1);
        assert_eq!(body["rows"][0], json!(["stage1", "active"]));
        assert_eq!(body["truncated"], false);
    }

    #[test]
    fn journal_query_rejects_writes() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "UPDATE closures SET state='paused'",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("read-only"));
        let after = j.closure_by_name("stage1").unwrap().unwrap();
        assert_eq!(after.state, ClosureState::Active); // unchanged
    }

    #[test]
    fn journal_query_rejects_delete() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "DELETE FROM closures",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(j.closure_by_name("stage1").unwrap().is_some());
    }

    #[test]
    fn journal_query_malformed_sql_is_tool_error() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT FROM WHERE",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("prepare"));
    }

    #[test]
    fn journal_query_respects_limit_and_sets_truncated() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        for n in 0..5 {
            let _ = seed_target(&j, &c, &format!("t{n}"));
        }
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT name FROM targets ORDER BY name ASC",
            "limit": 3,
        }));
        let body = payload(&v);
        assert_eq!(body["row_count"], 3);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["limit"], 3);
        let names: Vec<&str> = body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["t0", "t1", "t2"]);
    }

    #[test]
    fn journal_query_clamps_limit_above_max() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT 1 AS one",
            "limit": 999999,
        }));
        let body = payload(&v);
        assert_eq!(body["limit"], 1000);
    }

    #[test]
    fn journal_query_pragma_table_info_is_readonly() {
        // PRAGMA table_info returns rows; verify it works as a
        // schema-introspection escape hatch.
        let j = fresh();
        let _ = seed_closure(&j, "x");
        let v = call(&j, "journal_query", json!({
            "sql": "PRAGMA table_info('closures')",
        }));
        let body = payload(&v);
        assert!(body["row_count"].as_u64().unwrap() >= 6,
            "expected >=6 columns on closures, got {}", body["row_count"]);
    }

    #[test]
    fn journal_query_handles_null_cells() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1"); // note is NULL by default
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT note FROM closures WHERE name='stage1'",
        }));
        let body = payload(&v);
        assert_eq!(body["rows"][0][0], Value::Null);
    }

    // ---- attempt_replay ----

    #[test]
    fn attempt_replay_without_dispatcher_is_tool_error() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let a = j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: "/abs".into(),
            mutation: "{}".into(),
            rule_id: None,
            budget_class: None,
        }).unwrap();
        let v = call(&j, "attempt_replay", json!({ "id": a.as_str() }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("dispatcher"));
    }

    #[test]
    fn attempt_replay_unknown_id_is_tool_error() {
        let j = fresh();
        let v = call(&j, "attempt_replay", json!({ "id": "01ZZ000000000000000000000Z" }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("not found"));
    }

    /// Spawn a one-shot UDS stub that returns a single 202 with a
    /// run JSON body. Returns once the listener has bound.
    fn spawn_dispatcher_stub(socket: std::path::PathBuf, run_id: &str) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc::sync_channel;
        let body = format!(
            r#"{{
                "id": "{run_id}",
                "trigger": {{ "kind": "manual", "operator": "designer" }},
                "mode": "release",
                "registry": "_scratch",
                "registry_sha": "",
                "stage_repo": "stage-dev",
                "started_at": "2026-05-17T00:00:00Z",
                "summary": {{"recipes_total":1,"recipes_ok":0,"recipes_fail":0,"recipes_skip":0}},
                "recipe_path": "/abs"
            }}"#
        );
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp_bytes: Vec<u8> = resp.into_bytes();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        std::thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                // Drain request through end of headers; the body
                // length doesn't matter for the stub.
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(&resp_bytes);
                let _ = conn.flush();
            }
        });
        ready_rx.recv().unwrap();
    }

    #[test]
    fn attempt_replay_happy_path_inserts_child_attempt_and_returns_run_id() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        spawn_dispatcher_stub(socket.clone(), "01KAB000000000000000000000");

        let j = fresh();
        let c = seed_closure(&j, "stage1");
        let t = seed_target(&j, &c, "m4");
        let original = j.insert_attempt(&NewAttempt {
            target_id: t.clone(),
            parent_id: None,
            recipe_path: "/abs/m4".into(),
            mutation: r#"{"k":"v"}"#.into(),
            rule_id: None,
            budget_class: Some("default".into()),
        }).unwrap();
        j.attempt_finish(&original, crate::model::AttemptVerdict::FailCompile, None, None)
            .unwrap();

        let client = crate::dispatcher::DispatcherClient::new(&socket, "tok");
        let dctx = DispatcherCtx {
            client,
            stage_repo: "stage-dev".into(),
        };
        let ctx = Context::read_only(&j).with_dispatcher_inline(dctx);
        let v = call_with_ctx(&ctx, "attempt_replay", json!({ "id": original.as_str() }));
        let body = payload(&v);
        assert_eq!(body["original_attempt_id"], serde_json::to_value(&original).unwrap());
        let replay_id_str = body["replay_attempt_id"].as_str().expect("replay id");
        assert_eq!(body["run_id"], "01KAB000000000000000000000");
        let replay_id = crate::id::AttemptId::from(replay_id_str);
        let child = j.get_attempt(&replay_id).unwrap().unwrap();
        assert_eq!(child.parent_id.as_ref(), Some(&original));
        assert_eq!(child.recipe_path, "/abs/m4");
        assert_eq!(child.run_id.as_deref(), Some("01KAB000000000000000000000"));
    }

    // Inline helper -- mirror of suggestion_accept's
    // with_data_dirs_inline. Allows tests to set the dispatcher
    // without reaching through with_dispatcher's by-value chain.
    impl<'a> Context<'a> {
        fn with_dispatcher_inline(mut self, d: DispatcherCtx) -> Self {
            self.dispatcher = Some(d);
            self
        }
    }

    fn spawn_stub_200(socket: std::path::PathBuf, body: &str) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc::sync_channel;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp_bytes: Vec<u8> = resp.into_bytes();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        std::thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = vec![0u8; 65536];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(&resp_bytes);
                let _ = conn.flush();
            }
        });
        ready_rx.recv().unwrap();
    }

    fn recipe_with_source(name: &str, version: &str, sha: &str) -> String {
        format!(
            "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\n\
             license_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.com/{name}-{version}.tar.gz\"\nsha256 = \"{sha}\"\n"
        )
    }

    /// Seed a proposal whose candidate recipe carries `new_sha`, with a
    /// canonical baseline carrying `old_sha` when `Some`. Returns the
    /// kept-alive tempdir, the canonical root, and the proposal/target.
    fn seed_source_diff(
        j: &Journal,
        old_sha: Option<&str>,
        new_sha: &str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        crate::id::ProposalId,
        TargetId,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("candidate").join("m4");
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            recipe_with_source("m4", "1.4.21", new_sha),
        )
        .unwrap();
        let canon = tmp.path().join("canonical");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();
        if let Some(old_sha) = old_sha {
            std::fs::create_dir_all(canon.join("recipes").join("m4")).unwrap();
            std::fs::write(
                canon.join("recipes").join("m4").join("recipe.toml"),
                recipe_with_source("m4", "1.4.20", old_sha),
            )
            .unwrap();
        }
        let c = seed_closure(j, "stage1");
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "m4".into(),
                upstream: "https://example.com/m4.tar.gz".into(),
                topo_rank: 0,
                recipe_path: Some(cand.to_str().unwrap().into()),
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: cand.to_str().unwrap().into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::Pass, None, None)
            .unwrap();
        let p = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "bump".into(),
            })
            .unwrap();
        j.advance_target_state(&t, TargetState::Proposed).unwrap();
        (tmp, canon, p, t)
    }

    const SD_OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SD_NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sd_ctx<'a>(j: &'a Journal, canon: &std::path::Path, socket: std::path::PathBuf) -> Context<'a> {
        let client = crate::dispatcher::DispatcherClient::new(socket, "tok");
        let dctx = DispatcherCtx { client, stage_repo: "stage-dev".into() };
        Context::read_only(j)
            .with_canonical_root(canon)
            .with_dispatcher_inline(dctx)
    }

    #[test]
    fn source_diff_returns_stat_for_changed_source() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let stat = format!(
            r#"{{"old_sha":"{SD_OLD}","new_sha":"{SD_NEW}","entries":[{{"path":"configure.ac","status":"modified","added_lines":3,"removed_lines":1,"old_bytes":10,"new_bytes":12,"binary":false}}],"files_changed":1,"added_lines":3,"removed_lines":1}}"#
        );
        spawn_stub_200(socket.clone(), &stat);

        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert_eq!(body["package"], "m4");
        let sources = body["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0]["name"], "main");
        assert_eq!(sources[0]["old_sha"], SD_OLD);
        assert_eq!(sources[0]["stat"]["files_changed"], 1);
        assert!(body["notes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn source_diff_path_returns_unified_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let file = format!(
            r#"{{"path":"configure.ac","status":"modified","old_bytes":10,"new_bytes":12,"diff":"@@ -1 +1 @@\n-a\n+b\n"}}"#
        );
        spawn_stub_200(socket.clone(), &file);

        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(
            &ctx,
            "source_diff",
            json!({ "proposal_id": p.as_str(), "path": "configure.ac" }),
        );
        let body = payload(&v);
        let sources = body["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert!(sources[0]["file"]["diff"].as_str().unwrap().contains("+b"));
    }

    #[test]
    fn source_diff_unchanged_source_is_noted_not_diffed() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock"); // never connected
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_OLD);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert!(body["sources"].as_array().unwrap().is_empty());
        let notes = body["notes"].as_array().unwrap();
        assert!(notes.iter().any(|n| n.as_str().unwrap().contains("unchanged")));
    }

    #[test]
    fn source_diff_new_recipe_without_baseline_diffs_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, None, SD_NEW);
        let ctx = sd_ctx(&j, &canon, socket);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        let body = payload(&v);
        assert!(body["old_recipe"].is_null());
        assert!(body["sources"].as_array().unwrap().is_empty());
        assert!(
            body["notes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n.as_str().unwrap().contains("no canonical baseline"))
        );
    }

    #[test]
    fn source_diff_requires_a_dispatcher() {
        let j = fresh();
        let (_keep, canon, p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let ctx = Context::read_only(&j).with_canonical_root(&canon);
        let v = call_with_ctx(&ctx, "source_diff", json!({ "proposal_id": p.as_str() }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("without a dispatcher"), "{}", tool_text(&v));
    }

    #[test]
    fn source_diff_requires_exactly_one_id() {
        let j = fresh();
        let (_keep, canon, _p, _t) = seed_source_diff(&j, Some(SD_OLD), SD_NEW);
        let tmp = tempfile::tempdir().unwrap();
        let ctx = sd_ctx(&j, &canon, tmp.path().join("d.sock"));
        let v = call_with_ctx(&ctx, "source_diff", json!({}));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("exactly one"), "{}", tool_text(&v));
    }

    #[test]
    fn suggestion_list_carries_version_and_source() {
        let j = fresh();
        let _id = j.insert_suggestion(&crate::rows::NewSeedSuggestion {
            name: "m4".into(),
            detail: "watcher".into(),
            source_kind: crate::model::SuggestionSource::UpstreamBump,
            source_attempt_id: None,
            confidence: crate::model::SuggestionConfidence::High,
            closure_id: None,
            derived_from_rule_id: None,
            version: Some("1.4.20".into()),
        }).unwrap();
        let v = call(&j, "suggestion_list", json!({}));
        let body = payload(&v);
        let s = &body["suggestions"][0];
        assert_eq!(s["name"], "m4");
        assert_eq!(s["version"], "1.4.20");
        assert_eq!(s["source_kind"], "upstream_bump");
        assert_eq!(s["confidence"], "high");
        assert_eq!(s["state"], "pending");
    }

    fn diff_fixture() -> crate::rust_lock::PlanDiff {
        use crate::rust_lock::{PlanChange, PlanEntry};
        let e = |name: &str, version: &str, release, change| PlanEntry {
            name: name.to_string(),
            crate_name: name.trim_start_matches("rust-").to_string(),
            version: version.to_string(),
            release,
            registry_version: None,
            registry_release: None,
            is_root: false,
            change,
        };
        crate::rust_lock::PlanDiff {
            entries: vec![
                e("rust-serde", "1.0.231", 1, PlanChange::VersionUp),
                e("rust-cfg-if", "1.0.4", 0, PlanChange::Unchanged),
                e("rust-libc", "0.2.180", 0, PlanChange::Superseded),
                PlanEntry { is_root: true, ..e("myapp", "1.0.0", 5, PlanChange::ReleaseUp) },
            ],
        }
    }

    #[test]
    fn plan_changes_hides_unchanged_entries_unless_asked() {
        let diff = diff_fixture();
        let terse = plan_changes_json(&diff, false);
        assert_eq!(terse.len(), 3, "{terse:?}");
        assert!(!terse.iter().any(|c| c["change"] == "unchanged"));
        // Superseded stays visible: it is a decision not to file something the
        // lock asked for, which the reviewer must see.
        assert!(terse.iter().any(|c| c["change"] == "superseded"));

        let full = plan_changes_json(&diff, true);
        assert_eq!(full.len(), 4);
        assert!(full.iter().any(|c| c["change"] == "unchanged"));
    }

    #[test]
    fn plan_changes_carry_release_only_for_filed_entries() {
        let changes = plan_changes_json(&diff_fixture(), true);
        let by = |n: &str| changes.iter().find(|c| c["name"] == n).unwrap().clone();

        let serde = by("rust-serde");
        assert_eq!(serde["filed"], json!(true));
        assert_eq!(serde["release"], json!(1));
        assert_eq!(serde["crate"], json!("serde"));
        assert!(serde.get("root").is_none());

        // An unfiled entry has no meaningful release -- reporting one invites
        // reading it as "this is what will land".
        let libc = by("rust-libc");
        assert_eq!(libc["filed"], json!(false));
        assert!(libc.get("release").is_none());

        assert_eq!(by("myapp")["root"], json!(true));
    }

    #[test]
    fn plan_changes_report_the_registry_side_when_there_is_one() {
        let mut diff = diff_fixture();
        diff.entries[0].registry_version = Some("1.0.228".into());
        diff.entries[0].registry_release = Some(4);
        let changes = plan_changes_json(&diff, false);
        let serde = changes.iter().find(|c| c["name"] == "rust-serde").unwrap();
        assert_eq!(serde["registry_version"], json!("1.0.228"));
        assert_eq!(serde["registry_release"], json!(4));
        // A crate the registry does not carry says nothing about it.
        let libc = changes.iter().find(|c| c["name"] == "rust-libc").unwrap();
        assert!(libc.get("registry_version").is_none());
    }

    #[test]
    fn expect_digest_refuses_a_stale_apply() {
        let stale = check_expect_digest(&json!({ "expect_digest": "0011223344556677" }), "aabbccddeeff0011");
        let msg = stale.unwrap_err();
        assert!(msg.contains("0011223344556677") && msg.contains("aabbccddeeff0011"), "{msg}");
        assert!(msg.contains("registry moved"), "{msg}");
    }

    #[test]
    fn expect_digest_is_opt_in_and_passes_when_it_matches() {
        assert!(check_expect_digest(&json!({}), "aabbccddeeff0011").is_ok());
        assert!(
            check_expect_digest(&json!({ "expect_digest": "aabbccddeeff0011" }), "aabbccddeeff0011")
                .is_ok()
        );
    }
}
