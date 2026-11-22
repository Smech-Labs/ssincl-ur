//! HTTP adapter over the [`crate::decision`] core: the
//! `/designer/v1/*` surface that dispatch-web proxies for the web
//! approval SPA.
//!
//! Sync by design. `uds_http::serve_unix` serves HTTP/1.1 over a
//! Unix socket; a small worker pool calls [`handle_request`], which
//! locks the single-writer journal for the duration of a decision.
//! There is no async runtime (see the crate CLAUDE.md).
//!
//! Every mutating endpoint is RBAC-gated (see `docs/design/rbac.md`):
//!
//! 1. The bearer PASETO is verified against the issuer key.
//! 2. The token's role must satisfy the endpoint's minimum role
//!    (viewer < submitter < curator < admin; see the permission matrix), and the
//!    token's registry scope must include this instance's registry.
//! 3. The decision's actor is stamped from the verified token `sub`
//!    -- never from the request body. This is what makes the audit
//!    trail trustworthy.
//!
//! [`handle_request`] is pure (state + request -> response) so the
//! routing, authz, and actor-stamping are testable without sockets.

use registry_layout::RegistryLayout;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use autobuilder_api::{Role, TokenClaims};
use dispatch_token::verify::{AuthorizationDecision, PasetoVerifier};
use serde_json::{Value, json};

use crate::decision::{self, DecisionCtx, DecisionError};
use crate::id::{BlockId, ProposalId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::ClosureState;

/// Server state shared across worker threads.
pub struct ApiState {
    pub journal: Mutex<Journal>,
    pub verifier: PasetoVerifier,
    pub pid_path: Option<PathBuf>,
    /// Malware journal directory for the fourth ingest criterion's
    /// promotion gate (`Config::malware_journal_dir`, with a deploy-env
    /// default resolved by the binary). `None` -> the gate is skipped.
    /// Approve over this API is the production path that runs it.
    pub malware_journal_dir: Option<PathBuf>,
    /// CVE journal for the version-change promotion gate, resolved by the
    /// binary. `None` -> the gate is skipped.
    pub cve_journal: Option<PathBuf>,
    /// Dispatcher per-job scratch publish root (`<...>/repo/scratch`),
    /// where a not-yet-promoted build's `pkg-meta` lives keyed by
    /// job_id. Used by the review-diff endpoints for the "new" side.
    pub scratch_root: Option<PathBuf>,
    pub data_dirs: Option<DataDirs>,
    /// Live fetcher for the dispatcher's topology (`GET /api/v1/layout`),
    /// called afresh each time a decide-class request builds a [`DecisionCtx`]
    /// so the soname-abi promotion gate sees the *current* floor chain without
    /// a designer-api restart. On a floors-only node the designer's own consume
    /// graph is empty, so the gate resolves its overlay stack from the
    /// snapshot's floor chain (`stage-dev -> Common -> Base -> ...`). `None`
    /// (or a fetch that returns `None`) preserves the pre-floor-chain
    /// behaviour. See `docs/design/topology-store.md`.
    pub topology_fetch: Option<TopologyFetch>,
    /// Live fetcher for the dispatcher's build floor, behind `build-floor`
    /// and the lint's floor check. `None` skips both.
    pub floor_fetch: Option<crate::mcp::FloorFetch>,
    /// The stage-repo walks behind the promotion-gate preview, held across
    /// requests. Every review surface that draws an approve button fetches
    /// `proposal-gates` before it renders, so without this each page paid for
    /// a fresh walk of every stage repo in the stack. Entries are dropped as
    /// soon as their repos move; see [`crate::decision::GatePreviewCache`].
    pub gate_cache: Mutex<GateState>,
    /// This instance's commit identity: the committer every promotion
    /// commit carries. The author comes from the approver's token, per
    /// request. `Config::git.committer()` fills it.
    pub committer: registry_git::Identity,
    /// The registry view taken at startup, answered until a refresh
    /// succeeds.
    pub registry_view: RegistryView,
    /// Rebuilds [`RegistryView`] from the dispatcher topology, so a
    /// registry or repo created or deleted there reaches the scope check,
    /// closure routing and the review diffs without a restart. `None`
    /// keeps `registry_view`; a refresh that returns `None` keeps the last
    /// good view.
    pub registry_refresh: Option<RegistryRefresh>,
    pub registry_cache: Mutex<Option<(Instant, Arc<RegistryView>)>>,
    /// The dispatcher's compositions, closure composes and closure-image
    /// GC. `None` refuses those routes with a 503.
    pub compositions: Option<Arc<dyn crate::closure_images::ComposeService>>,
    /// `Config::closure_images_url`, for the closure-image download URLs.
    pub closure_images_url: Option<String>,
}

/// The gate-preview cache and the last `proposal-gates` answer, under one
/// lock so a decide can void the answer it outdated.
#[derive(Default)]
pub struct GateState {
    pub cache: crate::decision::GatePreviewCache,
    last_sweep: Option<LastSweep>,
}

/// Served to a request that queued behind the sweep that made it: that
/// sweep was already running when the request arrived, so a fresh one
/// would only repeat it, seconds later, while the next caller queues too.
struct LastSweep {
    closure: Option<String>,
    finished: Instant,
    body: Value,
}

/// Everything designer-api derives from the live registry set, as one
/// snapshot.
#[derive(Debug, Clone, Default)]
pub struct RegistryView {
    /// The default registry: the token scope check and the review-diff
    /// fallback. `None` with several registries and no preference.
    pub registry: Option<String>,
    pub canonical_recipes_root: Option<PathBuf>,
    pub registry_set: crate::config::RegistrySet,
    /// Registry name -> its stage repo root, for the review diff's
    /// baseline `pkg-meta`: a `common` proposal's lives in Common.
    pub stage_repo_roots: Vec<(String, PathBuf)>,
    /// The default registry's stage repo and its root.
    pub stage_repo: Option<String>,
    pub stage_root: Option<PathBuf>,
}

impl RegistryView {
    pub fn new(registry_set: crate::config::RegistrySet) -> Self {
        let stage_repo_roots = registry_set
            .roots()
            .filter_map(|(name, _)| {
                let root = registry_set.stage_repo_root_for(name)?;
                Some((name.to_string(), PathBuf::from(root)))
            })
            .collect();
        Self {
            registry: registry_set.default_name().map(str::to_string),
            canonical_recipes_root: registry_set.root_for(None).map(Path::to_path_buf),
            stage_repo: registry_set.stage_repo_for(None).map(str::to_string),
            stage_root: registry_set.default_stage_root().map(Path::to_path_buf),
            registry_set,
            stage_repo_roots,
        }
    }

    /// The registries a token's scope must cover: the default, or with
    /// no default every registry this instance hosts.
    fn scope_registries(&self) -> Vec<&str> {
        match &self.registry {
            Some(r) => vec![r.as_str()],
            None => self.registry_set.roots().map(|(n, _)| n).collect(),
        }
    }
}

pub type RegistryRefresh = Arc<dyn Fn() -> Option<RegistryView> + Send + Sync>;

/// How long a refreshed [`RegistryView`] is reused. The scope check runs on
/// every request, so without this each one paid a dispatcher round-trip.
const REGISTRY_TTL: Duration = Duration::from_secs(5);

/// A live topology fetcher: the dispatcher's current layout snapshot, or `None` when it is
/// unreachable/unauthorized (the gate then sees only the target's own stage root).
pub type TopologyFetch = crate::mcp::TopologyFetch;

impl ApiState {
    /// Acquire the single-writer journal, recovering from a poisoned
    /// lock rather than panicking. A panic in a prior decision would
    /// otherwise poison the Mutex and take every subsequent handler --
    /// and the whole worker pool -- down. The journal wraps a rusqlite
    /// connection whose writes are individually transactional, so the
    /// recovered guard is safe to use.
    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The shared gate-preview cache, recovering from a poisoned lock on the
    /// same terms as [`Self::journal`]. Always taken *before* the journal --
    /// `proposal_gates` and `proposal_decide` are the only holders of both,
    /// and a sweep holds this one for seconds without the journal, so a
    /// decide must not sit on the journal while it waits for it.
    fn gate_cache(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.gate_cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn registries(&self) -> Arc<RegistryView> {
        let fixed = || Arc::new(self.registry_view.clone());
        let Some(refresh) = &self.registry_refresh else {
            return fixed();
        };
        let mut cache = self.registry_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, view)) = cache.as_ref() {
            if at.elapsed() < REGISTRY_TTL {
                return view.clone();
            }
        }
        match refresh() {
            Some(view) => {
                let view = Arc::new(view);
                *cache = Some((Instant::now(), view.clone()));
                view
            }
            None => cache.as_ref().map(|(_, v)| v.clone()).unwrap_or_else(fixed),
        }
    }

    fn decision_ctx<'a>(&'a self, journal: &'a Journal) -> DecisionCtx<'a> {
        DecisionCtx {
            journal,
            pid_path: self.pid_path.clone(),
            data_dirs: self.data_dirs.as_ref(),
            registry_set: self.registries().registry_set.clone(),
            topology: self.topology_fetch.as_ref().and_then(|f| f()),
            malware_journal_dir: self.malware_journal_dir.clone(),
            cve_journal: self.cve_journal.clone(),
            // Only approve commits, and only it carries the caller's
            // identity: see `decision_ctx_as`.
            commit_as: None,
        }
    }

    /// The decision context for a verb that may write a commit. The
    /// approver is the request's own verified token, never anything
    /// this process holds -- an author picked up from configuration
    /// would be a claim about a person rather than a record of one.
    fn decision_ctx_as<'a>(
        &'a self,
        journal: &'a Journal,
        claims: &TokenClaims,
    ) -> DecisionCtx<'a> {
        let commit_as = claims.identity().map(|(name, email)| crate::decision::CommitAs {
            approver: registry_git::Identity::new(name, email),
            approver_sub: claims.sub.clone(),
            committer: self.committer.clone(),
        });
        DecisionCtx {
            commit_as,
            ..self.decision_ctx(journal)
        }
    }

    // Reads answer out of the same mcp tool bodies designer-mcp calls,
    // so the two surfaces cannot drift into two projections of a row.
    fn read_ctx<'a>(&'a self, journal: &'a Journal) -> crate::mcp::Context<'a> {
        let regs = self.registries();
        let mut ctx = crate::mcp::Context::read_only(journal)
            .with_registry_set(regs.registry_set.clone())
            .with_stage_repo_roots(regs.stage_repo_roots.clone());
        if let Some(r) = &regs.canonical_recipes_root {
            ctx = ctx.with_canonical_root(r.clone());
        }
        if let Some(r) = &regs.stage_root {
            ctx = ctx.with_stage_root(r.clone());
        }
        if let Some(r) = &self.scratch_root {
            ctx = ctx.with_scratch_root(r.clone());
        }
        if let Some(f) = &self.topology_fetch {
            ctx = ctx.with_topology_fetch(f.clone());
        }
        if let Some(f) = &self.floor_fetch {
            ctx = ctx.with_floor_fetch(f.clone());
        }
        ctx.closure_images_url = self.closure_images_url.clone();
        // attempt_payload and attempt_inspect find a closure member's build in the closure store.
        ctx.data_dirs = self.data_dirs.clone();
        ctx
    }

    fn write_ctx<'a>(&'a self, journal: &'a Journal) -> crate::mcp::Context<'a> {
        let mut ctx = self.read_ctx(journal);
        ctx.pid_path = self.pid_path.clone();
        ctx
    }
}

/// Run one mutating mcp tool body. The actor is always the verified
/// token sub, never a caller-supplied field.
fn write_tool(
    state: &ApiState,
    f: impl FnOnce(&crate::mcp::Context<'_>) -> Result<Value, String>,
) -> HttpResponse {
    let journal = state.journal();
    let ctx = state.write_ctx(&journal);
    match f(&ctx) {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => HttpResponse::err(400, e),
    }
}

/// Run one read-only mcp tool body and shape it into a response.
fn read_tool(
    state: &ApiState,
    f: impl FnOnce(&crate::mcp::Context<'_>) -> Result<Value, String>,
) -> HttpResponse {
    let journal = state.journal();
    let ctx = state.read_ctx(&journal);
    match f(&ctx) {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => HttpResponse::err(400, e),
    }
}

/// A fully-formed HTTP response: a status code and a JSON body.
pub struct HttpResponse {
    pub status: u16,
    pub body: Value,
}

impl HttpResponse {
    fn ok(body: Value) -> Self {
        HttpResponse { status: 200, body }
    }
    fn err(status: u16, message: impl Into<String>) -> Self {
        HttpResponse {
            status,
            body: json!({ "error": message.into() }),
        }
    }
}

impl From<DecisionError> for HttpResponse {
    fn from(e: DecisionError) -> Self {
        HttpResponse::err(e.http_status(), e.to_string())
    }
}

/// Route + authorize + dispatch one request. Pure: no sockets, no
/// globals. `auth_header` is the raw `Authorization` value (may carry
/// the `Bearer ` prefix).
pub fn handle_request(
    state: &ApiState,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: &str,
) -> HttpResponse {
    // Strip any query string, trim a trailing slash, split into
    // segments. Routes that take query parameters (license-scans
    // ?status=) parse them from `path` themselves.
    let path_only = path.split('?').next().unwrap_or(path);
    let trimmed = path_only.trim_end_matches('/');
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();

    // Unauthenticated liveness probe.
    if method == "GET" && segs == ["designer", "v1", "healthz"] {
        return HttpResponse::ok(json!({ "status": "ok", "registry": state.registries().registry }));
    }

    // Read-only review-diff endpoints. Viewer-gated (read), but
    // matched here (before the generic dispatch) so the GET method
    // is routed explicitly.
    if method == "GET" {
        if let ["designer", "v1", "attempts", id, "diff"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                attempt_diff(st, id)
            });
        }
        if let ["designer", "v1", "proposals", id, "diff"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                proposal_diff(st, id)
            });
        }
        if let ["designer", "v1", "closures", name, "reclaimable"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                closure_reclaimable(st, name)
            });
        }
        if let ["designer", "v1", "compositions"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| match compose_service(st) {
                Ok(svc) => closure_images_answer(crate::closure_images::compositions(svc.as_ref())),
                Err(r) => r,
            });
        }
        if let ["designer", "v1", "compositions", name] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| match compose_service(st) {
                Ok(svc) => closure_images_answer(crate::closure_images::composition(svc.as_ref(), name)),
                Err(r) => r,
            });
        }
        if let ["designer", "v1", "runs", run_id, "compose-log"] = segs.as_slice() {
            let bytes = query_param(path, "bytes").and_then(|b| b.parse().ok());
            return guarded(state, auth_header, Role::Viewer, |_c, st| match compose_service(st) {
                Ok(svc) => closure_images_answer(crate::closure_images::compose_log(svc.as_ref(), run_id, bytes)),
                Err(r) => r,
            });
        }
        if let ["designer", "v1", "closures", name, "images"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| match image_dirs(st) {
                Ok(dirs) => closure_images_answer(crate::closure_images::list(
                    &dirs,
                    &st.journal(),
                    &st.registries().registry_set,
                    name,
                    st.closure_images_url.as_deref(),
                )),
                Err(r) => r,
            });
        }
        if let ["designer", "v1", "closures", name, "images", composition, build] = segs.as_slice() {
            let view = crate::closure_images::ClosureView::new(
                query_param(path, "full").as_deref() == Some("true"),
                query_param(path, "packages").as_deref(),
            );
            return guarded(state, auth_header, Role::Viewer, |_c, st| match image_dirs(st) {
                Ok(dirs) => closure_images_answer(crate::closure_images::inspect(
                    &dirs,
                    &st.journal(),
                    name,
                    composition,
                    build,
                    st.closure_images_url.as_deref(),
                    &view,
                )),
                Err(r) => r,
            });
        }
        if let ["designer", "v1", "closures", name, "rustlib-drift"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                closure_rustlib_drift(st, name)
            });
        }
        if let ["designer", "v1", "proposal-gates"] = segs.as_slice() {
            let closure = query_param(path, "closure");
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                proposal_gates(st, closure.as_deref())
            });
        }
        if let ["designer", "v1", "candidates", closure, name, "files"] = segs.as_slice() {
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                candidate_files(st, closure, name)
            });
        }
        if let ["designer", "v1", "license-scans"] = segs.as_slice() {
            let status_filter = query_param(path, "status");
            return guarded(state, auth_header, Role::Viewer, |_c, st| {
                license_scans_list(st, status_filter.as_deref())
            });
        }

        let q = |key: &str| query_param(path, key);
        let viewer = |args: Value, f: fn(&crate::mcp::Context<'_>, &Value) -> Result<Value, String>| {
            guarded(state, auth_header, Role::Viewer, move |_c, st| {
                read_tool(st, |ctx| f(ctx, &args))
            })
        };
        // The attempt row is read under the journal lock; the log or kept-file IO runs after it is released.
        let viewer_unlocked = |args: Value, io: crate::mcp::AttemptIo| {
            guarded(state, auth_header, Role::Viewer, move |_c, st| {
                let found = {
                    let journal = st.journal();
                    crate::mcp::locate_attempt(&st.read_ctx(&journal), &args)
                };
                match found.and_then(|(a, log)| io(&a, log.as_deref(), &args)) {
                    Ok(v) => HttpResponse::ok(v),
                    Err(e) => HttpResponse::err(400, e),
                }
            })
        };
        match segs.as_slice() {
            ["designer", "v1", "closures"] => {
                let a = json!({ "state": q("state"), "name": q("name"), "created_by": q("created_by"), "limit": q("limit") });
                return viewer(a, crate::mcp::tool_closure_list_filtered);
            }
            ["designer", "v1", "closures", name] => {
                return viewer(json!({ "name": name }), crate::mcp::tool_closure_status);
            }
            ["designer", "v1", "proposals"] => {
                let a = json!({ "state": q("state"), "closure": q("closure"), "limit": q("limit"), "brief": q("brief") });
                return viewer(a, |ctx, a| {
                    crate::mcp::tool_proposal_list(ctx.journal, a)
                });
            }
            ["designer", "v1", "proposals", id] => {
                return viewer(json!({ "id": id }), crate::mcp::tool_proposal_inspect);
            }
            ["designer", "v1", "blocks"] => {
                let a = json!({ "state": q("state"), "closure": q("closure"), "limit": q("limit") });
                return viewer(a, |ctx, a| {
                    crate::mcp::tool_block_list(ctx.journal, a)
                });
            }
            ["designer", "v1", "blocks", id] => {
                return viewer(json!({ "id": id }), |ctx, a| {
                    crate::mcp::tool_block_inspect(ctx.journal, a)
                });
            }
            ["designer", "v1", "targets", id] => {
                return viewer(json!({ "id": id }), |ctx, a| {
                    crate::mcp::tool_target_inspect(ctx.journal, a)
                });
            }
            ["designer", "v1", "attempts", id] => {
                return viewer(json!({ "id": id }), crate::mcp::tool_attempt_inspect);
            }
            ["designer", "v1", "attempts", id, "payload"] => {
                let a = json!({ "id": id, "subpkg": q("subpkg"), "path": q("path") });
                return viewer(a, crate::mcp::tool_attempt_payload);
            }
            ["designer", "v1", "attempts", id, "repro"] => {
                return viewer_unlocked(json!({ "id": id, "path": q("path") }), crate::mcp::attempt_repro_read);
            }
            ["designer", "v1", "attempts", id, "log"] => {
                let a = json!({
                    "id": id, "bytes": q("bytes"), "from": q("from"), "grep": q("grep"), "context": q("context"),
                });
                return viewer_unlocked(a, crate::mcp::attempt_log_read);
            }
            ["designer", "v1", "closure-test-diff"] => {
                return viewer(
                    json!({ "baseline": q("baseline"), "current": q("current") }),
                    |ctx, a| crate::mcp::tool_closure_test_diff(ctx.journal, a),
                );
            }
            ["designer", "v1", "build-floor"] => {
                return viewer(
                    json!({ "repo": q("repo"), "full": q("full").as_deref() == Some("1") }),
                    crate::mcp::tool_build_floor,
                );
            }
            ["designer", "v1", "source-diff"] => {
                return viewer(
                    json!({
                        "proposal_id": q("proposal_id"),
                        "target_id": q("target_id"),
                        "path": q("path"),
                    }),
                    crate::mcp::tool_source_diff,
                );
            }
            _ => {}
        }
    }

    if segs.len() < 2 || segs[0] != "designer" || segs[1] != "v1" {
        return HttpResponse::err(404, format!("no such route: {method} {path}"));
    }
    let rest = &segs[2..];

    let body_json: Value = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => return HttpResponse::err(400, format!("invalid JSON body: {e}")),
        }
    };

    match (method, rest) {
        ("POST", ["proposals", id, "decide"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                if body_json.get("decision").and_then(Value::as_str) != Some("withdraw") {
                    if let Err(r) = curator_only(claims, "approving or rejecting a proposal") {
                        return r;
                    }
                }
                if let Err(r) = proposal_gate(st, claims, id) {
                    return r;
                }
                proposal_decide(st, claims, id, &body_json)
            })
        }
        ("POST", ["test-verdicts", target_id, "decide"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                test_verdict_decide(st, claims, target_id, &body_json)
            })
        }
        ("POST", ["blocks", id, "resolve"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                if body_json.get("instruction").and_then(Value::as_str) == Some("abandon") {
                    if let Err(r) = curator_only(claims, "abandoning a blocked target") {
                        return r;
                    }
                }
                if let Err(r) = block_gate(st, claims, id) {
                    return r;
                }
                block_resolve(st, claims, id, &body_json)
            })
        }
        ("POST", ["closures", name, "create"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_create(st, name, &body_json))
            })
        }
        ("POST", ["closures", name, "pause"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_pause(st, name, &body_json))
            })
        }
        ("POST", ["closures", name, "resume"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_resume(st, name))
            })
        }
        // A forced abandon discards staged acceptances a curator made.
        ("POST", ["closures", name, "abandon"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                if body_json.get("force").and_then(Value::as_bool) == Some(true) {
                    if let Err(r) = curator_only(claims, "a forced abandon") {
                        return r;
                    }
                }
                in_closure(st, claims, name, || closure_abandon(st, name, &body_json))
            })
        }
        ("POST", ["closures", name, "reap"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_reap(st, name))
            })
        }
        ("POST", ["closures", name, "compose"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_compose(st, name, &body_json))
            })
        }
        ("POST", ["closures", name, "images", "gc"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, name, || closure_images_gc(st, name, &body_json))
            })
        }
        ("POST", ["closures", name, "stage-mode"]) => {
            guarded(state, auth_header, Role::Curator, |_claims, st| {
                closure_stage_mode(st, name, &body_json)
            })
        }
        ("POST", ["closures", name, "flush"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                closure_flush(st, claims, name)
            })
        }
        ("POST", ["closures", name, "revert-staged"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                closure_revert_staged(st, claims, name)
            })
        }
        ("POST", ["targets", id, "revert-accept"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                target_revert_accept(st, claims, id)
            })
        }
        ("POST", ["license-scans", id, "resolve"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                license_scan_resolve(st, claims, id, &body_json)
            })
        }
        // Recipe language-server analysis. Read-only (Viewer): the
        // editor SPA posts the in-progress recipe text and gets back
        // diagnostics / canonical form. No journal writes, no state.
        ("POST", ["journal", "query"]) => {
            guarded(state, auth_header, Role::Viewer, |_claims, st| {
                // The lock only long enough to learn the file: a Viewer's
                // query must not hold the journal for its whole budget.
                let path = st.journal().path().map(Path::to_path_buf);
                match path {
                    Some(path) => match crate::mcp::journal_query_file(&path, &body_json) {
                        Ok(v) => HttpResponse::ok(v),
                        Err(e) => HttpResponse::err(400, e),
                    },
                    None => read_tool(st, |ctx| {
                        crate::mcp::tool_journal_query(ctx.journal, &body_json)
                    }),
                }
            })
        }
        ("POST", ["recipes", "lint"]) => {
            guarded(state, auth_header, Role::Viewer, |_claims, st| {
                recipes_lint(st, &body_json)
            })
        }
        ("POST", ["recipes", "format"]) => {
            guarded(state, auth_header, Role::Viewer, |_claims, _st| {
                recipes_format(&body_json)
            })
        }
        // Recipe authoring writes (Submitter, own closure). redo opens an
        // editable candidate cloned from a canonical recipe; save persists
        // editor changes back onto that candidate and re-lints.
        ("POST", ["recipes", "redo"]) if body_json.get("names").is_some() => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                bulk(&body_json, "name", "names", |a| match closure_with_default(a, "web-edit-") {
                    (body, Some(c)) => in_closure(st, claims, &c, || recipes_redo(st, &body)),
                    (body, None) => recipes_redo(st, &body),
                })
            })
        }
        ("POST", ["recipes", "redo"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                match closure_with_default(&body_json, "web-edit-") {
                    (body, Some(c)) => in_closure(st, claims, &c, || recipes_redo(st, &body)),
                    (body, None) => recipes_redo(st, &body),
                }
            })
        }
        ("POST", ["candidates", closure, name, "save"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                in_closure(st, claims, closure, || {
                    candidate_save(st, claims, closure, name, &body_json)
                })
            })
        }
        // The producer handoff (upstream-watcher / cve-watcher): file an
        // externally-produced recipe dir as a fresh candidate and target.
        // Not `save`, which only rewrites the files of a candidate that
        // already exists -- a bump has no prior target to save onto.
        ("POST", ["candidates", "submit"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                let submit = || write_tool(st, |ctx| crate::mcp::tool_candidate_submit(ctx, &body_json));
                match opt_str(&body_json, "closure") {
                    Some(c) => in_closure(st, claims, &c, submit),
                    None => submit(),
                }
            })
        }
        // The Rust-root handoff (upstream-watcher): plans from the caller's
        // cargo metadata and lock; never reads a tree or runs cargo.
        ("POST", ["rust-plan"]) => guarded(state, auth_header, Role::Submitter, |claims, st| {
            match opt_str(&body_json, "closure") {
                Some(c) => in_closure(st, claims, &c, || rust_plan(st, &body_json)),
                None => rust_plan(st, &body_json),
            }
        }),
        ("POST", ["recipes", "seed-from-url"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                match closure_with_default(&body_json, "web-new-") {
                    (body, Some(c)) => {
                        in_closure(st, claims, &c, || recipes_seed_from_url(st, &body))
                    }
                    (body, None) => recipes_seed_from_url(st, &body),
                }
            })
        }
        ("POST", ["recipes", "complete"]) => {
            guarded(state, auth_header, Role::Viewer, |_claims, st| {
                recipes_complete(st, &body_json)
            })
        }
        // Bulk forms: `ids` (or `names`), each item run exactly as its
        // one-item route runs it, one failure not stopping the rest.
        ("POST", ["targets", "retry"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                bulk(&body_json, "id", "ids", |a| {
                    let id = a["id"].as_str().unwrap_or_default();
                    match target_gate(st, claims, id) {
                        Err(r) => r,
                        Ok(()) => target_retry(st, claims, id),
                    }
                })
            })
        }
        ("POST", ["targets", "abandon"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                bulk(&body_json, "id", "ids", |a| {
                    write_tool(st, |ctx| crate::mcp::target_abandon_as(ctx, a, &claims.sub))
                })
            })
        }
        ("POST", ["targets", id, "retry"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                if let Err(r) = target_gate(st, claims, id) {
                    return r;
                }
                target_retry(st, claims, id)
            })
        }
        ("POST", ["targets", id, "abandon"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                let mut args = body_json.clone();
                args["id"] = json!(id);
                write_tool(st, |ctx| {
                    crate::mcp::target_abandon_as(ctx, &args, &claims.sub)
                })
            })
        }
        ("POST", ["targets", id, "attach-upstream"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                if let Err(r) = target_gate(st, claims, id) {
                    return r;
                }
                let mut args = body_json.clone();
                args["target_id"] = json!(id);
                write_tool(st, |ctx| {
                    crate::mcp::seed_attach_upstream_as(ctx, &args, &claims.sub)
                })
            })
        }
        _ => HttpResponse::err(404, format!("no such route: {method} {path}")),
    }
}

/// Authenticate, authorize against `required` (role + registry
/// scope), then run `f` with the verified claims. Centralizes the
/// 401/403 gate so no handler can forget it.
fn guarded(
    state: &ApiState,
    auth_header: Option<&str>,
    required: Role,
    f: impl FnOnce(&TokenClaims, &ApiState) -> HttpResponse,
) -> HttpResponse {
    let bearer = match auth_header {
        Some(b) if !b.trim().is_empty() => b,
        _ => return HttpResponse::err(401, "missing Authorization header"),
    };
    let claims = match state.verifier.verify(bearer) {
        Ok(c) => c,
        Err(e) => return HttpResponse::err(401, e.to_string()),
    };
    let regs = state.registries();
    let mut scopes = regs.scope_registries().into_iter().map(Some).collect::<Vec<_>>();
    if scopes.is_empty() {
        scopes.push(None);
    }
    for registry in scopes {
        if let AuthorizationDecision::Denied { reason } =
            dispatch_token::verify::authorize(&claims, required, registry, None)
        {
            return HttpResponse::err(403, reason);
        }
    }
    f(&claims, state)
}

/// Refuse a submitter's write into a closure it did not create. Curator
/// and admin always pass. See docs/design/rbac.md "Closure ownership".
fn may_write(claims: &TokenClaims, c: &crate::rows::Closure) -> Result<(), HttpResponse> {
    if dispatch_token::role_satisfies(claims.role, Role::Curator) {
        return Ok(());
    }
    match c.created_by.as_deref() {
        Some(owner) if owner == claims.sub => Ok(()),
        Some(owner) => Err(HttpResponse::err(
            403,
            format!(
                "closure {:?} was created by {owner:?}; a submitter writes only into closures it created",
                c.name
            ),
        )),
        None => Err(HttpResponse::err(
            403,
            format!(
                "closure {:?} has no recorded creator; a submitter writes only into closures it created",
                c.name
            ),
        )),
    }
}

/// Run a write that lands in the closure named `closure`, behind the
/// ownership gate. A closure the request creates -- absent before, present
/// after a 200 -- is claimed for the caller, whatever its role.
fn in_closure(
    state: &ApiState,
    claims: &TokenClaims,
    closure: &str,
    f: impl FnOnce() -> HttpResponse,
) -> HttpResponse {
    if let Err(r) = path_segment("closure", closure) {
        return r;
    }
    let existing = match state.journal().closure_by_name(closure) {
        Ok(c) => c,
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    if let Some(c) = &existing {
        if let Err(r) = may_write(claims, c) {
            return r;
        }
    }
    let mut resp = f();
    if existing.is_none() && resp.status == 200 {
        match state.journal().claim_closure(closure, &claims.sub) {
            Ok(true) => {
                if let Some(c) = resp.body.get_mut("closure").filter(|c| c.is_object()) {
                    c["created_by"] = json!(claims.sub);
                }
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("designer-api: claim closure {closure:?} for {:?}: {e}", claims.sub)
            }
        }
    }
    resp
}

/// The ownership gate for a write addressed by target. An unknown target
/// passes, so the handler answers it with its own 404.
fn target_gate(state: &ApiState, claims: &TokenClaims, id: &str) -> Result<(), HttpResponse> {
    let journal = state.journal();
    let target = match journal.get_target(&TargetId::from(id)) {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(()),
        Err(e) => return Err(HttpResponse::err(500, e.to_string())),
    };
    closure_id_gate(&journal, claims, &target.closure_id)
}

fn closure_id_gate(
    journal: &Journal,
    claims: &TokenClaims,
    id: &crate::id::ClosureId,
) -> Result<(), HttpResponse> {
    match journal.get_closure(id) {
        Ok(Some(c)) => may_write(claims, &c),
        Ok(None) => Ok(()),
        Err(e) => Err(HttpResponse::err(500, e.to_string())),
    }
}

/// A block reaches its closure directly or through its target. A block
/// with neither belongs to no closure, so no submitter owns it.
fn block_gate(state: &ApiState, claims: &TokenClaims, id: &str) -> Result<(), HttpResponse> {
    if dispatch_token::role_satisfies(claims.role, Role::Curator) {
        return Ok(());
    }
    let journal = state.journal();
    let block = match journal.get_block(&BlockId::from(id)) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()),
        Err(e) => return Err(HttpResponse::err(500, e.to_string())),
    };
    if let Some(cid) = &block.closure_id {
        return closure_id_gate(&journal, claims, cid);
    }
    if let Some(tid) = &block.target_id {
        drop(journal);
        return target_gate(state, claims, tid.as_str());
    }
    Err(HttpResponse::err(
        403,
        format!("block {id:?} belongs to no closure; a submitter writes only into closures it created"),
    ))
}

fn proposal_gate(state: &ApiState, claims: &TokenClaims, id: &str) -> Result<(), HttpResponse> {
    let proposal = match state.journal().get_proposal(&ProposalId::from(id)) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(()),
        Err(e) => return Err(HttpResponse::err(500, e.to_string())),
    };
    target_gate(state, claims, proposal.target_id.as_str())
}

/// Refuse an operation a submitter may not perform at all, whoever owns
/// the closure.
fn curator_only(claims: &TokenClaims, what: &str) -> Result<(), HttpResponse> {
    if dispatch_token::role_satisfies(claims.role, Role::Curator) {
        Ok(())
    } else {
        Err(HttpResponse::err(403, format!("{what} needs a curator token")))
    }
}

/// Fill in the closure a handler would default to (`<prefix><name>`), so
/// the ownership gate and the handler agree on it. `None` when the body
/// names neither; the handler then refuses the request itself.
fn closure_with_default(body: &Value, prefix: &str) -> (Value, Option<String>) {
    let mut body = body.clone();
    let closure = opt_str(&body, "closure")
        .or_else(|| opt_str(&body, "name").map(|n| format!("{prefix}{n}")));
    if let Some(c) = &closure {
        body["closure"] = json!(c);
    }
    (body, closure)
}

/// A bulk request over `body[many]`, each item answered by its one-item
/// handler; see [`crate::mcp::for_each_item`].
fn bulk(body: &Value, one: &str, many: &str, mut f: impl FnMut(&Value) -> HttpResponse) -> HttpResponse {
    if !body.get(many).is_some_and(Value::is_array) {
        return HttpResponse::err(400, format!("{many} must be an array"));
    }
    let r = crate::mcp::for_each_item(body, one, many, |a| {
        let r = f(a);
        if r.status == 200 {
            Ok(r.body)
        } else {
            Err(r.body.get("error").and_then(Value::as_str).map_or_else(|| r.body.to_string(), str::to_string))
        }
    });
    match r {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => HttpResponse::err(400, e),
    }
}

fn query_param(path: &str, key: &str) -> Option<String> {
    let q = path.split_once('?')?.1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
        .map(|v| percent_decode(&v.replace('+', " ")))
}

/// Decode `%XX` escapes; a malformed escape, or a result that is not UTF-8, stays literal.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn req_str(body: &Value, key: &str) -> Result<String, HttpResponse> {
    body.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| HttpResponse::err(400, format!("missing required string field {key:?}")))
}

fn opt_str(body: &Value, key: &str) -> Option<String> {
    body.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn closure_json(c: &crate::rows::Closure) -> Value {
    json!({
        "id": c.id,
        "name": c.name,
        "state": c.state.as_str(),
        "note": c.note,
        "reaped_at": c.reaped_at,
        "updated_at": c.updated_at,
        "stage_mode": c.stage_mode,
        "created_by": c.created_by,
    })
}

/// Toggle staged promotion for a closure. Idempotent: setting the mode
/// to what it already is succeeds, so an operator double-click is not
/// an error. Never touches target states -- turning the mode off leaves
/// staged targets `Accepted` for an explicit flush. See
/// docs/design/staged-promotion.md.
fn closure_stage_mode(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
        return HttpResponse::err(400, "missing required boolean field \"enabled\"");
    };
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match journal.set_closure_stage_mode(name, enabled) {
        Ok(c) => HttpResponse::ok(json!({ "closure": closure_json(&c) })),
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

/// Take back one staged acceptance: `Accepted` -> `Proposed`, with a
/// fresh pending proposal so the member re-enters review. Gated on
/// `Curator`, the same as the accept it undoes. This is not the
/// stage-mode toggle's job -- turning the mode off deliberately leaves
/// staged members alone. See docs/design/staged-promotion.md.
fn target_revert_accept(state: &ApiState, claims: &TokenClaims, id: &str) -> HttpResponse {
    let id = TargetId::from(id);
    let journal = state.journal();
    // Same split as target_retry: a wrong state or an unknown id is the
    // caller's problem (409), anything else is ours (500). Collapsing
    // both into 409 tells a client "wrong state" when the journal is
    // broken.
    let (t, proposal) = match journal.revert_acceptance(&id, &claims.sub, None) {
        Ok(v) => v,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(409, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);
    let woken = wake_after(state);
    HttpResponse::ok(json!({
        "target": { "id": t.id, "name": t.name, "state": t.state.as_str() },
        "proposal_id": proposal,
        "designer_woken": woken,
    }))
}

/// Back out every staged acceptance in a closure at once, all-or-none:
/// the batch form of target_revert_accept, for a staged set found
/// unlandable after partial review. Gated on `Curator`, like the accepts
/// it takes back. See docs/design/staged-promotion.md.
fn closure_revert_staged(state: &ApiState, claims: &TokenClaims, name: &str) -> HttpResponse {
    let journal = state.journal();
    let closure = match journal.closure_by_name(name) {
        Ok(Some(c)) => c,
        Ok(None) => return HttpResponse::err(404, format!("closure {name:?} not found")),
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    let reverted = match journal.revert_staged_acceptances(&closure.id, &claims.sub, None) {
        Ok(v) => v,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(409, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);
    let woken = wake_after(state);
    HttpResponse::ok(json!({
        "closure": name,
        "reverted": reverted.iter().map(|(t, proposal)| json!({
            "id": t.id,
            "name": t.name,
            "state": t.state.as_str(),
            "proposal_id": proposal,
        })).collect::<Vec<_>>(),
        "designer_woken": woken,
    }))
}

/// Flush a closure's staged batch to canonical as one all-or-nothing
/// operation. Runs no promotion gates: each member cleared every gate
/// at accept time against these same candidate bytes.
fn closure_flush(state: &ApiState, claims: &TokenClaims, name: &str) -> HttpResponse {
    let journal = state.journal();
    let closure = match journal.closure_by_name(name) {
        Ok(Some(c)) => c,
        Ok(None) => return HttpResponse::err(404, format!("closure {name:?} not found")),
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    let regs = state.registries();
    let (root, registry) =
        match crate::promote::resolve_registry_for_closure(&regs.registry_set, &closure) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::err(
                    400,
                    format!(
                        "flush refused: {e}; create the registry in the dispatcher \
                         topology"
                    ),
                )
            }
        };
    let mode = regs.registry_set.git_mode_for(closure.registry.as_deref());
    let approver = match approver_identity(claims, mode) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let git = approver.as_ref().map(|id| crate::promote::GitCommit {
        mode,
        registry: &registry,
        approver: id,
        approver_sub: &claims.sub,
        committer: &state.committer,
    });
    match crate::promote::flush_closure(&journal, &root, &closure.id, git.as_ref()) {
        Ok(o) => {
            drop(journal);
            let woken = wake_after(state);
            HttpResponse::ok(json!({
                "closure": name,
                "registry": registry,
                "flushed": o.flushed,
                "held": o.held.iter().map(|h| json!({
                    "name": h.name,
                    "reason": h.reason,
                })).collect::<Vec<_>>(),
                "files_copied": o.files_copied,
                "registry_updated": o.registry_updated,
                "commit": o.commit.as_ref().map(|c| c.to_string()),
                "designer_woken": woken,
            }))
        }
        Err(e @ crate::error::Error::Refused { .. }) => HttpResponse::err(409, e.to_string()),
        Err(e) => HttpResponse::err(500, e.to_string()),
    }
}

/// The commit author for this request, or `None` when this registry
/// does not commit.
///
/// A registry that commits requires a token carrying both `name` and
/// `email`: `sub` names an account, and a commit that cannot name a
/// person cannot be corrected after the fact. The refusal says which
/// token to re-mint rather than failing somewhere deeper.
fn approver_identity(
    claims: &TokenClaims,
    mode: crate::config::GitMode,
) -> Result<Option<registry_git::Identity>, HttpResponse> {
    if matches!(mode, crate::config::GitMode::Off) {
        return Ok(None);
    }
    match claims.identity() {
        Some((name, email)) => Ok(Some(registry_git::Identity::new(name, email))),
        None => Err(HttpResponse::err(
            403,
            format!(
                "this registry records promotions as git commits, and a commit needs an \
                 author. Token '{}' carries no name/email: re-mint it with \
                 `dispatch token-mint --name \"...\" --email \"...\"`.",
                claims.sub
            ),
        )),
    }
}

/// The commit mode of the registry a proposal would promote into.
/// An unresolvable proposal answers `Off`: the decision path refuses it
/// for its own reasons, and this must not pre-empt that message.
fn proposal_git_mode(
    state: &ApiState,
    journal: &Journal,
    id: &ProposalId,
) -> crate::config::GitMode {
    let registry = journal
        .get_proposal(id)
        .ok()
        .flatten()
        .and_then(|p| closure_registry_for_target(journal, &p.target_id));
    state.registries().registry_set.git_mode_for(registry.as_deref())
}

fn wake_after(state: &ApiState) -> bool {
    match &state.pid_path {
        Some(p) => crate::wake::wake_designer(p.as_path()),
        None => false,
    }
}

/// 404 when the named closure does not exist, else `None`. Lets the
/// lifecycle handlers return a clean not-found before a state
/// transition collapses "absent" and "wrong state" into one error.
fn require_closure(journal: &Journal, name: &str) -> Option<HttpResponse> {
    match journal.closure_by_name(name) {
        Ok(Some(_)) => None,
        Ok(None) => Some(HttpResponse::err(404, format!("closure {name:?} not found"))),
        Err(e) => Some(HttpResponse::err(500, e.to_string())),
    }
}

/// Create a closure (paused by default -- it accepts filed targets but does
/// not auto-build until resumed). Mirrors the `closure_create` MCP tool:
/// refuses a duplicate name (409) and an unconfigured `registry` (400). This
/// is the GUI half -- the watchers file into `<name>-bumps` closures that must
/// exist, so this lets an operator create them from dispatch-web.
fn closure_create(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let paused = body.get("paused").and_then(Value::as_bool).unwrap_or(true);
    let note = opt_str(body, "note");
    let registry = opt_str(body, "registry");
    let journal = state.journal();
    match journal.closure_by_name(name) {
        Ok(Some(_)) => {
            return HttpResponse::err(409, format!("closure {name:?} already exists"));
        }
        Ok(None) => {}
        Err(e) => return HttpResponse::err(500, e.to_string()),
    }
    let regs = state.registries();
    match &registry {
        Some(r) if !regs.registry_set.contains(r) => {
            return HttpResponse::err(
                400,
                format!("registry {r:?} is not configured on this server"),
            );
        }
        None if !regs.registry_set.is_empty() && regs.registry_set.default_name().is_none() => {
            let known: Vec<&str> = regs.registry_set.roots().map(|(n, _)| n).collect();
            return HttpResponse::err(
                400,
                format!("no default registry; name one of {known:?}"),
            );
        }
        _ => {}
    }
    let cstate = if paused {
        crate::model::ClosureState::Paused
    } else {
        crate::model::ClosureState::Active
    };
    match journal.insert_closure_with_state(
        &crate::rows::NewClosure { name: name.to_string(), spec_path: String::new() },
        cstate,
        note.as_deref(),
        registry.as_deref(),
    ) {
        Ok(_) => match journal.closure_by_name(name) {
            Ok(Some(c)) => {
                drop(journal);
                let woken = wake_after(state);
                HttpResponse::ok(json!({ "closure": closure_json(&c), "designer_woken": woken }))
            }
            _ => HttpResponse::err(500, format!("closure {name:?} vanished after insert")),
        },
        Err(e) => HttpResponse::err(500, e.to_string()),
    }
}

fn closure_pause(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let note = opt_str(body, "note");
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match journal.set_closure_state(
        name,
        crate::model::ClosureState::Paused,
        &[crate::model::ClosureState::Active],
        note.as_deref(),
    ) {
        Ok(c) => {
            drop(journal);
            let woken = wake_after(state);
            HttpResponse::ok(json!({ "closure": closure_json(&c), "designer_woken": woken }))
        }
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

fn closure_resume(state: &ApiState, name: &str) -> HttpResponse {
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match journal.set_closure_state(
        name,
        crate::model::ClosureState::Active,
        &[crate::model::ClosureState::Paused],
        None,
    ) {
        Ok(c) => {
            drop(journal);
            let woken = wake_after(state);
            HttpResponse::ok(json!({ "closure": closure_json(&c), "designer_woken": woken }))
        }
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

fn closure_abandon(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let reason = match req_str(body, "reason") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let force = body.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match journal.abandon_closure(name, &reason, force) {
        Ok(c) => {
            drop(journal);
            let woken = wake_after(state);
            HttpResponse::ok(json!({ "closure": closure_json(&c), "designer_woken": woken }))
        }
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

/// `GET /designer/v1/proposal-gates[?closure=<name>]` -- which pending
/// proposals would be refused if approved right now, and on what.
///
/// The review surface greys its approve button on this, so the answer
/// has to come from the promotion gate itself rather than a second
/// implementation of it; see [`crate::decision::preview_proposal_gates`].
/// Only refusals are listed -- a proposal absent from `gates` would get
/// through -- which keeps the payload proportional to the problem
/// rather than to the closure. Abandoned closures are skipped entirely
/// and are not counted in `checked`.
fn proposal_gates(state: &ApiState, closure_filter: Option<&str>) -> HttpResponse {
    let asked = Instant::now();
    let mut gate_state = state.gate_cache();
    if let Some(last) = &gate_state.last_sweep {
        if last.closure.as_deref() == closure_filter && last.finished >= asked {
            return HttpResponse::ok(last.body.clone());
        }
    }
    // A sweep is seconds on a big staged closure; on the shared connection
    // it held every other designer-api request for all of them.
    let path = state.journal().path().map(Path::to_path_buf);
    let reader;
    let shared;
    let journal: &Journal = match path {
        Some(p) => match Journal::open_read_only(&p) {
            Ok(j) => {
                reader = j;
                &reader
            }
            Err(e) => return HttpResponse::err(500, format!("open journal read-only: {e}")),
        },
        None => {
            shared = state.journal();
            &shared
        }
    };
    let pending = match journal.list_proposals_by_state(crate::model::ProposalState::Pending) {
        Ok(p) => p,
        Err(e) => return HttpResponse::err(500, format!("list pending proposals: {e}")),
    };
    // Resolve the filter to a closure id once; an unknown name is a 404
    // rather than a silently empty answer, which would read as "nothing
    // is gated".
    let want_closure = match closure_filter {
        Some(name) => match journal.closure_by_name(name) {
            Ok(Some(c)) => Some(c.id),
            Ok(None) => return HttpResponse::err(404, format!("no such closure: {name}")),
            Err(e) => return HttpResponse::err(500, format!("closure lookup: {e}")),
        },
        None => None,
    };
    let ctx = state.decision_ctx(journal);
    // One stage-repo walk for the whole sweep rather than one per proposal,
    // and none at all when the repos have not moved since the last sweep;
    // see GatePreviewCache.
    let cache = &mut gate_state.cache;
    cache.revalidate();
    // Closure state per id, resolved once. Every pending proposal needs it
    // (the abandoned skip below), and a closure holds many of them.
    let mut closure_states: std::collections::HashMap<crate::id::ClosureId, ClosureState> =
        std::collections::HashMap::new();
    let mut gates = Vec::new();
    let mut checked = 0usize;
    for p in pending {
        // A proposal whose target row is missing keeps no closure to filter
        // or skip on. It still gets previewed (unfiltered), because the
        // preview reports that breakage rather than hiding it.
        let (closure_id, target_name) = match journal.get_target(&p.target_id) {
            Ok(Some(t)) => (Some(t.closure_id), Some(t.name)),
            Ok(None) => (None, None),
            Err(e) => return HttpResponse::err(500, format!("target lookup: {e}")),
        };
        if let Some(want) = &want_closure {
            if closure_id.as_ref() != Some(want) {
                continue;
            }
        }
        // An abandoned closure's pending proposals are unreachable from every
        // review surface, and abandoning does not withdraw them -- so they
        // accumulate. Previewing gates for them costs the same as for live
        // work and answers a question nobody can ask.
        if let Some(id) = &closure_id {
            let state = match closure_states.get(id) {
                Some(s) => Some(*s),
                None => match journal.get_closure(id) {
                    Ok(Some(c)) => Some(*closure_states.entry(id.clone()).or_insert(c.state)),
                    Ok(None) => None,
                    Err(e) => return HttpResponse::err(500, format!("closure lookup: {e}")),
                },
            };
            if state == Some(ClosureState::Abandoned) {
                continue;
            }
        }
        checked += 1;
        match crate::decision::preview_proposal_gates(&ctx, &p.id, cache) {
            Ok(None) => {}
            Ok(Some(r)) => gates.push(json!({
                "proposal_id": p.id,
                "target_id": p.target_id,
                "target_name": target_name,
                "field": r.field,
                "reason": r.reason,
            })),
            // A preview that cannot be taken must not read as "clear".
            Err(e) => gates.push(json!({
                "proposal_id": p.id,
                "target_id": p.target_id,
                "target_name": target_name,
                "field": "unavailable",
                "reason": e.to_string(),
            })),
        }
    }
    let body = json!({
        "checked": checked,
        "blocked": gates.len(),
        "gates": gates,
    });
    gate_state.last_sweep = Some(LastSweep {
        closure: closure_filter.map(str::to_string),
        finished: Instant::now(),
        body: body.clone(),
    });
    HttpResponse::ok(body)
}

/// `GET /designer/v1/closures/<name>/rustlib-drift` -- every `rustlib:`
/// require in this closure's members that does not resolve against what the
/// closure will actually publish, for members in any state.
///
/// `proposal-gates` answers the same question only for proposals still
/// pending, so a fully accepted closure reports `blocked: 0, checked: 0` and
/// says nothing -- which is the moment before a flush, when it matters most.
/// Both read; neither writes. See [`crate::rustlib_drift`] for the three
/// kinds and the root precedence.
fn closure_rustlib_drift(state: &ApiState, name: &str) -> HttpResponse {
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    let ctx = state.decision_ctx(&journal);
    match crate::rustlib_drift::check(&ctx, name) {
        Ok(r) => HttpResponse::ok(json!({
            "closure": r.closure,
            "roots": r.roots,
            "members": r.members,
            "unbuilt": r.unbuilt,
            "checked": r.checked,
            "heads_read": r.heads_read,
            "drift": r.drift.iter().map(|d| json!({
                "package": d.package,
                "state": d.state,
                "ident": d.ident,
                "requires": d.requires,
                "declared": d.declared,
                "provides": d.provides,
                "kind": d.kind,
                "bound": d.bound,
                "resolves": d.resolves,
                "providers": d.providers.iter()
                    .map(|(p, t)| json!({ "package": p, "provides": t }))
                    .collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })),
        Err(e) => refused_or_failed(e),
    }
}

fn closure_reclaimable(state: &ApiState, name: &str) -> HttpResponse {
    let Some(dirs) = state.data_dirs.clone() else {
        return HttpResponse::err(503, "reclaim estimate unavailable: no data dir configured");
    };
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match crate::reap::plan(&dirs, &journal, name) {
        Ok(p) => HttpResponse::ok(json!({
            "closure": p.closure,
            "state": p.state,
            "reaped": p.reaped,
            "eligible": p.eligible,
            "targets": p.targets,
            "attempts": p.attempts,
            "reclaimable_bytes": p.bytes,
        })),
        Err(e) => refused_or_failed(e),
    }
}

/// A refused precondition is a 409; anything else is a server fault.
fn refused_or_failed(e: crate::error::Error) -> HttpResponse {
    match e {
        crate::error::Error::ConfigInvalid { .. } => HttpResponse::err(409, e.to_string()),
        other => HttpResponse::err(500, other.to_string()),
    }
}

fn closure_reap(state: &ApiState, name: &str) -> HttpResponse {
    let Some(dirs) = state.data_dirs.clone() else {
        return HttpResponse::err(503, "closure reap unavailable: no data dir configured");
    };
    let journal = state.journal();
    if let Some(r) = require_closure(&journal, name) {
        return r;
    }
    match crate::reap::reap_closure(&dirs, &journal, name) {
        Ok(o) => {
            let after = journal.closure_by_name(name).ok().flatten();
            HttpResponse::ok(json!({
                "closure": after.as_ref().map(closure_json),
                "bytes_freed": o.bytes_freed,
                "candidate_dirs_removed": o.candidate_dirs_removed,
                "logs_removed": o.logs_removed,
                "already_reaped": o.already_reaped,
            }))
        }
        Err(e) => refused_or_failed(e),
    }
}

/// Closure images (docs/design/image-store.md, "Closure images"); the
/// rules live in [`crate::closure_images`], shared with designer-mcp.
fn closure_images_answer(r: Result<Value, crate::closure_images::Refusal>) -> HttpResponse {
    match r {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => HttpResponse::err(e.status, e.message),
    }
}

fn compose_service(
    state: &ApiState,
) -> Result<Arc<dyn crate::closure_images::ComposeService>, HttpResponse> {
    state
        .compositions
        .clone()
        .ok_or_else(|| HttpResponse::err(503, "compositions unavailable: no dispatcher configured"))
}

fn image_dirs(state: &ApiState) -> Result<DataDirs, HttpResponse> {
    state
        .data_dirs
        .clone()
        .ok_or_else(|| HttpResponse::err(503, "closure images unavailable: no data dir configured"))
}

fn closure_compose(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let (svc, dirs) = match (compose_service(state), image_dirs(state)) {
        (Ok(s), Ok(d)) => (s, d),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let Some(composition) = body.get("composition").and_then(Value::as_str) else {
        return HttpResponse::err(400, "body needs a \"composition\" name");
    };
    let patch = match body.get("patch") {
        None | Some(Value::Null) => None,
        Some(Value::String(p)) => Some(p.as_str()),
        Some(_) => return HttpResponse::err(400, "\"patch\" must be TOML text"),
    };
    let regs = state.registries();
    let journal = state.journal();
    closure_images_answer(crate::closure_images::compose(
        &dirs,
        &journal,
        &regs.registry_set,
        svc.as_ref(),
        name,
        composition,
        patch,
    ))
}

fn closure_images_gc(state: &ApiState, name: &str, body: &Value) -> HttpResponse {
    let (svc, dirs) = match (compose_service(state), image_dirs(state)) {
        (Ok(s), Ok(d)) => (s, d),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let keep = match body.get("keep") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64().and_then(|k| u32::try_from(k).ok()) {
            Some(k) => Some(k),
            None => return HttpResponse::err(400, "keep must be a non-negative integer"),
        },
    };
    let journal = state.journal();
    closure_images_answer(crate::closure_images::gc(
        &dirs,
        &journal,
        svc.as_ref(),
        name,
        body.get("composition").and_then(Value::as_str),
        body.get("build_id").and_then(Value::as_str),
        keep,
    ))
}

fn diff_roots<'a>(state: &'a ApiState, regs: &'a RegistryView) -> crate::proposal_diff::DiffRoots<'a> {
    crate::proposal_diff::DiffRoots {
        canonical_root: regs.canonical_recipes_root.as_deref(),
        stage_root: regs.stage_root.as_deref(),
        scratch_root: state.scratch_root.as_deref(),
        closures_dir: state.data_dirs.as_ref().map(|d| d.closures.as_path()),
        registry_name: regs.registry.as_deref(),
        stage_repo_name: regs.stage_repo.as_deref(),
    }
}

/// `diff_roots` with the destination (registry name, canonical root,
/// publish stage repo) resolved for `closure_registry` through the
/// multi-registry `registry_set`, so a review diff names the registry a
/// promotion actually lands in. Mirrors `resolve_registry_for_proposal`
/// and the approve routing, which already resolve per-closure. A legacy
/// single-registry deployment (empty `registry_set`) is unchanged: the
/// instance defaults stand. An unknown closure registry keeps the
/// defaults too -- a read-only diff degrades rather than erroring.
fn diff_roots_for<'a>(
    state: &'a ApiState,
    regs: &'a RegistryView,
    closure_registry: Option<&str>,
) -> crate::proposal_diff::DiffRoots<'a> {
    let mut roots = diff_roots(state, regs);
    if regs.registry_set.is_empty() {
        return roots;
    }
    if let Some(name) = regs.registry_set.name_for(closure_registry) {
        roots.registry_name = Some(name);
        if let Some(root) = regs.registry_set.root_by_name(name) {
            roots.canonical_root = Some(root);
        }
        if let Some(root) = regs
            .stage_repo_roots
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.as_path())
        {
            roots.stage_root = Some(root);
        }
    }
    if let Some(stage_repo) = regs.registry_set.stage_repo_for(closure_registry) {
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

fn diff_response<T: serde::Serialize>(
    r: Result<T, crate::proposal_diff::DiffError>,
) -> HttpResponse {
    use crate::proposal_diff::DiffError;
    match r {
        Ok(v) => match serde_json::to_value(&v) {
            Ok(body) => HttpResponse::ok(body),
            Err(e) => HttpResponse::err(500, format!("serialize diff: {e}")),
        },
        Err(DiffError::NotFound(m)) => HttpResponse::err(404, m),
        Err(DiffError::Failed(m)) => HttpResponse::err(500, m),
    }
}

fn attempt_diff(state: &ApiState, id: &str) -> HttpResponse {
    let journal = state.journal();
    let id = crate::id::AttemptId::from(id);
    let closure_registry = journal
        .get_attempt(&id)
        .ok()
        .flatten()
        .and_then(|a| closure_registry_for_target(&journal, &a.target_id));
    diff_response(crate::proposal_diff::build_attempt_diff(
        &journal,
        &diff_roots_for(state, &state.registries(), closure_registry.as_deref()),
        &id,
    ))
}

fn proposal_diff(state: &ApiState, id: &str) -> HttpResponse {
    let journal = state.journal();
    let id = ProposalId::from(id);
    let closure_registry = journal
        .get_proposal(&id)
        .ok()
        .flatten()
        .and_then(|p| closure_registry_for_target(&journal, &p.target_id));
    diff_response(crate::proposal_diff::build_proposal_diff(
        &journal,
        &diff_roots_for(state, &state.registries(), closure_registry.as_deref()),
        &id,
    ))
}

fn proposal_decide(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let decision = match req_str(body, "decision") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let verb = match decision::ProposalVerb::parse(&decision) {
        Ok(v) => v,
        Err(e) => return e.into(),
    };
    let note = opt_str(body, "note");
    let abi_override = opt_str(body, "abi_override");
    let id = ProposalId::from(id);
    // Gate cache first, then the journal; see `ApiState::gate_cache`.
    let mut gate_state = state.gate_cache();
    gate_state.last_sweep = None;
    let journal = state.journal();
    // An approve into a committing registry authors a commit, so it
    // needs the human behind the token before anything is written.
    // Reject and withdraw touch no registry and need no identity.
    if matches!(verb, decision::ProposalVerb::Approve) {
        let mode = proposal_git_mode(state, &journal, &id);
        if let Err(refusal) = approver_identity(claims, mode) {
            return refusal;
        }
    }
    let out = match decision::decide_proposal(
        &state.decision_ctx_as(&journal, claims),
        &id,
        verb,
        &claims.sub,
        note.as_deref(),
        abi_override.as_deref(),
        &mut gate_state.cache,
    ) {
        Ok(o) => o,
        Err(e) => return e.into(),
    };
    let p = &out.proposal;
    let mut resp = json!({
        "id": p.id,
        "state": p.state.as_str(),
        "target_id": p.target_id,
        "decided_at": p.decided_at,
        "decided_by": p.decided_by,
        "decision_note": p.decision_note,
        "designer_woken": out.designer_woken,
    });
    // What dropping the option did to the rest of the closure. A
    // withdrawal can take back another curator's acceptance and can
    // leave a promoted dependent stale; a bare 200 would hide both.
    if let Some(c) = &out.cascade {
        resp["reopened_dependents"] = json!(c.reopened);
        resp["reverted_dependents"] = json!(c.reverted);
        resp["stale_promoted_dependents"] = json!(c.stale_promoted);
    }
    if let Some(pr) = &out.promote {
        resp["promoted"] = json!({
            "commit": pr.commit.as_ref().map(|c| c.to_string()),
            "name": pr.promoted_name,
            "dest_dir": pr.dest_dir.display().to_string(),
            "files_copied": pr.files_copied,
            "registry_updated": pr.registry_updated,
            "target_promoted": pr.target_promoted,
        });
    }
    HttpResponse::ok(resp)
}

fn test_verdict_decide(
    state: &ApiState,
    claims: &TokenClaims,
    target_id: &str,
    body: &Value,
) -> HttpResponse {
    let decision = match req_str(body, "decision") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let verb = match decision::TestVerdictVerb::parse(&decision) {
        Ok(v) => v,
        Err(e) => return e.into(),
    };
    let rationale = match req_str(body, "rationale") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let target_id = TargetId::from(target_id);
    let journal = state.journal();
    let out = match decision::decide_test_verdict(
        &state.decision_ctx(&journal),
        &target_id,
        verb,
        &claims.sub,
        &rationale,
    ) {
        Ok(o) => o,
        Err(e) => return e.into(),
    };
    let v = &out.verdict;
    HttpResponse::ok(json!({
        "id": v.id,
        "target_id": v.target_id,
        "recipe_name": v.recipe_name,
        "version": v.version,
        "release": v.release,
        "registry": v.registry,
        "status": v.status,
        "rationale": v.rationale,
        "decided_by": v.decided_by,
        "decided_at": v.decided_at,
        "designer_woken": out.designer_woken,
    }))
}

fn block_resolve(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let instruction = match req_str(body, "instruction") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let parsed = match instruction.as_str() {
        "retry" => decision::BlockInstruction::Retry,
        "try_mutation" => match req_str(body, "mutation") {
            Ok(mutation) => decision::BlockInstruction::TryMutation { mutation },
            Err(_) => {
                return HttpResponse::err(400, "instruction 'try_mutation' requires a `mutation` field");
            }
        },
        "abandon" => match req_str(body, "reason") {
            Ok(reason) => decision::BlockInstruction::Abandon { reason },
            Err(_) => return HttpResponse::err(400, "instruction 'abandon' requires a `reason` field"),
        },
        other => {
            return HttpResponse::err(
                400,
                format!(
                    "instruction must be one of 'retry' / 'try_mutation' / 'abandon'; got {other:?}"
                ),
            );
        }
    };
    let id = BlockId::from(id);
    let journal = state.journal();
    let out = match decision::resolve_block(&state.decision_ctx(&journal), &id, parsed, &claims.sub) {
        Ok(o) => o,
        Err(e) => return e.into(),
    };
    let b = &out.block;
    let target_after = out.target_snapshot.as_ref().map(|t| {
        json!({ "id": t.id, "name": t.name, "state": t.state.as_str() })
    });
    HttpResponse::ok(json!({
        "id": b.id,
        "state": b.state.as_str(),
        "target_id": b.target_id,
        "resolved_at": b.resolved_at,
        "resolved_by": b.resolved_by,
        "resolution": b.resolution,
        "target_snapshot": target_after,
        "designer_woken": out.designer_woken,
    }))
}

/// Every license-scan record, optionally `?status=` filtered.
/// Viewer-gated read powering the dispatch-web License view.
fn license_scans_list(state: &ApiState, status_filter: Option<&str>) -> HttpResponse {
    let status = match status_filter {
        Some(s) => match s.parse::<crate::model::LicenseScanStatus>() {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return HttpResponse::err(
                    400,
                    format!(
                        "unknown status {s:?}; expected one of attached, auto, \
                         needs_review, resolved"
                    ),
                );
            }
        },
        None => None,
    };
    let journal = state.journal();
    match journal.list_license_scans(status) {
        Ok(rows) => HttpResponse::ok(json!({
            "license_scans": rows.iter().map(license_scan_json).collect::<Vec<_>>(),
        })),
        Err(e) => HttpResponse::err(500, format!("journal: {e}")),
    }
}

/// Curator decision on a needs_review scan: the final aggregate.
/// Actor is the verified token sub -- the submitting agent can
/// never reach this (RBAC), which is the point of the whole gate.
fn license_scan_resolve(
    state: &ApiState,
    claims: &TokenClaims,
    id: &str,
    body: &Value,
) -> HttpResponse {
    let aggregate = match req_str(body, "aggregate") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if aggregate.trim().is_empty() {
        return HttpResponse::err(400, "aggregate must be a non-empty SPDX expression");
    }
    let note = opt_str(body, "note");
    let id = crate::id::LicenseScanId::from(id);
    let journal = state.journal();
    match journal.get_license_scan(&id) {
        Ok(Some(_)) => {}
        Ok(None) => return HttpResponse::err(404, format!("license scan {:?} not found", id.as_str())),
        Err(e) => return HttpResponse::err(500, e.to_string()),
    }
    match journal.resolve_license_scan(&id, aggregate.trim(), &claims.sub, note.as_deref()) {
        Ok(row) => HttpResponse::ok(json!({ "license_scan": license_scan_json(&row) })),
        Err(e) => refused_or_failed(e),
    }
}

fn license_scan_json(s: &crate::rows::LicenseScan) -> Value {
    json!({
        "id": s.id,
        "recipe": s.recipe_name,
        "source_sha256s": s.source_sha256s,
        "scan_id": s.scan_id,
        "aggregate": s.aggregate,
        "status": s.status.as_str(),
        "review_reason": s.review_reason,
        "unknown_unresolved": s.unknown_unresolved,
        "attached_by": s.attached_by,
        "attached_at": s.attached_at,
        "note": s.note,
        "resolved_by": s.resolved_by,
        "resolved_at": s.resolved_at,
        "license_hint": s.license_hint,
    })
}

/// Remove a scratch directory tree on drop. Lint materializes the
/// posted recipe into a temp dir so the existing dir-based checks
/// (patch-blob and upstream-key existence) run unchanged; the guard
/// makes the cleanup panic-safe.
struct ScratchDir(std::path::PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// JSON wire shape for one lint finding. `range` is reserved for
/// per-span diagnostics (line/col); today's checks are recipe-wide so
/// it is always null and the editor renders them file-level.
fn diagnostic_json(severity: &str, code: &str, message: &str) -> Value {
    json!({
        "severity": severity,
        "code": code,
        "message": message,
        "range": Value::Null,
    })
}

/// POST /designer/v1/recipes/format -- rewrite the posted recipe into
/// canonical F1-F7 form. 422 when the TOML does not parse.
fn recipes_format(body: &Value) -> HttpResponse {
    let toml = match req_str(body, "toml") {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::recipe_fmt::format_recipe(&toml) {
        Ok(out) => HttpResponse::ok(json!({ "toml": out })),
        Err(e) => HttpResponse::err(422, e.to_string()),
    }
}

/// POST /designer/v1/recipes/lint -- run the format gate plus every
/// semantic / cross-file check against the posted recipe text and
/// optional sibling `files` (patch blobs, upstream-key.asc), returning
/// a flat diagnostics list. A parse failure short-circuits to a single
/// error (the semantic checks cannot run on unparseable TOML).
fn recipes_lint(state: &ApiState, body: &Value) -> HttpResponse {
    let toml = match req_str(body, "toml") {
        Ok(s) => s,
        Err(r) => return r,
    };

    let mut diagnostics: Vec<Value> = Vec::new();

    // `source` is the caller's own fact -- "text", or the recipe path it
    // read -- so it is echoed rather than derived.
    let source = body.get("source").and_then(Value::as_str);

    let canonical = match crate::recipe_fmt::format_recipe(&toml) {
        Err(e) => {
            diagnostics.push(diagnostic_json("error", "parse", &e.to_string()));
            let mut out = json!({ "diagnostics": diagnostics, "lint_clean": false });
            if let Some(s) = source {
                out["source"] = json!(s);
            }
            return HttpResponse::ok(out);
        }
        Ok(canonical) => {
            if canonical != toml {
                diagnostics.push(diagnostic_json(
                    "info",
                    "not-canonical",
                    "recipe is not in canonical F1-F7 form; run format",
                ));
            }
            canonical
        }
    };
    let report = match crate::recipe_fmt::lint_recipe(&toml) {
        Ok(r) => r,
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };

    let files = lint_files(body);
    match lint_in_scratch(state, &toml, &files) {
        Ok(found) => {
            for d in &found {
                diagnostics.push(diagnostic_json(d.severity.as_str(), d.code, &d.message));
            }
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    }
    if let Some(fetch) = &state.floor_fetch {
        match fetch(None) {
            Ok(floor) => {
                for d in crate::recipe_lint::check_floor(&toml, &floor) {
                    diagnostics.push(diagnostic_json(d.severity.as_str(), d.code, &d.message));
                }
            }
            Err(e) => diagnostics.push(diagnostic_json(
                "info",
                "floor-unavailable",
                &format!("build floor not checked: {e}"),
            )),
        }
    }

    let lint_clean = !diagnostics
        .iter()
        .any(|d| d.get("severity").and_then(Value::as_str) == Some("error"));
    // The format half -- clean / diff / canonical -- is what tells a
    // caller the recipe needs reformatting. dispatch-web reads only
    // `diagnostics`, so these are additive for it and restore the
    // recipe_lint tool's documented contract.
    let mut out = json!({
        "clean": report.clean,
        "diff": report.diff,
        "canonical": canonical,
        "diagnostics": diagnostics,
        "lint_clean": lint_clean,
    });
    if let Some(s) = source {
        out["source"] = json!(s);
    }
    HttpResponse::ok(out)
}

/// Parse the optional `files` array (`[{name, text}]`) of the lint
/// request body. Entries without a string name+text are skipped.
fn lint_files(body: &Value) -> Vec<(String, String)> {
    body.get("files")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|f| {
                    let name = f.get("name").and_then(|v| v.as_str())?;
                    let text = f.get("text").and_then(|v| v.as_str())?;
                    Some((name.to_string(), text.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Materialize the recipe + sibling files into a scratch dir under the
/// instance's `work/` (falling back to the system temp dir for a
/// dirless scratch instance) and run the dir-based semantic checks.
/// Honors designer's "writes stay under DataDirs" invariant for a
/// configured instance; the dir is removed on return.
fn lint_in_scratch(
    state: &ApiState,
    toml: &str,
    files: &[(String, String)],
) -> Result<Vec<crate::recipe_lint::Diagnostic>, crate::error::Error> {
    use std::path::Component;

    let base = match &state.data_dirs {
        Some(d) => d.work.clone(),
        None => std::env::temp_dir(),
    };
    std::fs::create_dir_all(&base)?;
    let dir = base.join(format!("recipe-lint-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir)?;
    let guard = ScratchDir(dir.clone());

    std::fs::write(dir.join("recipe.toml"), toml)?;
    for (name, text) in files {
        let rel = std::path::Path::new(name);
        // Refuse anything that could escape the scratch dir.
        let unsafe_path = rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir));
        if unsafe_path {
            continue;
        }
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, text)?;
    }

    let result = crate::recipe_lint::lint_recipe_dir(&dir);
    drop(guard);
    result
}

/// Read a candidate dir into a flat file list for the editor: every
/// file in the tree, keyed by its path relative to the recipe root
/// (`patches/0001-x.patch`, `source/Makefile`, ...). At each level
/// files come before subdirectories, both sorted, so a recipe carrying
/// only `patches/` keeps its historical order and in-tree sources
/// (`[[source]] path = "source"`) surface as editable siblings. Text
/// blobs carry `text`; binary (non-UTF-8) blobs carry `text: null` and
/// just their byte count.
fn read_candidate_files(dir: &std::path::Path) -> Vec<Value> {
    fn push_file(out: &mut Vec<Value>, dir: &std::path::Path, rel: &str) {
        let path = dir.join(rel);
        if !path.is_file() {
            return;
        }
        let bytes = std::fs::read(&path).unwrap_or_default();
        let text = String::from_utf8(bytes.clone()).ok();
        out.push(json!({
            "name": rel,
            "bytes": bytes.len(),
            "text": text,
        }));
    }

    fn walk(out: &mut Vec<Value>, base: &std::path::Path, rel_dir: &str) {
        let abs = if rel_dir.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rel_dir)
        };
        let mut entries: Vec<(String, bool)> = std::fs::read_dir(&abs)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                Some((name, e.path().is_dir()))
            })
            .collect();
        entries.sort();
        let rel = |name: &str| {
            if rel_dir.is_empty() {
                name.to_string()
            } else {
                format!("{rel_dir}/{name}")
            }
        };
        for (name, _) in entries.iter().filter(|(_, is_dir)| !is_dir) {
            push_file(out, base, &rel(name));
        }
        for (name, _) in entries.iter().filter(|(_, is_dir)| *is_dir) {
            walk(out, base, &rel(name));
        }
    }

    let mut out = Vec::new();
    walk(&mut out, dir, "");
    out
}

/// Format-gate + semantic diagnostics for an on-disk candidate dir.
/// A parse failure short-circuits to a single error.
fn diagnostics_for_dir(dir: &std::path::Path) -> Vec<Value> {
    let mut out = Vec::new();
    let toml = std::fs::read_to_string(dir.join("recipe.toml")).unwrap_or_default();
    match crate::recipe_fmt::format_recipe(&toml) {
        Err(e) => {
            out.push(diagnostic_json("error", "parse", &e.to_string()));
            return out;
        }
        Ok(canonical) => {
            if canonical != toml {
                out.push(diagnostic_json(
                    "info",
                    "not-canonical",
                    "recipe is not in canonical F1-F7 form; run format",
                ));
            }
        }
    }
    if let Ok(found) = crate::recipe_lint::lint_recipe_dir(dir) {
        for d in &found {
            out.push(diagnostic_json(d.severity.as_str(), d.code, &d.message));
        }
    }
    out
}

/// Resolve a closure+recipe name to its current candidate dir via the
/// journal (the source of truth for which dir backs a target). 404 when
/// the closure/target is absent, 409 when the target has no candidate.
fn candidate_dir_for(
    journal: &Journal,
    closure: &str,
    name: &str,
) -> Result<(std::path::PathBuf, crate::id::TargetId), HttpResponse> {
    let c = journal
        .closure_by_name(closure)
        .map_err(|e| HttpResponse::err(500, e.to_string()))?
        .ok_or_else(|| HttpResponse::err(404, format!("closure {closure:?} not found")))?;
    let t = journal
        .target_by_name_in_closure(&c.id, name)
        .map_err(|e| HttpResponse::err(500, e.to_string()))?
        .ok_or_else(|| {
            HttpResponse::err(404, format!("no target {name:?} in closure {closure:?}"))
        })?;
    let p = t
        .recipe_path
        .ok_or_else(|| HttpResponse::err(409, format!("target {name:?} has no candidate yet")))?;
    Ok((std::path::PathBuf::from(p), t.id))
}

/// A closure or recipe name is joined into data-dir paths, so it must be one plain segment.
fn path_segment(what: &str, name: &str) -> Result<(), HttpResponse> {
    if crate::recipe_gen::is_path_segment(name) {
        Ok(())
    } else {
        Err(HttpResponse::err(400, format!("{what} name {name:?} is not a single path segment")))
    }
}

/// Reject a relative path that could escape its base dir.
fn path_escapes(rel: &std::path::Path) -> bool {
    use std::path::Component;
    rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
}

/// POST /designer/v1/rust-plan -- plan, and with `apply` file, the crate
/// closure of a Rust root from `metadata` (cargo metadata JSON) and `lock`
/// (Cargo.lock text) the caller produced. designer-api never runs cargo and
/// never unpacks a tree: cargo honours `.cargo/config.toml` from the tree it
/// resolves, which can name programs to run. designer-mcp turns the tool's
/// app_dir / app_url form into this body on the caller's side, in pkg-sandbox.
fn rust_plan(state: &ApiState, body: &Value) -> HttpResponse {
    for field in ["app_dir", "app_lock", "app_subdir"] {
        if body.get(field).is_some() {
            return HttpResponse::err(
                400,
                format!(
                    "rust-plan: {field} is resolved on the caller's side -- designer-api takes \
                     `metadata` and `lock` and never runs cargo; call rust_plan through \
                     designer-mcp, which produces them"
                ),
            );
        }
    }
    write_tool(state, |ctx| crate::mcp::tool_rust_plan(ctx, body))
}

/// POST /designer/v1/recipes/redo -- clone a canonical recipe into a
/// fresh editable candidate (release bumped) filed against a closure,
/// creating an active `web-edit-<name>` closure when none is named. When
/// the named closure already exists but had gone terminal and/or been
/// reaped, filing the candidate revives it (see `redo_into_closure`). The
/// canonical tree is never touched; the candidate is the editable copy.
///
/// designer-mcp's `redo` lands here with `brief: true`: a closure that does
/// not exist is refused rather than created, as the tool documents, and the
/// answer names the files instead of carrying them.
fn recipes_redo(state: &ApiState, body: &Value) -> HttpResponse {
    let name = match req_str(body, "name") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = path_segment("recipe", &name) {
        return r;
    }
    let dirs = match &state.data_dirs {
        Some(d) => d,
        None => return HttpResponse::err(503, "no data dir configured"),
    };
    let registry = opt_str(body, "registry");
    let regs = state.registries();
    let root = match regs.registry_set.root_for(registry.as_deref()) {
        Some(p) => p.to_path_buf(),
        None => {
            return HttpResponse::err(
                404,
                "no canonical registry configured for redo".to_string(),
            );
        }
    };
    let src = root.recipe_dir(&name);
    if !src.join("recipe.toml").is_file() {
        return HttpResponse::err(
            404,
            format!("no canonical recipe {name:?} under {}", src.display()),
        );
    }
    let closure = opt_str(body, "closure").unwrap_or_else(|| format!("web-edit-{name}"));
    let brief = body.get("brief").and_then(Value::as_bool) == Some(true);
    let bump_release = body.get("no_release_bump").and_then(Value::as_bool) != Some(true);
    let meta = crate::closure::RedoMeta {
        description: opt_str(body, "description"),
        homepage: opt_str(body, "homepage"),
        summary: opt_str(body, "summary"),
    };
    let attribution = match crate::mcp::arg_attribution("redo", body) {
        Ok(a) => a,
        Err(e) => return HttpResponse::err(400, e),
    };

    // Persist the registry the recipe is edited against so the closure's
    // build_deps resolve their overlay stack against it. `registry` may be
    // absent (default) -- resolve to the concrete name so the closure never
    // relies on the instance-default fallback that made it build against the
    // wrong overlay.
    let closure_registry = regs
        .registry_set
        .name_for(registry.as_deref())
        .map(str::to_string);

    let journal = state.journal();
    if journal
        .closure_by_name(&closure)
        .ok()
        .flatten()
        .is_none()
    {
        if brief {
            return HttpResponse::err(
                404,
                format!("no closure {closure:?}: create it with closure_create first"),
            );
        }
        if let Err(e) = journal.insert_closure_with_state(
            &crate::rows::NewClosure {
                name: closure.clone(),
                spec_path: String::new(),
            },
            crate::model::ClosureState::Active,
            None,
            closure_registry.as_deref(),
        ) {
            return HttpResponse::err(500, e.to_string());
        }
    } else if let Some(reg) = closure_registry.as_deref() {
        if let Err(e) = journal.set_closure_registry_if_unset(&closure, reg) {
            return HttpResponse::err(500, e.to_string());
        }
    }

    let outcome = match crate::closure::redo_into_closure(
        dirs,
        &journal,
        &closure,
        &name,
        &src,
        None,
        bump_release,
        &meta,
        &attribution,
    ) {
        Ok(o) => o,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(400, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);

    let mut files = read_candidate_files(&outcome.candidate_dir);
    if brief {
        files = files.iter().filter_map(|f| f.get("name").cloned()).collect();
    }
    let diagnostics = diagnostics_for_dir(&outcome.candidate_dir);
    HttpResponse::ok(json!({
        "closure": closure,
        "target_id": outcome.target_id.as_str(),
        "name": name,
        "candidate_dir": outcome.candidate_dir.display().to_string(),
        "bumped": outcome.bumped,
        "reopened": outcome.reopened,
        "files": files,
        "diagnostics": diagnostics,
    }))
}

/// GET /designer/v1/candidates/{closure}/{name}/files -- the editable
/// file set backing a target's current candidate.
fn candidate_files(state: &ApiState, closure: &str, name: &str) -> HttpResponse {
    let journal = state.journal();
    let (dir, target_id) = match candidate_dir_for(&journal, closure, name) {
        Ok(d) => d,
        Err(r) => return r,
    };
    drop(journal);
    HttpResponse::ok(json!({
        "dir": dir.display().to_string(),
        "target_id": target_id.as_str(),
        "files": read_candidate_files(&dir),
    }))
}

/// POST /designer/v1/candidates/{closure}/{name}/save -- persist editor
/// changes onto the target's candidate dir (in place; designer owns the
/// write), then re-lint. The body carries `files: [{name, text}]`
/// including `recipe.toml`.
fn candidate_save(
    state: &ApiState,
    claims: &TokenClaims,
    closure: &str,
    name: &str,
    body: &Value,
) -> HttpResponse {
    let files = lint_files(body);
    let remove: Vec<String> = body
        .get("remove")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if files.is_empty() && remove.is_empty() {
        return HttpResponse::err(400, "no files to save");
    }

    let journal = state.journal();
    let (dir, target_id) = match candidate_dir_for(&journal, closure, name) {
        Ok(d) => d,
        Err(r) => return r,
    };
    // Accepted bytes flush ungated and a building dir is being read, so only an open target is editable.
    {
        use crate::model::TargetState;
        match journal.get_target(&target_id) {
            Ok(Some(t)) => match t.state {
                TargetState::Pending | TargetState::Blocked | TargetState::Proposed => {}
                TargetState::Accepted => {
                    return HttpResponse::err(
                        409,
                        format!("target {name:?} is accepted; revert-accept it before editing"),
                    );
                }
                other => {
                    return HttpResponse::err(
                        409,
                        format!("target {name:?} is {}; its candidate cannot be edited", other.as_str()),
                    );
                }
            },
            Ok(None) => return HttpResponse::err(404, format!("no target {name:?} in closure {closure:?}")),
            Err(e) => return HttpResponse::err(500, e.to_string()),
        }
    }
    drop(journal);

    for (fname, text) in &files {
        let rel = std::path::Path::new(fname);
        if path_escapes(rel) {
            return HttpResponse::err(400, format!("unsafe path {fname:?}"));
        }
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return HttpResponse::err(500, e.to_string());
            }
        }
        if let Err(e) = std::fs::write(&dest, text) {
            return HttpResponse::err(500, e.to_string());
        }
    }

    for fname in &remove {
        let rel = std::path::Path::new(fname);
        if path_escapes(rel) {
            return HttpResponse::err(400, format!("unsafe path {fname:?}"));
        }
        if rel == std::path::Path::new("recipe.toml") {
            return HttpResponse::err(400, "recipe.toml cannot be removed");
        }
        let dest = dir.join(rel);
        if dest.is_file() {
            if let Err(e) = std::fs::remove_file(&dest) {
                return HttpResponse::err(500, e.to_string());
            }
        }
    }

    // A save that lands on a `proposed` target has replaced the bytes its
    // pending proposal was built from. Reopen it: withdraw that proposal
    // and return the target to `pending`, so the edited candidate must
    // rebuild before it can be proposed (and promoted) again. Without
    // this an operator could approve a proposal whose artifact came from
    // now-overwritten content. The promote-time content-drift gate
    // (migration 0018) is the hard backstop; this keeps the editor state
    // honest so no stale "promote" affordance is ever shown.
    let journal = state.journal();
    let reopened = match journal.get_target(&target_id) {
        Ok(Some(t)) if t.state == crate::model::TargetState::Proposed => {
            match journal.reopen_target(&target_id, &dir.display().to_string(), &claims.sub) {
                Ok(_) => true,
                Err(e) => return HttpResponse::err(500, e.to_string()),
            }
        }
        Ok(_) => false,
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);

    HttpResponse::ok(json!({
        "saved": true,
        "dir": dir.display().to_string(),
        "reopened": reopened,
        "diagnostics": diagnostics_for_dir(&dir),
    }))
}

/// POST /designer/v1/targets/{id}/retry -- operator-initiated rebuild:
/// resolves any open block with "retry" and returns the target to the
/// runner's queue (refuses a terminal promoted/abandoned target). The
/// editor's build & preview calls this so an edited candidate rebuilds
/// even when its closure is already active (a plain resume would 409).
fn target_retry(state: &ApiState, claims: &TokenClaims, target_id: &str) -> HttpResponse {
    let journal = state.journal();
    let after = match journal.retry_target(&crate::id::TargetId::from(target_id), &claims.sub) {
        Ok(t) => t,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(409, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);
    let woken = wake_after(state);
    HttpResponse::ok(json!({
        "target_id": after.id.as_str(),
        "state": after.state.as_str(),
        "designer_woken": woken,
    }))
}

/// POST /designer/v1/recipes/seed-from-url -- the new-recipe ("from
/// scratch") flow: fetch + verify an upstream tarball, write a stub
/// recipe, and file it as an editable candidate in a paused
/// `web-new-<name>` closure. The editor then opens that candidate. Build
/// happens only when the operator resumes the closure (build & preview).
fn recipes_seed_from_url(state: &ApiState, body: &Value) -> HttpResponse {
    let name = match req_str(body, "name") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = path_segment("recipe", &name) {
        return r;
    }
    let url = match req_str(body, "url") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let license_hint = match req_str(body, "license_hint") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let dirs = match &state.data_dirs {
        Some(d) => d,
        None => return HttpResponse::err(503, "no data dir configured"),
    };

    let version = opt_str(body, "version");
    let description = opt_str(body, "description").unwrap_or_default();
    let sha256 = opt_str(body, "sha256");
    let verify = opt_str(body, "verify").unwrap_or_else(|| "auto".to_string());
    let pubkey = opt_str(body, "pubkey");
    let sig_url = opt_str(body, "sig_url");
    let homepage = opt_str(body, "homepage").filter(|s| !s.trim().is_empty());

    let verify_mode = match verify.as_str() {
        "auto" => crate::recipe_gen::VerifyMode::Auto,
        "none" => crate::recipe_gen::VerifyMode::None,
        "gpg" => match pubkey.as_deref() {
            Some(pk) if !pk.trim().is_empty() => crate::recipe_gen::VerifyMode::Gpg {
                pubkey_armored: pk,
                sig_url: sig_url.as_deref(),
            },
            _ => return HttpResponse::err(400, "verify=gpg requires a pubkey"),
        },
        other => return HttpResponse::err(400, format!("unknown verify mode {other:?}")),
    };

    let spec = crate::recipe_gen::FetchSpec {
        name: &name,
        url: &url,
        sha256: sha256.as_deref(),
        verify: verify_mode,
        version: version.as_deref(),
        description: &description,
        license_hint: &license_hint,
    };
    let fetched = match crate::recipe_gen::fetch_and_write_stub(dirs, &spec) {
        Ok(o) => o,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(422, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };

    let closure = opt_str(body, "closure").unwrap_or_else(|| format!("web-new-{name}"));
    let journal = state.journal();

    // Record the pin-time signature attestation (GPG mode only), keyed
    // by the source bytes. No target exists yet on the web submit path,
    // so target_id is absent; the fact stands on the sha256 alone.
    if let Some(att) = &fetched.attestation {
        if let Err(e) = journal.record_source_attestation(&crate::rows::SourceAttestationRow {
            sha256: att.sha256.clone(),
            source_name: att.source_name.clone(),
            verified_by: att.verified_by.clone(),
            key_fpr: att.key_fpr.clone(),
            sig_created: att.sig_created.clone(),
            target_id: None,
        }) {
            return HttpResponse::err(500, e.to_string());
        }
    }
    if journal.closure_by_name(&closure).ok().flatten().is_none() {
        if let Err(e) = journal.insert_closure(&crate::rows::NewClosure {
            name: closure.clone(),
            spec_path: String::new(),
        }) {
            return HttpResponse::err(500, e.to_string());
        }
    }
    let submit = match crate::closure::submit_candidate_into_closure(
        dirs,
        &journal,
        &closure,
        &name,
        &fetched.candidate_dir,
        &url,
        &crate::model::Attribution::operator(),
        &crate::model::Credit::default(),
    ) {
        Ok(o) => o,
        Err(crate::error::Error::ConfigInvalid { field, reason }) => {
            return HttpResponse::err(400, format!("{field}: {reason}"));
        }
        Err(e) => return HttpResponse::err(500, e.to_string()),
    };
    drop(journal);

    // The stub writer does not carry homepage; set it on the filed
    // candidate (canonical-rewrite, no-op when absent).
    if let Some(hp) = homepage.as_deref() {
        if let Err(e) =
            crate::recipe_gen::set_candidate_meta(&submit.candidate_dir, None, Some(hp), None)
        {
            return HttpResponse::err(500, e.to_string());
        }
    }

    HttpResponse::ok(json!({
        "closure": closure,
        "target_id": submit.target_id.as_str(),
        "name": name,
        "candidate_dir": submit.candidate_dir.display().to_string(),
        "sha256": fetched.sha256,
        "size": fetched.size,
        "deduped": submit.deduped,
        "files": read_candidate_files(&submit.candidate_dir),
        "diagnostics": diagnostics_for_dir(&submit.candidate_dir),
    }))
}

/// Common SPDX identifiers offered as `license_hint` completions. A
/// curated subset (not the full SPDX list) kept embedded so designer
/// stays self-contained; autobuilder-license remains the authority on a
/// build's actual licensing.
const SPDX_COMMON: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MPL-2.0",
    "CC0-1.0",
    "Unlicense",
    "Artistic-2.0",
    "BSL-1.0",
    "Python-2.0",
    "OpenSSL",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "EPL-2.0",
    "X11",
];

/// The `[section]` / `[[section]]` whose body contains 1-based `line`,
/// found by scanning upward for the nearest header. Cheap line scan --
/// no full TOML parse, so it works on the in-progress (possibly
/// unparseable) buffer the editor sends.
fn nearest_section(lines: &[&str], line: usize) -> Option<String> {
    let idx = line.saturating_sub(1).min(lines.len().saturating_sub(1));
    for l in (0..=idx).rev() {
        let t = lines[l].trim_start();
        if let Some(rest) = t.strip_prefix("[[") {
            return rest.split(']').next().map(|s| s.trim().to_string());
        }
        if let Some(rest) = t.strip_prefix('[') {
            return rest.split(']').next().map(|s| s.trim().to_string());
        }
    }
    None
}

/// Canonical recipe names across every configured registry root, the
/// valid `[build_deps]` targets.
fn recipe_name_items(state: &ApiState) -> Vec<Value> {
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (_reg, root) in state.registries().registry_set.roots() {
        if let Ok(rd) = std::fs::read_dir(root.recipes_dir()) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    if let Ok(n) = e.file_name().into_string() {
                        names.insert(n);
                    }
                }
            }
        }
    }
    names
        .into_iter()
        .map(|n| json!({ "label": n, "detail": "recipe", "kind": "class" }))
        .collect()
}

/// POST /designer/v1/recipes/complete -- context-aware completions for
/// the editor: SPDX ids in `license_hint` and canonical recipe names
/// in `[build_deps]`. Context is derived from the
/// cursor line + nearest section header on the posted buffer.
fn recipes_complete(state: &ApiState, body: &Value) -> HttpResponse {
    let toml = match req_str(body, "toml") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let line = body.get("line").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
    let lines: Vec<&str> = toml.lines().collect();
    let cur = lines.get(line.saturating_sub(1)).copied().unwrap_or("");
    let section = nearest_section(&lines, line);

    let items: Vec<Value> = if cur.contains("license_hint") {
        SPDX_COMMON
            .iter()
            .map(|s| json!({ "label": s, "detail": "SPDX", "kind": "constant" }))
            .collect()
    } else if section.as_deref() == Some("build_deps") {
        recipe_name_items(state)
    } else {
        Vec::new()
    };

    HttpResponse::ok(json!({ "items": items }))
}

/// Serve the HTTP API on a Unix socket until the process is killed.
/// The worker pool, per-request panic isolation, and stale-socket
/// removal live in `uds_http::serve_unix`; each worker locks the
/// journal only for the duration of a single decision.
/// Read before auth, so it is capped; well above any recipe save or lint payload.
const MAX_BODY_BYTES: u64 = 32 << 20;

fn read_body(reader: impl std::io::Read, cap: u64) -> Result<String, HttpResponse> {
    let mut buf = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut std::io::Read::take(reader, cap + 1), &mut buf) {
        return Err(HttpResponse::err(400, format!("read request body: {e}")));
    }
    if buf.len() as u64 > cap {
        return Err(HttpResponse::err(413, format!("request body exceeds {cap} bytes")));
    }
    String::from_utf8(buf).map_err(|_| HttpResponse::err(400, "request body is not UTF-8"))
}

pub fn serve_unix(socket_path: &std::path::Path, state: Arc<ApiState>) -> std::io::Result<()> {
    let handle = uds_http::serve_unix(socket_path, 4, move |request| {
        let method = request.method().to_string();
        let url = request.url().to_string();
        let auth = uds_http::authorization(request);
        let resp = match read_body(request.as_reader(), MAX_BODY_BYTES) {
            Ok(body) => handle_request(&state, &method, &url, auth.as_deref(), &body),
            Err(r) => r,
        };
        uds_http::HttpResponse::json(resp.status, resp.body.to_string())
    })
    .map_err(std::io::Error::other)?;
    handle.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobuilder_api::{Scope, TOKEN_AUDIENCE};
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    fn verifier() -> PasetoVerifier {
        let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
        let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        PasetoVerifier::from_bytes(vk.to_bytes())
    }

    fn now() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
    }

    /// An operator's token: identified, because a real one is. The
    /// unidentified case is a specific test, not the baseline.
    fn token(role: Role, sub: &str, scope: Scope) -> String {
        claims_token(role, sub, scope, Some(("Auke Kok", "sofar@foo-projects.org")))
    }

    fn anonymous_token(role: Role, sub: &str) -> String {
        claims_token(role, sub, Scope::unrestricted(), None)
    }

    fn claims_token(
        role: Role,
        sub: &str,
        scope: Scope,
        identity: Option<(&str, &str)>,
    ) -> String {
        let claims = TokenClaims {
            sub: sub.into(),
            role,
            scope,
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: identity.map(|(n, _)| n.to_string()),
            email: identity.map(|(_, e)| e.to_string()),
        };
        dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap()
    }

    fn state_with(registry: Option<&str>) -> ApiState {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open_or_init(&dir.path().join("journal.sqlite")).unwrap();
        // Leak the tempdir so the sqlite file outlives the test body.
        std::mem::forget(dir);
        ApiState {
            gate_cache: Mutex::default(),
            committer: registry_git::Identity::new("test designer", "designer@test"),
            journal: Mutex::new(journal),
            verifier: verifier(),
            registry_view: RegistryView { registry: registry.map(|s| s.to_string()), ..Default::default() },
            pid_path: None,
            malware_journal_dir: None,
            cve_journal: None,
            scratch_root: None,
            data_dirs: None,
            topology_fetch: None,
            floor_fetch: None,
            registry_refresh: None,
            registry_cache: Mutex::default(),
            compositions: None,
            closure_images_url: None,
        }
    }

    fn two_registry_set() -> crate::config::RegistrySet {
        let registries = vec![
            crate::config::TestRegistry {
                name: "base".into(),
                root: "/data/recipes/base".into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
            crate::config::TestRegistry {
                name: "common".into(),
                root: "/data/recipes/common".into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
        ];
        crate::config::test_set(&registries, None)
    }

    #[test]
    fn diff_roots_resolve_destination_per_closure_registry() {
        use std::path::Path;
        let mut st = state_with(Some("base"));
        st.registry_view.registry_set = two_registry_set();
        st.registry_view.canonical_recipes_root = Some(std::path::PathBuf::from("/data/recipes/base"));
        st.registry_view.stage_repo = Some("Base".into());
        st.registry_view.stage_root = Some(std::path::PathBuf::from("/data/repo/Base"));
        st.registry_view.stage_repo_roots = vec![
            ("base".into(), std::path::PathBuf::from("/data/repo/Base")),
            ("common".into(), std::path::PathBuf::from("/data/repo/Common")),
        ];

        // A closure homed in "common" resolves to common's root, stage
        // repo, and on-disk baseline stage root -- not the instance
        // default (base). The review diff names the registry a promotion
        // actually lands in and reads its baseline pkg-meta from the
        // right stage repo.
        let regs = st.registries();
        let r = diff_roots_for(&st, &regs, Some("common"));
        assert_eq!(r.registry_name, Some("common"));
        assert_eq!(r.canonical_root, Some(Path::new("/data/recipes/common")));
        assert_eq!(r.stage_repo_name, Some("Common"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Common")));

        // No explicit registry -> the set default (first entry, base).
        let regs = st.registries();
        let r = diff_roots_for(&st, &regs, None);
        assert_eq!(r.registry_name, Some("base"));
        assert_eq!(r.canonical_root, Some(Path::new("/data/recipes/base")));
        assert_eq!(r.stage_repo_name, Some("Base"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Base")));

        // An unknown registry keeps the instance defaults rather than
        // erroring a read-only diff.
        let regs = st.registries();
        let r = diff_roots_for(&st, &regs, Some("ghost"));
        assert_eq!(r.registry_name, Some("base"));
        assert_eq!(r.stage_repo_name, Some("Base"));
        assert_eq!(r.stage_root, Some(Path::new("/data/repo/Base")));
    }

    #[test]
    fn diff_roots_for_single_registry_keeps_instance_defaults() {
        let mut st = state_with(Some("dev"));
        st.registry_view.canonical_recipes_root = Some(std::path::PathBuf::from("/r/dev"));
        st.registry_view.stage_repo = Some("stage-dev".into());
        // Empty registry_set (legacy single-registry) -> defaults stand
        // regardless of the closure's registry.
        let regs = st.registries();
        let r = diff_roots_for(&st, &regs, Some("anything"));
        assert_eq!(r.registry_name, Some("dev"));
        assert_eq!(r.stage_repo_name, Some("stage-dev"));
    }

    #[test]
    fn healthz_needs_no_auth() {
        let st = state_with(Some("dev"));
        let r = handle_request(&st, "GET", "/designer/v1/healthz", None, "");
        assert_eq!(r.status, 200);
        assert_eq!(r.body["registry"], json!("dev"));
    }

    #[test]
    fn attempt_diff_requires_a_token() {
        let st = state_with(Some("dev"));
        let r = handle_request(&st, "GET", "/designer/v1/attempts/AID/diff", None, "");
        assert_eq!(r.status, 401);
    }

    #[test]
    fn viewer_can_read_attempt_diff() {
        use crate::rows::{NewAttempt, NewClosure, NewTarget};
        let st = state_with(Some("dev"));
        let aid = {
            let j = st.journal();
            let c = j
                .insert_closure(&NewClosure { name: "s".into(), spec_path: "/x".into() })
                .unwrap();
            let t = j
                .insert_target(&NewTarget {
                    closure_id: c,
                    name: "m4".into(),
                    upstream: "u".into(),
                    topo_rank: 0,
                    recipe_path: Some("/no/such/cand".into()),
                })
                .unwrap();
            j.insert_attempt(&NewAttempt {
                target_id: t,
                parent_id: None,
                recipe_path: "/no/such/cand".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap()
        };
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "GET",
            &format!("/designer/v1/attempts/{}/diff", aid.as_str()),
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert_eq!(r.body["kind"], json!("new"));
        assert_eq!(r.body["target_name"], json!("m4"));
        assert_eq!(r.body["provenance"]["author"]["kind"], json!("seed"));
    }

    #[test]
    fn viewer_diff_of_missing_attempt_is_404_past_authz() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "GET",
            "/designer/v1/attempts/01JZZZZZZZZZZZZZZZZZZZZZZZ/diff",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r.status, 404);
    }

    #[test]
    fn missing_token_is_401() {
        let st = state_with(Some("dev"));
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/proposals/PID/decide",
            None,
            r#"{"decision":"reject"}"#,
        );
        assert_eq!(r.status, 401);
    }

    #[test]
    fn bad_token_is_401() {
        let st = state_with(Some("dev"));
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/proposals/PID/decide",
            Some("Bearer not-a-token"),
            r#"{"decision":"reject"}"#,
        );
        assert_eq!(r.status, 401);
    }

    #[test]
    fn viewer_cannot_decide_proposals() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/proposals/PID/decide",
            Some(&format!("Bearer {tok}")),
            r#"{"decision":"reject"}"#,
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn out_of_scope_registry_is_403() {
        let st = state_with(Some("release"));
        let tok = token(
            Role::Curator,
            "c",
            Scope {
                registries: vec!["dev-*".into()],
                stage_repos: vec!["*".into()],
            },
        );
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/targets/TID/abandon",
            Some(&format!("Bearer {tok}")),
            r#"{"reason":"x"}"#,
        );
        assert_eq!(r.status, 403);
    }

    /// With several registries and no default, a token must cover every
    /// one: an absent default must not switch the scope check off.
    #[test]
    fn without_a_default_the_scope_must_cover_every_registry() {
        let st = state_on_topology(&["base", "common"]);
        let scoped = |registries: &[&str]| {
            token(
                Role::Curator,
                "c",
                Scope {
                    registries: registries.iter().map(|r| r.to_string()).collect(),
                    stage_repos: vec!["*".into()],
                },
            )
        };
        let abandon = |tok: String| {
            handle_request(
                &st,
                "POST",
                "/designer/v1/targets/TID/abandon",
                Some(&format!("Bearer {tok}")),
                r#"{"reason":"x"}"#,
            )
        };
        let r = abandon(scoped(&["common"]));
        assert_eq!(r.status, 403, "{:?}", r.body);
        assert!(r.body.to_string().contains("base"), "{:?}", r.body);
        assert_ne!(abandon(scoped(&["base", "common"])).status, 403);
    }

    #[test]
    fn curator_abandon_of_missing_target_passes_authz_then_journal_errors() {
        // Authz must succeed (curator, in scope); the failure comes
        // from the journal not finding the row -- proving the gate
        // let the request through to the decision core.
        let st = state_with(Some("dev"));
        let tok = token(Role::Curator, "c", Scope::unrestricted());
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/targets/01JZZZZZZZZZZZZZZZZZZZZZZZ/abandon",
            Some(&format!("Bearer {tok}")),
            r#"{"reason":"x"}"#,
        );
        assert_ne!(r.status, 401);
        assert_ne!(r.status, 403);
        assert!(
            r.status == 400 || r.status == 404 || r.status == 500,
            "expected a journal-level error past the authz gate, got {} ({})",
            r.status,
            r.body
        );
    }

    // ---- closure lifecycle + reap routes ----

    fn state_with_dirs(registry: Option<&str>) -> ApiState {
        let dir = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(dir.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        std::mem::forget(dir);
        ApiState {
            gate_cache: Mutex::default(),
            committer: registry_git::Identity::new("test designer", "designer@test"),
            journal: Mutex::new(journal),
            verifier: verifier(),
            registry_view: RegistryView { registry: registry.map(|s| s.to_string()), ..Default::default() },
            pid_path: None,
            malware_journal_dir: None,
            cve_journal: None,
            scratch_root: None,
            data_dirs: Some(dirs),
            topology_fetch: None,
            floor_fetch: None,
            registry_refresh: None,
            registry_cache: Mutex::default(),
            compositions: None,
            closure_images_url: None,
        }
    }

    #[test]
    fn viewer_payload_reads_the_closure_store() {
        use crate::proposal_diff::tests::{meta_files, seed, write_recipe};
        let st = state_with_dirs(Some("dev"));
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"ruby\"\nversion=\"3.5.0\"\nrelease=2\n");
        let store = st.data_dirs.as_ref().unwrap().closures.join("stage1").join("store");
        let z = "0".repeat(64);
        let file = format!("[[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/bin/ruby\"\nsha256=\"{z}\"\nsize=4\n\n");
        meta_files(&store, "ruby", "bin", "3.5.0", 2, &file);
        let aid = seed(&st.journal(), "ruby", &cand);
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "GET",
            &format!("/designer/v1/attempts/{}/payload", aid.as_str()),
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert!(r.body.get("note").is_none(), "body: {}", r.body);
        assert_eq!(r.body["new_nvr"], json!("ruby-3.5.0-2"));
        assert_eq!(r.body["subpackages"][0]["files"], json!(1));
    }

    fn seed_closure_row(st: &ApiState, name: &str) {
        use crate::rows::NewClosure;
        let j = st.journal();
        j.insert_closure(&NewClosure { name: name.into(), spec_path: "/x".into() })
            .unwrap();
    }

    fn post(st: &ApiState, path: &str, role: Role, body: &str) -> HttpResponse {
        let tok = token(role, "c", Scope::unrestricted());
        handle_request(st, "POST", path, Some(&format!("Bearer {tok}")), body)
    }

    type Seen = Arc<Mutex<Vec<(String, autobuilder_api::ComposeRequest)>>>;

    struct StubCompose {
        seen: Seen,
        reply: Result<&'static str, &'static str>,
    }

    impl crate::closure_images::ComposeService for StubCompose {
        fn compositions(&self) -> Result<Value, String> {
            Ok(json!([{ "name": "live-usb", "kind": "disk" }]))
        }
        fn composition(&self, name: &str) -> Result<Value, crate::closure_images::Refusal> {
            match name {
                "live-usb" => Ok(json!({ "name": "live-usb", "composition_toml": "[composition]\n", "builds": [] })),
                _ => Err(crate::closure_images::Refusal { status: 404, message: format!("no composition '{name}'") }),
            }
        }
        fn compose(&self, c: &str, r: &autobuilder_api::ComposeRequest) -> Result<String, String> {
            self.seen.lock().unwrap().push((c.to_string(), r.clone()));
            self.reply.map(str::to_string).map_err(str::to_string)
        }
        fn gc(&self, r: &autobuilder_api::ClosureImagesGcRequest) -> Result<Value, String> {
            Ok(json!({ "removed": [{ "composition": r.composition, "build_id": r.build_id }] }))
        }
        fn run_jobs(&self, run_id: &str) -> Result<Vec<autobuilder_api::Job>, String> {
            Ok(vec![serde_json::from_value(json!({
                "id": "01JOB", "run_id": run_id, "recipe": "live-usb", "kind": "compose", "state": "failed",
            }))
            .unwrap()])
        }
    }

    /// A state whose default registry `dev` publishes into `Common`, with a
    /// dispatcher stub that records each compose and answers `reply`.
    fn compose_state(reply: Result<&'static str, &'static str>) -> (ApiState, Seen) {
        let mut st = state_with_dirs(Some("dev"));
        st.registry_view.registry_set = crate::config::RegistrySet::single("dev", "/r/dev")
            .with_stage_repo("dev", "Common", "/r/Common");
        let seen: Seen = Arc::default();
        st.compositions = Some(Arc::new(StubCompose { seen: seen.clone(), reply }));
        (st, seen)
    }

    const COMPOSE: &str = "/designer/v1/closures/gnome/compose";

    #[test]
    fn a_closure_compose_hands_the_dispatcher_the_store_and_signing_repo() {
        let (st, seen) = compose_state(Ok("01RUN"));
        seed_closure_row(&st, "gnome");
        let store = st.data_dirs.as_ref().unwrap().closure_store("gnome");
        std::fs::create_dir_all(&store).unwrap();

        let r = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body["run_id"], "01RUN");
        let seen = seen.lock().unwrap();
        let (composition, req) = &seen[0];
        assert_eq!(composition, "live-usb");
        assert_eq!(req.closure.as_deref(), Some("gnome"));
        assert_eq!(req.closure_store.as_deref(), Some(store.display().to_string().as_str()));
        assert_eq!(req.stage_repo.as_ref().map(|s| s.as_str()), Some("Common"));
        assert_eq!(req.patch, None);
    }

    #[test]
    fn a_closure_compose_carries_its_patch_and_refuses_a_non_text_one() {
        let (st, seen) = compose_state(Ok("01RUN"));
        seed_closure_row(&st, "gnome");
        std::fs::create_dir_all(st.data_dirs.as_ref().unwrap().closure_store("gnome")).unwrap();

        let body = r#"{"composition":"live-usb","patch":"[packages.append]\nneeded = [\"htop\"]\n"}"#;
        let r = post(&st, COMPOSE, Role::Curator, body);
        assert_eq!(r.status, 200, "{}", r.body);
        let bad = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb","patch":{"packages":{}}}"#);
        assert_eq!(bad.status, 400, "{}", bad.body);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1.patch.as_deref(), Some("[packages.append]\nneeded = [\"htop\"]\n"));
    }

    #[test]
    fn a_closure_compose_refuses_what_it_could_not_compose() {
        let (st, seen) = compose_state(Ok("01RUN"));
        let viewer = post(&st, COMPOSE, Role::Viewer, r#"{"composition":"live-usb"}"#);
        assert_eq!(viewer.status, 403);
        let missing = post(&st, COMPOSE, Role::Submitter, r#"{"composition":"live-usb"}"#);
        assert_eq!(missing.status, 404, "{}", missing.body);
        let missing = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(missing.status, 404, "{}", missing.body);

        seed_closure_row(&st, "gnome");
        let unowned = post(&st, COMPOSE, Role::Submitter, r#"{"composition":"live-usb"}"#);
        assert_eq!(unowned.status, 403, "a submitter composes only closures it created");
        for body in ["{}", r#"{"composition":"../etc"}"#] {
            assert_eq!(post(&st, COMPOSE, Role::Curator, body).status, 400, "{body}");
        }
        let storeless = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(storeless.status, 409, "{}", storeless.body);

        std::fs::create_dir_all(st.data_dirs.as_ref().unwrap().closure_store("gnome")).unwrap();
        st.journal().mark_closure_reaped("gnome").unwrap();
        let reaped = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(reaped.status, 409, "{}", reaped.body);
        assert!(seen.lock().unwrap().is_empty(), "nothing refused may reach the dispatcher");
    }

    #[test]
    fn compositions_and_closure_images_are_viewer_reads() {
        let (st, _) = compose_state(Ok("01RUN"));
        seed_closure_row(&st, "gnome");
        let dirs = st.data_dirs.clone().unwrap();
        let b = dirs.closure_images("gnome").join("live-usb/builds/j-1");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("image.json"), r#"{"build_id":"j-1","artifact":"live-usb.img","total_bytes":7}"#)
            .unwrap();

        let comps = get(&st, "/designer/v1/compositions", Role::Viewer);
        assert_eq!(comps.status, 200, "{}", comps.body);
        assert_eq!(comps.body["compositions"][0]["name"], "live-usb");
        let one = get(&st, "/designer/v1/compositions/live-usb", Role::Viewer);
        assert_eq!(one.body["composition_toml"], "[composition]\n", "{}", one.body);
        assert_eq!(get(&st, "/designer/v1/compositions/nope", Role::Viewer).status, 404);
        let list = get(&st, "/designer/v1/closures/gnome/images", Role::Viewer);
        assert_eq!(list.body["totals"]["builds"], 1, "{}", list.body);
        let one = get(&st, "/designer/v1/closures/gnome/images/live-usb/j-1", Role::Viewer);
        assert_eq!(one.body["manifest"]["total_bytes"], 7, "{}", one.body);
        let none = get(&st, "/designer/v1/closures/gnome/images/live-usb/j-9", Role::Viewer);
        assert_eq!(none.status, 404);
        let log = get(&st, "/designer/v1/runs/01RUN/compose-log?bytes=10", Role::Viewer);
        assert_eq!(log.status, 200, "{}", log.body);
        assert_eq!(log.body["job_id"], "01JOB");
        assert_eq!(log.body["note"], "job has no log_path recorded");
    }

    #[test]
    fn closure_images_gc_is_a_closure_write() {
        let (st, _) = compose_state(Ok("01RUN"));
        seed_closure_row(&st, "gnome");
        let path = "/designer/v1/closures/gnome/images/gc";
        assert_eq!(post(&st, path, Role::Viewer, "{}").status, 403);
        assert_eq!(post(&st, path, Role::Submitter, "{}").status, 403, "not its closure");
        let r = post(&st, path, Role::Curator, r#"{"composition":"live-usb","build_id":"j-1"}"#);
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body["removed"][0]["build_id"], "j-1");
        assert_eq!(post(&st, path, Role::Curator, r#"{"keep":-1}"#).status, 400);
    }

    #[test]
    fn a_dispatcher_refusal_surfaces_as_a_bad_gateway() {
        let (st, _) = compose_state(Err("no composition named live-usb"));
        seed_closure_row(&st, "gnome");
        std::fs::create_dir_all(st.data_dirs.as_ref().unwrap().closure_store("gnome")).unwrap();
        let r = post(&st, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(r.status, 502);
        assert!(r.body.to_string().contains("no composition named live-usb"), "{}", r.body);

        let unwired = state_with_dirs(Some("dev"));
        let r = post(&unwired, COMPOSE, Role::Curator, r#"{"composition":"live-usb"}"#);
        assert_eq!(r.status, 503);
    }

    #[test]
    fn viewer_cannot_pause_closure() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/closures/stage1/pause", Role::Viewer, "{}");
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_creates_a_closure_paused_and_rejects_bad_input() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/closures/dev-bumps/create", Role::Curator, "{}");
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["closure"]["name"], "dev-bumps");
        assert_eq!(r.body["closure"]["state"], "paused", "created paused by default");
        // Duplicate name -> 409.
        let dup = post(&st, "/designer/v1/closures/dev-bumps/create", Role::Curator, "{}");
        assert_eq!(dup.status, 409);
        // Viewer is refused (Curator-gated).
        let denied = post(&st, "/designer/v1/closures/x/create", Role::Viewer, "{}");
        assert_eq!(denied.status, 403);
        // An unconfigured registry is rejected (empty registry_set here).
        let badreg = post(
            &st,
            "/designer/v1/closures/y/create",
            Role::Curator,
            r#"{"registry":"nope"}"#,
        );
        assert_eq!(badreg.status, 400);
    }

    /// A state whose registries come from a live refresh over `names`, the
    /// config still preferring a `dev` registry the topology no longer has.
    fn state_on_topology(names: &'static [&'static str]) -> ApiState {
        let mut st = state_with(Some("dev"));
        st.registry_view.registry_set = crate::config::RegistrySet::single("dev", "/r/dev");
        let mut cfg = crate::config::Config::default_for_init();
        cfg.default_registry = Some("dev".into());
        st.registry_refresh = Some(Arc::new(move || {
            let view = crate::decision::TopologyView {
                repos: Vec::new(),
                registries: names
                    .iter()
                    .map(|n| crate::decision::TopologyRegistry {
                        name: n.to_string(),
                        local_path: PathBuf::from(format!("/r/{n}")),
                    })
                    .collect(),
            };
            Some(RegistryView::new(cfg.registry_set_with(Some(&view))))
        }));
        st
    }

    #[test]
    fn a_registry_deleted_from_the_topology_stops_being_the_default() {
        let st = state_on_topology(&["extras"]);
        let regs = st.registries();
        assert_eq!(regs.registry.as_deref(), Some("extras"));
        assert_eq!(regs.canonical_recipes_root.as_deref(), Some(Path::new("/r/extras")));
        assert!(!regs.registry_set.contains("dev"));
    }

    #[test]
    fn an_unscoped_closure_is_refused_when_no_default_survives() {
        let st = state_on_topology(&["a", "b"]);
        let r = post(&st, "/designer/v1/closures/x/create", Role::Curator, "{}");
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(r.body.to_string().contains("no default registry"), "{:?}", r.body);
        let ok = post(&st, "/designer/v1/closures/x/create", Role::Curator, r#"{"registry":"b"}"#);
        assert_eq!(ok.status, 200, "{:?}", ok.body);
    }

    #[test]
    fn a_failed_refresh_keeps_the_last_good_view() {
        let mut st = state_on_topology(&["extras"]);
        let good = st.registries();
        st.registry_refresh = Some(Arc::new(|| None));
        let stale = Instant::now().checked_sub(REGISTRY_TTL * 2).unwrap();
        *st.registry_cache.lock().unwrap() = Some((stale, good));
        assert_eq!(st.registries().registry.as_deref(), Some("extras"));
    }

    #[test]
    fn curator_pauses_then_resumes_closure() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let p = post(&st, "/designer/v1/closures/stage1/pause", Role::Curator, r#"{"note":"lunch"}"#);
        assert_eq!(p.status, 200, "body: {}", p.body);
        assert_eq!(p.body["closure"]["state"], "paused");
        assert_eq!(p.body["closure"]["note"], "lunch");
        let r = post(&st, "/designer/v1/closures/stage1/resume", Role::Curator, "{}");
        assert_eq!(r.status, 200);
        assert_eq!(r.body["closure"]["state"], "active");
    }

    #[test]
    fn viewer_cannot_toggle_stage_mode_or_flush() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let m = post(
            &st,
            "/designer/v1/closures/stage1/stage-mode",
            Role::Viewer,
            r#"{"enabled":true}"#,
        );
        assert_eq!(m.status, 403);
        let f = post(&st, "/designer/v1/closures/stage1/flush", Role::Viewer, "{}");
        assert_eq!(f.status, 403);
    }

    /// Seed a closure with one target staged at `Accepted`, returning
    /// the target id.
    fn seed_staged_member(st: &ApiState, closure: &str, name: &str) -> crate::id::TargetId {
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let j = st.journal();
        let c = j
            .insert_closure(&NewClosure { name: closure.into(), spec_path: "/x".into() })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: name.into(),
                upstream: String::new(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        let p = j
            .propose_promotion(&NewProposal {
                target_id: t.clone(),
                winning_attempt_id: a,
                rationale: "x".into(),
            })
            .unwrap();
        j.advance_target_state(&t, crate::model::TargetState::Proposed).unwrap();
        j.accept_proposal_advancing_target(&p, "auke", None).unwrap();
        t
    }

    #[test]
    fn viewer_cannot_revert_an_acceptance() {
        let st = state_with(Some("dev"));
        let t = seed_staged_member(&st, "dev-bumps", "gnome-shell");
        let r = post(
            &st,
            &format!("/designer/v1/targets/{}/revert-accept", t.as_str()),
            Role::Viewer,
            "{}",
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_reverts_a_staged_acceptance() {
        let st = state_with(Some("dev"));
        let t = seed_staged_member(&st, "dev-bumps", "gnome-shell");
        let r = post(
            &st,
            &format!("/designer/v1/targets/{}/revert-accept", t.as_str()),
            Role::Curator,
            "{}",
        );
        assert_eq!(r.status, 200, "body: {:?}", r.body);
        assert_eq!(r.body["target"]["state"], "proposed");
        assert_eq!(r.body["target"]["name"], "gnome-shell");
        assert!(r.body["proposal_id"].is_string());
    }

    #[test]
    fn reverting_an_unaccepted_target_is_a_conflict() {
        let st = state_with(Some("dev"));
        let t = seed_staged_member(&st, "dev-bumps", "gnome-shell");
        let path = format!("/designer/v1/targets/{}/revert-accept", t.as_str());
        assert_eq!(post(&st, &path, Role::Curator, "{}").status, 200);
        // Second revert: the target is `proposed` now, not `accepted`.
        assert_eq!(post(&st, &path, Role::Curator, "{}").status, 409);
    }

    #[test]
    fn viewer_cannot_back_out_a_staged_set() {
        let st = state_with(Some("dev"));
        seed_staged_member(&st, "dev-bumps", "gnome-shell");
        let r = post(&st, "/designer/v1/closures/dev-bumps/revert-staged", Role::Viewer, "{}");
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_backs_out_a_closures_staged_set() {
        let st = state_with(Some("dev"));
        seed_staged_member(&st, "dev-bumps", "gnome-shell");
        let path = "/designer/v1/closures/dev-bumps/revert-staged";
        let r = post(&st, path, Role::Curator, "{}");
        assert_eq!(r.status, 200, "body: {:?}", r.body);
        assert_eq!(r.body["reverted"][0]["name"], "gnome-shell");
        assert_eq!(r.body["reverted"][0]["state"], "proposed");
        assert!(r.body["reverted"][0]["proposal_id"].is_string());
        // A double submit finds nothing staged, which is not a conflict.
        let again = post(&st, path, Role::Curator, "{}");
        assert_eq!(again.status, 200, "body: {:?}", again.body);
        assert_eq!(again.body["reverted"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn backing_out_an_unknown_closure_is_not_found() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/closures/ghost/revert-staged", Role::Curator, "{}");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn curator_toggles_stage_mode_idempotently() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let on = post(
            &st,
            "/designer/v1/closures/stage1/stage-mode",
            Role::Curator,
            r#"{"enabled":true}"#,
        );
        assert_eq!(on.status, 200, "body: {}", on.body);
        assert_eq!(on.body["closure"]["stage_mode"], true);
        // Idempotent: a double-click is not an error.
        let again = post(
            &st,
            "/designer/v1/closures/stage1/stage-mode",
            Role::Curator,
            r#"{"enabled":true}"#,
        );
        assert_eq!(again.status, 200);
        assert_eq!(again.body["closure"]["stage_mode"], true);
        let off = post(
            &st,
            "/designer/v1/closures/stage1/stage-mode",
            Role::Curator,
            r#"{"enabled":false}"#,
        );
        assert_eq!(off.status, 200);
        assert_eq!(off.body["closure"]["stage_mode"], false);
    }

    #[test]
    fn stage_mode_requires_the_enabled_field() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let r = post(
            &st,
            "/designer/v1/closures/stage1/stage-mode",
            Role::Curator,
            "{}",
        );
        assert_eq!(r.status, 400);
    }

    #[test]
    fn stage_mode_and_flush_on_unknown_closure_are_404() {
        let st = state_with(Some("dev"));
        let m = post(
            &st,
            "/designer/v1/closures/ghost/stage-mode",
            Role::Curator,
            r#"{"enabled":true}"#,
        );
        assert_eq!(m.status, 404);
        let f = post(&st, "/designer/v1/closures/ghost/flush", Role::Curator, "{}");
        assert_eq!(f.status, 404);
    }

    #[test]
    fn flush_refuses_when_no_registry_is_configured() {
        // Same "refuse, don't guess" contract as approve: with no
        // canonical root there is nowhere to write the batch.
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let r = post(&st, "/designer/v1/closures/stage1/flush", Role::Curator, "{}");
        assert_eq!(r.status, 400, "body: {}", r.body);
        assert!(
            r.body["error"].as_str().unwrap().contains("flush refused"),
            "body: {}",
            r.body
        );
    }

    fn committing_state(root: &std::path::Path) -> ApiState {
        let mut st = state_with(Some("base"));
        let registries = vec![crate::config::TestRegistry {
            name: "base".into(),
            root: root.to_str().unwrap().into(),
            stage_repo: Some("Base".into()),
            git: Some(crate::config::GitMode::Required),
            ..Default::default()
        }];
        st.registry_view.registry_set = crate::config::test_set(&registries, None);
        st
    }

    #[test]
    fn a_flush_into_a_committing_registry_refuses_an_anonymous_token() {
        // The refusal has to come before anything is written: a commit
        // that cannot name its author cannot be fixed afterwards.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("recipes/base");
        std::fs::create_dir_all(root.join("recipes")).unwrap();
        let st = committing_state(&root);
        seed_closure_row(&st, "stage1");

        let tok = anonymous_token(Role::Curator, "c");
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/closures/stage1/flush",
            Some(&format!("Bearer {tok}")),
            "{}",
        );
        assert_eq!(r.status, 403, "body: {}", r.body);
        let msg = r.body["error"].as_str().unwrap();
        assert!(msg.contains("no name/email"), "{msg}");
        assert!(msg.contains("token-mint"), "it must say how to fix it: {msg}");
    }

    #[test]
    fn a_flush_into_a_committing_registry_accepts_an_identified_token() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("recipes/base");
        std::fs::create_dir_all(root.join("recipes")).unwrap();
        let st = committing_state(&root);
        seed_closure_row(&st, "stage1");

        let r = post(&st, "/designer/v1/closures/stage1/flush", Role::Curator, "{}");
        // Nothing is staged, so this gets as far as an empty batch --
        // past the identity gate, which is the point.
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert_eq!(r.body["flushed"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn an_approve_into_a_non_committing_registry_needs_no_identity() {
        // Only a registry that records history needs an author; the
        // identity gate must not leak into every other deployment.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("recipes/base");
        std::fs::create_dir_all(root.join("recipes")).unwrap();
        let mut st = committing_state(&root);
        let registries = vec![crate::config::TestRegistry {
            name: "base".into(),
            root: root.to_str().unwrap().into(),
            stage_repo: Some("Base".into()),
            git: Some(crate::config::GitMode::Off),
            ..Default::default()
        }];
        st.registry_view.registry_set = crate::config::test_set(&registries, None);
        seed_closure_row(&st, "stage1");

        let tok = anonymous_token(Role::Curator, "c");
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/closures/stage1/flush",
            Some(&format!("Bearer {tok}")),
            "{}",
        );
        assert_eq!(r.status, 200, "body: {}", r.body);
    }

    #[test]
    fn flush_with_nothing_staged_reports_an_empty_batch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("recipes/base");
        std::fs::create_dir_all(root.join("recipes")).unwrap();
        let mut st = state_with(Some("base"));
        let registries = vec![crate::config::TestRegistry {
            name: "base".into(),
            root: root.to_str().unwrap().into(),
            stage_repo: Some("Base".into()),
            git: None,
            ..Default::default()
        }];
        st.registry_view.registry_set = crate::config::test_set(&registries, None);
        seed_closure_row(&st, "stage1");

        let r = post(&st, "/designer/v1/closures/stage1/flush", Role::Curator, "{}");
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert_eq!(r.body["flushed"].as_array().unwrap().len(), 0);
        assert_eq!(r.body["held"].as_array().unwrap().len(), 0);
        assert_eq!(r.body["registry"], "base");
    }

    #[test]
    fn pause_unknown_closure_is_404() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/closures/ghost/pause", Role::Curator, "{}");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn resume_active_closure_is_409() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let r = post(&st, "/designer/v1/closures/stage1/resume", Role::Curator, "{}");
        assert_eq!(r.status, 409);
    }

    #[test]
    fn abandon_requires_reason_then_records_it() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let missing = post(&st, "/designer/v1/closures/stage1/abandon", Role::Curator, "{}");
        assert_eq!(missing.status, 400);
        let ok = post(
            &st,
            "/designer/v1/closures/stage1/abandon",
            Role::Curator,
            r#"{"reason":"deprecated"}"#,
        );
        assert_eq!(ok.status, 200, "body: {}", ok.body);
        assert_eq!(ok.body["closure"]["state"], "abandoned");
        assert_eq!(ok.body["closure"]["note"], "deprecated");
    }

    #[test]
    fn abandon_with_a_staged_member_is_409_until_forced() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        {
            use crate::rows::NewTarget;
            let j = st.journal();
            let c = j.closure_by_name("stage1").unwrap().unwrap().id;
            let t = j
                .insert_target(&NewTarget {
                    closure_id: c,
                    name: "flagger".into(),
                    upstream: "https://example.com/f.tar.gz".into(),
                    topo_rank: 0,
                    recipe_path: None,
                })
                .unwrap();
            j.advance_target_state(&t, crate::model::TargetState::Accepted)
                .unwrap();
        }
        let refused = post(
            &st,
            "/designer/v1/closures/stage1/abandon",
            Role::Curator,
            r#"{"reason":"completed work"}"#,
        );
        assert_eq!(refused.status, 409, "body: {}", refused.body);
        assert!(
            refused.body.to_string().contains("flagger"),
            "body: {}",
            refused.body
        );

        let forced = post(
            &st,
            "/designer/v1/closures/stage1/abandon",
            Role::Curator,
            r#"{"reason":"discarding","force":true}"#,
        );
        assert_eq!(forced.status, 200, "body: {}", forced.body);
        assert_eq!(forced.body["closure"]["state"], "abandoned");
    }

    #[test]
    fn curator_reaps_terminal_closure_and_stamps() {
        let st = state_with_dirs(Some("dev"));
        seed_closure_row(&st, "stage1");
        post(&st, "/designer/v1/closures/stage1/abandon", Role::Curator, r#"{"reason":"x"}"#);
        let r = post(&st, "/designer/v1/closures/stage1/reap", Role::Curator, "{}");
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert_eq!(r.body["already_reaped"], false);
        assert!(r.body["closure"]["reaped_at"].is_string());
    }

    #[test]
    fn reap_non_terminal_is_409() {
        let st = state_with_dirs(Some("dev"));
        seed_closure_row(&st, "stage1");
        let r = post(&st, "/designer/v1/closures/stage1/reap", Role::Curator, "{}");
        assert_eq!(r.status, 409);
    }

    #[test]
    fn reap_unknown_closure_is_404() {
        let st = state_with_dirs(Some("dev"));
        let r = post(&st, "/designer/v1/closures/ghost/reap", Role::Curator, "{}");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn reap_refusal_naming_not_found_is_still_409() {
        let st = state_with_dirs(Some("dev"));
        seed_closure_row(&st, "was-not found");
        let r = post(&st, "/designer/v1/closures/was-not found/reap", Role::Curator, "{}");
        assert_eq!(r.status, 409, "body: {}", r.body);
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "GET",
            "/designer/v1/closures/ghost/reclaimable",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r.status, 404, "body: {}", r.body);
    }

    #[test]
    fn reap_without_data_dirs_is_503() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "stage1");
        let r = post(&st, "/designer/v1/closures/stage1/reap", Role::Curator, "{}");
        assert_eq!(r.status, 503);
    }

    #[test]
    fn viewer_cannot_reap_closure() {
        let st = state_with_dirs(Some("dev"));
        let r = post(&st, "/designer/v1/closures/stage1/reap", Role::Viewer, "{}");
        assert_eq!(r.status, 403);
    }

    #[test]
    fn viewer_reads_reclaimable_estimate() {
        let st = state_with_dirs(Some("dev"));
        seed_closure_row(&st, "stage1");
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "GET",
            "/designer/v1/closures/stage1/reclaimable",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r.status, 200, "body: {}", r.body);
        // active closure: not eligible, no estimate
        assert_eq!(r.body["eligible"], false);
        assert_eq!(r.body["reclaimable_bytes"], 0);
        // becomes eligible once terminal
        post(&st, "/designer/v1/closures/stage1/abandon", Role::Curator, r#"{"reason":"x"}"#);
        let r2 = handle_request(
            &st,
            "GET",
            "/designer/v1/closures/stage1/reclaimable",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(r2.body["eligible"], true);
    }

    /// Drive a redone target to `proposed` with a pending proposal, as a
    /// successful build and preview would, and hand back both ids.
    fn seed_pending_proposal(
        st: &ApiState,
        name: &str,
    ) -> (TargetId, crate::id::ProposalId) {
        use crate::model::{AttemptVerdict, TargetState};
        use crate::rows::{NewAttempt, NewProposal};

        let body = json!({ "name": name }).to_string();
        let r = post(st, "/designer/v1/recipes/redo", Role::Curator, &body);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let tid = TargetId::from(r.body["target_id"].as_str().unwrap());
        let cand_dir = r.body["candidate_dir"].as_str().unwrap().to_string();
        let j = st.journal();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: tid.clone(),
                parent_id: None,
                recipe_path: cand_dir,
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, AttemptVerdict::Pass, None, None).unwrap();
        let pid = j
            .propose_promotion(&NewProposal {
                target_id: tid.clone(),
                winning_attempt_id: a,
                rationale: "clean".into(),
            })
            .unwrap();
        j.advance_target_state(&tid, TargetState::Proposed).unwrap();
        (tid, pid)
    }

    #[test]
    fn proposal_gates_reports_the_refusal_accept_would_hit() {
        let st = state_with_canonical("dev");
        let (tid, pid) = seed_pending_proposal(&st, "foo");

        let r = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["checked"], json!(1));
        assert_eq!(r.body["blocked"], json!(1));
        let g = &r.body["gates"][0];
        assert_eq!(g["proposal_id"], json!(pid.to_string()));
        assert_eq!(g["target_id"], json!(tid.to_string()));
        assert_eq!(g["target_name"], json!("foo"));
        // The license gate is the first this candidate trips: designer
        // filed no license_scans row for it. What matters to the caller
        // is that a label and a sentence come back at all -- the button
        // greys on the former and explains itself with the latter.
        assert_eq!(g["field"], json!("license_scans"));
        assert!(
            g["reason"].as_str().unwrap().contains("license"),
            "reason: {}",
            g["reason"]
        );
    }

    /// The preview must agree with the accept it previews. Asserting the
    /// two separately would let them drift, which is the one failure
    /// mode a greyed-out button cannot survive.
    #[test]
    fn proposal_gates_agrees_with_what_approve_actually_does() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");

        let preview = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        let predicted = preview.body["gates"][0]["reason"].as_str().unwrap().to_string();

        let decide = post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            Role::Curator,
            r#"{"decision":"approve"}"#,
        );
        assert_ne!(decide.status, 200, "approve should have been refused");
        let actual = decide.body["error"].as_str().unwrap();
        assert!(
            actual.contains(&predicted),
            "preview said {predicted:?}, approve said {actual:?}"
        );
    }

    fn approve(st: &ApiState, pid: &str) -> HttpResponse {
        post(st, &format!("/designer/v1/proposals/{pid}/decide"), Role::Curator, r#"{"decision":"approve"}"#)
    }

    #[test]
    fn approve_answers_a_gate_refusal_400_a_fault_500_and_a_missing_row_404() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        let refused = approve(&st, pid.as_str());
        assert_eq!(refused.status, 400, "{:?}", refused.body);
        assert!(refused.body["error"].as_str().unwrap().contains("license_scans"), "{:?}", refused.body);

        assert_eq!(approve(&st, "01NOPE").status, 404);

        let canon = st.registries().registry_set.root_by_name("dev").unwrap().to_path_buf();
        std::fs::remove_dir_all(&canon).unwrap();
        let fault = approve(&st, pid.as_str());
        assert_eq!(fault.status, 500, "{:?}", fault.body);
        assert!(fault.body["error"].as_str().unwrap().contains("canonical recipes root"), "{:?}", fault.body);
        let preview = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert_eq!(preview.body["gates"][0]["field"], json!("error"), "{:?}", preview.body);
    }

    #[test]
    fn abi_override_needs_a_reason_and_an_approve() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        let decide = |body: &str| post(&st, &format!("/designer/v1/proposals/{pid}/decide"), Role::Curator, body);

        let blank = decide(r#"{"decision":"approve","abi_override":"  "}"#);
        assert_eq!(blank.status, 400, "{:?}", blank.body);
        assert!(blank.body["error"].as_str().unwrap().contains("needs a reason"), "{:?}", blank.body);

        let withdraw = decide(r#"{"decision":"withdraw","abi_override":"samba follows"}"#);
        assert_eq!(withdraw.status, 400, "{:?}", withdraw.body);
        assert!(withdraw.body["error"].as_str().unwrap().contains("approve only"), "{:?}", withdraw.body);
        let p = st.journal().get_proposal(&pid).unwrap().unwrap();
        assert_eq!(p.state, crate::model::ProposalState::Pending, "a refused override must not decide");
    }

    #[test]
    fn abi_override_does_not_bypass_a_non_abi_gate() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        let r = post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            Role::Curator,
            r#"{"decision":"approve","abi_override":"samba follows"}"#,
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains("license_scans"), "{:?}", r.body);
    }

    #[test]
    fn approving_an_already_decided_proposal_is_a_400() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        let r = post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            Role::Curator,
            r#"{"decision":"reject"}"#,
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        let again = approve(&st, pid.as_str());
        assert_eq!(again.status, 400, "{:?}", again.body);
        assert!(again.body["error"].as_str().unwrap().contains("already rejected"), "{:?}", again.body);
    }

    #[test]
    fn a_diff_of_a_missing_row_is_404_and_a_journal_failure_500() {
        use crate::proposal_diff::DiffError;
        let r = diff_response::<()>(Err(DiffError::NotFound("attempt x not found".into())));
        assert_eq!(r.status, 404);
        let r = diff_response::<()>(Err(DiffError::Failed("sqlite: io: /x/not found".into())));
        assert_eq!(r.status, 500);
    }

    /// The accept path pays for the same stage-repo walk the preview does
    /// -- ~20s and a gigabyte of pkg-meta against a real Common -- and it
    /// used to pay it per approve, so a run of approvals through the review
    /// surface re-read every stage repo once per click. It goes through the
    /// shared cache now: an approve with nothing cached leaves the walk
    /// behind for the next one.
    #[test]
    fn approve_amortizes_its_stage_repo_walk_like_the_preview() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        assert_eq!(st.gate_cache().cache.cached_stacks(), 0, "nothing walked yet");

        // Refused at the license gate -- which runs after the walk, so the
        // refusal is beside the point here.
        let decide = post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            Role::Curator,
            r#"{"decision":"approve"}"#,
        );
        assert_ne!(decide.status, 200, "{:?}", decide.body);
        assert_eq!(
            st.gate_cache().cache.cached_stacks(),
            1,
            "a private walk would leave the shared cache empty and make the next approve pay again"
        );
    }

    /// Three tabs opening the designer page used to run three 4 s sweeps back
    /// to back; the second and third now take the answer of the one they
    /// queued behind.
    #[test]
    fn proposal_gates_reuses_the_sweep_it_queued_behind() {
        let st = state_with_canonical("dev");
        seed_pending_proposal(&st, "foo");
        let marker = json!({ "checked": 0, "blocked": 0, "gates": [], "marker": true });
        std::thread::scope(|s| {
            let mut held = st.gate_cache();
            let queued = s.spawn(|| get(&st, "/designer/v1/proposal-gates", Role::Viewer));
            std::thread::sleep(std::time::Duration::from_millis(200));
            held.last_sweep = Some(LastSweep {
                closure: None,
                finished: Instant::now(),
                body: marker.clone(),
            });
            drop(held);
            assert_eq!(queued.join().unwrap().body, marker);
        });
        let fresh = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert_eq!(fresh.body["checked"], json!(1), "a later request must sweep again");
        let other = get(
            &st,
            "/designer/v1/proposal-gates?closure=web-edit-foo",
            Role::Viewer,
        );
        assert_eq!(other.body["checked"], json!(1));
    }

    #[test]
    fn a_decide_voids_the_last_sweep() {
        let st = state_with_canonical("dev");
        let (_tid, pid) = seed_pending_proposal(&st, "foo");
        get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert!(st.gate_cache().last_sweep.is_some());
        post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            Role::Curator,
            r#"{"decision":"withdraw"}"#,
        );
        assert!(st.gate_cache().last_sweep.is_none());
    }

    #[test]
    fn proposal_gates_filters_by_closure_and_404s_on_an_unknown_one() {
        let st = state_with_canonical("dev");
        seed_pending_proposal(&st, "foo");

        // `recipes/redo` files into a per-recipe `web-edit-<name>` closure.
        let hit = get(
            &st,
            "/designer/v1/proposal-gates?closure=web-edit-foo",
            Role::Viewer,
        );
        assert_eq!(hit.status, 200, "{:?}", hit.body);
        assert_eq!(hit.body["checked"], json!(1));

        let miss = get(
            &st,
            "/designer/v1/proposal-gates?closure=not-a-closure",
            Role::Viewer,
        );
        assert_eq!(miss.status, 404, "{:?}", miss.body);
    }

    /// Abandoning a closure does not withdraw its pending proposals, so they
    /// stay in the journal forever. No surface can reach them, but the sweep
    /// used to gate-check every one -- on a real instance, 234 dead proposals
    /// against 19 live ones.
    #[test]
    fn proposal_gates_skips_an_abandoned_closures_pending_proposals() {
        let st = state_with_canonical("dev");
        let bar = st.registry_view.canonical_recipes_root.as_ref().unwrap().join("recipes").join("bar");
        std::fs::create_dir_all(&bar).unwrap();
        std::fs::write(
            bar.join("recipe.toml"),
            "[recipe]\nname = \"bar\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        seed_pending_proposal(&st, "foo");
        seed_pending_proposal(&st, "bar");

        let before = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert_eq!(before.body["checked"], json!(2), "{:?}", before.body);

        let r = post(
            &st,
            "/designer/v1/closures/web-edit-foo/abandon",
            Role::Curator,
            r#"{"reason":"done with it"}"#,
        );
        assert_eq!(r.status, 200, "{:?}", r.body);

        let after = get(&st, "/designer/v1/proposal-gates", Role::Viewer);
        assert_eq!(after.body["checked"], json!(1), "{:?}", after.body);
        assert_eq!(after.body["blocked"], json!(1));
        // The survivor is bar's, not the abandoned foo's.
        let target = after.body["gates"][0]["target_id"].as_str().unwrap().to_string();
        let j = st.journal();
        let name = j.get_target(&TargetId::from(target.as_str())).unwrap().unwrap().name;
        assert_eq!(name, "bar");
    }

    /// Explicitly asking for an abandoned closure still answers "nothing
    /// gated" rather than 404: the closure exists, it just holds no
    /// previewable work.
    #[test]
    fn proposal_gates_filter_on_an_abandoned_closure_is_empty_not_404() {
        let st = state_with_canonical("dev");
        seed_pending_proposal(&st, "foo");
        post(
            &st,
            "/designer/v1/closures/web-edit-foo/abandon",
            Role::Curator,
            r#"{"reason":"done with it"}"#,
        );
        let r = get(
            &st,
            "/designer/v1/proposal-gates?closure=web-edit-foo",
            Role::Viewer,
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["checked"], json!(0));
        assert_eq!(r.body["blocked"], json!(0));
    }

    /// The read `proposal-gates` cannot answer: every member accepted, so
    /// nothing is pending, and the stranded require is still there.
    #[test]
    fn rustlib_drift_reports_a_stranded_require_for_a_non_pending_member() {
        use crate::rustlib_drift::testutil::write_rustlib_pkg;

        let st = state_with_canonical("dev");
        let (tid, pid) = seed_pending_proposal(&st, "foo");
        let j = st.journal();
        j.decide_proposal(&pid, crate::model::ProposalState::Approved, "test", None).unwrap();
        j.advance_target_state(&tid, crate::model::TargetState::Accepted).unwrap();
        drop(j);

        let store = st.data_dirs.as_ref().unwrap().closure_store("web-edit-foo");
        std::fs::create_dir_all(store.join("pkgs")).unwrap();
        write_rustlib_pkg(&store, "foo", "1.0", 1, &[("adler", "oldtoken")], &[]);

        let gates = get(&st, "/designer/v1/proposal-gates?closure=web-edit-foo", Role::Viewer);
        assert_eq!(gates.body["checked"], json!(0), "{:?}", gates.body);

        let r = get(&st, "/designer/v1/closures/web-edit-foo/rustlib-drift", Role::Viewer);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["closure"], json!("web-edit-foo"));
        assert_eq!(r.body["members"], json!(1));
        assert_eq!(r.body["checked"], json!(1));
        assert_eq!(r.body["drift"][0]["package"], json!("foo"));
        assert_eq!(r.body["drift"][0]["state"], json!("accepted"));
        assert_eq!(r.body["drift"][0]["ident"], json!("adler"));
        assert_eq!(r.body["drift"][0]["requires"], json!("oldtoken"));
        assert_eq!(r.body["drift"][0]["kind"], json!("absent"));
        assert_eq!(r.body["drift"][0]["resolves"], json!(false));
        assert_eq!(r.body["drift"][0]["providers"], json!([]));
    }

    #[test]
    fn rustlib_drift_404s_on_an_unknown_closure() {
        let st = state_with_canonical("dev");
        let r = get(&st, "/designer/v1/closures/not-a-closure/rustlib-drift", Role::Viewer);
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    #[test]
    fn rustlib_drift_needs_a_token() {
        let st = state_with_canonical("dev");
        let r = handle_request(
            &st,
            "GET",
            "/designer/v1/closures/web-edit-foo/rustlib-drift",
            None,
            "",
        );
        assert_eq!(r.status, 401, "{:?}", r.body);
    }

    #[test]
    fn proposal_gates_needs_a_token() {
        let st = state_with_canonical("dev");
        let r = handle_request(&st, "GET", "/designer/v1/proposal-gates", None, "");
        assert_eq!(r.status, 401, "{:?}", r.body);
    }

    #[test]
    fn unknown_route_is_404() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Admin, "a", Scope::unrestricted());
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/nope",
            Some(&format!("Bearer {tok}")),
            "{}",
        );
        assert_eq!(r.status, 404);
    }
    // ---- license scans ----

    fn seed_license_scan(st: &ApiState, recipe: &str, status: crate::model::LicenseScanStatus) -> String {
        st.journal()
            .insert_license_scan(&crate::rows::NewLicenseScan {
                recipe_name: recipe.into(),
                source_sha256s: format!("{recipe}-sha"),
                scan_id: "01KTDMPGCJ4BF90K8G4N2EREM7".into(),
                aggregate: if status == crate::model::LicenseScanStatus::NeedsReview {
                    "NOASSERTION".into()
                } else {
                    "MIT".into()
                },
                unknown_unresolved: 0,
                attached_by: "designer-run".into(),
                note: None,
                status,
                review_reason: (status == crate::model::LicenseScanStatus::NeedsReview)
                    .then(|| "noassertion".to_string()),
                    license_hint: None,
            })
            .unwrap()
            .to_string()
    }

    fn get(st: &ApiState, path: &str, role: Role) -> HttpResponse {
        let tok = token(role, "v", Scope::unrestricted());
        handle_request(st, "GET", path, Some(&format!("Bearer {tok}")), "")
    }

    #[test]
    fn license_scans_list_requires_token_and_filters_by_status() {
        let st = state_with(Some("dev"));
        seed_license_scan(&st, "libbsd", crate::model::LicenseScanStatus::Auto);
        seed_license_scan(&st, "zlib", crate::model::LicenseScanStatus::NeedsReview);

        let unauth = handle_request(&st, "GET", "/designer/v1/license-scans", None, "");
        assert_eq!(unauth.status, 401);

        let all = get(&st, "/designer/v1/license-scans", Role::Viewer);
        assert_eq!(all.status, 200, "{:?}", all.body);
        assert_eq!(all.body["license_scans"].as_array().unwrap().len(), 2);

        let pending = get(&st, "/designer/v1/license-scans?status=needs_review", Role::Viewer);
        assert_eq!(pending.status, 200, "{:?}", pending.body);
        let rows = pending.body["license_scans"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["recipe"], "zlib");
        assert_eq!(rows[0]["review_reason"], "noassertion");

        let bad = get(&st, "/designer/v1/license-scans?status=bogus", Role::Viewer);
        assert_eq!(bad.status, 400);
    }

    #[test]
    fn license_scan_resolve_is_curator_gated_actor_from_token() {
        let st = state_with(Some("dev"));
        let id = seed_license_scan(&st, "zlib", crate::model::LicenseScanStatus::NeedsReview);

        let viewer = post(
            &st,
            &format!("/designer/v1/license-scans/{id}/resolve"),
            Role::Viewer,
            r#"{"aggregate": "Zlib"}"#,
        );
        assert_eq!(viewer.status, 403);

        let r = post(
            &st,
            &format!("/designer/v1/license-scans/{id}/resolve"),
            Role::Curator,
            r#"{"aggregate": "Zlib", "note": "upstream COPYING"}"#,
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        let row = &r.body["license_scan"];
        assert_eq!(row["status"], "resolved");
        assert_eq!(row["aggregate"], "Zlib");
        // Actor comes from the verified token sub ("c"), never the body.
        assert_eq!(row["resolved_by"], "c");
        assert_eq!(row["note"], "upstream COPYING");
    }

    #[test]
    fn license_scan_resolve_refusals() {
        let st = state_with(Some("dev"));
        // Empty aggregate.
        let id = seed_license_scan(&st, "zlib", crate::model::LicenseScanStatus::NeedsReview);
        let r = post(
            &st,
            &format!("/designer/v1/license-scans/{id}/resolve"),
            Role::Curator,
            r#"{"aggregate": "   "}"#,
        );
        assert_eq!(r.status, 400);
        // An auto row is not resolvable.
        let auto_id = seed_license_scan(&st, "libbsd", crate::model::LicenseScanStatus::Auto);
        let r = post(
            &st,
            &format!("/designer/v1/license-scans/{auto_id}/resolve"),
            Role::Curator,
            r#"{"aggregate": "MIT"}"#,
        );
        assert_eq!(r.status, 409, "{:?}", r.body);
        // Unknown id is a 404.
        let r = post(
            &st,
            "/designer/v1/license-scans/01ZZZZZZZZZZZZZZZZZZZZZZZZ/resolve",
            Role::Curator,
            r#"{"aggregate": "MIT"}"#,
        );
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    fn seed_target_with_metric(st: &ApiState) -> crate::id::TargetId {
        use crate::rows::{NewBuildMetric, NewClosure, NewTarget};
        let j = st.journal();
        let c = j
            .insert_closure(&NewClosure { name: "stage1".into(), spec_path: "/x".into() })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c.clone(),
                name: "bash".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        j.record_build_metric(&NewBuildMetric {
            closure_id: c,
            recipe_name: "bash".into(),
            version: "5.2".into(),
            release: 8,
            arch: "x86_64".into(),
            passed: 10,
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
    fn test_verdict_decide_missing_token_is_401() {
        let st = state_with(Some("dev"));
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/test-verdicts/TID/decide",
            None,
            r#"{"decision":"waive","rationale":"x"}"#,
        );
        assert_eq!(r.status, 401);
    }

    #[test]
    fn viewer_cannot_decide_test_verdicts() {
        let st = state_with(Some("dev"));
        let r = post(
            &st,
            "/designer/v1/test-verdicts/TID/decide",
            Role::Viewer,
            r#"{"decision":"waive","rationale":"x"}"#,
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_waives_test_regression() {
        let st = state_with(Some("dev"));
        let t = seed_target_with_metric(&st);
        let r = post(
            &st,
            &format!("/designer/v1/test-verdicts/{}/decide", t.as_str()),
            Role::Curator,
            r#"{"decision":"waive","rationale":"flaky upstream suite"}"#,
        );
        assert_eq!(r.status, 200, "body: {}", r.body);
        assert_eq!(r.body["status"], "Waived");
        assert_eq!(r.body["version"], "5.2");
        assert_eq!(r.body["release"], 8);
        assert_eq!(r.body["decided_by"], "c");
        assert_eq!(r.body["rationale"], "flaky upstream suite");
    }

    #[test]
    fn test_verdict_decide_requires_decision_and_rationale() {
        let st = state_with(Some("dev"));
        let t = seed_target_with_metric(&st);
        let path = format!("/designer/v1/test-verdicts/{}/decide", t.as_str());
        // Missing decision.
        let r = post(&st, &path, Role::Curator, r#"{"rationale":"x"}"#);
        assert_eq!(r.status, 400, "{:?}", r.body);
        // Missing rationale.
        let r = post(&st, &path, Role::Curator, r#"{"decision":"waive"}"#);
        assert_eq!(r.status, 400, "{:?}", r.body);
        // Unknown verb.
        let r = post(&st, &path, Role::Curator, r#"{"decision":"approve","rationale":"x"}"#);
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    #[test]
    fn test_verdict_decide_unknown_target_is_404_past_authz() {
        let st = state_with(Some("dev"));
        let r = post(
            &st,
            "/designer/v1/test-verdicts/01ZZZZZZZZZZZZZZZZZZZZZZZZ/decide",
            Role::Curator,
            r#"{"decision":"waive","rationale":"x"}"#,
        );
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    // ---- recipe language-server endpoints ----

    // A minimal recipe that parses cleanly; callers append sections to
    // trigger specific checks.
    const MIN_RECIPE: &str = "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n";

    fn codes(body: &Value) -> Vec<String> {
        body["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["code"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn recipes_lint_and_format_require_a_token() {
        let st = state_with(Some("dev"));
        for path in ["/designer/v1/recipes/lint", "/designer/v1/recipes/format"] {
            let r = handle_request(&st, "POST", path, None, r#"{"toml":""}"#);
            assert_eq!(r.status, 401, "{path}");
        }
    }

    #[test]
    fn recipes_format_canonicalizes_and_is_idempotent() {
        let st = state_with(Some("dev"));
        // Reversed key order is valid TOML but not canonical.
        let messy = "[recipe]\nlicense_hint = \"MIT\"\nrelease = 1\nversion = \"1.0\"\nname = \"x\"\n";
        let r = post(&st, "/designer/v1/recipes/format", Role::Viewer, &json!({ "toml": messy }).to_string());
        assert_eq!(r.status, 200, "{:?}", r.body);
        let once = r.body["toml"].as_str().unwrap().to_string();
        assert!(once.find("name").unwrap() < once.find("license_hint").unwrap());
        let r2 = post(&st, "/designer/v1/recipes/format", Role::Viewer, &json!({ "toml": once }).to_string());
        assert_eq!(r2.body["toml"].as_str().unwrap(), once);
    }

    #[test]
    fn recipes_format_rejects_malformed_toml() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/recipes/format", Role::Viewer, &json!({ "toml": "[recipe" }).to_string());
        assert_eq!(r.status, 422, "{:?}", r.body);
    }

    #[test]
    fn recipes_lint_reports_parse_error_without_running_semantic_checks() {
        let st = state_with(Some("dev"));
        let r = post(&st, "/designer/v1/recipes/lint", Role::Viewer, &json!({ "toml": "[recipe" }).to_string());
        assert_eq!(r.status, 200, "{:?}", r.body);
        let diags = r.body["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["code"], json!("parse"));
        assert_eq!(diags[0]["severity"], json!("error"));
    }

    // ---- recipe authoring writes: redo + candidate save ----

    // ApiState with a data dir (candidate writes) and a single canonical
    // registry root holding one recipe `foo`. Both temp dirs are leaked
    // so they outlive the test body.
    fn state_with_canonical(registry: &str) -> ApiState {
        let data = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(data.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        std::mem::forget(data);

        let canon = tempfile::tempdir().unwrap();
        let foo = canon.path().join("recipes").join("foo");
        std::fs::create_dir_all(&foo).unwrap();
        std::fs::write(
            foo.join("recipe.toml"),
            "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        let registry_set = crate::config::RegistrySet::single(registry, canon.path());
        std::mem::forget(canon);

        ApiState {
            gate_cache: Mutex::default(),
            committer: registry_git::Identity::new("test designer", "designer@test"),
            journal: Mutex::new(journal),
            verifier: verifier(),
            registry_view: RegistryView::new(registry_set),
            pid_path: None,
            malware_journal_dir: None,
            cve_journal: None,
            scratch_root: None,
            data_dirs: Some(dirs),
            topology_fetch: None,
            floor_fetch: None,
            registry_refresh: None,
            registry_cache: Mutex::default(),
            compositions: None,
            closure_images_url: None,
        }
    }

    #[test]
    fn redo_and_save_round_trip_through_a_candidate() {
        let st = state_with_canonical("dev");

        // redo clones the canonical recipe into an editable candidate
        // (release bumped 1 -> 2) and files a target.
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["bumped"], json!(2));
        let closure = r.body["closure"].as_str().unwrap().to_string();
        assert_eq!(closure, "web-edit-foo");
        let names: Vec<String> = r.body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"recipe.toml".to_string()), "{names:?}");

        // the files endpoint resolves the same candidate.
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let g = handle_request(
            &st,
            "GET",
            "/designer/v1/candidates/web-edit-foo/foo/files",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(g.status, 200, "{:?}", g.body);

        // save an edited recipe.toml; it persists and re-lints.
        let edited = "[recipe]\nname = \"foo\"\nversion = \"2.0\"\nrelease = 2\nlicense_hint = \"MIT\"\n";
        let body = json!({ "files": [{ "name": "recipe.toml", "text": edited }] }).to_string();
        let s = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &body);
        assert_eq!(s.status, 200, "{:?}", s.body);
        assert_eq!(s.body["saved"], json!(true));

        // the new text is read back.
        let g2 = handle_request(
            &st,
            "GET",
            "/designer/v1/candidates/web-edit-foo/foo/files",
            Some(&format!("Bearer {tok}")),
            "",
        );
        let recipe_text = g2.body["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == json!("recipe.toml"))
            .unwrap()["text"]
            .as_str()
            .unwrap();
        assert!(recipe_text.contains("version = \"2.0\""), "{recipe_text}");
    }

    #[test]
    fn an_agents_redo_keeps_its_release_names_its_files_and_needs_a_closure() {
        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo","closure":"c1","brief":true}"#);
        assert_eq!(r.status, 404, "{:?}", r.body);
        assert!(st.journal().closure_by_name("c1").unwrap().is_none());

        st.journal()
            .insert_closure(&crate::rows::NewClosure { name: "c1".into(), spec_path: String::new() })
            .unwrap();
        let body = r#"{"name":"foo","closure":"c1","brief":true,"no_release_bump":true,"summary":"Foo.","origin":"cve-watcher"}"#;
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, body);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["bumped"], json!(null), "{:?}", r.body);
        assert!(r.body["files"].as_array().unwrap().contains(&json!("recipe.toml")), "{:?}", r.body);
        let dir = r.body["candidate_dir"].as_str().unwrap();
        let text = std::fs::read_to_string(Path::new(dir).join("recipe.toml")).unwrap();
        assert!(text.contains("Foo."), "{text}");
        let t = st.journal().get_target(&crate::id::TargetId::from(r.body["target_id"].as_str().unwrap())).unwrap().unwrap();
        assert_eq!(t.origin.as_str(), "cve-watcher");

        let bad = r#"{"name":"foo","closure":"c1","brief":true,"origin":"nobody"}"#;
        assert_eq!(post(&st, "/designer/v1/recipes/redo", Role::Curator, bad).status, 400);

        let many = r#"{"names":["foo","nope"],"closure":"c1","brief":true}"#;
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, many);
        assert_eq!((r.body["done"].as_u64(), r.body["failed"].as_u64()), (Some(1), Some(1)), "{:?}", r.body);
        assert_eq!(r.body["errors"][0]["name"], json!("nope"));
    }

    #[test]
    fn redo_stamps_the_source_registry_onto_the_closure() {
        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 200, "{:?}", r.body);
        // Without the source registry stamped, the closure's build_deps
        // resolve against the instance default and a non-default recipe's
        // siblings never enter the buildroot.
        let c = st.journal().closure_by_name("web-edit-foo").unwrap().unwrap();
        assert_eq!(c.registry.as_deref(), Some("dev"));
    }

    #[test]
    fn redo_backfills_registry_on_a_preexisting_null_closure() {
        let st = state_with_canonical("dev");
        // A web-edit closure created before this fix lands with a NULL
        // registry; redoing into it must backfill rather than leave it.
        st.journal()
            .insert_closure(&crate::rows::NewClosure {
                name: "web-edit-foo".into(),
                spec_path: String::new(),
            })
            .unwrap();
        assert_eq!(
            st.journal().closure_by_name("web-edit-foo").unwrap().unwrap().registry,
            None
        );
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let c = st.journal().closure_by_name("web-edit-foo").unwrap().unwrap();
        assert_eq!(c.registry.as_deref(), Some("dev"));
    }

    #[test]
    fn candidate_save_adds_then_removes_a_patch_blob() {
        let st = state_with_canonical("dev");
        post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);

        // Add a patch blob alongside recipe.toml.
        let add = json!({ "files": [
            { "name": "recipe.toml", "text": "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 2\nlicense_hint = \"MIT\"\n" },
            { "name": "patches/0001-fix.patch", "text": "--- a\n+++ b\n" }
        ]}).to_string();
        let r = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &add);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let names_now = || -> Vec<String> {
            let g = handle_request(
                &st,
                "GET",
                "/designer/v1/candidates/web-edit-foo/foo/files",
                Some(&format!("Bearer {tok}")),
                "",
            );
            g.body["files"].as_array().unwrap().iter()
                .map(|f| f["name"].as_str().unwrap().to_string()).collect()
        };
        assert!(names_now().contains(&"patches/0001-fix.patch".to_string()));

        // Remove it.
        let rm = json!({ "remove": ["patches/0001-fix.patch"] }).to_string();
        let r2 = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &rm);
        assert_eq!(r2.status, 200, "{:?}", r2.body);
        assert!(!names_now().contains(&"patches/0001-fix.patch".to_string()));
    }

    #[test]
    fn candidate_save_on_proposed_target_reopens_and_withdraws_proposal() {
        use crate::model::{AttemptVerdict, ProposalState, TargetState};
        use crate::rows::{NewAttempt, NewProposal};

        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let tid = TargetId::from(r.body["target_id"].as_str().unwrap());
        let cand_dir = r.body["candidate_dir"].as_str().unwrap().to_string();

        // Drive the target to `proposed` with a pending proposal, as a
        // successful build & preview would.
        let j = st.journal();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: tid.clone(),
                parent_id: None,
                recipe_path: cand_dir,
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_finish(&a, AttemptVerdict::Pass, None, None).unwrap();
        let pid = j
            .propose_promotion(&NewProposal {
                target_id: tid.clone(),
                winning_attempt_id: a,
                rationale: "clean".into(),
            })
            .unwrap();
        j.advance_target_state(&tid, TargetState::Proposed).unwrap();
        drop(j);

        // A save now overwrites the bytes the proposal built from, so it
        // must withdraw the proposal and reopen the target to `pending` --
        // no promotion of never-built content.
        let edited =
            "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 2\nlicense_hint = \"MIT\"\n";
        let body = json!({ "files": [{ "name": "recipe.toml", "text": edited }] }).to_string();
        let s = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &body);
        assert_eq!(s.status, 200, "{:?}", s.body);
        assert_eq!(s.body["reopened"], json!(true));

        let j = st.journal();
        assert_eq!(j.get_target(&tid).unwrap().unwrap().state, TargetState::Pending);
        assert_eq!(
            j.get_proposal(&pid).unwrap().unwrap().state,
            ProposalState::Withdrawn
        );
    }

    #[test]
    fn candidate_save_refuses_an_accepted_building_or_terminal_target() {
        use crate::model::TargetState;
        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let tid = TargetId::from(r.body["target_id"].as_str().unwrap());
        let recipe = std::path::Path::new(r.body["candidate_dir"].as_str().unwrap()).join("recipe.toml");
        let before = std::fs::read(&recipe).unwrap();
        let edited =
            "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 9\nlicense_hint = \"MIT\"\n";
        let body = json!({ "files": [{ "name": "recipe.toml", "text": edited }] }).to_string();
        for state in [
            TargetState::Accepted,
            TargetState::Building,
            TargetState::Promoted,
            TargetState::Abandoned,
        ] {
            st.journal()
                .conn()
                .execute(
                    "UPDATE targets SET state = ?1 WHERE id = ?2",
                    rusqlite::params![state.as_str(), tid.as_str()],
                )
                .unwrap();
            let s = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &body);
            assert_eq!(s.status, 409, "{state:?}: {:?}", s.body);
            assert_eq!(std::fs::read(&recipe).unwrap(), before, "{state:?} wrote bytes");
        }
        st.journal()
            .conn()
            .execute(
                "UPDATE targets SET state = 'blocked' WHERE id = ?1",
                rusqlite::params![tid.as_str()],
            )
            .unwrap();
        let s = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &body);
        assert_eq!(s.status, 200, "{:?}", s.body);
        assert_eq!(std::fs::read_to_string(&recipe).unwrap(), edited);
    }

    #[test]
    fn candidate_files_lists_in_tree_source_subdir() {
        let st = state_with_canonical("dev");
        post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);

        // A recipe like `filesystem` carries its build content as an
        // in-tree source under `source/`, not `patches/`. The editor must
        // list those files or an edit round-trip silently drops them.
        let add = json!({ "files": [
            { "name": "recipe.toml", "text": "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 2\nlicense_hint = \"MIT\"\n" },
            { "name": "source/Makefile", "text": "all:\n\ttrue\n" },
            { "name": "source/sub/os-release", "text": "NAME=foo\n" }
        ]}).to_string();
        let r = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &add);
        assert_eq!(r.status, 200, "{:?}", r.body);

        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let g = handle_request(
            &st,
            "GET",
            "/designer/v1/candidates/web-edit-foo/foo/files",
            Some(&format!("Bearer {tok}")),
            "",
        );
        let names: Vec<String> = g.body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"source/Makefile".to_string()), "{names:?}");
        assert!(names.contains(&"source/sub/os-release".to_string()), "{names:?}");
        // Top-level files precede subdirectory files.
        let top = names.iter().position(|n| n == "recipe.toml").unwrap();
        let nested = names.iter().position(|n| n == "source/Makefile").unwrap();
        assert!(top < nested, "{names:?}");
    }

    #[test]
    fn candidate_save_refuses_to_remove_recipe_toml() {
        let st = state_with_canonical("dev");
        post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        let rm = json!({ "remove": ["recipe.toml"] }).to_string();
        let r = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &rm);
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    #[test]
    fn redo_of_unknown_canonical_recipe_is_404() {
        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"nope"}"#);
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    #[test]
    fn redo_and_save_are_curator_gated() {
        let st = state_with_canonical("dev");
        let r = post(&st, "/designer/v1/recipes/redo", Role::Viewer, r#"{"name":"foo"}"#);
        assert_eq!(r.status, 403);
        let s = post(
            &st,
            "/designer/v1/candidates/web-edit-foo/foo/save",
            Role::Viewer,
            r#"{"files":[{"name":"recipe.toml","text":"x"}]}"#,
        );
        assert_eq!(s.status, 403);
    }

    #[test]
    fn candidate_save_rejects_path_escape() {
        let st = state_with_canonical("dev");
        post(&st, "/designer/v1/recipes/redo", Role::Curator, r#"{"name":"foo"}"#);
        let body = json!({ "files": [{ "name": "../escape.txt", "text": "x" }] }).to_string();
        let s = post(&st, "/designer/v1/candidates/web-edit-foo/foo/save", Role::Curator, &body);
        assert_eq!(s.status, 400, "{:?}", s.body);
    }

    // ---- target retry (build & preview's reopen) ----

    #[test]
    fn target_retry_is_curator_gated() {
        let st = state_with(Some("dev"));
        let r = post(
            &st,
            "/designer/v1/targets/01ZZZZZZZZZZZZZZZZZZZZZZZZ/retry",
            Role::Viewer,
            "{}",
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn target_retry_returns_a_target_to_the_queue() {
        use crate::rows::{NewClosure, NewTarget};
        let st = state_with(Some("dev"));
        let tid = {
            let j = st.journal();
            let c = j
                .insert_closure(&NewClosure { name: "k".into(), spec_path: "".into() })
                .unwrap();
            j.insert_target(&NewTarget {
                closure_id: c,
                name: "foo".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some("/x".into()),
            })
            .unwrap()
        };
        let r = post(
            &st,
            &format!("/designer/v1/targets/{}/retry", tid.as_str()),
            Role::Curator,
            "{}",
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["state"], json!("pending"));
    }

    #[test]
    fn bulk_retry_and_abandon_answer_each_id_and_go_on_past_a_refusal() {
        use crate::rows::{NewClosure, NewTarget};
        let st = state_with(Some("dev"));
        let ids: Vec<String> = {
            let j = st.journal();
            let c = j.insert_closure(&NewClosure { name: "k".into(), spec_path: "".into() }).unwrap();
            ["a", "b"]
                .iter()
                .map(|n| {
                    j.insert_target(&NewTarget {
                        closure_id: c.clone(),
                        name: (*n).into(),
                        upstream: "u".into(),
                        topo_rank: 0,
                        recipe_path: Some("/x".into()),
                    })
                    .unwrap()
                    .to_string()
                })
                .collect()
        };
        let ghost = "01ZZZZZZZZZZZZZZZZZZZZZZZZ";
        let body = json!({ "ids": [ids[0], ghost, ids[1]] }).to_string();
        let r = post(&st, "/designer/v1/targets/retry", Role::Curator, &body);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!((r.body["done"].as_u64(), r.body["failed"].as_u64()), (Some(2), Some(1)), "{:?}", r.body);
        assert_eq!(r.body["errors"][0]["id"], json!(ghost));

        let body = json!({ "ids": ids, "reason": "superseded" }).to_string();
        let r = post(&st, "/designer/v1/targets/abandon", Role::Curator, &body);
        assert_eq!(r.body["done"], json!(2), "{:?}", r.body);
        assert_eq!(r.body["results"][0]["target"], json!("abandoned"), "{:?}", r.body);

        let r = post(&st, "/designer/v1/targets/abandon", Role::Curator, r#"{"ids":[],"reason":"x"}"#);
        assert_eq!(r.status, 400);
    }

    #[test]
    fn target_retry_unknown_target_passes_authz_then_errors() {
        let st = state_with(Some("dev"));
        let r = post(
            &st,
            "/designer/v1/targets/01ZZZZZZZZZZZZZZZZZZZZZZZZ/retry",
            Role::Curator,
            "{}",
        );
        assert_eq!(r.status, 409, "{:?}", r.body);
    }

    // ---- candidate submit (the producer handoff) ----

    // A producer's staging dir: a complete recipe outside the data root,
    // which is where submit_candidate_into_closure insists it lives.
    fn staged_recipe(name: &str, version: &str) -> std::path::PathBuf {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_path_buf();
        std::mem::forget(dir);
        std::fs::write(
            p.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = 1\nlicense_hint = \"MIT\"\n"
            ),
        )
        .unwrap();
        p
    }

    fn create_closure(st: &ApiState, name: &str) {
        let path = format!("/designer/v1/closures/{name}/create");
        assert_eq!(post(st, &path, Role::Curator, "{}").status, 200);
    }

    fn submit_body(closure: &str, name: &str, dir: &std::path::Path) -> String {
        json!({
            "closure": closure,
            "name": name,
            "recipe_path": dir.display().to_string(),
            "upstream": "https://example.invalid/foo-2.0.tar.gz",
            "origin": "upstream-watcher",
        })
        .to_string()
    }

    #[test]
    fn candidate_submit_files_an_external_recipe_as_a_target() {
        let st = state_with_canonical("dev");
        create_closure(&st, "dev-bumps");
        let src = staged_recipe("foo", "2.0");

        let r = post(
            &st,
            "/designer/v1/candidates/submit",
            Role::Curator,
            &submit_body("dev-bumps", "foo", &src),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["closure"], json!("dev-bumps"));
        assert_eq!(r.body["name"], json!("foo"));
        assert_eq!(r.body["deduped"], json!(false));
        assert!(r.body["target_id"].as_str().is_some(), "{:?}", r.body);
    }

    /// The whole point of the content form, end to end: a recipe dir
    /// only the CALLER can see goes through the real client route and
    /// the real endpoint and lands as a filed target with its sidecars
    /// intact. designer-api never opens that directory -- under
    /// ProtectHome/PrivateTmp it could not -- so this is the path every
    /// agent-side submit takes.
    #[test]
    fn candidate_submit_files_a_caller_side_dir_through_the_real_route() {
        let st = state_with_canonical("dev");
        create_closure(&st, "dev-bumps");
        let src = staged_recipe("foo", "2.0");
        std::fs::create_dir_all(src.join("patches")).unwrap();
        std::fs::write(src.join("patches/0001-x.patch"), "--- a\n+++ b\n").unwrap();

        let call = crate::mcp_client::route(
            "candidate_submit",
            &json!({
                "closure": "dev-bumps",
                "name": "foo",
                "recipe_path": src.display().to_string(),
            }),
        )
        .unwrap();
        assert_eq!(call.path, "/designer/v1/candidates/submit");
        let body = call.body.unwrap();
        // The caller's path is resolved on the caller's side and never
        // reaches the server, which is the entire fix.
        assert!(body.get("recipe_path").is_none(), "{body}");

        let r = post(
            &st,
            "/designer/v1/candidates/submit",
            Role::Curator,
            &body.to_string(),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["deduped"], json!(false));
        assert!(r.body["target_id"].as_str().is_some(), "{:?}", r.body);

        let cand = std::path::PathBuf::from(r.body["candidate_dir"].as_str().unwrap());
        let toml = std::fs::read_to_string(cand.join("recipe.toml")).unwrap();
        assert!(toml.contains("version = \"2.0\""), "{toml}");
        assert_eq!(
            std::fs::read_to_string(cand.join("patches/0001-x.patch")).unwrap(),
            "--- a\n+++ b\n"
        );
    }

    /// The idempotency the watcher leans on: it re-submits after losing
    /// its own dedup state, and must not get a second target.
    #[test]
    fn candidate_submit_dedups_the_same_version_and_release() {
        let st = state_with_canonical("dev");
        create_closure(&st, "dev-bumps");
        let src = staged_recipe("foo", "2.0");
        let body = submit_body("dev-bumps", "foo", &src);

        let first = post(&st, "/designer/v1/candidates/submit", Role::Curator, &body);
        assert_eq!(first.status, 200, "{:?}", first.body);
        let second = post(&st, "/designer/v1/candidates/submit", Role::Curator, &body);
        assert_eq!(second.status, 200, "{:?}", second.body);
        assert_eq!(second.body["deduped"], json!(true));
        assert_eq!(second.body["target_id"], first.body["target_id"]);
    }

    #[test]
    fn candidate_submit_is_curator_gated() {
        let st = state_with_canonical("dev");
        let src = staged_recipe("foo", "2.0");
        let r = post(
            &st,
            "/designer/v1/candidates/submit",
            Role::Viewer,
            &submit_body("dev-bumps", "foo", &src),
        );
        assert_eq!(r.status, 403);
    }

    /// candidate_submit no longer auto-creates a closure, and the error
    /// has to say so rather than filing into nowhere.
    #[test]
    fn candidate_submit_refuses_a_missing_closure() {
        let st = state_with_canonical("dev");
        let src = staged_recipe("foo", "2.0");
        let r = post(
            &st,
            "/designer/v1/candidates/submit",
            Role::Curator,
            &submit_body("no-such-closure", "foo", &src),
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    #[test]
    fn candidate_submit_rejects_a_name_that_disagrees_with_the_recipe() {
        let st = state_with_canonical("dev");
        create_closure(&st, "dev-bumps");
        let src = staged_recipe("foo", "2.0");
        let r = post(
            &st,
            "/designer/v1/candidates/submit",
            Role::Curator,
            &submit_body("dev-bumps", "bar", &src),
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    // ---- rust-plan: metadata and lock in, never a tree.

    fn post_rust_plan(st: &ApiState, role: Role, body: &Value) -> HttpResponse {
        post(st, "/designer/v1/rust-plan", role, &body.to_string())
    }

    const PLANNED_META: &str = r#"{"workspace_root":"/w","packages":[{"name":"planned","version":"0.1.0",
      "id":"planned 0.1.0 (path+file:///w)","source":null,"manifest_path":"/w/Cargo.toml",
      "targets":[{"kind":["bin"],"name":"planned"}]}],"resolve":{"root":"planned 0.1.0 (path+file:///w)",
      "nodes":[{"id":"planned 0.1.0 (path+file:///w)","features":[],"deps":[]}]}}"#;

    /// designer-api holds no `DispatcherCtx` -- its dispatcher token is
    /// re-resolved per call, so a handle captured at startup would 401
    /// after a rotation. Without the fetcher on the context every mcp tool
    /// body reached over HTTP saw `topology: None` and only the target
    /// registry; `candidate_submit` and `rust_plan` both build their
    /// registry stack from it.
    #[test]
    fn the_http_context_carries_the_topology_fetcher() {
        let mut st = state_with_dirs(Some("dev"));
        {
            let j = st.journal();
            assert!(st.write_ctx(&j).topology().is_none());
        }
        st.topology_fetch = Some(std::sync::Arc::new(|| {
            Some(crate::decision::TopologyView { repos: Vec::new(), registries: Vec::new() })
        }));
        let j = st.journal();
        assert!(st.write_ctx(&j).topology().is_some());
    }

    #[test]
    fn rust_plan_is_submitter_gated() {
        let st = state_with_dirs(Some("dev"));
        let body = json!({ "metadata": PLANNED_META, "lock": "", "closure": "c", "registry": "dev" });
        assert_eq!(post_rust_plan(&st, Role::Viewer, &body).status, 403);
    }

    #[test]
    fn rust_plan_plans_from_metadata_and_lock() {
        let st = state_with_dirs(Some("dev"));
        let body = json!({ "metadata": PLANNED_META, "lock": "version = 4\n", "closure": "c", "registry": "dev" });
        let r = post_rust_plan(&st, Role::Submitter, &body);
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body["apply"], json!(false), "{}", r.body);
        assert!(r.body["digest"].as_str().is_some_and(|d| !d.is_empty()), "{}", r.body);
    }

    /// The server tree forms are gone: S1 of the 2026-10-05 review was cargo
    /// run here on a tree a Submitter supplied, by fetch or by a data-root path.
    #[test]
    fn rust_plan_refuses_every_server_side_tree_argument() {
        let st = state_with_dirs(Some("dev"));
        let root = st.data_dirs.as_ref().unwrap().root.clone();
        for field in ["app_dir", "app_lock", "app_subdir"] {
            let mut body = json!({ "metadata": PLANNED_META, "lock": "", "closure": "c", "registry": "dev" });
            body[field] = json!(root.to_str().unwrap());
            let r = post_rust_plan(&st, Role::Submitter, &body);
            assert_eq!(r.status, 400, "{}", r.body);
            let e = r.body["error"].as_str().unwrap_or_default().to_string();
            assert!(e.contains(field) && e.contains("caller's side"), "{e}");
        }
        assert!(!root.join("app-stage").exists());
    }

    // ---- seed-from-url (validation/auth; the fetch happy path needs
    // network and is exercised live) ----

    #[test]
    fn seed_from_url_is_curator_gated() {
        let st = state_with_canonical("dev");
        let r = post(
            &st,
            "/designer/v1/recipes/seed-from-url",
            Role::Viewer,
            r#"{"name":"foo","url":"https://x/foo-1.tar.gz","license_hint":"MIT"}"#,
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn seed_from_url_requires_url_and_license() {
        let st = state_with_canonical("dev");
        let no_url = post(
            &st,
            "/designer/v1/recipes/seed-from-url",
            Role::Curator,
            r#"{"name":"foo","license_hint":"MIT"}"#,
        );
        assert_eq!(no_url.status, 400, "{:?}", no_url.body);
        let no_lic = post(
            &st,
            "/designer/v1/recipes/seed-from-url",
            Role::Curator,
            r#"{"name":"foo","url":"https://x/foo-1.tar.gz"}"#,
        );
        assert_eq!(no_lic.status, 400, "{:?}", no_lic.body);
    }

    #[test]
    fn read_body_caps_size_and_refuses_bad_utf8() {
        let status = |r: Result<String, HttpResponse>| r.err().map(|e| e.status);
        assert_eq!(read_body(&b"{}"[..], 4).ok().as_deref(), Some("{}"));
        assert_eq!(read_body(&b"abcd"[..], 4).ok().as_deref(), Some("abcd"));
        assert_eq!(status(read_body(&b"abcde"[..], 4)), Some(413));
        assert_eq!(status(read_body(&b"\xff\xfe"[..], 4)), Some(400));
    }

    #[test]
    fn names_that_are_not_one_path_segment_are_refused() {
        let st = state_with_dirs(Some("dev"));
        let dirs = st.data_dirs.clone().unwrap();
        for bad in ["../x", "/abs", "a/b", ".."] {
            for closure in [None, Some("ok")] {
                let mut body = json!({"name": bad, "url": "file:///nonexistent", "license_hint": "MIT"});
                if let Some(c) = closure {
                    body["closure"] = json!(c);
                }
                let r = post(&st, "/designer/v1/recipes/seed-from-url", Role::Curator, &body.to_string());
                assert_eq!(r.status, 400, "seed {bad:?} {closure:?}: {:?}", r.body);
                let r = post(&st, "/designer/v1/recipes/redo", Role::Curator, &body.to_string());
                assert_eq!(r.status, 400, "redo {bad:?} {closure:?}: {:?}", r.body);
            }
        }
        let r = post(&st, "/designer/v1/closures/../create", Role::Curator, "{}");
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(st.journal().closure_by_name("..").unwrap().is_none());
        assert!(st.journal().closure_by_name("ok").unwrap().is_none());
        let stray = std::fs::read_dir(&dirs.candidates).map(|d| d.count()).unwrap_or(0);
        assert_eq!(stray, 0, "a refused name created a candidate dir");
    }

    #[test]
    fn seed_from_url_gpg_files_a_candidate_and_records_the_attestation() {
        use crate::recipe_gen::tests::{make_test_key, sign_detached};
        let st = state_with_dirs(Some("dev"));
        let tmp = tempfile::tempdir().unwrap();
        let body = b"signed tarball bytes\n";
        let src = tmp.path().join("foo-1.0.tar.gz");
        std::fs::write(&src, body).unwrap();
        let (signer, armored) = make_test_key();
        let sig = tmp.path().join("foo-1.0.tar.gz.sig");
        std::fs::write(&sig, sign_detached(&signer, body)).unwrap();
        let req = json!({
            "name": "foo",
            "url": format!("file://{}", src.display()),
            "license_hint": "MIT",
            "version": "1.0",
            "verify": "gpg",
            "pubkey": armored,
            "sig_url": format!("file://{}", sig.display()),
            "homepage": "https://example.org/foo",
        });
        let r = post(&st, "/designer/v1/recipes/seed-from-url", Role::Curator, &req.to_string());
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["closure"], "web-new-foo");
        assert_eq!(r.body["name"], "foo");
        let sha = r.body["sha256"].as_str().unwrap().to_string();
        assert_eq!(sha.len(), 64);
        assert!(r.body["target_id"].as_str().is_some_and(|t| !t.is_empty()));
        let dir = std::path::PathBuf::from(r.body["candidate_dir"].as_str().unwrap());
        let recipe = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        assert!(recipe.contains("https://example.org/foo"), "{recipe}");
        assert!(dir.join("upstream-key.asc").is_file());

        let j = st.journal();
        let att = j.attestation_by_sha256(&sha).unwrap().expect("attestation recorded");
        assert_eq!(att.verified_by, "gpg");
        assert_eq!(att.target_id, None);
        assert!(j.closure_by_name("web-new-foo").unwrap().is_some());
        drop(j);

        let blank = json!({
            "name": "foo", "url": "file:///nonexistent", "license_hint": "MIT",
            "verify": "gpg", "pubkey": "   ",
        });
        let r = post(&st, "/designer/v1/recipes/seed-from-url", Role::Curator, &blank.to_string());
        assert_eq!(r.status, 400, "{:?}", r.body);

        let wrong = json!({
            "name": "bar", "url": format!("file://{}", src.display()), "license_hint": "MIT",
            "verify": "gpg", "pubkey": make_test_key().1,
            "sig_url": format!("file://{}", sig.display()),
        });
        let r = post(&st, "/designer/v1/recipes/seed-from-url", Role::Curator, &wrong.to_string());
        assert_eq!(r.status, 422, "{:?}", r.body);
        assert!(st.journal().closure_by_name("web-new-bar").unwrap().is_none());
    }

    #[test]
    fn seed_from_url_rejects_bad_verify_before_fetching() {
        let st = state_with_canonical("dev");
        let bogus = post(
            &st,
            "/designer/v1/recipes/seed-from-url",
            Role::Curator,
            r#"{"name":"foo","url":"https://x/foo-1.tar.gz","license_hint":"MIT","verify":"bogus"}"#,
        );
        assert_eq!(bogus.status, 400, "{:?}", bogus.body);
        let gpg_no_key = post(
            &st,
            "/designer/v1/recipes/seed-from-url",
            Role::Curator,
            r#"{"name":"foo","url":"https://x/foo-1.tar.gz","license_hint":"MIT","verify":"gpg"}"#,
        );
        assert_eq!(gpg_no_key.status, 400, "{:?}", gpg_no_key.body);
    }

    // ---- completions ----

    fn complete_labels(body: &Value) -> Vec<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["label"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn complete_offers_spdx_in_license_hint() {
        let st = state_with_canonical("dev");
        let toml = "[recipe]\nlicense_hint = \"\"\n";
        let r = post(
            &st,
            "/designer/v1/recipes/complete",
            Role::Viewer,
            &json!({ "toml": toml, "line": 2 }).to_string(),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        let labels = complete_labels(&r.body);
        assert!(labels.contains(&"MIT".to_string()), "{labels:?}");
        assert!(labels.contains(&"Apache-2.0".to_string()), "{labels:?}");
    }

    #[test]
    fn complete_offers_recipe_names_in_build_deps() {
        let st = state_with_canonical("dev");
        let toml = "[build_deps]\nneeded = [\n  \"\",\n]\n";
        let r = post(
            &st,
            "/designer/v1/recipes/complete",
            Role::Viewer,
            &json!({ "toml": toml, "line": 3 }).to_string(),
        );
        // `foo` is the recipe state_with_canonical plants under recipes/.
        assert!(complete_labels(&r.body).contains(&"foo".to_string()), "{:?}", r.body);
    }

    #[test]
    fn complete_is_empty_outside_a_known_context() {
        let st = state_with_canonical("dev");
        let toml = "[recipe]\nname = \"x\"\n";
        let r = post(
            &st,
            "/designer/v1/recipes/complete",
            Role::Viewer,
            &json!({ "toml": toml, "line": 2 }).to_string(),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert!(complete_labels(&r.body).is_empty(), "{:?}", r.body);
    }

    #[test]
    fn candidate_files_unknown_closure_is_404() {
        let st = state_with_canonical("dev");
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let g = handle_request(
            &st,
            "GET",
            "/designer/v1/candidates/ghost/foo/files",
            Some(&format!("Bearer {tok}")),
            "",
        );
        assert_eq!(g.status, 404, "{:?}", g.body);
    }

    #[test]
    fn recipes_lint_materializes_files_so_patch_blob_resolves() {
        let st = state_with(Some("dev"));
        let recipe = format!("{MIN_RECIPE}\n[[patch]]\nfile = \"fix.patch\"\n");
        // Without the blob, L1 fires.
        let bare = post(&st, "/designer/v1/recipes/lint", Role::Viewer, &json!({ "toml": recipe }).to_string());
        assert!(codes(&bare.body).contains(&"patch-missing".to_string()), "{:?}", bare.body);
        // Supplying the sibling blob clears it.
        let with_blob = post(
            &st,
            "/designer/v1/recipes/lint",
            Role::Viewer,
            &json!({ "toml": recipe, "files": [{ "name": "patches/fix.patch", "text": "x" }] }).to_string(),
        );
        assert!(!codes(&with_blob.body).contains(&"patch-missing".to_string()), "{:?}", with_blob.body);
    }

    #[test]
    fn query_param_reads_keys_and_decodes_plus() {
        assert_eq!(query_param("/x?a=1&b=2", "b").as_deref(), Some("2"));
        assert_eq!(query_param("/x?state=needs+review", "state").as_deref(), Some("needs review"));
        assert_eq!(query_param("/x", "a"), None);
        assert_eq!(query_param("/x?a=1", "b"), None);
    }

    #[test]
    fn query_param_percent_decodes() {
        assert_eq!(query_param("/x?closure=foo%2Dbar", "closure").as_deref(), Some("foo-bar"));
        assert_eq!(query_param("/x?path=src%2Fa%20b.c", "path").as_deref(), Some("src/a b.c"));
        assert_eq!(query_param("/x?p=a%2Bb", "p").as_deref(), Some("a+b"));
        assert_eq!(query_param("/x?p=%zz%4", "p").as_deref(), Some("%zz%4"));
        assert_eq!(query_param("/x?p=%ff", "p").as_deref(), Some("%ff"));
    }

    const READ_COLLECTIONS: &[&str] = &[
        "/designer/v1/closures",
        "/designer/v1/proposals",
        "/designer/v1/blocks",
    ];

    #[test]
    fn read_collections_require_a_token() {
        let st = state_with(Some("dev"));
        for path in READ_COLLECTIONS {
            let r = handle_request(&st, "GET", path, None, "");
            assert_eq!(r.status, 401, "{path} unauthenticated: {:?}", r.body);
        }
    }

    #[test]
    fn read_collections_answer_a_viewer_token() {
        let st = state_with(Some("dev"));
        for path in READ_COLLECTIONS {
            let r = get(&st, path, Role::Viewer);
            assert_eq!(r.status, 200, "{path}: {:?}", r.body);
        }
    }

    #[test]
    fn read_items_require_a_token_and_route_to_the_tool() {
        let st = state_with(Some("dev"));
        let items = [
            "/designer/v1/closures/nope",
            "/designer/v1/proposals/nope",
            "/designer/v1/blocks/nope",
            "/designer/v1/targets/nope",
            "/designer/v1/attempts/nope",
            "/designer/v1/attempts/nope/log",
        ];
        for path in items {
            assert_eq!(
                handle_request(&st, "GET", path, None, "").status,
                401,
                "{path} unauthenticated"
            );
            // Routed and executed: the tool reports a missing row rather
            // than the router reporting an unknown path.
            let r = get(&st, path, Role::Viewer);
            assert_ne!(r.status, 404, "{path} did not route: {:?}", r.body);
        }
    }

    #[test]
    fn journal_query_refuses_a_writing_statement() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/journal/query",
            Some(&format!("Bearer {tok}")),
            &json!({ "sql": "DELETE FROM closures" }).to_string(),
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(
            r.body["error"].as_str().unwrap().contains("read-only"),
            "{:?}",
            r.body
        );
    }

    #[test]
    fn journal_query_runs_a_select_for_a_viewer() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/journal/query",
            Some(&format!("Bearer {tok}")),
            &json!({ "sql": "SELECT name FROM closures" }).to_string(),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
    }

    /// S5 of the 2026-10-05 designer review: a Viewer's query used to hold
    /// the journal mutex, and so every write, for its whole 2 s budget.
    #[test]
    fn a_long_journal_query_does_not_hold_the_journal() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let sql = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) \
                   SELECT count(*) FROM c";
        std::thread::scope(|s| {
            let query = s.spawn(|| {
                handle_request(
                    &st,
                    "POST",
                    "/designer/v1/journal/query",
                    Some(&format!("Bearer {tok}")),
                    &json!({ "sql": sql }).to_string(),
                )
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            let started = std::time::Instant::now();
            {
                let journal = st.journal();
                let tx = journal.write_tx().unwrap();
                tx.execute("CREATE TABLE s5_probe(x)", []).unwrap();
                tx.commit().unwrap();
            }
            let waited = started.elapsed();
            let r = query.join().unwrap();
            assert_eq!(r.status, 400, "the runaway query should hit its budget: {:?}", r.body);
            assert!(waited < std::time::Duration::from_millis(500), "a write waited {waited:?}");
        });
    }

    #[test]
    fn journal_query_requires_a_token() {
        let st = state_with(Some("dev"));
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/journal/query",
            None,
            &json!({ "sql": "SELECT 1" }).to_string(),
        );
        assert_eq!(r.status, 401, "{:?}", r.body);
    }

    fn post_as(st: &ApiState, path: &str, role: Role, sub: &str, body: &Value) -> HttpResponse {
        let tok = token(role, sub, Scope::unrestricted());
        handle_request(st, "POST", path, Some(&format!("Bearer {tok}")), &body.to_string())
    }

    #[test]
    fn target_abandon_is_curator_gated() {
        let st = state_with(Some("dev"));
        let path = "/designer/v1/targets/nope/abandon";
        let body = json!({ "reason": "upstream is dead" });
        assert_eq!(
            handle_request(&st, "POST", path, None, &body.to_string()).status,
            401
        );
        assert_eq!(post_as(&st, path, Role::Viewer, "v", &body).status, 403);
        // Curator passes authz and reaches the tool, which reports the
        // missing target rather than the router reporting a bad path.
        let r = post_as(&st, path, Role::Curator, "c", &body);
        assert_ne!(r.status, 404, "{:?}", r.body);
        assert_ne!(r.status, 403, "{:?}", r.body);
    }

    // A target whose promotion proposal is still pending, so abandoning
    // it withdraws that proposal and records who did it.
    fn seed_proposed_member(st: &ApiState, closure: &str, name: &str) -> TargetId {
        use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};
        let j = st.journal();
        let c = j
            .insert_closure(&NewClosure { name: closure.into(), spec_path: "/x".into() })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: name.into(),
                upstream: String::new(),
                topo_rank: 0,
                recipe_path: None,
            })
            .unwrap();
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.propose_promotion(&NewProposal {
            target_id: t.clone(),
            winning_attempt_id: a,
            rationale: "x".into(),
        })
        .unwrap();
        j.advance_target_state(&t, crate::model::TargetState::Proposed).unwrap();
        t
    }

    #[test]
    fn target_abandon_records_the_token_sub_not_the_body() {
        let st = state_with(Some("dev"));
        let tid = seed_proposed_member(&st, "c1", "zlib");
        let r = post_as(
            &st,
            &format!("/designer/v1/targets/{}/abandon", tid.as_str()),
            Role::Curator,
            "real-curator",
            &json!({ "reason": "dead", "resolved_by": "attacker" }),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);

        let j = st.journal();
        let who: String = j
            .conn()
            .query_row(
                "SELECT decided_by FROM proposals WHERE state = 'withdrawn'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(who, "real-curator");
    }

    #[test]
    fn attach_upstream_needs_a_submitter() {
        let st = state_with(Some("dev"));
        let path = "/designer/v1/targets/nope/attach-upstream";
        let body = json!({
            "upstream_url": "https://example.invalid/zlib-1.3.tar.gz",
            "license_hint": "Zlib",
        });
        assert_eq!(
            handle_request(&st, "POST", path, None, &body.to_string()).status,
            401
        );
        assert_eq!(post_as(&st, path, Role::Viewer, "v", &body).status, 403);
        let r = post_as(&st, path, Role::Curator, "c", &body);
        assert_ne!(r.status, 404, "{:?}", r.body);
        assert_ne!(r.status, 403, "{:?}", r.body);
    }

    #[test]
    fn attach_upstream_refuses_non_http_urls() {
        let st = state_with(Some("dev"));
        let mine = seed_proposed_member(&st, "mine", "bar");
        st.journal().claim_closure("mine", "agent").unwrap();
        let path = format!("/designer/v1/targets/{mine}/attach-upstream");
        let https = "https://127.0.0.1:1/bar-1.0.tar.gz";
        for (url, sig) in [
            ("file:///etc/passwd", None),
            ("ftp://example.invalid/bar-1.0.tar.gz", None),
            (https, Some("file:///etc/passwd.sig")),
        ] {
            let mut body = json!({ "upstream_url": url, "license_hint": "MIT", "verify": "none" });
            if let Some(s) = sig {
                body["verify"] = json!("gpg");
                body["pubkey"] = json!("k");
                body["sig_url"] = json!(s);
            }
            let r = sub_post(&st, &path, "agent", body);
            assert_eq!(r.status, 400, "{url} {sig:?}: {:?}", r.body);
            assert!(r.body["error"].as_str().unwrap().contains("http:// or https://"), "{:?}", r.body);
        }
        let r = sub_post(
            &st,
            &path,
            "agent",
            json!({ "upstream_url": https, "license_hint": "MIT", "verify": "none" }),
        );
        assert!(!r.body["error"].as_str().unwrap_or("").contains("http:// or https://"), "{:?}", r.body);
    }

    #[test]
    fn attach_upstream_still_requires_a_license_hint() {
        let st = state_with(Some("dev"));
        let r = post_as(
            &st,
            "/designer/v1/targets/nope/attach-upstream",
            Role::Curator,
            "c",
            &json!({ "upstream_url": "https://example.invalid/x.tar.gz", "license_hint": "  " }),
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(
            r.body["error"].as_str().unwrap().contains("license_hint"),
            "{:?}",
            r.body
        );
    }

    /// Every tool the client advertises, routed and then actually sent
    /// to the endpoint that answers it. Catches the case where a tool's
    /// argument names are not the body the handler reads -- routing to
    /// the right path is not the same as sending the right fields, and
    /// recipe_lint (`text`/`path` vs `toml`) shipped broken because
    /// only the path was checked.
    #[test]
    fn every_routed_tool_sends_a_body_its_endpoint_accepts() {
        fn dummy_args(tool: &Value) -> Value {
            let mut args = serde_json::Map::new();
            if let Some(props) = tool
                .get("inputSchema")
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object)
            {
                for (k, spec) in props {
                    match spec.get("type").and_then(Value::as_str) {
                        Some("string") => {
                            let v = spec.get("enum").and_then(|e| e.get(0)).cloned();
                            args.insert(k.clone(), v.unwrap_or_else(|| json!("x")));
                        }
                        // See the note in mcp_client's twin of this helper.
                        Some("array") => {
                            args.insert(k.clone(), json!([]));
                        }
                        _ => {}
                    }
                }
            }
            Value::Object(args)
        }

        let st = state_with(Some("dev"));
        let tok = token(Role::Admin, "a", Scope::unrestricted());
        let listed = mcp_api_client::tools_list(&crate::mcp_client::surface());
        let tools = listed["tools"].as_array().unwrap();
        assert!(!tools.is_empty());
        for t in tools {
            let name = t["name"].as_str().unwrap();
            let call = match crate::mcp_client::route(name, &dummy_args(t)) {
                Ok(c) => c,
                Err(e) => panic!("{name} did not route: {e:?}"),
            };
            let body = call.body.as_ref().map(|b| b.to_string()).unwrap_or_default();
            let r = handle_request(
                &st,
                call.method,
                &call.path,
                Some(&format!("Bearer {tok}")),
                &body,
            );
            assert_ne!(r.status, 401, "{name}: {:?}", r.body);
            assert_ne!(r.status, 403, "{name}: {:?}", r.body);
            // A 404 for a row that does not exist is correct; a 404
            // from the router means the path is wrong.
            let err = r.body["error"].as_str().unwrap_or("");
            assert!(
                !err.contains("no such route"),
                "{name} -> {} {}: {err}",
                call.method,
                call.path
            );
            assert!(
                !err.contains("missing required"),
                "{name} -> {} {}: {err}",
                call.method,
                call.path
            );
        }
    }

    /// recipe_lint's advertised result is `{source, clean, diff,
    /// canonical}` plus `{diagnostics, lint_clean}`. The endpoint used
    /// to return diagnostics alone, so a caller lost the format half
    /// entirely and every recipe looked format-clean. Accepting the
    /// request is not the same as answering it.
    fn floor_state() -> ApiState {
        let mut st = state_with(Some("dev"));
        st.floor_fetch = Some(std::sync::Arc::new(|repo: Option<&str>| {
            Ok(crate::dispatcher::BuildFloor {
                buildroot_repo: repo.map(str::to_string),
                base: vec![crate::dispatcher::FloorEntry {
                    entry: "bison".into(),
                    package: "bison".into(),
                    subpkgs: vec!["bin".into(), "data".into(), "lib".into()],
                }],
                chain_subpkgs: [("bison".to_string(), vec!["bin".to_string()])].into_iter().collect(),
                ..Default::default()
            })
        }));
        st
    }

    #[test]
    fn build_floor_passes_the_repo_through_to_the_fetcher() {
        let st = floor_state();
        let r = get(&st, "/designer/v1/build-floor?repo=Common-dev", Role::Viewer);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["buildroot_repo"], "Common-dev");
        assert_eq!(r.body["restating_adds"]["bison"], "");
        let r = get(&state_with(Some("dev")), "/designer/v1/build-floor", Role::Viewer);
        assert_ne!(r.status, 200, "no fetcher means no floor: {:?}", r.body);
    }

    #[test]
    fn build_floor_full_returns_the_uncompacted_view_for_the_cli() {
        let r = get(&floor_state(), "/designer/v1/build-floor?full=1", Role::Viewer);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let floor: crate::dispatcher::BuildFloor = serde_json::from_value(r.body.clone()).unwrap();
        assert_eq!(floor.base[0].package, "bison");
        assert_eq!(floor.chain_subpkgs["bison"], vec!["bin"]);
    }

    #[test]
    fn recipe_lint_flags_a_restated_floor_tool() {
        let st = floor_state();
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let toml = "[recipe]\nname = \"x\"\n\n[build_deps]\nhost_only = [\"bison\"]\n";
        let r = handle_request(
            &st,
            "POST",
            "/designer/v1/recipes/lint",
            Some(&format!("Bearer {tok}")),
            &json!({ "toml": toml }).to_string(),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        let codes: Vec<&str> = r.body["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["code"].as_str().unwrap())
            .collect();
        assert!(codes.contains(&"deps-restates-floor"), "{codes:?}");
    }

    #[test]
    fn recipe_lint_returns_the_whole_documented_result() {
        let st = state_with(Some("dev"));
        let tok = token(Role::Viewer, "v", Scope::unrestricted());
        let lint = |body: Value| {
            handle_request(
                &st,
                "POST",
                "/designer/v1/recipes/lint",
                Some(&format!("Bearer {tok}")),
                &body.to_string(),
            )
        };

        // Already canonical: clean, empty diff, canonical echoes back.
        let canonical = "[recipe]\nname = \"zlib\"\n";
        let r = lint(json!({ "toml": canonical, "source": "text" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        for k in ["source", "clean", "diff", "canonical", "diagnostics", "lint_clean"] {
            assert!(r.body.get(k).is_some(), "missing {k}: {:?}", r.body);
        }
        assert_eq!(r.body["source"], "text");
        assert_eq!(r.body["clean"], true, "{:?}", r.body);
        assert_eq!(r.body["canonical"], canonical);

        // Not canonical: the caller learns so from `clean` and `diff`,
        // not only from an info diagnostic.
        let messy = "[recipe]\nname   =    \"zlib\"\n";
        let r = lint(json!({ "toml": messy }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["clean"], false, "{:?}", r.body);
        assert!(!r.body["diff"].as_str().unwrap_or("").is_empty(), "{:?}", r.body);
        assert_eq!(r.body["canonical"], canonical);
        // `source` is the caller's fact; absent when it does not send one.
        assert!(r.body.get("source").is_none(), "{:?}", r.body);

        // Unparseable: still answers, and says it is not clean.
        let r = lint(json!({ "toml": "this is not toml =" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["lint_clean"], false, "{:?}", r.body);
    }

    // ---- submitter role and closure ownership (docs/design/rbac.md) ----

    fn sub_post(st: &ApiState, path: &str, sub: &str, body: Value) -> HttpResponse {
        post_as(st, path, Role::Submitter, sub, &body)
    }

    fn owner(st: &ApiState, closure: &str) -> Option<String> {
        st.journal().closure_by_name(closure).unwrap().unwrap().created_by
    }

    fn pending_proposal_of(st: &ApiState, t: &TargetId) -> crate::id::ProposalId {
        let all = st
            .journal()
            .list_proposals_by_state(crate::model::ProposalState::Pending)
            .unwrap();
        all.into_iter().find(|p| &p.target_id == t).unwrap().id
    }

    #[test]
    fn a_submitter_creates_a_closure_and_drives_it() {
        let st = state_with(Some("dev"));
        let c = "/designer/v1/closures/agent-fix";
        let r = sub_post(&st, &format!("{c}/create"), "agent", json!({}));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(owner(&st, "agent-fix").as_deref(), Some("agent"));
        assert_eq!(sub_post(&st, &format!("{c}/resume"), "agent", json!({})).status, 200);
        assert_eq!(sub_post(&st, &format!("{c}/pause"), "agent", json!({})).status, 200);
        let r = sub_post(&st, &format!("{c}/abandon"), "agent", json!({ "reason": "done" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_ne!(sub_post(&st, &format!("{c}/reap"), "agent", json!({})).status, 403);
    }

    #[test]
    fn a_submitter_cannot_touch_another_owners_closure() {
        let st = state_with(Some("dev"));
        let r = sub_post(&st, "/designer/v1/closures/mine/create", "agent", json!({}));
        assert_eq!(r.status, 200);
        let r = sub_post(&st, "/designer/v1/closures/mine/resume", "other", json!({}));
        assert_eq!(r.status, 403);
        let msg = r.body["error"].to_string();
        assert!(msg.contains("agent"), "the refusal names the owner: {msg}");
        let r = sub_post(&st, "/designer/v1/closures/mine/abandon", "other", json!({ "reason": "x" }));
        assert_eq!(r.status, 403);
    }

    #[test]
    fn a_curator_created_closure_is_stamped_and_closed_to_submitters() {
        let st = state_with(Some("dev"));
        let r = post_as(&st, "/designer/v1/closures/c1/create", Role::Curator, "sofar", &json!({}));
        assert_eq!(r.status, 200);
        assert_eq!(owner(&st, "c1").as_deref(), Some("sofar"));
        assert_eq!(r.body["closure"]["created_by"], "sofar");
        let r = sub_post(&st, "/designer/v1/closures/c1/resume", "agent", json!({}));
        assert_eq!(r.status, 403);
    }

    #[test]
    fn an_unowned_closure_is_curator_only() {
        let st = state_with(Some("dev"));
        seed_closure_row(&st, "legacy");
        let r = sub_post(&st, "/designer/v1/closures/legacy/pause", "agent", json!({}));
        assert_eq!(r.status, 403);
        assert!(r.body["error"].to_string().contains("no recorded creator"), "{:?}", r.body);
        let r = post_as(&st, "/designer/v1/closures/legacy/pause", Role::Curator, "sofar", &json!({}));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(owner(&st, "legacy"), None, "an existing closure is never claimed");
    }

    #[test]
    fn a_forced_abandon_needs_a_curator_even_for_the_owner() {
        let st = state_with(Some("dev"));
        sub_post(&st, "/designer/v1/closures/mine/create", "agent", json!({}));
        let path = "/designer/v1/closures/mine/abandon";
        let r = sub_post(&st, path, "agent", json!({ "reason": "x", "force": true }));
        assert_eq!(r.status, 403);
        let r = sub_post(&st, path, "agent", json!({ "reason": "x" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
    }

    #[test]
    fn a_submitter_withdraws_its_own_proposal_and_decides_nothing() {
        let st = state_with(Some("dev"));
        let t = seed_proposed_member(&st, "mine", "foo");
        st.journal().claim_closure("mine", "agent").unwrap();
        let pid = pending_proposal_of(&st, &t);
        let path = format!("/designer/v1/proposals/{pid}/decide");
        for verb in ["approve", "reject"] {
            let r = sub_post(&st, &path, "agent", json!({ "decision": verb }));
            assert_eq!(r.status, 403, "{verb}: {:?}", r.body);
        }
        let r = sub_post(&st, &path, "other", json!({ "decision": "withdraw" }));
        assert_eq!(r.status, 403);
        let r = sub_post(&st, &path, "agent", json!({ "decision": "withdraw" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["state"], "withdrawn");
    }

    #[test]
    fn a_submitter_cannot_withdraw_a_proposal_in_an_unowned_closure() {
        let st = state_with(Some("dev"));
        let t = seed_proposed_member(&st, "bumps", "foo");
        let pid = pending_proposal_of(&st, &t);
        let r = sub_post(
            &st,
            &format!("/designer/v1/proposals/{pid}/decide"),
            "agent",
            json!({ "decision": "withdraw" }),
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn target_writes_follow_the_targets_closure() {
        let st = state_with(Some("dev"));
        let theirs = seed_proposed_member(&st, "bumps", "foo");
        let mine = seed_proposed_member(&st, "mine", "bar");
        st.journal().claim_closure("mine", "agent").unwrap();
        let retry = |t: &TargetId| {
            sub_post(&st, &format!("/designer/v1/targets/{t}/retry"), "agent", json!({}))
        };
        assert_eq!(retry(&theirs).status, 403);
        assert_ne!(retry(&mine).status, 403);
        let r = sub_post(
            &st,
            &format!("/designer/v1/targets/{theirs}/attach-upstream"),
            "agent",
            json!({ "url": "https://example.com/foo.tar.gz" }),
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn block_resolve_follows_ownership_and_abandon_needs_a_curator() {
        use crate::model::BlockKind;
        use crate::rows::NewBlock;
        let st = state_with(Some("dev"));
        let theirs = seed_proposed_member(&st, "bumps", "foo");
        let mine = seed_proposed_member(&st, "mine", "bar");
        st.journal().claim_closure("mine", "agent").unwrap();
        let block = |t: &TargetId| {
            st.journal()
                .open_block(&NewBlock {
                    target_id: Some(t.clone()),
                    closure_id: None,
                    kind: BlockKind::DepCycle,
                    summary: "s".into(),
                    detail: "d".into(),
                    attempts_ladder: "[]".into(),
                    waiting_for_target_id: None,
                })
                .unwrap()
        };
        let (b_theirs, b_mine) = (block(&theirs), block(&mine));
        let resolve = |b: &BlockId, body: Value| {
            sub_post(&st, &format!("/designer/v1/blocks/{b}/resolve"), "agent", body)
        };
        assert_eq!(resolve(&b_theirs, json!({ "instruction": "retry" })).status, 403);
        let r = resolve(&b_mine, json!({ "instruction": "abandon", "reason": "x" }));
        assert_eq!(r.status, 403);
        assert_ne!(resolve(&b_mine, json!({ "instruction": "retry" })).status, 403);
    }

    #[test]
    fn block_resolve_parses_each_instruction_and_attributes_the_token_sub() {
        use crate::model::BlockKind;
        use crate::rows::NewBlock;
        let st = state_with(Some("dev"));
        let t = seed_proposed_member(&st, "bumps", "foo");
        let block = || {
            st.journal()
                .open_block(&NewBlock {
                    target_id: Some(t.clone()),
                    closure_id: None,
                    kind: BlockKind::DepCycle,
                    summary: "s".into(),
                    detail: "d".into(),
                    attempts_ladder: "[]".into(),
                    waiting_for_target_id: None,
                })
                .unwrap()
        };
        let resolve = |b: &BlockId, role: Role, body: Value| {
            post_as(&st, &format!("/designer/v1/blocks/{b}/resolve"), role, "cur", &body)
        };

        let b = block();
        assert_eq!(
            handle_request(&st, "POST", &format!("/designer/v1/blocks/{b}/resolve"), None, "{}").status,
            401
        );
        assert_eq!(resolve(&b, Role::Viewer, json!({ "instruction": "retry" })).status, 403);
        for bad in [
            json!({}),
            json!({ "instruction": "bogus" }),
            json!({ "instruction": "try_mutation" }),
            json!({ "instruction": "abandon" }),
        ] {
            let r = resolve(&b, Role::Curator, bad.clone());
            assert_eq!(r.status, 400, "{bad}: {:?}", r.body);
        }
        let r = resolve(&b, Role::Curator, json!({ "instruction": "retry", "actor": "spoofed" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["resolution"], "retry");
        assert_eq!(r.body["resolved_by"], "cur");
        assert_eq!(r.body["target_snapshot"]["id"], json!(t.as_str()));

        let b = block();
        let r = resolve(&b, Role::Curator, json!({ "instruction": "try_mutation", "mutation": "m1" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["resolution"], "try_mutation: m1");

        let b = block();
        let r = resolve(&b, Role::Curator, json!({ "instruction": "abandon", "reason": "dead" }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["resolved_by"], "cur");
        assert_eq!(r.body["target_snapshot"]["state"], "abandoned");
    }

    #[test]
    fn candidate_save_into_an_unowned_closure_is_refused() {
        let st = state_with(Some("dev"));
        seed_proposed_member(&st, "bumps", "foo");
        let r = sub_post(
            &st,
            "/designer/v1/candidates/bumps/foo/save",
            "agent",
            json!({ "files": { "recipe.toml": "x" } }),
        );
        assert_eq!(r.status, 403, "{:?}", r.body);
    }

    #[test]
    fn a_submitter_redo_claims_the_default_closure() {
        let st = state_with_canonical("dev");
        let body = json!({ "name": "foo" });
        let r = sub_post(&st, "/designer/v1/recipes/redo", "agent", body.clone());
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(owner(&st, "web-edit-foo").as_deref(), Some("agent"));
        let r = sub_post(&st, "/designer/v1/recipes/redo", "other", body);
        assert_eq!(r.status, 403);
    }

    #[test]
    fn decisions_stay_with_curators() {
        let st = state_with(Some("dev"));
        sub_post(&st, "/designer/v1/closures/mine/create", "agent", json!({}));
        for (path, body) in [
            ("/designer/v1/closures/mine/stage-mode", json!({ "enabled": false })),
            ("/designer/v1/closures/mine/flush", json!({})),
            ("/designer/v1/closures/mine/revert-staged", json!({})),
            ("/designer/v1/targets/t/abandon", json!({ "reason": "x" })),
            ("/designer/v1/targets/t/revert-accept", json!({})),
            ("/designer/v1/test-verdicts/t/decide", json!({})),
            ("/designer/v1/license-scans/l/resolve", json!({})),
        ] {
            assert_eq!(sub_post(&st, path, "agent", body).status, 403, "{path}");
        }
    }

    /// A log read must not hold the journal: a FIFO log blocks its open until
    /// a writer appears, and meanwhile the journal stays free for other routes.
    #[test]
    fn the_log_route_reads_the_file_without_the_journal_lock() {
        use crate::rows::{NewAttempt, NewClosure, NewTarget};
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("attempt.log");
        if !std::process::Command::new("mkfifo").arg(&log).status().is_ok_and(|s| s.success()) {
            return;
        }
        let st = std::sync::Arc::new(state_with(Some("dev")));
        let a = {
            let j = st.journal();
            let c = j.insert_closure(&NewClosure { name: "c".into(), spec_path: "/x".into() }).unwrap();
            let t = j
                .insert_target(&NewTarget {
                    closure_id: c,
                    name: "foo".into(),
                    upstream: String::new(),
                    topo_rank: 0,
                    recipe_path: None,
                })
                .unwrap();
            let a = j
                .insert_attempt(&NewAttempt {
                    target_id: t,
                    parent_id: None,
                    recipe_path: "/abs".into(),
                    mutation: "{}".into(),
                    budget_class: None,
                })
                .unwrap();
            j.attempt_finish(&a, crate::model::AttemptVerdict::FailCompile, None, Some(log.to_str().unwrap()))
                .unwrap();
            a
        };
        let reader = {
            let st = st.clone();
            std::thread::spawn(move || get(&st, &format!("/designer/v1/attempts/{a}/log?grep=boom"), Role::Viewer))
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        let free = st.journal.try_lock().is_ok();
        std::fs::write(&log, "boom\n").unwrap();
        let r = reader.join().unwrap();
        assert!(free, "the journal was held while the log was opened");
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["matches"], 1, "{:?}", r.body);
    }

    #[test]
    fn the_log_route_honours_its_bytes_query() {
        use crate::rows::{NewAttempt, NewClosure, NewTarget};
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("attempt.log");
        std::fs::write(&log, "x".repeat(20_000)).unwrap();
        let st = state_with(Some("dev"));
        let a = {
            let j = st.journal();
            let c = j
                .insert_closure(&NewClosure { name: "c".into(), spec_path: "/x".into() })
                .unwrap();
            let t = j
                .insert_target(&NewTarget {
                    closure_id: c,
                    name: "foo".into(),
                    upstream: String::new(),
                    topo_rank: 0,
                    recipe_path: None,
                })
                .unwrap();
            let a = j
                .insert_attempt(&NewAttempt {
                    target_id: t,
                    parent_id: None,
                    recipe_path: "/abs".into(),
                    mutation: "{}".into(),
                    budget_class: None,
                })
                .unwrap();
            j.attempt_finish(
                &a,
                crate::model::AttemptVerdict::FailCompile,
                None,
                Some(log.to_str().unwrap()),
            )
            .unwrap();
            a
        };
        let r = get(&st, &format!("/designer/v1/attempts/{a}/log?bytes=10000"), Role::Viewer);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["bytes_returned"], 10000, "{:?}", r.body);
    }
}
