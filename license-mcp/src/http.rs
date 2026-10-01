//! HTTP review surface over the license corpus: the `/license/v1/*`
//! endpoints dispatch-web proxies for the corpus-review SPA. Twin of
//! `designer-api`: the shared `uds-http` serve harness over a Unix
//! socket, RBAC-gated by the shared `dispatch-token` crate, with the
//! decision actor stamped from the verified token `sub` -- never the
//! request body.
//!
//! The corpus is global (not registry-scoped), so authorization checks
//! the role only (viewer to read, curator to promote/retire); no
//! registry/stage-repo scope target is passed.
//!
//! [`handle_request`] is pure (state + request -> response) so routing,
//! authz, and actor-stamping are testable without sockets.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use autobuilder_api::{Role, TokenClaims};
use dispatch_token::verify::{AuthorizationDecision, PasetoVerifier};
use serde_json::{Value, json};

use crate::aggregate::{AggregationPolicy, aggregate};
use crate::error::Error;
use crate::id::PatternId;
use crate::journal::{CustomStoreSnapshot, Journal};
use crate::model::PatternStatus;
use crate::rows::{NewScan, Pattern, PatternEvent};
use crate::scan::{
    DetectionSource, ScanReport, ScanStats, Submission, decode_submissions, merge_reports,
    scan_submissions,
};
use crate::TemplateStore;

/// hit_count gate for Proposed -> Curated: a pattern must have fired
/// on real scans before it graduates to curated.
const PROPOSED_TO_CURATED_MIN_HITS: i64 = 5;

/// Length of the snippet preview returned in list responses (the full
/// text comes back only from the per-pattern detail endpoint).
const SNIPPET_HEAD_CHARS: usize = 200;

/// Cap on concurrently-open scan sessions. A begin past the cap
/// evicts the oldest open session (sessions are short-lived; a
/// crashed client's leftover gets displaced rather than leaking).
const MAX_SCAN_SESSIONS: usize = 8;

/// One in-flight chunked scan. The custom-store snapshot is taken
/// at begin time so a whole session scans against one frozen
/// corpus (determinism); per-chunk results accumulate here and
/// nothing touches the journal until finish.
struct ScanSession {
    started_at: String,
    snapshot: CustomStoreSnapshot,
    spdx_by_template: HashMap<String, String>,
    /// Curator "no license" suppression set, frozen at begin
    /// alongside the corpus snapshot so the whole session scans
    /// against one consistent disposition state.
    excluded: std::collections::HashSet<String>,
    report: ScanReport,
}

/// Server state shared across worker threads.
pub struct ApiState {
    pub journal: Mutex<Journal>,
    pub verifier: PasetoVerifier,
    /// Tier-2 templates: the bundled corpus, plus -- when the
    /// operator ran `make license-corpus` -- every official SPDX
    /// reference text from the on-disk reference dir.
    pub builtin_store: TemplateStore,
    /// Every reference body the picker can offer, scored but never
    /// used for a verdict: the tier-2 set plus the SPDX *exception*
    /// texts the scan store deliberately drops, held match-data-only.
    /// Empty until a caller supplies one -- the ranking endpoint then
    /// falls back to `builtin_store`.
    pub ranking_store: TemplateStore,
    /// `<data-dir>/reference/` holding `<SPDX-id>.txt` bodies
    /// (the `make license-corpus` assets). Serves the
    /// compare-and-book picker beyond the bundled set.
    pub reference_dir: Option<std::path::PathBuf>,
    sessions: Mutex<HashMap<String, ScanSession>>,
}

impl ApiState {
    pub fn new(journal: Journal, verifier: PasetoVerifier, builtin_store: TemplateStore) -> Self {
        ApiState {
            journal: Mutex::new(journal),
            verifier,
            builtin_store,
            ranking_store: TemplateStore::empty(),
            reference_dir: None,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_reference_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.reference_dir = Some(dir.into());
        self
    }

    pub fn with_ranking_store(mut self, store: TemplateStore) -> Self {
        self.ranking_store = store;
        self
    }

    /// The store the reference picker ranks against: the dedicated
    /// ranking store when one was built, else the scan store (tests
    /// and any caller that skipped the second load).
    fn picker_store(&self) -> &TemplateStore {
        if self.ranking_store.is_empty() {
            &self.builtin_store
        } else {
            &self.ranking_store
        }
    }

    /// Acquire the single-writer journal, recovering from a poisoned
    /// lock rather than panicking (mirrors designer-api): a panic in a
    /// prior handler would otherwise take the whole worker pool down,
    /// and the journal's writes are individually transactional.
    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, ScanSession>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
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

/// Route + authorize + dispatch one request. Pure: no sockets, no
/// globals. `auth_header` is the raw `Authorization` value (may carry
/// the `Bearer ` prefix). `path` may carry a query string; only
/// `GET /unknowns/groups` reads one (`?limit=`), and every other route
/// ignores it.
pub fn handle_request(
    state: &ApiState,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: &str,
) -> HttpResponse {
    let path_only = path.split('?').next().unwrap_or(path);
    let trimmed = path_only.trim_end_matches('/');
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();

    // Unauthenticated liveness probe.
    if method == "GET" && segs == ["license", "v1", "healthz"] {
        return HttpResponse::ok(json!({ "status": "ok" }));
    }

    if segs.len() < 2 || segs[0] != "license" || segs[1] != "v1" {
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
        ("GET", ["corpus_stats"]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| corpus_stats(st))
        }
        ("GET", ["patterns"]) => {
            let status = query_param(path, "status");
            guarded(state, auth_header, Role::Viewer, move |_c, st| patterns_list(st, status))
        }
        ("GET", ["patterns", id]) => guarded(state, auth_header, Role::Viewer, |_c, st| {
            pattern_detail(st, id)
        }),
        ("GET", ["scans", id]) => guarded(state, auth_header, Role::Viewer, |_c, st| {
            scan_detail(st, id)
        }),
        ("GET", ["reference"]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| reference_list(st))
        }
        ("GET", ["reference", id]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| reference_detail(st, id))
        }
        ("POST", ["reference", "rank"]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| {
                reference_rank(st, &body_json)
            })
        }
        ("POST", ["patterns", id, "promote"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                pattern_promote(st, claims, id, &body_json)
            })
        }
        ("POST", ["patterns", id, "retire"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                pattern_retire(st, claims, id, &body_json)
            })
        }
        ("GET", ["unknowns", "groups"]) => {
            let limit = query_param(path, "limit").and_then(|v| v.parse::<i64>().ok());
            guarded(state, auth_header, Role::Viewer, move |_c, st| {
                unknown_groups_list(st, limit)
            })
        }
        ("POST", ["unknowns", id, "resolve"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                unknown_resolve(st, claims, id, &body_json)
            })
        }
        // Submitter: filing an advisory reading writes, but decides
        // nothing -- the least role that can, and a Curator token still
        // satisfies it.
        ("POST", ["unknowns", id, "opinion"]) => {
            guarded(state, auth_header, Role::Submitter, |claims, st| {
                unknown_opinion(st, claims, id, &body_json)
            })
        }
        ("POST", ["unknowns", id, "exclude"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                unknown_exclude(st, claims, id)
            })
        }
        ("GET", ["excluded"]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| excluded_list(st))
        }
        ("POST", ["excluded", id, "retire"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                excluded_retire(st, claims, id, &body_json)
            })
        }
        // Blacklist tokens and translation keys are arbitrary strings,
        // and the router splits paths on '/' without percent-decoding,
        // so the key travels in the body rather than a path segment.
        ("GET", ["blacklist"]) => guarded(state, auth_header, Role::Viewer, |_c, st| {
            mcp_read(st, |j| crate::mcp::tool_blacklist_list(j, &query_flags(path)))
        }),
        ("POST", ["blacklist"]) => guarded(state, auth_header, Role::Curator, |claims, st| {
            mcp_write(st, |j| {
                crate::mcp::blacklist_add_as(j, &body_json, &claims.sub)
            })
        }),
        ("POST", ["blacklist", "retire"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                mcp_write(st, |j| {
                    crate::mcp::blacklist_retire_as(j, &body_json, &claims.sub)
                })
            })
        }
        ("GET", ["translations"]) => guarded(state, auth_header, Role::Viewer, |_c, st| {
            mcp_read(st, |j| crate::mcp::tool_translation_list(j, &query_flags(path)))
        }),
        ("POST", ["translations"]) => guarded(state, auth_header, Role::Curator, |claims, st| {
            mcp_write(st, |j| {
                crate::mcp::translation_add_as(j, &body_json, &claims.sub)
            })
        }),
        ("POST", ["translations", "retire"]) => {
            guarded(state, auth_header, Role::Curator, |claims, st| {
                mcp_write(st, |j| {
                    crate::mcp::translation_retire_as(j, &body_json, &claims.sub)
                })
            })
        }
        // Chunked scan sessions: the machine-caller surface
        // (designer's daemon) for running a whole source tree
        // through the detection ladder. begin -> chunk* -> finish;
        // nothing persists until finish.
        ("POST", ["scan", "begin"]) => {
            guarded(state, auth_header, Role::Operator, |_c, st| scan_begin(st))
        }
        ("POST", ["scan", "chunk"]) => {
            guarded(state, auth_header, Role::Operator, |_c, st| {
                scan_chunk(st, &body_json)
            })
        }
        ("POST", ["scan", "finish"]) => {
            guarded(state, auth_header, Role::Operator, |_c, st| {
                scan_finish(st, &body_json)
            })
        }
        ("POST", ["scan", "abort"]) => {
            guarded(state, auth_header, Role::Operator, |_c, st| {
                scan_abort(st, &body_json)
            })
        }
        _ => HttpResponse::err(404, format!("no such route: {method} {path}")),
    }
}

/// Run one mcp tool body against the journal and shape it into a
/// response. Reads and writes are the same shape here; the split names
/// which is which at the call site.
fn mcp_read(
    state: &ApiState,
    f: impl FnOnce(&crate::journal::Journal) -> Result<Value, Error>,
) -> HttpResponse {
    let j = state.journal();
    match f(&j) {
        Ok(v) => HttpResponse::ok(v),
        Err(e) => error_response(e),
    }
}

/// The status a journal error answers with: a missing row is 404, a
/// state conflict 409, a storage fault 500, anything else the
/// caller's to fix.
fn error_response(e: Error) -> HttpResponse {
    let status = match e {
        Error::PatternNotFound { .. }
        | Error::UnknownNotFound { .. }
        | Error::ExcludedSnippetNotFound { .. } => 404,
        Error::UnknownAlreadyResolved { .. } | Error::IllegalPatternTransition { .. } => 409,
        Error::Sqlite(_) | Error::Io { .. } | Error::JournalTooNew { .. } => 500,
        _ => 400,
    };
    HttpResponse::err(status, e.to_string())
}

fn mcp_write(
    state: &ApiState,
    f: impl FnOnce(&crate::journal::Journal) -> Result<Value, Error>,
) -> HttpResponse {
    mcp_read(state, f)
}

/// `include_retired` as the tool bodies expect to read it.
fn query_flags(path: &str) -> Value {
    let on = path
        .split_once('?')
        .map(|(_, q)| q)
        .map(|q| q.split('&').any(|kv| kv == "include_retired=true"))
        .unwrap_or(false);
    serde_json::json!({ "include_retired": on })
}

/// Authenticate, authorize against `required` (role only -- the corpus
/// is global), then run `f` with the verified claims. Centralizes the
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
    match dispatch_token::verify::authorize(&claims, required, None, None) {
        AuthorizationDecision::Granted => f(&claims, state),
        AuthorizationDecision::Denied { reason } => HttpResponse::err(403, reason),
    }
}

/// Open a new scan session: snapshot the custom corpus (one
/// frozen store per session, for determinism across chunks) and
/// hand back the session id. At the cap, the oldest open session
/// is evicted -- a crashed caller's leftover, not a live one,
/// since live sessions finish in seconds-to-minutes.
fn scan_begin(state: &ApiState) -> HttpResponse {
    let (started_at, snapshot, excluded) = {
        let j = state.journal();
        let started_at = match crate::journal::now_rfc3339(j.conn()) {
            Ok(t) => t,
            Err(e) => return HttpResponse::err(500, format!("clock: {e}")),
        };
        let snapshot = match j.materialize_store() {
            Ok(s) => s,
            Err(e) => return HttpResponse::err(500, format!("materialize custom store: {e}")),
        };
        let excluded = match j.load_excluded_set() {
            Ok(s) => s,
            Err(e) => return HttpResponse::err(500, format!("load excluded set: {e}")),
        };
        (started_at, snapshot, excluded)
    };
    let spdx_by_template: HashMap<String, String> = snapshot
        .by_template_name
        .iter()
        .map(|(name, (_pid, spdx))| (name.clone(), spdx.clone()))
        .collect();

    let session_id = ulid::Ulid::new().to_string();
    let mut sessions = state.sessions();
    if sessions.len() >= MAX_SCAN_SESSIONS {
        if let Some(oldest) = sessions
            .iter()
            .min_by(|a, b| a.1.started_at.cmp(&b.1.started_at))
            .map(|(k, _)| k.clone())
        {
            sessions.remove(&oldest);
        }
    }
    sessions.insert(
        session_id.clone(),
        ScanSession {
            started_at: started_at.clone(),
            snapshot,
            spdx_by_template,
            excluded,
            report: ScanReport {
                per_file: Vec::new(),
                unknowns: Vec::new(),
                stats: ScanStats::default(),
            },
        },
    );
    HttpResponse::ok(json!({ "session_id": session_id, "started_at": started_at }))
}

/// Run one chunk of submissions through the ladder and fold the
/// results into the session. The session is popped for the
/// duration of the scan so the lock isn't held over CPU-bound
/// matching; chunks for one session must be sent sequentially (a
/// concurrent chunk for the same session sees "not found").
fn scan_chunk(state: &ApiState, body: &Value) -> HttpResponse {
    let session_id = match body.get("session_id").and_then(|v| v.as_str()) {
        Some(s) => s.to_string(),
        None => return HttpResponse::err(400, "missing required string field \"session_id\""),
    };
    let subs_array = match body.get("submissions").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return HttpResponse::err(400, "missing required array field \"submissions\""),
    };
    let decoded = match decode_submissions(subs_array) {
        Ok(d) => d,
        Err(e) => return HttpResponse::err(400, e),
    };

    let mut session = match state.sessions().remove(&session_id) {
        Some(s) => s,
        None => {
            return HttpResponse::err(
                404,
                format!("scan session {session_id:?} not found (finished, aborted, evicted, or a chunk is already in flight)"),
            );
        }
    };

    let submissions: Vec<Submission<'_>> = decoded
        .iter()
        .map(|(label, bytes)| Submission { label, bytes })
        .collect();
    let chunk_report = scan_submissions(
        &submissions,
        &state.builtin_store,
        &session.snapshot.store,
        &session.spdx_by_template,
        &session.excluded,
    );
    merge_reports(&mut session.report, chunk_report);

    let total = session.report.stats.submitted;
    state.sessions().insert(session_id.clone(), session);
    HttpResponse::ok(json!({
        "session_id": session_id,
        "received": subs_array.len(),
        "total_submitted": total,
    }))
}

/// Close a session: aggregate the accumulated report, persist the
/// scans row + every unknown, bump tier-3 hit counts, and return
/// the verdict. The writes commit together; on a persistence error
/// nothing is stored and the session stays open for a retry.
fn scan_finish(state: &ApiState, body: &Value) -> HttpResponse {
    let session_id = match body.get("session_id").and_then(|v| v.as_str()) {
        Some(s) => s.to_string(),
        None => return HttpResponse::err(400, "missing required string field \"session_id\""),
    };
    let policy: AggregationPolicy = match body.get("policy") {
        Some(p) if !p.is_null() => match serde_json::from_value(p.clone()) {
            Ok(p) => p,
            Err(e) => return HttpResponse::err(400, format!("invalid policy: {e}")),
        },
        _ => AggregationPolicy::default(),
    };
    if let Err(e) = policy.validate() {
        return HttpResponse::err(400, format!("invalid policy: {e}"));
    }

    let mut session = match state.sessions().remove(&session_id) {
        Some(s) => s,
        None => {
            return HttpResponse::err(
                404,
                format!("scan session {session_id:?} not found (finished, aborted, or evicted)"),
            );
        }
    };

    let agg = aggregate(&session.report, &policy);

    // No-signal residue is counted, never stored; the response carries
    // counts, since a gcc-class tree's unknowns overflow the body cap.
    let unknowns_total = session.report.unknowns.len();
    session
        .report
        .unknowns
        .retain(crate::scan::unknown_worth_persisting);
    let unknowns_discarded = unknowns_total - session.report.unknowns.len();

    // One row per distinct (notice, suggestion), in first-seen order,
    // the rest counted into `occurrences`: a gcc tree repeats one
    // header ~130k times. A hash collision only splits a group.
    let unknowns = &session.report.unknowns;
    let mut group_of: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    // (representative index, occurrences, its notice key). Keyed on the
    // notice, not the whole header, whose prose varies per file; with no
    // notice the exact snippet keys it, so residue never fuses.
    let mut groups: Vec<(usize, i64, String)> = Vec::new();
    for (i, u) in unknowns.iter().enumerate() {
        let notice = autobuilder_license::grant_key(&u.snippet);
        let group_on: &str = if notice.is_empty() { &u.snippet } else { &notice };
        let key = evidence_key(group_on, u.suggested_spdx.as_deref());
        if let Some(&gi) = group_of.get(&key) {
            let same = {
                let (ri, _, repr_on) = &groups[gi];
                let repr = &unknowns[*ri];
                let repr_on: &str = if repr_on.is_empty() { &repr.snippet } else { repr_on };
                repr_on == group_on && repr.suggested_spdx == u.suggested_spdx
            };
            if same {
                groups[gi].1 += 1;
                continue;
            }
        }
        group_of.insert(key, groups.len());
        groups.push((i, 1, notice));
    }
    let unknowns_files = unknowns.len();
    let unknowns_distinct = groups.len();
    let persisted = {
        let j = state.journal();
        persist_finished_scan(&j, &session, &groups)
    };
    let scan_id = match persisted {
        Ok(id) => id,
        Err(e) => {
            state.sessions().insert(session_id, session);
            return HttpResponse::err(500, e);
        }
    };

    let aggregate_json = match serde_json::to_value(&agg) {
        Ok(v) => v,
        Err(e) => return HttpResponse::err(500, format!("serialize aggregate: {e}")),
    };
    let stats_json = match serde_json::to_value(&session.report.stats) {
        Ok(v) => v,
        Err(e) => return HttpResponse::err(500, format!("serialize stats: {e}")),
    };
    HttpResponse::ok(json!({
        "scan_id": scan_id.to_string(),
        "aggregate": aggregate_json,
        "stats": stats_json,
        // Rows actually stored (distinct evidence) vs the files
        // they stand for; for a gcc-class tree the former is a
        // handful and the latter is six figures.
        "unknowns_persisted": unknowns_distinct,
        "unknowns_files": unknowns_files,
        "unknowns_discarded_no_signal": unknowns_discarded,
    }))
}

/// The scans row, one row per evidence group and the tier-3 hit counts,
/// committed together so a failure leaves no half-written scan.
fn persist_finished_scan(
    j: &Journal,
    session: &ScanSession,
    groups: &[(usize, i64, String)],
) -> Result<crate::id::ScanId, String> {
    let tx = j
        .conn()
        .unchecked_transaction()
        .map_err(|e| format!("begin: {e}"))?;
    let finished_at = crate::journal::now_rfc3339(j.conn()).map_err(|e| format!("clock: {e}"))?;
    let stats = &session.report.stats;
    let scan_id = j
        .insert_scan(&NewScan {
            started_at: session.started_at.clone(),
            finished_at,
            submission_count: stats.submitted as i64,
            matched_count: stats.matched() as i64,
            unknown_count: session.report.unknowns.len() as i64,
        })
        .map_err(|e| format!("insert scan row: {e}"))?;
    let unknowns = &session.report.unknowns;
    for (repr, occurrences, _) in groups {
        let u = &unknowns[*repr];
        j.insert_unknown_grouped(
            &scan_id,
            &u.label,
            &u.snippet,
            u.suggested_spdx.as_deref(),
            u.suggested_score,
            *occurrences,
        )
        .map_err(|e| format!("insert unknown row: {e}"))?;
    }
    for pf in &session.report.per_file {
        if pf.source != DetectionSource::AskalonoCustom {
            continue;
        }
        let Some(name) = &pf.template_name else { continue };
        if let Some((pattern_id, _)) = session.snapshot.by_template_name.get(name) {
            j.increment_pattern_hit_count(pattern_id)
                .map_err(|e| format!("increment hit_count for {pattern_id}: {e}"))?;
        }
    }
    tx.commit().map_err(|e| format!("commit: {e}"))?;
    Ok(scan_id)
}

/// Hash of an unknown's evidence for dedup grouping: the snippet
/// plus its suggestion, with a separator so distinct (snippet,
/// suggestion) pairs cannot alias by concatenation. A 64-bit hash
/// is the group key; callers confirm the exact match before
/// merging so a collision never fuses unlike evidence.
fn evidence_key(snippet: &str, suggested_spdx: Option<&str>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    snippet.hash(&mut h);
    0xffu8.hash(&mut h);
    suggested_spdx.hash(&mut h);
    h.finish()
}

/// Bundled reference licenses, most-common first -- the order a
/// human toggles through when comparing an unidentified snippet
/// ("is it MIT? Apache? GPL-2?..."). Ids not in this list (new
/// corpus additions) sort after it alphabetically, so the endpoint
/// never silently drops a bundled license.
const REFERENCE_POPULARITY: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "GPL-2.0-only",
    "GPL-3.0-only",
    "BSD-3-Clause",
    "BSD-2-Clause",
    "LGPL-2.1-only",
    "LGPL-3.0-only",
    "ISC",
    "MPL-2.0",
    "Zlib",
    "0BSD",
    "Unlicense",
    "BSD-4-Clause-UC",
];

/// Reference license ids: the bundled set popularity-ordered in
/// `licenses` (the commonality-ranked toggle set), plus every
/// on-disk `make license-corpus` text not already bundled in
/// `extra` (alphabetical; reachable by name in the picker).
fn reference_list(state: &ApiState) -> HttpResponse {
    let mut ordered: Vec<String> = REFERENCE_POPULARITY
        .iter()
        .filter(|id| {
            autobuilder_license::CORPUS
                .iter()
                .any(|(name, _)| name == *id)
        })
        .map(|s| s.to_string())
        .collect();
    let mut rest: Vec<String> = autobuilder_license::CORPUS
        .iter()
        .map(|(name, _)| name.to_string())
        .filter(|name| !ordered.contains(name))
        .collect();
    rest.sort_unstable();
    ordered.extend(rest);

    let mut extra: Vec<String> = Vec::new();
    if let Some(dir) = state.reference_dir.as_ref() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if let Some(id) = name.strip_suffix(".txt") {
                    if !id.starts_with("deprecated_") && !ordered.iter().any(|o| o == id) {
                        extra.push(id.to_string());
                    }
                }
            }
        }
        extra.sort_unstable();
    }
    HttpResponse::ok(json!({ "licenses": ordered, "extra": extra }))
}

/// Resolve a reference body for an SPDX id or expression.
///
/// A compound expression (`LGPL-3.0-or-later OR GPL-2.0-or-later`,
/// `Apache-2.0 WITH LLVM-exception`) is every component's body in
/// order, each under a `==== <id> ====` banner; a component with no
/// text says so in place. None only when no component resolves.
fn resolve_reference_text(state: &ApiState, spdx: &str) -> Option<String> {
    let ids = expression_ids(spdx);
    if let [one] = ids.as_slice() {
        return resolve_one_reference(state, one);
    }
    let bodies: Vec<(&str, Option<String>)> =
        ids.iter().map(|id| (id.as_str(), resolve_one_reference(state, id))).collect();
    if bodies.iter().all(|(_, b)| b.is_none()) {
        return None;
    }
    Some(
        bodies
            .into_iter()
            .map(|(id, body)| {
                let body = body.unwrap_or_else(|| "(no reference text for this id)".to_string());
                format!("==== {id} ====\n\n{}", body.trim_end())
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
    )
}

/// The distinct license and exception ids of an SPDX expression, in
/// order: operators and parentheses dropped, no parse required (so a
/// deprecated or LicenseRef- id still gets looked up).
fn expression_ids(spdx: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in spdx.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        if tok.is_empty() || ["and", "or", "with"].contains(&tok.to_ascii_lowercase().as_str()) {
            continue;
        }
        if !out.iter().any(|o| o == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

/// One id's body: the bundled corpus first (the -only/-or-later usage
/// modifier normalizes to the shared body), then the on-disk
/// `make license-corpus` assets, case-insensitively, trying the id as
/// written, its usage forms (`GPL-2.0+` and deprecated bare `GPL-2.0`
/// are the `-or-later` / `-only` files), the base id, and SPDX's
/// `deprecated_<id>` copy. The id doubles as a filename component, so
/// anything outside the SPDX id alphabet is refused (no traversal).
fn resolve_one_reference(state: &ApiState, spdx: &str) -> Option<String> {
    if let Some(text) = reference_text_for(spdx) {
        return Some(text.to_string());
    }
    if spdx.is_empty()
        || !spdx
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | '_'))
    {
        return None;
    }
    let dir = state.reference_dir.as_ref()?;
    let base = license_base_id(spdx);
    let mut candidates = vec![spdx.to_string()];
    if let Some(plus) = spdx.strip_suffix('+') {
        candidates.push(format!("{plus}-or-later"));
    }
    candidates.push(format!("{base}-only"));
    candidates.push(base.to_string());
    candidates.push(format!("deprecated_{spdx}"));
    candidates.push(format!("deprecated_{base}"));

    let names: Vec<String> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    candidates.iter().find_map(|c| {
        let want = format!("{c}.txt");
        let name = names
            .iter()
            .find(|n| **n == want)
            .or_else(|| names.iter().find(|n| n.eq_ignore_ascii_case(&want)))?;
        std::fs::read_to_string(dir.join(name)).ok()
    })
}

/// `%XX` escapes in a path segment decoded; the router splits on '/'
/// without decoding, and an expression id carries spaces.
fn percent_decode(seg: &str) -> String {
    let b = seg.as_bytes();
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
    String::from_utf8_lossy(&out).into_owned()
}

/// Rank EVERY reference body against a snippet and return the best
/// `limit` -- the review UI's candidate shortlist.
///
/// The picker used to assemble its own candidates client-side (the
/// bundled 14, plus ids whose name appeared in the snippet, plus a
/// thresholded nomination or two) and could not see the ~770 remaining
/// SPDX texts at all: they were reachable only by typing the exact id,
/// which is no use to a reviewer who does not already know the answer.
/// Ranking belongs here, where the whole corpus is one HashMap away and
/// scoring is an n-gram Dice per entry -- single-digit milliseconds for
/// the full list. The client fetches bodies for the shortlist only, so
/// the expensive part (its O(n*m) highlight alignment) shrinks too.
///
/// Two signals, merged: whole-text similarity ranks the corpus, and a
/// containment pass rescues the concatenated case (a snippet that is a
/// custom preamble with a full license appended scores low against
/// every single template but *contains* one). Containment hits sort
/// first -- an exact embedded body beats any similarity score.
fn reference_rank(state: &ApiState, body: &Value) -> HttpResponse {
    let snippet = match body.get("snippet").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s,
        _ => return HttpResponse::err(400, "missing required string field \"snippet\""),
    };
    let limit = body
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(RANK_DEFAULT_LIMIT) as usize;
    let limit = limit.clamp(1, RANK_MAX_LIMIT);
    let bytes = snippet.as_bytes();
    let bytes = &bytes[..bytes.len().min(RANK_MAX_SNIPPET_BYTES)];
    let Some(prepared) = autobuilder_license::PreparedText::from_bytes(bytes) else {
        return HttpResponse::ok(json!({ "candidates": [] }));
    };
    let store = state.picker_store();
    let ranked = autobuilder_license::rank_prepared(store, &prepared, limit);
    let contained = autobuilder_license::scan_contained_prepared(store, &prepared, 0.75);

    let mut out: Vec<Value> = Vec::with_capacity(limit);
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (spdx, score) in &contained {
        if seen.insert(spdx.as_str()) {
            out.push(rank_candidate(spdx, *score, true));
        }
    }
    for (spdx, score) in &ranked {
        if seen.insert(spdx.as_str()) {
            out.push(rank_candidate(spdx, *score, false));
        }
    }
    out.truncate(limit);
    HttpResponse::ok(json!({ "candidates": out }))
}

/// Shortlist size. The client pays an O(snippet x reference) alignment
/// per candidate it displays, so this is a budget, not a maximum-recall
/// knob: 20 covers the plausible answers for a header snippet without
/// making the reviewer arrow through noise.
const RANK_DEFAULT_LIMIT: u64 = 20;
const RANK_MAX_LIMIT: usize = 50;
const RANK_MAX_SNIPPET_BYTES: usize = 64 * 1024;

fn rank_candidate(spdx: &str, score: f32, contained: bool) -> Value {
    json!({
        "spdx": spdx,
        "score": score,
        "contained": contained,
        // A bare exception id is not a license expression; the UI
        // composes `<license> WITH <id>` instead of booking it alone.
        "exception": spdx::exception_id(spdx).is_some(),
    })
}

/// One reference text by SPDX id or expression, bundled or on-disk.
fn reference_detail(state: &ApiState, id: &str) -> HttpResponse {
    let id = &percent_decode(id);
    match resolve_reference_text(state, id) {
        Some(text) => HttpResponse::ok(json!({ "spdx": id, "text": text })),
        None => HttpResponse::err(404, format!("no reference text available for {id:?}")),
    }
}

/// One scan's full record: the counts row plus every unknown it
/// emitted (label, snippet, low-confidence suggestion, resolution
/// state). The human-facing "what did this scan fail to identify"
/// view -- designer's needs_review queue links here by scan_id.
fn scan_detail(state: &ApiState, id: &str) -> HttpResponse {
    let sid = crate::id::ScanId::from(id);
    let j = state.journal();
    let scan = match j.get_scan(&sid) {
        Ok(Some(s)) => s,
        Ok(None) => return HttpResponse::err(404, format!("scan {id:?} not found")),
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    // Backstop for pre-triage fat scans: never ship an unbounded
    // body. Post-triage scans persist few rows and never hit this.
    const SCAN_DETAIL_UNKNOWNS_MAX: i64 = 2000;
    let unknowns = match j.list_unknowns_for_scan(&sid, Some(SCAN_DETAIL_UNKNOWNS_MAX)) {
        Ok(u) => u,
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    let unknowns_total = match j.count_unknowns_for_scan(&sid) {
        Ok(n) => n,
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    // For booked unknowns, surface WHAT they were booked as -- the
    // resolve flow pre-fills "computed + booked" from this.
    let mut booked_spdx: HashMap<String, String> = HashMap::new();
    for u in &unknowns {
        if let Some(pid) = u.resolved_by_pattern_id.as_ref() {
            let key = pid.to_string();
            if let std::collections::hash_map::Entry::Vacant(e) = booked_spdx.entry(key) {
                if let Ok(Some(p)) = j.get_pattern(pid) {
                    e.insert(p.spdx);
                }
            }
        }
    }
    let opinions = opinions_for(&j, unknowns.iter().map(|u| u.snippet.as_str()));
    HttpResponse::ok(json!({
        "id": scan.id.to_string(),
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "submission_count": scan.submission_count,
        "matched_count": scan.matched_count,
        "unknown_count": scan.unknown_count,
        "unknowns_total": unknowns_total,
        "unknowns_truncated": unknowns_total > unknowns.len(),
        "unknowns": unknowns.iter().map(|u| json!({
            "id": u.id.to_string(),
            "label": u.label,
            "snippet": u.snippet,
            "occurrences": u.occurrences,
            "suggested_spdx": u.suggested_spdx,
            "suggested_score": u.suggested_score,
            "resolved_by_pattern_id": u.resolved_by_pattern_id.as_ref().map(|p| p.to_string()),
            "resolved_spdx": u
                .resolved_by_pattern_id
                .as_ref()
                .and_then(|p| booked_spdx.get(&p.to_string())),
            "resolved_at": u.resolved_at,
            "opinion": opinions.get(u.snippet.as_str()),
        })).collect::<Vec<_>>(),
    }))
}

/// Book an unidentified snippet as a known license: the human half
/// of the curation loop. Same policy core as the MCP
/// `resolve_unknown` (translation, blacklist, SPDX validation,
/// refuse re-resolution); seeds a Candidate pattern from the
/// snippet so future scans of the same header match at tier 3.
/// Actor is the verified token sub.
fn unknown_resolve(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let spdx = match body.get("spdx").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => return HttpResponse::err(400, "missing required string field \"spdx\""),
    };
    let snippet_override = body
        .get("snippet")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let uid = crate::id::UnknownId::from(id);
    let j = state.journal();
    match j.resolve_unknown_curation(&uid, &spdx, &claims.sub, snippet_override) {
        Ok((pattern_id, canonical_spdx)) => HttpResponse::ok(json!({
            "pattern_id": pattern_id.to_string(),
            "status": PatternStatus::Candidate.as_str(),
            "unknown_id": id,
            "spdx": canonical_spdx,
        })),
        Err(e) => error_response(e),
    }
}

/// File an advisory opinion on an unknown's snippet: `{spdx: string |
/// null, confidence, rationale, model}`. `spdx: null` reads "not a
/// license grant". Advisory only -- nothing is booked; the review
/// surface shows it beside the evidence. Submitter-gated; actor is the
/// verified token sub.
fn unknown_opinion(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let spdx = match body.get("spdx") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.as_str()),
        Some(_) => return HttpResponse::err(400, "\"spdx\" must be a non-empty string or null"),
    };
    let Some(confidence) = body.get("confidence").and_then(Value::as_f64) else {
        return HttpResponse::err(400, "missing required number field \"confidence\"");
    };
    let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("");
    let uid = crate::id::UnknownId::from(id);
    match state.journal().file_opinion(
        &uid,
        spdx,
        confidence,
        text("rationale"),
        text("model"),
        &claims.sub,
    ) {
        Ok(o) => HttpResponse::ok(json!({ "opinion": opinion_json(&o) })),
        Err(e) => error_response(e),
    }
}

fn opinion_json(o: &crate::rows::Opinion) -> Value {
    json!({
        "spdx": o.spdx,
        "confidence": o.confidence,
        "rationale": o.rationale,
        "model": o.model,
        "decided_by": o.decided_by,
        "created_at": o.created_at,
    })
}

/// The newest opinion per distinct snippet, looked up once each.
fn opinions_for<'a>(
    j: &Journal,
    snippets: impl Iterator<Item = &'a str>,
) -> HashMap<&'a str, Value> {
    let mut out = HashMap::new();
    for s in snippets {
        if let std::collections::hash_map::Entry::Vacant(e) = out.entry(s) {
            if let Ok(Some(o)) = j.latest_opinion(s) {
                e.insert(opinion_json(&o));
            }
        }
    }
    out
}

/// Disposition an unknown as "this file carries no license": the
/// curator's "No license" button. Content-addressed -- the exact
/// snippet is suppressed (migration 0007) so it never resurfaces
/// on a rescan, and every queued row carrying it is cleared at
/// once. Books no pattern and no SPDX; the aggregate never sees a
/// NONE on its account. Actor is the verified token sub.
fn unknown_exclude(state: &ApiState, claims: &TokenClaims, id: &str) -> HttpResponse {
    let uid = crate::id::UnknownId::from(id);
    let j = state.journal();
    match j.exclude_unknown(&uid, &claims.sub) {
        Ok((excluded_id, cleared)) => HttpResponse::ok(json!({
            "excluded_id": excluded_id,
            "unknown_id": id,
            "cleared": cleared,
        })),
        Err(crate::error::Error::UnknownNotFound { .. }) => {
            HttpResponse::err(404, format!("unknown {id:?} not found"))
        }
        Err(e) => HttpResponse::err(500, e.to_string()),
    }
}

/// List the curator's "no license" suppression entries (active
/// only). The snippet text is truncated for the listing; the
/// `id` is the handle for the retire route.
fn excluded_list(state: &ApiState) -> HttpResponse {
    let j = state.journal();
    match j.list_excluded(false) {
        Ok(rows) => {
            let items: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "snippet_head": head(&r.snippet_text, 240),
                        "label_sample": r.label_sample,
                        "decided_by": r.decided_by,
                        "decided_at": r.decided_at,
                    })
                })
                .collect();
            HttpResponse::ok(json!({ "excluded": items }))
        }
        Err(e) => HttpResponse::err(500, e.to_string()),
    }
}

/// Retire a "no license" exclusion (the snippet may surface again
/// on the next scan). `reason` is mandatory.
fn excluded_retire(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let reason = match body.get("reason").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => return HttpResponse::err(400, "missing required string field \"reason\""),
    };
    let j = state.journal();
    match j.retire_excluded(id, &claims.sub, &reason) {
        Ok(()) => HttpResponse::ok(json!({ "excluded_id": id, "retired": true })),
        Err(crate::error::Error::ExcludedSnippetNotFound { .. }) => {
            HttpResponse::err(404, format!("excluded snippet {id:?} not found or already retired"))
        }
        Err(e) => HttpResponse::err(400, e.to_string()),
    }
}

/// Read one query parameter off a raw request path. Deliberately tiny:
/// the only caller wants an integer, so no unescaping and no repeated
/// keys. Returns `None` when there is no query string or no such key.
fn query_param<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    path.split_once('?')?
        .1
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// The collapsed review queue: one entry per distinct license notice,
/// ordered so the decision clearing the most files comes first.
///
/// Default cap of 200 -- the live journal holds ~34k groups, and the
/// point of the ordering is that the head of the list is where the work
/// is. `?limit=0` lifts the cap for a batch caller.
fn unknown_groups_list(state: &ApiState, limit: Option<i64>) -> HttpResponse {
    let limit = match limit {
        Some(0) => None,
        Some(n) if n > 0 => Some(n),
        _ => Some(200),
    };
    let j = state.journal();
    let groups = match j.list_unresolved_groups(limit) {
        Ok(v) => v,
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    let opinions = opinions_for(&j, groups.iter().map(|g| g.snippet.as_str()));
    let items: Vec<Value> = groups
        .iter()
        .map(|g| {
            json!({
                // The id the resolve / exclude endpoints take.
                "representative": g.representative.to_string(),
                "rows": g.rows,
                "files": g.files,
                "label": g.label,
                "notice": head(&g.group_key, 400),
                "snippet_head": head(&g.snippet, 1200),
                "suggested_spdx": g.suggested_spdx,
                "distinct_suggestions": g.distinct_suggestions,
                "opinion": opinions.get(g.snippet.as_str()),
            })
        })
        .collect();
    HttpResponse::ok(json!({ "groups": items }))
}

/// First `n` chars of `s`, with an ellipsis marker when truncated.
fn head(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{} ...", &s[..i]),
        None => s.to_string(),
    }
}

/// Drop a session without persisting anything.
fn scan_abort(state: &ApiState, body: &Value) -> HttpResponse {
    let session_id = match body.get("session_id").and_then(|v| v.as_str()) {
        Some(s) => s.to_string(),
        None => return HttpResponse::err(400, "missing required string field \"session_id\""),
    };
    match state.sessions().remove(&session_id) {
        Some(_) => HttpResponse::ok(json!({ "session_id": session_id, "aborted": true })),
        None => HttpResponse::err(404, format!("scan session {session_id:?} not found")),
    }
}

fn corpus_stats(state: &ApiState) -> HttpResponse {
    let j = state.journal();
    let mut by_status = serde_json::Map::new();
    let mut total = 0i64;
    for status in [
        PatternStatus::Candidate,
        PatternStatus::Proposed,
        PatternStatus::Curated,
        PatternStatus::Retired,
    ] {
        let n = match j.count_patterns_by_status(status) {
            Ok(n) => n,
            Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
        };
        by_status.insert(status.as_str().to_string(), json!(n));
        total += n;
    }
    by_status.insert("total".to_string(), json!(total));
    HttpResponse::ok(Value::Object(by_status))
}

fn patterns_list(state: &ApiState, status: Option<&str>) -> HttpResponse {
    let status = match status.map(|s| (s, PatternStatus::parse(s))) {
        None => None,
        Some((_, Some(st))) => Some(st),
        Some((s, None)) => {
            return HttpResponse::err(
                400,
                format!("unknown status {s:?}; expected one of: candidate, proposed, curated, retired"),
            );
        }
    };
    let j = state.journal();
    let listed = match status {
        Some(st) => j.list_patterns_by_status(st),
        None => j.list_all_patterns(),
    };
    let patterns = match listed {
        Ok(v) => v,
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    let items: Vec<Value> = patterns
        .iter()
        .map(|p| {
            let mut v = pattern_summary_json(p);
            // For a retired pattern, expose the status it held before
            // retirement so the UI can split a rejected candidate from a
            // retired once-active pattern.
            if p.status == PatternStatus::Retired {
                if let Ok(Some(from)) = j.retire_origin(&p.id) {
                    v["retired_from"] = json!(from.as_str());
                }
            }
            v
        })
        .collect();
    HttpResponse::ok(json!({ "count": items.len(), "patterns": items }))
}

fn pattern_detail(state: &ApiState, id: &str) -> HttpResponse {
    let j = state.journal();
    let pid = PatternId::from(id);
    let pattern = match j.get_pattern(&pid) {
        Ok(Some(p)) => p,
        Ok(None) => return HttpResponse::err(404, format!("pattern {id:?} not found")),
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    let events = match j.list_pattern_events(&pid) {
        Ok(v) => v,
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    let reference = resolve_reference_text(state, &pattern.spdx);
    HttpResponse::ok(pattern_detail_json(&pattern, &events, reference))
}

fn pattern_promote(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let pid = PatternId::from(id);
    let note = body.get("note").and_then(|v| v.as_str());
    let j = state.journal();
    let current = match j.get_pattern(&pid) {
        Ok(Some(p)) => p,
        Ok(None) => return HttpResponse::err(404, format!("pattern {id:?} not found")),
        Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
    };
    // Mirror the MCP boundary's Proposed -> Curated hit gate.
    if current.status == PatternStatus::Proposed && current.hit_count < PROPOSED_TO_CURATED_MIN_HITS
    {
        return HttpResponse::err(
            409,
            format!(
                "refusing to promote {id:?} from proposed to curated: hit_count is {hits}, \
                 need at least {min}",
                hits = current.hit_count,
                min = PROPOSED_TO_CURATED_MIN_HITS,
            ),
        );
    }
    match j.promote_pattern(&pid, &claims.sub, note) {
        Ok(p) => {
            let events = j.list_pattern_events(&pid).unwrap_or_default();
            let reference = resolve_reference_text(state, &p.spdx);
            HttpResponse::ok(pattern_detail_json(&p, &events, reference))
        }
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

fn pattern_retire(state: &ApiState, claims: &TokenClaims, id: &str, body: &Value) -> HttpResponse {
    let reason = match body.get("reason").and_then(|v| v.as_str()) {
        Some(r) if !r.trim().is_empty() => r,
        _ => return HttpResponse::err(400, "missing required string field \"reason\""),
    };
    let pid = PatternId::from(id);
    let j = state.journal();
    match j.retire_pattern(&pid, &claims.sub, reason) {
        Ok(p) => {
            let events = j.list_pattern_events(&pid).unwrap_or_default();
            let reference = resolve_reference_text(state, &p.spdx);
            HttpResponse::ok(pattern_detail_json(&p, &events, reference))
        }
        Err(e) => error_response(e),
    }
}

fn snippet_head(s: &str) -> String {
    s.chars().take(SNIPPET_HEAD_CHARS).collect()
}

/// The canonical reference license text the matcher compares headers
/// against, looked up in `autobuilder-license`'s bundled SPDX corpus by
/// the pattern's stored identifier. `None` when the spdx is a compound
/// expression or a license the corpus does not carry a template for --
/// the review modal then says so rather than showing a stale body.
fn reference_text_for(spdx: &str) -> Option<&'static str> {
    let want = license_base_id(spdx);
    autobuilder_license::CORPUS
        .iter()
        .find(|(name, _)| license_base_id(name).eq_ignore_ascii_case(want))
        .map(|(_, text)| *text)
}

/// Strip the SPDX `-only` / `-or-later` (or legacy `+`) usage modifier
/// to the base license id. The modifier governs which license versions a
/// licensee may apply, not the license body, so `GPL-2.0-or-later` and
/// the bundled `GPL-2.0-only` share one reference text.
fn license_base_id(spdx: &str) -> &str {
    let base = spdx
        .strip_suffix("-or-later")
        .or_else(|| spdx.strip_suffix("-only"))
        .unwrap_or(spdx);
    base.strip_suffix('+').unwrap_or(base)
}

fn pattern_summary_json(p: &Pattern) -> Value {
    json!({
        "id": p.id.to_string(),
        "spdx": p.spdx,
        "status": p.status.as_str(),
        "hit_count": p.hit_count,
        "created_by": p.created_by,
        "created_at": p.created_at,
        "decided_by": p.decided_by,
        "decided_at": p.decided_at,
        "retire_reason": p.retire_reason,
        "snippet_head": snippet_head(&p.snippet_text),
    })
}

fn pattern_detail_json(p: &Pattern, events: &[PatternEvent], reference: Option<String>) -> Value {
    json!({
        "id": p.id.to_string(),
        "spdx": p.spdx,
        "status": p.status.as_str(),
        "hit_count": p.hit_count,
        "created_by": p.created_by,
        "created_at": p.created_at,
        "decided_by": p.decided_by,
        "decided_at": p.decided_at,
        "retired_at": p.retired_at,
        "retire_reason": p.retire_reason,
        "snippet_text": p.snippet_text,
        "reference_text": reference,
        "events": events.iter().map(event_json).collect::<Vec<_>>(),
    })
}

fn event_json(e: &PatternEvent) -> Value {
    json!({
        "id": e.id.to_string(),
        "event": e.event,
        "from_status": e.from_status.map(|s| s.as_str()),
        "to_status": e.to_status.as_str(),
        "decided_by": e.decided_by,
        "decided_at": e.decided_at,
        "note": e.note,
    })
}

/// Serve `/license/v1/*` over a Unix socket via the shared `uds-http`
/// harness (4 workers, per-request panic isolation), bridging each
/// request into the pure [`handle_request`]. Blocks until the workers
/// exit.
pub fn serve_unix(socket_path: &std::path::Path, state: Arc<ApiState>) -> std::io::Result<()> {
    let server = uds_http::serve_unix(socket_path, 4, move |request| {
        let method = request.method().as_str().to_string();
        let url = request.url().to_string();
        let auth = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("Authorization"))
            .map(|h| h.value.as_str().to_string());
        let mut body = String::new();
        let resp = match std::io::Read::read_to_string(request.as_reader(), &mut body) {
            Ok(_) => handle_request(&state, &method, &url, auth.as_deref(), &body),
            Err(e) => HttpResponse::err(400, format!("unreadable request body: {e}")),
        };
        uds_http::HttpResponse::json(resp.status, resp.body.to_string())
    })
    .map_err(std::io::Error::other)?;
    server.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewPattern;
    use autobuilder_api::{Scope, TOKEN_AUDIENCE};
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_SEED_HEX: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    fn verifier() -> PasetoVerifier {
        let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
        let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        PasetoVerifier::from_bytes(vk.to_bytes())
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn token(role: Role, sub: &str) -> String {
        let claims = TokenClaims {
            sub: sub.into(),
            role,
            scope: Scope::unrestricted(),
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap()
    }

    fn state() -> ApiState {
        ApiState::new(
            Journal::open_in_memory().unwrap(),
            verifier(),
            TemplateStore::empty(),
        )
    }

    fn seed_candidate(st: &ApiState, spdx: &str) -> String {
        st.journal()
            .insert_pattern(&NewPattern {
                snippet_text: format!("a {spdx} header snippet"),
                spdx: spdx.to_string(),
                created_by: "claude".into(),
            })
            .unwrap()
            .to_string()
    }

    #[test]
    fn healthz_needs_no_auth() {
        let r = handle_request(&state(), "GET", "/license/v1/healthz", None, "");
        assert_eq!(r.status, 200);
        assert_eq!(r.body["status"], "ok");
    }

    #[test]
    fn reads_require_a_token() {
        let r = handle_request(&state(), "GET", "/license/v1/patterns", None, "");
        assert_eq!(r.status, 401);
    }

    #[test]
    fn viewer_can_list_and_inspect_patterns() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let tok = token(Role::Viewer, "alice");

        let list = handle_request(&st, "GET", "/license/v1/patterns", Some(&tok), "");
        assert_eq!(list.status, 200);
        let arr = list.body["patterns"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["spdx"], "ISC");
        assert_eq!(arr[0]["status"], "candidate");
        assert!(arr[0]["snippet_head"].as_str().unwrap().contains("ISC"));

        let detail = handle_request(
            &st,
            "GET",
            &format!("/license/v1/patterns/{id}"),
            Some(&tok),
            "",
        );
        assert_eq!(detail.status, 200);
        assert_eq!(detail.body["snippet_text"], "a ISC header snippet");
        // The insert emitted a `created` event.
        assert_eq!(detail.body["events"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn pattern_list_filters_by_status_and_refuses_an_unknown_one() {
        let st = state();
        let a = seed_candidate(&st, "ISC");
        seed_candidate(&st, "MIT");
        st.journal()
            .promote_pattern(&PatternId::from(a.as_str()), "sofar", None)
            .unwrap();
        let tok = token(Role::Viewer, "alice");
        let call = crate::mcp_client::route("pattern_list", &json!({ "status": "proposed" })).unwrap();
        assert_eq!(call.path, "/license/v1/patterns?status=proposed");
        let r = handle_request(&st, call.method, &call.path, Some(&tok), "");
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["count"], 1);
        assert_eq!(r.body["patterns"][0]["id"], a.as_str());
        let all = handle_request(&st, "GET", "/license/v1/patterns", Some(&tok), "");
        assert_eq!(all.body["count"], 2);
        let bad = handle_request(&st, "GET", "/license/v1/patterns?status=nope", Some(&tok), "");
        assert_eq!(bad.status, 400, "{:?}", bad.body);
    }

    #[test]
    fn detail_carries_reference_text_when_corpus_has_the_spdx() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let tok = token(Role::Viewer, "alice");
        let detail = handle_request(
            &st,
            "GET",
            &format!("/license/v1/patterns/{id}"),
            Some(&tok),
            "",
        );
        assert_eq!(detail.status, 200);
        let reference = detail.body["reference_text"].as_str().unwrap();
        assert!(
            reference.to_lowercase().contains("permission to use"),
            "expected the ISC reference body, got {reference:?}"
        );
    }

    #[test]
    fn reference_text_normalizes_only_or_later_suffix() {
        // The bundled key is `LGPL-2.1-only`; an `-or-later` pattern id
        // must still resolve to the same body. Same for GPL-2.0/3.0.
        assert!(reference_text_for("LGPL-2.1-or-later").is_some());
        assert!(reference_text_for("GPL-2.0-or-later").is_some());
        assert!(reference_text_for("GPL-3.0-or-later").is_some());
        assert!(reference_text_for("GPL-2.0+").is_some());
        // Exact ids still work (incl. the now-bundled BSD-4-Clause-UC),
        // and a genuinely-unbundled license stays null rather than
        // mis-resolving to some other body.
        assert!(reference_text_for("Apache-2.0").is_some());
        assert!(reference_text_for("BSD-4-Clause-UC").is_some());
        assert!(reference_text_for("EUPL-1.2").is_none());
    }

    #[test]
    fn detail_reference_text_is_null_for_uncorpused_spdx() {
        let st = state();
        // A real SPDX id the bundled template corpus does not carry.
        let id = seed_candidate(&st, "EUPL-1.2");
        let tok = token(Role::Viewer, "alice");
        let detail = handle_request(
            &st,
            "GET",
            &format!("/license/v1/patterns/{id}"),
            Some(&tok),
            "",
        );
        assert_eq!(detail.status, 200);
        assert!(detail.body["reference_text"].is_null());
    }

    #[test]
    fn list_marks_retired_from_candidate_vs_active() {
        let st = state();
        let tok = token(Role::Curator, "sofar");
        // Reject a candidate -> retired straight from candidate.
        let rejected = seed_candidate(&st, "ISC");
        handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{rejected}/retire"),
            Some(&tok),
            "{\"reason\": \"wrong label\"}",
        );
        // Promote then retire -> retired from an active (proposed) state.
        let retired = seed_candidate(&st, "MIT");
        handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{retired}/promote"),
            Some(&tok),
            "{}",
        );
        handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{retired}/retire"),
            Some(&tok),
            "{\"reason\": \"superseded\"}",
        );

        let list = handle_request(
            &st,
            "GET",
            "/license/v1/patterns",
            Some(&token(Role::Viewer, "alice")),
            "",
        );
        let arr = list.body["patterns"].as_array().unwrap();
        let find = |id: &str| arr.iter().find(|p| p["id"] == id).unwrap();
        assert_eq!(find(&rejected)["retired_from"], "candidate");
        assert_eq!(find(&retired)["retired_from"], "proposed");
    }

    #[test]
    fn corpus_stats_counts_by_status() {
        let st = state();
        seed_candidate(&st, "ISC");
        seed_candidate(&st, "MIT");
        let r = handle_request(
            &st,
            "GET",
            "/license/v1/corpus_stats",
            Some(&token(Role::Viewer, "alice")),
            "",
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body["candidate"], 2);
        assert_eq!(r.body["total"], 2);
    }

    #[test]
    fn viewer_cannot_promote() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let r = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/promote"),
            Some(&token(Role::Viewer, "alice")),
            "{}",
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn curator_promotes_candidate_to_proposed_actor_from_token() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let r = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/promote"),
            // body decided_by would be ignored; actor comes from sub.
            Some(&token(Role::Curator, "sofar")),
            "{\"note\": \"looks right\"}",
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["status"], "proposed");
        assert_eq!(r.body["decided_by"], "sofar");
    }

    #[test]
    fn promote_proposed_to_curated_blocked_under_hit_gate() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let tok = token(Role::Curator, "sofar");
        // candidate -> proposed
        let p = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/promote"),
            Some(&tok),
            "{}",
        );
        assert_eq!(p.body["status"], "proposed");
        // proposed -> curated refused: hit_count is 0.
        let c = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/promote"),
            Some(&tok),
            "{}",
        );
        assert_eq!(c.status, 409);
        assert!(c.body["error"].as_str().unwrap().contains("hit_count"));
    }

    #[test]
    fn curator_retires_with_reason_and_rejects_empty() {
        let st = state();
        let id = seed_candidate(&st, "ISC");
        let tok = token(Role::Curator, "sofar");

        let empty = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/retire"),
            Some(&tok),
            "{}",
        );
        assert_eq!(empty.status, 400);

        let ok = handle_request(
            &st,
            "POST",
            &format!("/license/v1/patterns/{id}/retire"),
            Some(&tok),
            "{\"reason\": \"snippet too generic\"}",
        );
        assert_eq!(ok.status, 200, "{:?}", ok.body);
        assert_eq!(ok.body["status"], "retired");
        assert_eq!(ok.body["retire_reason"], "snippet too generic");
        assert_eq!(ok.body["decided_by"], "sofar");
    }

    #[test]
    fn unknown_route_is_404() {
        let r = handle_request(
            &state(),
            "GET",
            "/license/v1/nope",
            Some(&token(Role::Viewer, "alice")),
            "",
        );
        assert_eq!(r.status, 404);
    }

    // ---- scan sessions ----

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn post_op(st: &ApiState, path: &str, body: &str) -> HttpResponse {
        handle_request(st, "POST", path, Some(&token(Role::Operator, "designer")), body)
    }

    fn open_session(st: &ApiState) -> String {
        let r = post_op(st, "/license/v1/scan/begin", "{}");
        assert_eq!(r.status, 200, "{:?}", r.body);
        r.body["session_id"].as_str().unwrap().to_string()
    }

    fn chunk_body(session_id: &str, files: &[(&str, &[u8])]) -> String {
        let subs: Vec<Value> = files
            .iter()
            .map(|(label, bytes)| json!({ "label": label, "bytes_base64": b64(bytes) }))
            .collect();
        json!({ "session_id": session_id, "submissions": subs }).to_string()
    }

    #[test]
    fn scan_session_happy_path_persists_scan_and_unknowns() {
        let st = state();
        let sid = open_session(&st);

        let c1 = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[(
                "src/a.c",
                b"// SPDX-License-Identifier: MIT\nint a;\n",
            )]),
        );
        assert_eq!(c1.status, 200, "{:?}", c1.body);
        assert_eq!(c1.body["total_submitted"], 1);

        let c2 = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[
                ("src/b.c", b"// SPDX-License-Identifier: MIT\nint b;\n".as_slice()),
                ("src/mystery.c", b"int main(void) { return 7; }\n".as_slice()),
            ]),
        );
        assert_eq!(c2.status, 200, "{:?}", c2.body);
        assert_eq!(c2.body["total_submitted"], 3);

        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["aggregate"]["spdx"], "MIT");
        assert_eq!(f.body["stats"]["submitted"], 3);
        // mystery.c is no-signal residue: counted, never persisted,
        // and the finish response carries counts, not bodies.
        assert_eq!(f.body["unknowns_persisted"], 0);
        assert_eq!(f.body["unknowns_discarded_no_signal"], 1);
        assert!(f.body.get("unknowns").is_none());

        let scan_id = crate::id::ScanId::from(f.body["scan_id"].as_str().unwrap());
        let scan = st.journal().get_scan(&scan_id).unwrap().unwrap();
        assert_eq!(scan.submission_count, 3);
        assert_eq!(scan.matched_count, 2);
        assert_eq!(scan.unknown_count, 0);
        assert!(st.journal().list_unknowns_for_scan(&scan_id, None).unwrap().is_empty());

        // The session is gone: a second finish is a 404.
        let again = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(again.status, 404);
    }

    #[test]
    fn exclude_route_suppresses_snippet_across_a_rescan() {
        let st = state();
        // Grant-language gibberish that persists as an unknown but
        // is not actually a license (a reference / boilerplate).
        let not_a_license: &[u8] =
            b"Permission to see the COPYING file is left to the reader.\n";

        // Scan once, finish, find the persisted unknown.
        let sid = open_session(&st);
        post_op(&st, "/license/v1/scan/chunk", &chunk_body(&sid, &[("README", not_a_license)]));
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.body["unknowns_persisted"], 1, "{:?}", f.body);
        let unresolved = st.journal().list_unresolved_unknowns().unwrap();
        assert_eq!(unresolved.len(), 1);
        let uid = unresolved[0].id.to_string();

        // Curator clicks "No license".
        let ex = handle_request(
            &st,
            "POST",
            &format!("/license/v1/unknowns/{uid}/exclude"),
            Some(&token(Role::Curator, "sofar")),
            "",
        );
        assert_eq!(ex.status, 200, "{:?}", ex.body);
        assert_eq!(ex.body["cleared"], 1);
        assert!(st.journal().list_unresolved_unknowns().unwrap().is_empty());

        // It shows in the excluded list (viewer).
        let list = handle_request(
            &st,
            "GET",
            "/license/v1/excluded",
            Some(&token(Role::Viewer, "alice")),
            "",
        );
        assert_eq!(list.status, 200);
        assert_eq!(list.body["excluded"].as_array().unwrap().len(), 1);

        // Rescanning the SAME bytes now classifies Excluded -- no new
        // unknown, and no NONE in the aggregate.
        let sid2 = open_session(&st);
        post_op(&st, "/license/v1/scan/chunk", &chunk_body(&sid2, &[("other/README", not_a_license)]));
        let f2 = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid2 }).to_string(),
        );
        assert_eq!(f2.status, 200, "{:?}", f2.body);
        assert_eq!(f2.body["unknowns_persisted"], 0, "snippet stays suppressed");
        assert_eq!(f2.body["stats"]["excluded"], 1);
        assert_eq!(f2.body["aggregate"]["spdx"], "NOASSERTION");
        assert!(
            !f2.body["aggregate"].to_string().contains("NONE"),
            "no NONE leaks into the aggregate"
        );
    }

    #[test]
    fn exclude_route_requires_curator_and_404s_unknown_id() {
        let st = state();
        // Viewer is refused.
        let denied = handle_request(
            &st,
            "POST",
            "/license/v1/unknowns/01WHATEVER/exclude",
            Some(&token(Role::Viewer, "alice")),
            "",
        );
        assert_eq!(denied.status, 403);
        // Curator on a missing id is a 404.
        let missing = handle_request(
            &st,
            "POST",
            "/license/v1/unknowns/01MISSING/exclude",
            Some(&token(Role::Curator, "sofar")),
            "",
        );
        assert_eq!(missing.status, 404, "{:?}", missing.body);
    }

    #[test]
    fn a_failed_finish_stores_nothing_and_keeps_the_session() {
        let st = state();
        let sid = open_session(&st);
        let header: &[u8] = b"Permission to wibble the foo is granted to all frobnicators.\n";
        let c = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("a/x.h", header)]),
        );
        assert_eq!(c.status, 200, "{:?}", c.body);
        st.journal()
            .conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_unknowns BEFORE INSERT ON unknowns \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        let finish = json!({ "session_id": sid }).to_string();
        let f = post_op(&st, "/license/v1/scan/finish", &finish);
        assert_eq!(f.status, 500, "{:?}", f.body);
        let scans: i64 = st
            .journal()
            .conn()
            .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(scans, 0);

        st.journal().conn().execute_batch("DROP TRIGGER fail_unknowns").unwrap();
        let f = post_op(&st, "/license/v1/scan/finish", &finish);
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["unknowns_persisted"], 1, "{:?}", f.body);
    }

    #[test]
    fn finish_dedups_identical_evidence_into_one_row_with_occurrences() {
        let st = state();
        let sid = open_session(&st);

        // Grant-language gibberish that no tier resolves: persisted
        // (has_grant_language) but unknown. Three byte-identical
        // copies (split across chunks) plus one distinct piece.
        let repeated: &[u8] =
            b"Permission to wibble the foo is granted to all frobnicators.\n";
        let other: &[u8] =
            b"This gizmo is licensed under the imaginary terms of planet zorp.\n";

        let c1 = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("a/x.h", repeated), ("a/y.h", repeated)]),
        );
        assert_eq!(c1.status, 200, "{:?}", c1.body);
        let c2 = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("b/z.h", repeated), ("b/lone.h", other)]),
        );
        assert_eq!(c2.status, 200, "{:?}", c2.body);

        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        // Two distinct snippets persisted; four files behind them.
        assert_eq!(f.body["unknowns_persisted"], 2, "{:?}", f.body);
        assert_eq!(f.body["unknowns_files"], 4, "{:?}", f.body);

        let scan_id = crate::id::ScanId::from(f.body["scan_id"].as_str().unwrap());
        let scan = st.journal().get_scan(&scan_id).unwrap().unwrap();
        // unknown_count stays the file total -- "how many files were
        // unidentified", not the deduped row count.
        assert_eq!(scan.unknown_count, 4);

        let rows = st.journal().list_unknowns_for_scan(&scan_id, None).unwrap();
        assert_eq!(rows.len(), 2, "deduped to distinct evidence");
        let repeated_row = rows
            .iter()
            .find(|r| r.snippet.starts_with("Permission to wibble"))
            .expect("repeated evidence persisted");
        assert_eq!(repeated_row.occurrences, 3);
        assert_eq!(repeated_row.label, "a/x.h"); // first occurrence is representative
        let lone_row = rows
            .iter()
            .find(|r| r.snippet.starts_with("This gizmo"))
            .expect("distinct evidence persisted");
        assert_eq!(lone_row.occurrences, 1);
    }

    /// The backlog had no listing surface at all before this route:
    /// resolve/exclude take an id you must already hold, so anything not
    /// dealt with during the scan that produced it was unreachable.
    #[test]
    fn unknown_groups_route_lists_the_collapsed_queue_biggest_first() {
        let st = state();
        let sid = open_session(&st);
        let scan_id = crate::id::ScanId::from(
            post_op(
                &st,
                "/license/v1/scan/finish",
                &json!({ "session_id": sid }).to_string(),
            )
            .body["scan_id"]
                .as_str()
                .unwrap(),
        );
        let apache = "/* ring.c -- buffers.\n * Copyright (c) 2019 Alice.\n \
                      * Licensed under the Apache License, Version 2.0 */";
        let apache2 = "/* sha.c -- hashing.\n * Copyright 2024 Bob Corp.\n \
                       * Licensed under the Apache License, Version 2.0 */";
        let mit = "/* Permission is hereby granted, free of charge, to any person */";
        // Scoped: journal() hands out a MutexGuard, and handle_request
        // takes the same lock. Holding one across a request deadlocks.
        {
            let j = st.journal();
            j.insert_unknown_grouped(&scan_id, "a/ring.c", apache, None, None, 5)
                .unwrap();
            j.insert_unknown_grouped(&scan_id, "a/sha.c", apache2, None, None, 7)
                .unwrap();
            j.insert_unknown_grouped(&scan_id, "a/mit.c", mit, Some("MIT"), Some(0.6), 2)
                .unwrap();
        }

        let tok = token(Role::Viewer, "reader");
        let r = handle_request(&st, "GET", "/license/v1/unknowns/groups", Some(&tok), "");
        assert_eq!(r.status, 200, "{:?}", r.body);
        let groups = r.body["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "{:?}", r.body);

        // Apache first: 12 files behind it against MIT's 2.
        assert_eq!(groups[0]["files"], 12);
        assert_eq!(groups[0]["rows"], 2);
        assert!(groups[0]["notice"].as_str().unwrap().contains("apache"));
        // Holder and year are out of the key but stay in the evidence.
        // Which member represents the group is MIN(id) over ULIDs, so
        // assert the invariant, not which of the two won.
        let evidence = groups[0]["snippet_head"].as_str().unwrap();
        assert!(evidence.contains("Alice") || evidence.contains("Bob"), "{evidence}");
        let notice = groups[0]["notice"].as_str().unwrap();
        assert!(!notice.contains("alice") && !notice.contains("bob"), "{notice}");
        assert_eq!(groups[1]["files"], 2);
        assert_eq!(groups[1]["suggested_spdx"], "MIT");

        // The representative is the handle resolve/exclude accept.
        let repr = groups[1]["representative"].as_str().unwrap();
        let resolved = handle_request(
            &st,
            "POST",
            &format!("/license/v1/unknowns/{repr}/resolve"),
            Some(&token(Role::Curator, "sofar")),
            &json!({ "spdx": "MIT" }).to_string(),
        );
        assert_eq!(resolved.status, 200, "{:?}", resolved.body);
    }

    #[test]
    fn unknown_groups_route_honors_limit_and_requires_auth() {
        let st = state();
        let anon = handle_request(&st, "GET", "/license/v1/unknowns/groups", None, "");
        assert_eq!(anon.status, 401, "{:?}", anon.body);

        let sid = open_session(&st);
        let scan_id = crate::id::ScanId::from(
            post_op(
                &st,
                "/license/v1/scan/finish",
                &json!({ "session_id": sid }).to_string(),
            )
            .body["scan_id"]
                .as_str()
                .unwrap(),
        );
        {
            let j = st.journal();
            for (i, notice) in [
                "/* Licensed under the Apache License, Version 2.0 */",
                "/* Permission is hereby granted, free of charge */",
                "/* This Source Code Form is subject to the terms of the Mozilla Public License */",
            ]
            .iter()
            .enumerate()
            {
                j.insert_unknown_grouped(&scan_id, &format!("f{i}.c"), notice, None, None, 1)
                    .unwrap();
            }
        }
        let tok = token(Role::Viewer, "reader");
        let capped = handle_request(
            &st,
            "GET",
            "/license/v1/unknowns/groups?limit=2",
            Some(&tok),
            "",
        );
        assert_eq!(capped.body["groups"].as_array().unwrap().len(), 2);
        let uncapped = handle_request(
            &st,
            "GET",
            "/license/v1/unknowns/groups?limit=0",
            Some(&tok),
            "",
        );
        assert_eq!(uncapped.body["groups"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn query_param_reads_only_what_it_needs() {
        assert_eq!(query_param("/a/b?limit=5", "limit"), Some("5"));
        assert_eq!(query_param("/a/b?x=1&limit=7&y=2", "limit"), Some("7"));
        assert_eq!(query_param("/a/b", "limit"), None);
        assert_eq!(query_param("/a/b?other=1", "limit"), None);
    }

    /// The finish handler groups on the notice, not the header. Three
    /// files share a grant but differ in the description and copyright
    /// above it; byte-identical dedup would persist three rows.
    #[test]
    fn finish_groups_a_shared_notice_under_differing_prose() {
        let st = state();
        let sid = open_session(&st);

        let a = b"/* ring.c -- lock-free ring buffer.\n \
                  * Copyright (c) 2019 Alice.\n \
                  * Permission to wibble the foo is granted to all frobnicators.\n */\n";
        let b = b"/* sha.c -- hashing helpers.\n \
                  * Copyright 2024 Bob Corp. All Rights Reserved.\n \
                  * Permission to wibble the foo is granted to all frobnicators.\n */\n";
        let c = b"/* zlib.c -- compression.\n \
                  * Permission to wibble the foo is granted to all frobnicators.\n */\n";

        let chunk = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("a/ring.c", a), ("a/sha.c", b), ("a/zlib.c", c)]),
        );
        assert_eq!(chunk.status, 200, "{:?}", chunk.body);

        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["unknowns_persisted"], 1, "{:?}", f.body);
        assert_eq!(f.body["unknowns_files"], 3, "{:?}", f.body);

        let scan_id = crate::id::ScanId::from(f.body["scan_id"].as_str().unwrap());
        let rows = st.journal().list_unknowns_for_scan(&scan_id, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].occurrences, 3);
        // The representative keeps its own full header, so a reviewer
        // still sees real context rather than a stripped key.
        assert!(rows[0].snippet.contains("ring buffer"));
    }

    #[test]
    fn viewer_cannot_open_scan_session() {
        let st = state();
        let r = handle_request(
            &st,
            "POST",
            "/license/v1/scan/begin",
            Some(&token(Role::Viewer, "alice")),
            "{}",
        );
        assert_eq!(r.status, 403);
    }

    #[test]
    fn scan_chunk_and_finish_unknown_session_are_404() {
        let st = state();
        let c = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body("01NOPE", &[("a", b"x")]),
        );
        assert_eq!(c.status, 404);
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": "01NOPE" }).to_string(),
        );
        assert_eq!(f.status, 404);
    }

    #[test]
    fn scan_chunk_oversize_submission_is_400_and_session_survives() {
        let st = state();
        let sid = open_session(&st);
        let big = vec![b'a'; crate::scan::MAX_FILE_BYTES + 1];
        let r = post_op(&st, "/license/v1/scan/chunk", &chunk_body(&sid, &[("big", &big)]));
        assert_eq!(r.status, 400);
        // Decode failure happens before the session is popped; the
        // session is still usable.
        let ok = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("a.c", b"// SPDX-License-Identifier: ISC\nint a;\n")]),
        );
        assert_eq!(ok.status, 200, "{:?}", ok.body);
    }

    #[test]
    fn scan_abort_drops_the_session() {
        let st = state();
        let sid = open_session(&st);
        let a = post_op(
            &st,
            "/license/v1/scan/abort",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(a.status, 200);
        let c = post_op(&st, "/license/v1/scan/chunk", &chunk_body(&sid, &[("a", b"x")]));
        assert_eq!(c.status, 404);
    }

    #[test]
    fn scan_finish_applies_override_policy_and_flags_it() {
        let st = state();
        let sid = open_session(&st);
        post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[("a.c", b"// SPDX-License-Identifier: GPL-3.0-or-later\nint a;\n")]),
        );
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({
                "session_id": sid,
                "policy": { "override_aggregate": "MIT" },
            })
            .to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["aggregate"]["spdx"], "MIT");
        assert_eq!(f.body["aggregate"]["used_override"], true);
        assert_eq!(
            f.body["aggregate"]["computed_spdx_before_override"],
            "GPL-3.0-or-later"
        );
    }

    #[test]
    fn scan_finish_refuses_an_override_that_is_not_strict_spdx() {
        let st = state();
        let sid = open_session(&st);
        let finish = |ovr: &str| {
            post_op(
                &st,
                "/license/v1/scan/finish",
                &json!({ "session_id": sid, "policy": { "override_aggregate": ovr } }).to_string(),
            )
        };
        for bad in ["GPL-2.0-onl", "gpl", "Apache 2"] {
            let f = finish(bad);
            assert_eq!(f.status, 400, "{bad}: {:?}", f.body);
            assert!(f.body.to_string().contains("override_aggregate"), "{:?}", f.body);
        }
        let f = finish("MIT OR Apache-2.0");
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["aggregate"]["spdx"], "MIT OR Apache-2.0");
        assert_eq!(f.body["aggregate"]["used_override"], true);
    }

    #[test]
    fn scan_finish_empty_session_aggregates_to_noassertion() {
        let st = state();
        let sid = open_session(&st);
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["aggregate"]["spdx"], "NOASSERTION");
        assert_eq!(f.body["stats"]["submitted"], 0);
    }

    #[test]
    fn an_opinion_is_filed_by_a_curator_and_shown_with_the_evidence() {
        let st = state();
        let scan_id = st
            .journal()
            .insert_scan(&crate::rows::NewScan {
                started_at: "2026-09-23T00:00:00Z".into(),
                finished_at: "2026-09-23T00:00:01Z".into(),
                submission_count: 1,
                matched_count: 0,
                unknown_count: 1,
            })
            .unwrap();
        let uid = st
            .journal()
            .insert_unknown(&scan_id, "src/a.c", "/* Frobnitz terms apply. */", None, None)
            .unwrap();
        let path = format!("/license/v1/unknowns/{uid}/opinion");
        let body = json!({"spdx": "MIT", "confidence": 0.8, "rationale": "MIT body", "model": "m"}).to_string();
        let viewer = handle_request(&st, "POST", &path, Some(&token(Role::Viewer, "v")), &body);
        assert_eq!(viewer.status, 403);
        let op = handle_request(&st, "POST", &path, Some(&token(Role::Operator, "o")), &body);
        assert_eq!(op.status, 403);
        let r = handle_request(&st, "POST", &path, Some(&token(Role::Submitter, "license-opinion")), &body);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["opinion"]["decided_by"], "license-opinion");
        let bad = json!({"spdx": 7, "confidence": 0.8, "rationale": "r", "model": "m"}).to_string();
        let bad = handle_request(&st, "POST", &path, Some(&token(Role::Curator, "c")), &bad);
        assert_eq!(bad.status, 400);

        let d = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        assert_eq!(d.body["unknowns"][0]["opinion"]["spdx"], "MIT");
        let g = get_viewer(&st, "/license/v1/unknowns/groups");
        assert_eq!(g.body["groups"][0]["opinion"]["rationale"], "MIT body");

        let none = json!({"spdx": null, "confidence": 0.9, "rationale": "a pointer", "model": "m"}).to_string();
        let r = handle_request(&st, "POST", &path, Some(&token(Role::Curator, "c")), &none);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let d = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        assert!(d.body["unknowns"][0]["opinion"]["spdx"].is_null());
        assert_eq!(d.body["unknowns"][0]["opinion"]["rationale"], "a pointer");
    }

    #[test]
    fn scan_detail_returns_unknowns_with_suggestions() {
        let st = state();
        let sid = open_session(&st);
        // A no-match residue file persists as an unknown; the live
        // suggestion (low-confidence) path is exercised in the scan
        // module -- here we pin the persistence + detail plumbing by
        // inserting one suggested row directly too.
        post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[(
                "src/mystery.c",
                b"/* Copyright (c) Example. Use permitted under weird terms. */\nint x;\n",
            )]),
        );
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["unknowns_persisted"], 1);
        let scan_id = f.body["scan_id"].as_str().unwrap().to_string();
        st.journal()
            .insert_unknown(
                &crate::id::ScanId::from(scan_id.as_str()),
                "src/header.c",
                "/* ISC-ish permission grant */",
                Some("ISC"),
                Some(0.74),
            )
            .unwrap();

        let d = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        assert_eq!(d.status, 200, "{:?}", d.body);
        assert_eq!(d.body["submission_count"], 1);
        let unknowns = d.body["unknowns"].as_array().unwrap();
        assert_eq!(unknowns.len(), 2);
        assert_eq!(unknowns[0]["label"], "src/mystery.c");
        assert!(unknowns[0]["suggested_spdx"].is_null());
        assert!(unknowns[0]["snippet"].as_str().unwrap().contains("Copyright"));
        assert_eq!(unknowns[1]["suggested_spdx"], "ISC");
        assert!((unknowns[1]["suggested_score"].as_f64().unwrap() - 0.74).abs() < 1e-6);
        assert!(unknowns[0]["suggested_score"].is_null());
        assert!(unknowns[1]["resolved_at"].is_null());

        let missing = get_viewer(&st, "/license/v1/scans/01ZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert_eq!(missing.status, 404);
    }

    #[test]
    fn scan_detail_caps_a_fat_scan_and_reports_its_total() {
        let st = state();
        let scan_id = st
            .journal()
            .insert_scan(&NewScan {
                started_at: "t0".to_string(),
                finished_at: "t1".to_string(),
                submission_count: 2500,
                matched_count: 0,
                unknown_count: 2500,
            })
            .unwrap();
        {
            let j = st.journal();
            let tx = j.conn().unchecked_transaction().unwrap();
            for i in 0..2500 {
                j.insert_unknown(&scan_id, &format!("f{i}.c"), &format!("s{i}"), None, None)
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let d = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        assert_eq!(d.status, 200, "{:?}", d.body);
        let unknowns = d.body["unknowns"].as_array().unwrap();
        assert_eq!(unknowns.len(), 2000);
        assert_eq!(unknowns[0]["label"], "f0.c");
        assert_eq!(unknowns[1999]["label"], "f1999.c");
        assert_eq!(d.body["unknowns_total"], 2500);
        assert_eq!(d.body["unknowns_truncated"], true);
    }

    fn get_viewer(st: &ApiState, path: &str) -> HttpResponse {
        let tok = token(Role::Viewer, "alice");
        handle_request(st, "GET", path, Some(&tok), "")
    }

    #[test]
    fn reference_list_is_popularity_ordered_and_complete() {
        let st = state();
        let r = get_viewer(&st, "/license/v1/reference");
        assert_eq!(r.status, 200, "{:?}", r.body);
        let ids: Vec<&str> = r.body["licenses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(&ids[..3], &["MIT", "Apache-2.0", "GPL-2.0-only"]);
        // Complete: every bundled corpus entry appears exactly once.
        assert_eq!(ids.len(), autobuilder_license::CORPUS.len());
        for (name, _) in autobuilder_license::CORPUS {
            assert!(ids.contains(name), "{name} missing from reference list");
        }
    }

    /// A reference dir shaped like `make license-corpus` output.
    fn reference_state() -> (ApiState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            ("LGPL-2.0-or-later.txt", "GNU LIBRARY GENERAL PUBLIC LICENSE (or later)"),
            ("deprecated_LGPL-2.0+.txt", "deprecated copy"),
            ("LLVM-exception.txt", "LLVM Exceptions to the Apache 2.0 License"),
            ("MPL-1.1.txt", "Mozilla Public License Version 1.1"),
        ] {
            std::fs::write(dir.path().join(name), body).unwrap();
        }
        (state().with_reference_dir(dir.path()), dir)
    }

    #[test]
    fn reference_detail_resolves_what_the_review_pane_asks_for() {
        let (st, _dir) = reference_state();
        let text = |id: &str| {
            let r = get_viewer(&st, &format!("/license/v1/reference/{id}"));
            (r.status, r.body["text"].as_str().unwrap_or("").to_string())
        };
        // Legacy `+` is the -or-later file, and ids are case-blind.
        assert_eq!(text("LGPL-2.0+").1, "GNU LIBRARY GENERAL PUBLIC LICENSE (or later)");
        assert_eq!(text("mpl-1.1").1, "Mozilla Public License Version 1.1");
        // An expression is every component, bannered, percent-decoded.
        let (status, dual) = text("LGPL-3.0-or-later%20OR%20MPL-1.1");
        assert_eq!(status, 200);
        assert!(dual.starts_with("==== LGPL-3.0-or-later ===="), "{dual}");
        assert!(dual.contains("==== MPL-1.1 ====\n\nMozilla Public License Version 1.1"), "{dual}");
        let (_, with) = text("Apache-2.0%20WITH%20LLVM-exception");
        assert!(with.contains("==== LLVM-exception ====\n\nLLVM Exceptions"), "{with}");
        let (_, missing) = text("(MPL-1.1%20OR%20Frob-1.0)");
        assert!(missing.contains("==== Frob-1.0 ====\n\n(no reference text for this id)"), "{missing}");
        assert_eq!(text("Frob-1.0%20OR%20Zorp-2.0").0, 404);
        assert_eq!(text("..%2F..%2Fetc%2Fpasswd").0, 404);
    }

    #[test]
    fn percent_decode_leaves_stray_percents_alone() {
        assert_eq!(percent_decode("A%20OR%20B"), "A OR B");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz%2"), "%zz%2");
    }

    fn mit_state() -> ApiState {
        ApiState::new(
            Journal::open_in_memory().unwrap(),
            verifier(),
            {
                let mut store = TemplateStore::empty();
                store.add("MIT", "\
MIT License\n\nCopyright (c) <year> <copyright holders>\n\nPermission is hereby \
granted, free of charge, to any person obtaining a copy of this software and \
associated documentation files (the \"Software\"), to deal in the Software \
without restriction, including without limitation the rights to use, copy, \
modify, merge, publish, distribute, sublicense, and/or sell copies of the \
Software, and to permit persons to whom the Software is furnished to do so, \
subject to the following conditions:\n\nThe above copyright notice and this \
permission notice shall be included in all copies or substantial portions of \
the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY \
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF \
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.");
                store
            },
        )
    }

    const MIT_INSTANCE: &str = "MIT License\n\nCopyright (c) 2024 Example\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.";

    /// A state whose picker sees the bundled corpus -- enough entries
    /// for the shortlist behaviours to be observable.
    fn corpus_state() -> ApiState {
        ApiState::new(
            Journal::open_in_memory().unwrap(),
            verifier(),
            TemplateStore::empty(),
        )
        .with_ranking_store(crate::ranking_store())
    }

    fn post_rank(st: &ApiState, body: Value) -> HttpResponse {
        handle_request(
            st,
            "POST",
            "/license/v1/reference/rank",
            Some(&token(Role::Viewer, "alice")),
            &body.to_string(),
        )
    }

    #[test]
    fn reference_rank_leads_with_the_resembling_license() {
        let st = mit_state();
        let r = post_rank(&st, json!({ "snippet": MIT_INSTANCE }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        let cands = r.body["candidates"].as_array().unwrap();
        assert!(!cands.is_empty(), "{:?}", r.body);
        assert_eq!(cands[0]["spdx"], "MIT");
        assert_eq!(cands[0]["exception"], false);

        let bad = post_rank(&st, json!({ "snippet": "  " }));
        assert_eq!(bad.status, 400);
    }

    // The whole point of ranking server-side: a snippet that matches
    // nothing (nmap's NPSL header -- NPSL is not an SPDX id at all)
    // still comes back with the closest bodies to eyeball, where the
    // old thresholded nomination returned an empty list.
    #[test]
    fn reference_rank_returns_candidates_when_nothing_matches() {
        let st = corpus_state();
        let r = post_rank(&st, json!({
            "snippet": "This program is distributed under the terms of the Nmap \
Public Source License (NPSL). The exact license text applying to a particular \
Nmap release is contained in the LICENSE file distributed with that version.",
        }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        let cands = r.body["candidates"].as_array().unwrap();
        assert!(!cands.is_empty(), "a shortlist is always offered: {:?}", r.body);
        for c in cands {
            let score = c["score"].as_f64().unwrap();
            assert!(score < 0.9, "unexpected confident match: {c:?}");
        }
    }

    #[test]
    fn reference_rank_honours_and_clamps_limit() {
        let st = corpus_state();
        let body = json!({ "snippet": MIT_INSTANCE, "limit": 3 });
        let cands = post_rank(&st, body).body["candidates"].as_array().unwrap().len();
        assert_eq!(cands, 3);

        // Above the cap the corpus size is the only remaining bound.
        let r = post_rank(&st, json!({ "snippet": MIT_INSTANCE, "limit": 10_000 }));
        let n = r.body["candidates"].as_array().unwrap().len();
        assert!(n <= RANK_MAX_LIMIT, "returned {n}");

        // Zero clamps up to one rather than returning nothing.
        let r = post_rank(&st, json!({ "snippet": MIT_INSTANCE, "limit": 0 }));
        assert_eq!(r.body["candidates"].as_array().unwrap().len(), 1);
    }

    // A snippet that is a preamble with a full license appended scores
    // low against every single template; containment must still find
    // the embedded body and sort it ahead of the similarity ranking.
    #[test]
    fn reference_rank_surfaces_a_contained_license() {
        let st = mit_state();
        let snippet = format!(
            "This package is a collection of unrelated notes about the build \
system, the release process and the maintainers, none of which is a licence \
grant of any kind.\n\n{MIT_INSTANCE}"
        );
        let r = post_rank(&st, json!({ "snippet": snippet }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        let cands = r.body["candidates"].as_array().unwrap();
        assert_eq!(cands[0]["spdx"], "MIT", "{cands:?}");
        assert_eq!(cands[0]["contained"], true, "{cands:?}");
    }

    // Exceptions are rankable (the scan store drops them) but flagged,
    // so the UI composes `<license> WITH <id>` instead of booking one
    // alone -- a bare exception id is not a license expression.
    #[test]
    fn reference_rank_flags_exception_candidates() {
        let note = "NOTE! This copyright does *not* cover user programs that use \
kernel services by normal system calls - this is merely considered normal use \
of the kernel, and does *not* fall under the heading of derived work.";
        let mut store = TemplateStore::empty();
        store.add_match_only("Linux-syscall-note", note);
        let st = ApiState::new(Journal::open_in_memory().unwrap(), verifier(), TemplateStore::empty())
            .with_ranking_store(store);

        let r = post_rank(&st, json!({ "snippet": note }));
        assert_eq!(r.status, 200, "{:?}", r.body);
        let cands = r.body["candidates"].as_array().unwrap();
        assert_eq!(cands[0]["spdx"], "Linux-syscall-note");
        assert_eq!(cands[0]["exception"], true, "{cands:?}");
    }

    // The ranking store is what the picker sees; the scan store must
    // not be consulted when one was supplied.
    #[test]
    fn reference_rank_prefers_the_ranking_store_over_the_scan_store() {
        let mut ranking = TemplateStore::empty();
        ranking.add_match_only("Beerware", "THE BEER-WARE LICENSE: as long as you retain this notice you can do whatever you want with this stuff. If we meet some day, and you think this stuff is worth it, you can buy me a beer in return.");
        let st = mit_state().with_ranking_store(ranking);

        let r = post_rank(&st, json!({ "snippet": MIT_INSTANCE }));
        let cands = r.body["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 1, "{cands:?}");
        assert_eq!(cands[0]["spdx"], "Beerware", "{cands:?}");
    }

    #[test]
    fn reference_detail_returns_body_or_404() {
        let st = state();
        let r = get_viewer(&st, "/license/v1/reference/ISC");
        assert_eq!(r.status, 200);
        assert!(
            r.body["text"].as_str().unwrap().to_lowercase().contains("permission to use"),
            "expected the ISC body"
        );
        // -or-later normalizes onto the bundled -only body.
        let r = get_viewer(&st, "/license/v1/reference/GPL-2.0-or-later");
        assert_eq!(r.status, 200);
        let r = get_viewer(&st, "/license/v1/reference/EUPL-1.2");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn unknown_resolve_books_a_candidate_pattern_actor_from_token() {
        let st = state();
        let sid = open_session(&st);
        post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[(
                "Makefile",
                b"# Copyright (c) Example Corp.\n# Licensed under BSD or GPLv2, your choice.\n",
            )]),
        );
        let f = post_op(
            &st,
            "/license/v1/scan/finish",
            &json!({ "session_id": sid }).to_string(),
        );
        assert_eq!(f.body["unknowns_persisted"], 1, "{:?}", f.body);
        let scan_id = f.body["scan_id"].as_str().unwrap();
        let d = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        let uid = d.body["unknowns"][0]["id"].as_str().unwrap().to_string();

        // Viewer cannot book.
        let viewer = handle_request(
            &st,
            "POST",
            &format!("/license/v1/unknowns/{uid}/resolve"),
            Some(&token(Role::Viewer, "alice")),
            r#"{"spdx": "BSD-3-Clause OR GPL-2.0-only"}"#,
        );
        assert_eq!(viewer.status, 403);

        let tok = token(Role::Curator, "sofar");
        let r = handle_request(
            &st,
            "POST",
            &format!("/license/v1/unknowns/{uid}/resolve"),
            Some(&tok),
            r#"{"spdx": "BSD-3-Clause OR GPL-2.0-only"}"#,
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["status"], "candidate");
        let pid = crate::id::PatternId::from(r.body["pattern_id"].as_str().unwrap());
        let p = st.journal().get_pattern(&pid).unwrap().unwrap();
        assert_eq!(p.created_by, "sofar");
        assert!(p.snippet_text.contains("Example Corp"));

        // The detail now names what the unknown was booked as -- the
        // scan-resolve pre-fill consumes this.
        const BOOKED: &str = "BSD-3-Clause OR GPL-2.0-only";
        let d2 = get_viewer(&st, &format!("/license/v1/scans/{scan_id}"));
        assert_eq!(d2.body["unknowns"][0]["resolved_spdx"], BOOKED, "{:?}", d2.body);
        assert!(!d2.body["unknowns"][0]["resolved_at"].is_null());

        // Re-resolution refused; vague value blacklist-shaped errors are 400.
        let again = handle_request(
            &st,
            "POST",
            &format!("/license/v1/unknowns/{uid}/resolve"),
            Some(&tok),
            r#"{"spdx": "MIT"}"#,
        );
        assert_eq!(again.status, 409);
        let missing = handle_request(
            &st,
            "POST",
            "/license/v1/unknowns/01ZZZZZZZZZZZZZZZZZZZZZZZZ/resolve",
            Some(&tok),
            r#"{"spdx": "MIT"}"#,
        );
        assert_eq!(missing.status, 404);
    }

    #[test]
    fn scan_begin_evicts_oldest_session_at_cap() {
        let st = state();
        let first = open_session(&st);
        for _ in 0..MAX_SCAN_SESSIONS {
            open_session(&st);
        }
        // The cap displaced the oldest (first) session.
        let c = post_op(&st, "/license/v1/scan/chunk", &chunk_body(&first, &[("a", b"x")]));
        assert_eq!(c.status, 404, "{:?}", c.body);
    }

    // --- routing guards (handle_request line 144) ---

    // scan_finish's matched_count sums six per-source counters. The
    // existing happy-path test only lights up spdx_tag, so `+ -> -` on
    // the other addends (subtracting zero) and `+ -> *` (times zero)
    // stay invisible. Lighting up spdx_tag, spdx_tag_conflict, and
    // gnu_notice together makes three addends non-zero: every `+ -> *`
    // collapses the product to zero and the non-zero `+ -> -` flips the
    // sum, so matched_count moves off 3. unknowns_discarded_no_signal
    // also exercises the `total - retained` subtraction.
    #[test]
    fn scan_finish_matched_count_sums_distinct_sources() {
        let st = state();
        let sid = open_session(&st);
        let chunk = post_op(
            &st,
            "/license/v1/scan/chunk",
            &chunk_body(&sid, &[
                ("tag.c", b"// SPDX-License-Identifier: MIT\nint a;\n".as_slice()),
                (
                    "conflict.c",
                    b"/* SPDX-License-Identifier: MIT */\n/* SPDX-License-Identifier: Apache-2.0 */\nint b;\n".as_slice(),
                ),
                (
                    "notice.c",
                    b"/* This program is free software: you can redistribute it and/or modify it \
under the terms of the GNU General Public License as published by the Free Software \
Foundation, either version 3 of the License, or (at your option) any later version. */\n".as_slice(),
                ),
                // grant-worded residue: persists. no-signal residue: discarded.
                ("grant.txt", b"Redistribution and use is permitted under stated terms.".as_slice()),
                ("noise.bin", b"\x00\x01\x02 not text and no license at all".as_slice()),
            ]),
        );
        assert_eq!(chunk.status, 200, "{:?}", chunk.body);

        let f = post_op(&st, "/license/v1/scan/finish", &json!({ "session_id": sid }).to_string());
        assert_eq!(f.status, 200, "{:?}", f.body);
        assert_eq!(f.body["stats"]["spdx_tag"], 1);
        assert_eq!(f.body["stats"]["spdx_tag_conflict"], 1);
        assert_eq!(f.body["stats"]["gnu_notice"], 1);
        assert_eq!(f.body["unknowns_discarded_no_signal"], 1);

        let scan_id = crate::id::ScanId::from(f.body["scan_id"].as_str().unwrap());
        let scan = st.journal().get_scan(&scan_id).unwrap().unwrap();
        assert_eq!(scan.matched_count, 3, "spdx_tag + conflict + gnu_notice");
    }

    #[test]
    fn single_segment_path_is_404_not_panic() {
        // `segs.len() < 2` must guard the segs[1] access; `< -> ==`
        // lets a 1-segment path fall through and index-panic.
        let r = handle_request(&state(), "GET", "/license", None, "");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn wrong_namespace_does_not_reach_a_handler() {
        // `|| -> &&` on the namespace guard would route "/x/v1/patterns"
        // into patterns_list instead of 404ing.
        let st = state();
        let tok = token(Role::Viewer, "alice");
        let r = handle_request(&st, "GET", "/x/v1/patterns", Some(&tok), "");
        assert_eq!(r.status, 404, "{:?}", r.body);
    }

    // --- pure helpers ---

    #[test]
    fn evidence_key_is_deterministic_and_distinguishing() {
        assert_eq!(evidence_key("a", Some("MIT")), evidence_key("a", Some("MIT")));
        assert_ne!(evidence_key("a", None), evidence_key("b", None));
        assert_ne!(evidence_key("a", Some("MIT")), evidence_key("a", Some("ISC")));
        assert_ne!(evidence_key("a", None), evidence_key("a", Some("MIT")));
    }

    #[test]
    fn head_passes_short_and_marks_truncation() {
        assert_eq!(head("abc", 5), "abc");
        assert_eq!(head("abcde", 5), "abcde");
        assert_eq!(head("abcdef", 5), "abcde ...");
    }

    // --- empty-field guards reject before the journal lookup ---

    #[test]
    fn pattern_retire_rejects_blank_reason() {
        let st = state();
        let r = handle_request(
            &st, "POST", "/license/v1/patterns/nope/retire",
            Some(&token(Role::Curator, "sofar")), r#"{"reason":"  "}"#,
        );
        assert_eq!(r.status, 400, "{:?}", r.body);
    }

    #[test]
    fn excluded_retire_distinguishes_blank_reason_from_missing_row() {
        let st = state();
        let tok = token(Role::Curator, "sofar");
        // blank reason -> 400 before the lookup (kills guard -> true)
        let blank = handle_request(
            &st, "POST", "/license/v1/excluded/nope/retire", Some(&tok), r#"{"reason":"  "}"#,
        );
        assert_eq!(blank.status, 400, "{:?}", blank.body);
        // valid reason, missing row -> 404 past the guard (kills guard
        // -> false and the deleted negation)
        let missing = handle_request(
            &st, "POST", "/license/v1/excluded/nope/retire", Some(&tok), r#"{"reason":"obsolete"}"#,
        );
        assert_eq!(missing.status, 404, "{:?}", missing.body);
    }

    #[test]
    fn decision_errors_map_to_status_by_kind_not_by_message() {
        let st = state();
        let scan_id = st
            .journal()
            .insert_scan(&NewScan {
                started_at: "t0".to_string(),
                finished_at: "t1".to_string(),
                submission_count: 1,
                matched_count: 0,
                unknown_count: 1,
            })
            .unwrap();
        let uid = st.journal().insert_unknown(&scan_id, "a.c", "some header", None, None).unwrap();
        let resolve = |id: &str, spdx: &str| {
            as_role(
                &st,
                "POST",
                &format!("/license/v1/unknowns/{id}/resolve"),
                Role::Curator,
                &json!({ "spdx": spdx }),
            )
        };
        st.journal().add_blacklist_token("not found", "sofar").unwrap();
        assert_eq!(resolve(&uid.to_string(), "not found").status, 400);
        assert_eq!(resolve("01NOSUCHUNKNOWN0000000000", "MIT").status, 404);
        st.journal()
            .conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_patterns BEFORE INSERT ON patterns \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert_eq!(resolve(&uid.to_string(), "MIT").status, 500);
        st.journal().conn().execute_batch("DROP TRIGGER fail_patterns").unwrap();
        assert_eq!(resolve(&uid.to_string(), "MIT").status, 200);
        assert_eq!(resolve(&uid.to_string(), "MIT").status, 409);

        let opinion = |id: &str, spdx: &str| {
            as_role(
                &st,
                "POST",
                &format!("/license/v1/unknowns/{id}/opinion"),
                Role::Curator,
                &json!({ "spdx": spdx, "confidence": 0.5, "rationale": "r", "model": "m" }),
            )
        };
        assert_eq!(opinion(&uid.to_string(), "not found").status, 400);
        assert_eq!(opinion("01NOSUCHUNKNOWN0000000000", "MIT").status, 404);

        st.journal().conn().execute_batch("DROP TABLE blacklist").unwrap();
        let r = as_role(&st, "GET", "/license/v1/blacklist", Role::Viewer, &json!({}));
        assert_eq!(r.status, 500, "{:?}", r.body);
    }

    fn as_role(st: &ApiState, method: &str, path: &str, role: Role, body: &Value) -> HttpResponse {
        let tok = token(role, "real-curator");
        handle_request(st, method, path, Some(&format!("Bearer {tok}")), &body.to_string())
    }

    #[test]
    fn blacklist_round_trips_and_is_role_split() {
        let st = state();
        let add = json!({ "token": "all rights reserved" });
        assert_eq!(handle_request(&st, "POST", "/license/v1/blacklist", None, &add.to_string()).status, 401);
        assert_eq!(as_role(&st, "POST", "/license/v1/blacklist", Role::Viewer, &add).status, 403);

        let r = as_role(&st, "POST", "/license/v1/blacklist", Role::Curator, &add);
        assert_eq!(r.status, 200, "{:?}", r.body);

        let listed = as_role(&st, "GET", "/license/v1/blacklist", Role::Viewer, &json!({}));
        assert_eq!(listed.status, 200, "{:?}", listed.body);
        assert_eq!(listed.body["count"], 1);

        let retire = json!({ "token": "all rights reserved", "reason": "wrong call" });
        assert_eq!(
            as_role(&st, "POST", "/license/v1/blacklist/retire", Role::Viewer, &retire).status,
            403
        );
        let r = as_role(&st, "POST", "/license/v1/blacklist/retire", Role::Curator, &retire);
        assert_eq!(r.status, 200, "{:?}", r.body);

        // Retired rows are hidden by default and shown on request.
        let d = as_role(&st, "GET", "/license/v1/blacklist", Role::Viewer, &json!({}));
        assert_eq!(d.body["count"], 0, "{:?}", d.body);
        let all = as_role(
            &st,
            "GET",
            "/license/v1/blacklist?include_retired=true",
            Role::Viewer,
            &json!({}),
        );
        assert_eq!(all.body["count"], 1, "{:?}", all.body);
    }

    #[test]
    fn translations_round_trip_and_validate_spdx() {
        let st = state();
        let bad = json!({ "from_string": "GPL v2 or later", "to_string": "not a license" });
        let r = as_role(&st, "POST", "/license/v1/translations", Role::Curator, &bad);
        assert_eq!(r.status, 400, "{:?}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains("SPDX"), "{:?}", r.body);

        let good = json!({ "from_string": "GPL v2 or later", "to_string": "GPL-2.0-or-later" });
        assert_eq!(as_role(&st, "POST", "/license/v1/translations", Role::Viewer, &good).status, 403);
        let r = as_role(&st, "POST", "/license/v1/translations", Role::Curator, &good);
        assert_eq!(r.status, 200, "{:?}", r.body);

        let listed = as_role(&st, "GET", "/license/v1/translations", Role::Viewer, &json!({}));
        assert_eq!(listed.body["count"], 1, "{:?}", listed.body);

        let retire = json!({ "from_string": "GPL v2 or later", "reason": "superseded" });
        let r = as_role(&st, "POST", "/license/v1/translations/retire", Role::Curator, &retire);
        assert_eq!(r.status, 200, "{:?}", r.body);
        let d = as_role(&st, "GET", "/license/v1/translations", Role::Viewer, &json!({}));
        assert_eq!(d.body["count"], 0, "{:?}", d.body);

        // A deprecated GNU target is stored in its current form.
        let plus = json!({ "from_string": "GPLv2+", "to_string": "GPL-2.0+" });
        let r = as_role(&st, "POST", "/license/v1/translations", Role::Curator, &plus);
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert_eq!(r.body["to_string"], "GPL-2.0-or-later", "{:?}", r.body);
    }

    #[test]
    fn the_actor_is_the_token_sub_not_the_body() {
        let st = state();
        let r = as_role(
            &st,
            "POST",
            "/license/v1/blacklist",
            Role::Curator,
            &json!({ "token": "tok", "decided_by": "attacker" }),
        );
        assert_eq!(r.status, 200, "{:?}", r.body);
        let listed = as_role(
            &st,
            "GET",
            "/license/v1/blacklist?include_retired=true",
            Role::Viewer,
            &json!({}),
        );
        let row = &listed.body["tokens"][0];
        let who = row.to_string();
        assert!(who.contains("real-curator"), "{row}");
        assert!(!who.contains("attacker"), "{row}");
    }

    /// Every tool the client advertises, routed and then actually sent
    /// to the endpoint that answers it. Routing to the right path is
    /// not the same as sending fields the handler reads; designer
    /// shipped a broken recipe_lint because only the path was checked.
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
                        Some("string") => { args.insert(k.clone(), json!("x")); }
                        Some("boolean") => { args.insert(k.clone(), json!(true)); }
                        Some("integer") => { args.insert(k.clone(), json!(5)); }
                        _ => {}
                    }
                }
            }
            Value::Object(args)
        }

        let st = state();
        let tok = token(Role::Admin, "a");
        let listed = mcp_api_client::tools_list(&crate::mcp_client::surface());
        let tools = listed["tools"].as_array().unwrap();
        assert!(!tools.is_empty());
        let mut checked = 0;
        for t in tools {
            let name = t["name"].as_str().unwrap();
            let call = match crate::mcp_client::route(name, &dummy_args(t)) {
                Ok(c) => c,
                // `scan` is a session, not one request; it is driven by
                // the surface's custom handler and covered separately.
                Err(mcp_api_client::RouteError::Unknown) if name == "scan" => continue,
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
            checked += 1;
        }
        assert!(checked >= 14, "only {checked} tools cross-checked");
    }

    /// The scan session end to end through the custom handler's own
    /// endpoints: begin, chunk, finish.
    #[test]
    fn the_scan_session_endpoints_accept_the_clients_bodies() {
        let st = state();
        let tok = token(Role::Admin, "a");
        let call = |method: &str, path: &str, body: Value| {
            handle_request(&st, method, path, Some(&format!("Bearer {tok}")), &body.to_string())
        };
        let begun = call("POST", "/license/v1/scan/begin", json!({}));
        assert_eq!(begun.status, 200, "{:?}", begun.body);
        let session = begun.body["session_id"].as_str().unwrap().to_string();

        let chunk = call(
            "POST",
            "/license/v1/scan/chunk",
            json!({
                "session_id": session,
                "submissions": [{ "label": "a.c", "bytes_base64": "" }],
            }),
        );
        assert_eq!(chunk.status, 200, "{:?}", chunk.body);

        let done = call(
            "POST",
            "/license/v1/scan/finish",
            json!({ "session_id": session }),
        );
        assert_eq!(done.status, 200, "{:?}", done.body);
    }
}
