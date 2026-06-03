//! HTTP review surface over the license corpus: the `/license/v1/*`
//! endpoints dispatch-web proxies for the corpus-review SPA. Twin of
//! `designer-api`: sync `tiny_http` over a Unix socket, RBAC-gated by
//! the shared `dispatch-token` crate, with the decision actor stamped
//! from the verified token `sub` -- never the request body.
//!
//! The corpus is global (not registry-scoped), so authorization checks
//! the role only (viewer to read, curator to promote/retire); no
//! registry/stage-repo scope target is passed.
//!
//! [`handle_request`] is pure (state + request -> response) so routing,
//! authz, and actor-stamping are testable without sockets.

use std::sync::{Arc, Mutex};

use autobuilder_api::{Role, TokenClaims};
use dispatch_token::verify::{AuthorizationDecision, PasetoVerifier};
use serde_json::{Value, json};

use crate::id::PatternId;
use crate::journal::Journal;
use crate::model::PatternStatus;
use crate::rows::{Pattern, PatternEvent};

/// hit_count gate for Proposed -> Curated. Mirrors the same constant at
/// the MCP boundary (`mcp::PROPOSED_TO_CURATED_MIN_HITS`): a pattern
/// must have fired on real scans before it graduates to curated.
const PROPOSED_TO_CURATED_MIN_HITS: i64 = 5;

/// Length of the snippet preview returned in list responses (the full
/// text comes back only from the per-pattern detail endpoint).
const SNIPPET_HEAD_CHARS: usize = 200;

/// Server state shared across worker threads.
pub struct ApiState {
    pub journal: Mutex<Journal>,
    pub verifier: PasetoVerifier,
}

impl ApiState {
    /// Acquire the single-writer journal, recovering from a poisoned
    /// lock rather than panicking (mirrors designer-api): a panic in a
    /// prior handler would otherwise take the whole worker pool down,
    /// and the journal's writes are individually transactional.
    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(|e| e.into_inner())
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
/// the `Bearer ` prefix). `path` may carry a query string, which is
/// ignored here (the routes take no query parameters).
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
            guarded(state, auth_header, Role::Viewer, |_c, st| patterns_list(st))
        }
        ("GET", ["patterns", id]) => {
            guarded(state, auth_header, Role::Viewer, |_c, st| {
                pattern_detail(st, id)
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
        _ => HttpResponse::err(404, format!("no such route: {method} {path}")),
    }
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
        let n = match j.list_patterns_by_status(status) {
            Ok(v) => v.len() as i64,
            Err(e) => return HttpResponse::err(500, format!("sqlite: {e}")),
        };
        by_status.insert(status.as_str().to_string(), json!(n));
        total += n;
    }
    by_status.insert("total".to_string(), json!(total));
    HttpResponse::ok(Value::Object(by_status))
}

fn patterns_list(state: &ApiState) -> HttpResponse {
    let j = state.journal();
    let patterns = match j.list_all_patterns() {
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
    HttpResponse::ok(json!({ "patterns": items }))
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
    HttpResponse::ok(pattern_detail_json(&pattern, &events))
}

fn pattern_promote(
    state: &ApiState,
    claims: &TokenClaims,
    id: &str,
    body: &Value,
) -> HttpResponse {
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
            HttpResponse::ok(pattern_detail_json(&p, &events))
        }
        Err(e) => HttpResponse::err(409, e.to_string()),
    }
}

fn pattern_retire(
    state: &ApiState,
    claims: &TokenClaims,
    id: &str,
    body: &Value,
) -> HttpResponse {
    let reason = match body.get("reason").and_then(|v| v.as_str()) {
        Some(r) if !r.trim().is_empty() => r,
        _ => return HttpResponse::err(400, "missing required string field \"reason\""),
    };
    let pid = PatternId::from(id);
    let j = state.journal();
    match j.retire_pattern(&pid, &claims.sub, reason) {
        Ok(p) => {
            let events = j.list_pattern_events(&pid).unwrap_or_default();
            HttpResponse::ok(pattern_detail_json(&p, &events))
        }
        Err(e) => {
            // Not-found is a 404; an illegal transition (already
            // retired) is a 409. The journal Error Display carries the
            // detail either way.
            let msg = e.to_string();
            let status = if msg.contains("not found") { 404 } else { 409 };
            HttpResponse::err(status, msg)
        }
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

fn pattern_detail_json(p: &Pattern, events: &[PatternEvent]) -> Value {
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
        "reference_text": reference_text_for(&p.spdx),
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

/// Serve `/license/v1/*` over a Unix socket. A small worker pool calls
/// the pure [`handle_request`]; mirrors `designer::http::serve_unix`.
pub fn serve_unix(socket_path: &std::path::Path, state: Arc<ApiState>) -> std::io::Result<()> {
    let _ = std::fs::remove_file(socket_path);
    let server = tiny_http::Server::http_unix(socket_path)
        .map_err(|e| std::io::Error::other(format!("bind {}: {e}", socket_path.display())))?;
    let server = Arc::new(server);

    let mut workers = Vec::new();
    for _ in 0..4 {
        let server = Arc::clone(&server);
        let state = Arc::clone(&state);
        workers.push(std::thread::spawn(move || {
            for mut request in server.incoming_requests() {
                let method = request.method().as_str().to_string();
                let url = request.url().to_string();
                let auth = request
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Authorization"))
                    .map(|h| h.value.as_str().to_string());
                let mut body = String::new();
                let _ = std::io::Read::read_to_string(request.as_reader(), &mut body);

                let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_request(&state, &method, &url, auth.as_deref(), &body)
                }))
                .unwrap_or_else(|_| {
                    HttpResponse::err(500, "internal error: request handler panicked")
                });
                let data = resp.body.to_string();
                let header =
                    tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                        .expect("static header");
                let response = tiny_http::Response::from_string(data)
                    .with_status_code(resp.status)
                    .with_header(header);
                let _ = request.respond(response);
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewPattern;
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

    fn token(role: Role, sub: &str) -> String {
        let claims = TokenClaims {
            sub: sub.into(),
            role,
            scope: Scope::unrestricted(),
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
        };
        dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap()
    }

    fn state() -> ApiState {
        ApiState {
            journal: Mutex::new(Journal::open_in_memory().unwrap()),
            verifier: verifier(),
        }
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
}
