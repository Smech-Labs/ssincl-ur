//! Minimal MCP server: JSON-RPC 2.0 over stdio, line-delimited
//! per the MCP stdio transport (protocol version 2025-03-26).
//! The transport (read loop, envelope, error-code constants)
//! lives in the shared `mcp-stdio` crate; this module owns the
//! method dispatch and tool semantics.
//!
//! The wire layer is split so tests don't have to drive stdio:
//!
//! - [`handle_request`] is pure: it takes a [`Context`] + one
//!   parsed [`Request`] and returns the response line (or
//!   `None` for notifications -- suppression lives here, not
//!   in the transport).
//! - [`handle_line`] parses one raw JSON-RPC line and delegates
//!   to [`handle_request`]; unit tests drive it directly.
//! - [`serve_stdio`] hands [`handle_request`] to the shared
//!   transport loop until stdin closes.
//!
//! Tools today are the corpus curation surface:
//!
//! - `corpus_stats` -- pattern counts per status (the cheap
//!   sanity tool for clients verifying the server is alive +
//!   has data).
//! - `pattern_list` -- list patterns, optionally filtered by
//!   status, oldest first.
//! - `pattern_inspect` -- one pattern row plus its full audit
//!   trail from `pattern_events`.
//! - `pattern_promote` -- walk a pattern Candidate -> Proposed
//!   -> Curated, with the hit-count >= 5 gate enforced at the
//!   MCP boundary (the journal accepts arbitrary promotion;
//!   the policy lives here so it's visible + overrideable).
//! - `pattern_retire` -- mark a pattern Retired with a
//!   mandatory reason.
//!
//! Scan + resolve_unknown tools land in slice 5.

use std::collections::HashMap;

use mcp_stdio::Request;
use serde_json::{Value, json};

use crate::TemplateStore;
use crate::aggregate::{AggregationPolicy, aggregate};
use crate::error::Error;
use crate::id::{PatternId, UnknownId};
use crate::journal::Journal;
use crate::model::PatternStatus;
use crate::rows::{BlacklistEntry, NewScan, Pattern, PatternEvent, TranslationEntry};
use crate::scan::{DetectionSource, ScanReport, Submission, scan_submissions};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "license-mcp";
pub const SERVER_VERSION: &str = version_stamp::VERSION;

/// hit_count threshold for Proposed -> Curated promotion. The
/// design says "after the pattern has fired on N >= 5 real
/// scans without retraction." Enforced at the MCP boundary;
/// the journal layer is policy-free.
pub const PROPOSED_TO_CURATED_MIN_HITS: i64 = 5;

/// What license-mcp's handlers see.
///
/// The journal is the authoritative store of patterns + (future)
/// scans + unknowns. The builtin_store carries the bundled SPDX
/// templates for tier 2; callers (or tests) provide it. The
/// custom store for tier 3 is materialized fresh from the
/// journal on every scan call so curation edits are picked up
/// without a server restart (slice 5+ may cache it for cost).
pub struct Context<'a> {
    pub journal: &'a Journal,
    pub builtin_store: TemplateStore,
}

impl<'a> Context<'a> {
    /// New context with an empty builtin store. Useful for tests
    /// that don't care about tier 2 and for the (transitional)
    /// scaffold phase before autobuilder-license's
    /// builtin_store is wired in.
    pub fn new(journal: &'a Journal) -> Self {
        Self {
            journal,
            builtin_store: TemplateStore::empty(),
        }
    }

    /// Replace the builtin store. Used by the binary at startup
    /// to load the bundled SPDX templates (currently empty; the
    /// workspace-join with autobuilder-license puts real
    /// templates here).
    pub fn with_builtin_store(mut self, store: TemplateStore) -> Self {
        self.builtin_store = store;
        self
    }
}

/// Read JSON-RPC messages from stdin, write responses to stdout
/// until stdin closes, via the shared `mcp-stdio` transport.
/// Notifications (no `id` field) generate no response. Anything
/// that fails to parse becomes a JSON-RPC parse-error envelope
/// on stdout -- the server does not exit on malformed input.
pub fn serve_stdio(ctx: &Context<'_>) -> Result<(), Error> {
    mcp_stdio::serve_stdio(|req| handle_request(ctx, req)).map_err(|e| Error::Io {
        path: "<stdio>".to_string(),
        source: e,
    })
}

/// Parse one raw JSON-RPC line and dispatch. Unit tests drive
/// this directly so the stdio loop stays out of the way.
pub fn handle_line(ctx: &Context<'_>, line: &str) -> Option<String> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(mcp_stdio::error_response(
                None,
                mcp_stdio::PARSE_ERROR,
                &format!("parse error: {e}"),
            ));
        }
    };
    handle_request(
        ctx,
        Request {
            method: parsed
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            params: parsed.get("params").cloned().unwrap_or(Value::Null),
            id: parsed.get("id").cloned(),
        },
    )
}

/// Pure dispatch: one parsed [`Request`] in, the response line
/// out (or `None` for notifications -- requests with no `id`
/// are accepted silently: initialized, cancellation, log
/// notifications, etc.).
pub fn handle_request(ctx: &Context<'_>, req: Request) -> Option<String> {
    let id = req.id?;

    let outcome = match req.method.as_str() {
        "initialize" => Ok(initialize_result()),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => tools_call(ctx, &req.params),
        "ping" => Ok(json!({})),
        "" => Err((mcp_stdio::INVALID_REQUEST, "missing method".to_string())),
        other => Err((
            mcp_stdio::METHOD_NOT_FOUND,
            format!("method not found: {other:?}"),
        )),
    };

    Some(match outcome {
        Ok(result) => mcp_stdio::success_response(&id, result),
        Err((code, message)) => mcp_stdio::error_response(Some(&id), code, &message),
    })
}

fn initialize_result() -> Value {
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
                "name": "scan",
                "description":
                    "Run the per-file detection ladder against a batch of submissions. Each submission carries a `label` (the file's relative path inside the unpacked tarball) and `bytes_base64` (the file's contents, standard base64). The ladder is: SPDX-License-Identifier tag, or a manifest's declared license (Cargo.toml, package.json, pyproject.toml) -> GNU and standard short-form notice grammar -> askalono against the builtin SPDX templates, whole file then leading comment block -> askalono against license-mcp's curated custom corpus -> containment scan for concatenated license texts -> residue (an unknown for the review queue). Returns the `scan_id`, the `aggregate`, a `stats` summary, and counts of unknowns persisted (`unknowns_persisted` distinct, `unknowns_files` files behind them, `unknowns_discarded_no_signal`); read the queued unknowns with unknown_group_list. Max per-file size is 1 MiB; exceeding it surfaces as a tool error. The aggregate always runs: the default policy excludes vendor/ + autotools-generated + generated parsers + common test-fixture paths; optional `policy.extra_skip` / `extra_include` extend or undo the defaults; `override_aggregate` (a strict SPDX expression, else the call fails) is a last-resort manual override that still leaves the per-file scan exhaustive.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "submissions": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "label":        { "type": "string" },
                                    "bytes_base64": { "type": "string" }
                                },
                                "required": ["label", "bytes_base64"],
                                "additionalProperties": false
                            }
                        },
                        "policy": {
                            "type": "object",
                            "properties": {
                                "extra_skip":         { "type": "array", "items": { "type": "string" } },
                                "extra_include":      { "type": "array", "items": { "type": "string" } },
                                "override_aggregate": { "type": "string" }
                            },
                            "additionalProperties": false
                        }
                    },
                    "required": ["submissions"],
                    "additionalProperties": false
                }
            },
            {
                "name": "resolve_unknown",
                "description":
                    "Classify a previously-emitted Unknown by supplying an SPDX expression. The snippet (defaults to the unknown's captured snippet; can be overridden) is inserted as a Candidate pattern in the corpus, and the unknown row is stamped resolved. The new pattern does NOT participate in matching until a human runs pattern_promote on it (Candidate -> Proposed gate). Translations apply first; refuses if the unknown is already resolved, if the value or any license term in it is blacklisted, or if it does not parse with strict SPDX ids.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "unknown_id": { "type": "string" },
                        "spdx":       { "type": "string" },
                        "decided_by": { "type": "string" },
                        "snippet":    { "type": "string" }
                    },
                    "required": ["unknown_id", "spdx", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "exclude_unknown",
                "description":
                    "Disposition a previously-emitted Unknown as carrying NO license (a reference/mention/false-positive, not a grant). The unknown's exact snippet is added to the content-addressed suppression list so it is never emitted as an unknown again on any future scan, and every queued row carrying that snippet is cleared at once. Books NO pattern and NO SPDX -- the file contributes nothing to any package aggregate (the aggregate never shows NONE/NOASSERTION on its account). A curator can reverse it from the review UI (license-api POST /license/v1/excluded/{id}/retire). Use this for snippets that trip the grant-language gate but are not actually licenses.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "unknown_id": { "type": "string" },
                        "decided_by": { "type": "string" }
                    },
                    "required": ["unknown_id", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "corpus_stats",
                "description":
                    "Counts of patterns by status. Cheap sanity tool for clients verifying the server is alive and has corpus data.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_list",
                "description":
                    "List patterns, oldest first. When `status` is given (one of candidate / proposed / curated / retired), restrict to that status; otherwise returns every pattern.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "status": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "unknown_group_list",
                "description":
                    "The unresolved review queue, collapsed: one entry per distinct license notice rather than one per file, ordered so the entry with the most files behind it comes first. Each entry carries `representative` -- the unknown id that resolve_unknown / exclude_unknown take -- plus `notice` (the grant text it was grouped on, up to 400 chars), `label` (the representative's path), `snippet_head` (the first 1200 chars of its stored evidence), the scanner's suggestion, and any advisory `opinion`. `distinct_suggestions` above 1 means the scanner guessed inconsistently across files sharing this notice; read the evidence before deciding. Deciding an entry acts on the representative row only: it books a pattern that catches the rest on their next scan, it does not clear the other queued rows in place. `limit` defaults to 200, 0 means no cap.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_inspect",
                "description":
                    "Read one pattern row plus its full audit trail (pattern_events) ordered oldest first.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_promote",
                "description":
                    "Walk a pattern through the lifecycle: Candidate -> Proposed (first human confirm) or Proposed -> Curated (second confirm, requires hit_count >= 5). Curated and Retired patterns cannot be promoted. Returns the updated pattern.",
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
                "name": "blacklist_add",
                "description":
                    "Add a token to the SPDX blacklist. The token is matched, ignoring case, against the post-translation SPDX value an agent submits to resolve_unknown and against each license term in it. Use this to forbid vague entries (BSD, GPL, License, The, Version, etc.) and force the agent off them onto specific versioned SPDX expressions. Re-adding a previously-retired token un-retires it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "token":      { "type": "string" },
                        "decided_by": { "type": "string" }
                    },
                    "required": ["token", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "blacklist_list",
                "description":
                    "List blacklist entries. When `include_retired` is true, retired entries are returned too; default is active-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_retired": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "blacklist_retire",
                "description":
                    "Retire a blacklist token (no longer enforced at resolve_unknown). Mandatory reason; retired rows stay in the journal so the audit trail survives.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "token":      { "type": "string" },
                        "decided_by": { "type": "string" },
                        "reason":     { "type": "string" }
                    },
                    "required": ["token", "decided_by", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "translation_add",
                "description":
                    "Add a translation rule: when an agent submits `from_string` as the SPDX value to resolve_unknown, it gets canonicalized to `to_string` before validation + blacklist enforcement. Example: from='Apache 2.0' to='Apache-2.0'. Re-adding a retired rule un-retires it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_string": { "type": "string" },
                        "to_string":   { "type": "string" },
                        "decided_by":  { "type": "string" }
                    },
                    "required": ["from_string", "to_string", "decided_by"],
                    "additionalProperties": false
                }
            },
            {
                "name": "translation_list",
                "description":
                    "List translation rules. When `include_retired` is true, retired rules are returned too; default is active-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_retired": { "type": "boolean" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "translation_retire",
                "description":
                    "Retire a translation rule (no longer applied at resolve_unknown). Mandatory reason; retired rows stay in the journal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_string": { "type": "string" },
                        "decided_by":  { "type": "string" },
                        "reason":      { "type": "string" }
                    },
                    "required": ["from_string", "decided_by", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "pattern_retire",
                "description":
                    "Move a pattern to Retired with a mandatory free-form reason. Retired patterns no longer participate in matching but stay in the journal so frozen-corpus replays of past scans reproduce the same verdicts. Refuses to retire an already-retired pattern.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id":         { "type": "string" },
                        "decided_by": { "type": "string" },
                        "reason":     { "type": "string" }
                    },
                    "required": ["id", "decided_by", "reason"],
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
        .ok_or((mcp_stdio::INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let journal = ctx.journal;
    let payload = match name {
        "scan" => tool_scan(ctx, &args),
        "resolve_unknown" => tool_resolve_unknown(ctx, &args),
        "exclude_unknown" => tool_exclude_unknown(ctx, &args),
        "corpus_stats" => tool_corpus_stats(journal),
        "pattern_list" => tool_pattern_list(journal, &args),
        "unknown_group_list" => tool_unknown_group_list(journal, &args),
        "pattern_inspect" => tool_pattern_inspect(journal, &args),
        "pattern_promote" => tool_pattern_promote(journal, &args),
        "pattern_retire" => tool_pattern_retire(journal, &args),
        "blacklist_add" => tool_blacklist_add(journal, &args),
        "blacklist_list" => tool_blacklist_list(journal, &args).map_err(|e| e.to_string()),
        "blacklist_retire" => tool_blacklist_retire(journal, &args),
        "translation_add" => tool_translation_add(journal, &args),
        "translation_list" => tool_translation_list(journal, &args).map_err(|e| e.to_string()),
        "translation_retire" => tool_translation_retire(journal, &args),
        other => {
            return Err((
                mcp_stdio::METHOD_NOT_FOUND,
                format!("unknown tool {other:?}"),
            ));
        }
    };
    // MCP returns tool errors inside the result envelope with
    // `isError: true`, NOT as a JSON-RPC error -- JSON-RPC
    // errors are reserved for transport-level failures.
    match payload {
        Ok(p) => Ok(json!({
            "content": [{ "type": "text", "text": p.to_string() }],
            "structuredContent": p,
            "isError": false,
        })),
        Err(msg) => Ok(json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true,
        })),
    }
}

fn tool_scan(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let subs_value = args
        .get("submissions")
        .ok_or_else(|| "missing required arg \"submissions\" (must be an array)".to_string())?;
    let subs_array = subs_value
        .as_array()
        .ok_or_else(|| "\"submissions\" must be an array".to_string())?;

    // Decode every submission up front; carry an owned Vec<u8>
    // per file because the Submission borrow needs a stable
    // slice and scan_submissions runs over the whole batch.
    let decoded = crate::scan::decode_submissions(subs_array)?;

    let started_at =
        crate::journal::now_rfc3339(ctx.journal.conn()).map_err(|e| format!("clock: {e}"))?;

    // Materialize the custom store fresh: curation edits (a
    // promote, a retire) become visible on the next scan
    // without a server restart. Slice 5+ may cache this and
    // invalidate on writes for cost.
    let snapshot = ctx
        .journal
        .materialize_store()
        .map_err(|e| format!("materialize custom store: {e}"))?;
    // scan_submissions only needs name->spdx; the
    // by_template_name map carries (pattern_id, spdx). Strip
    // pattern_id for the scan call; we'll use it below to bump
    // hit_count when tier 3 hits.
    let spdx_by_template: HashMap<String, String> = snapshot
        .by_template_name
        .iter()
        .map(|(name, (_pid, spdx))| (name.clone(), spdx.clone()))
        .collect();
    let excluded = ctx
        .journal
        .load_excluded_set()
        .map_err(|e| format!("load excluded set: {e}"))?;

    let submissions: Vec<Submission<'_>> = decoded
        .iter()
        .map(|(label, bytes)| Submission { label, bytes })
        .collect();

    let mut report: ScanReport = scan_submissions(
        &submissions,
        &ctx.builtin_store,
        &snapshot.store,
        &spdx_by_template,
        &excluded,
    );

    // Persist the scan + every unknown row. The unknowns get
    // journal ids that REPLACE the synthetic ULIDs scan.rs
    // minted, so the ids the client sees in the response are
    // the same ones it'll pass to resolve_unknown later. If
    // any sqlite write fails we abandon the whole scan -- a
    // partial-write would leave dangling unknowns that point
    // at a missing scans row.
    let finished_at =
        crate::journal::now_rfc3339(ctx.journal.conn()).map_err(|e| format!("clock: {e}"))?;
    let matched_count = report.stats.matched() as i64;
    let scan_id = ctx
        .journal
        .insert_scan(&NewScan {
            started_at,
            finished_at,
            submission_count: report.stats.submitted as i64,
            matched_count,
            // Every persisted unknown row, residue + low-confidence
            // resolvables (stats.unknowns counts residue only).
            unknown_count: report.unknowns.len() as i64,
        })
        .map_err(|e| format!("insert scan row: {e}"))?;

    for u in report.unknowns.iter_mut() {
        let row_id = ctx
            .journal
            .insert_unknown(&scan_id, &u.label, &u.snippet, u.suggested_spdx.as_deref(), u.suggested_score)
            .map_err(|e| format!("insert unknown row: {e}"))?;
        u.id = row_id.to_string();
    }

    // Bump hit_count on every tier-3 match. The hit count
    // drives the Proposed -> Curated lifecycle threshold; the
    // journal records it, the MCP curation tool enforces the
    // policy at promotion time.
    for pf in &report.per_file {
        if pf.source == DetectionSource::AskalonoCustom {
            if let Some(name) = &pf.template_name {
                if let Some((pattern_id, _)) = snapshot.by_template_name.get(name) {
                    ctx.journal
                        .increment_pattern_hit_count(pattern_id)
                        .map_err(|e| format!("increment hit_count for {pattern_id}: {e}"))?;
                }
            }
        }
    }

    // If the caller supplied an aggregation policy, compute
    // the aggregate over the per-file report. Distinct call:
    // the per-file report stays exhaustive even when an
    // aggregate is computed, so the auditor can always see
    // what got skipped vs included.
    let aggregate_value = match args.get("policy") {
        Some(policy_val) if !policy_val.is_null() => {
            let policy: AggregationPolicy = serde_json::from_value(policy_val.clone())
                .map_err(|e| format!("invalid policy: {e}"))?;
            let agg = aggregate(&report, &policy);
            Some(serde_json::to_value(&agg).map_err(|e| format!("serialize aggregate: {e}"))?)
        }
        _ => None,
    };

    let mut value =
        serde_json::to_value(&report).map_err(|e| format!("serialize scan report: {e}"))?;
    // Surface the scan id so the client can correlate with the
    // scans table later (e.g. for a "show me past scans" view).
    if let Some(obj) = value.as_object_mut() {
        obj.insert("scan_id".to_string(), json!(scan_id.to_string()));
        if let Some(agg) = aggregate_value {
            obj.insert("aggregate".to_string(), agg);
        }
    }
    Ok(value)
}

fn tool_resolve_unknown(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let unknown_id_str = arg_string(args, "unknown_id")?;
    let raw_spdx = arg_string(args, "spdx")?;
    let decided_by = arg_string(args, "decided_by")?;
    let snippet_override = opt_arg_string(args, "snippet");

    let unknown_id = UnknownId::from(unknown_id_str.as_str());
    let (pattern_id, spdx) = ctx
        .journal
        .resolve_unknown_curation(&unknown_id, &raw_spdx, &decided_by, snippet_override)
        .map_err(|e| e.to_string())?;

    Ok(json!({
        "pattern_id": pattern_id.to_string(),
        "status": PatternStatus::Candidate.as_str(),
        "unknown_id": unknown_id_str,
        "spdx": spdx,
        "note":
            "Pattern lands as Candidate. Run pattern_promote(decided_by=...) to advance it to Proposed; \
             it will not participate in future scans until then.",
    }))
}

fn tool_exclude_unknown(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let unknown_id_str = arg_string(args, "unknown_id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let unknown_id = UnknownId::from(unknown_id_str.as_str());
    let (excluded_id, cleared) = ctx
        .journal
        .exclude_unknown(&unknown_id, &decided_by)
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "excluded_id": excluded_id,
        "unknown_id": unknown_id_str,
        "cleared": cleared,
        "note":
            "Snippet suppressed (no license). It will never resurface as an unknown on future scans \
             and contributes no SPDX to any aggregate. Reverse with excluded_retire if booked in error.",
    }))
}

fn tool_corpus_stats(journal: &Journal) -> Result<Value, String> {
    let mut total = 0i64;
    let mut by_status = serde_json::Map::new();
    for status in [
        PatternStatus::Candidate,
        PatternStatus::Proposed,
        PatternStatus::Curated,
        PatternStatus::Retired,
    ] {
        let n = journal
            .count_patterns_by_status(status)
            .map_err(|e| format!("sqlite: {e}"))?;
        by_status.insert(status.as_str().to_string(), json!(n));
        total += n;
    }
    by_status.insert("total".to_string(), json!(total));
    Ok(Value::Object(by_status))
}

/// The collapsed review queue. Default cap of 50: the live journal
/// holds ~34k groups, and the ordering means the head of the list is
/// where the work is.
fn tool_unknown_group_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let limit = match args.get("limit").and_then(Value::as_i64) {
        Some(0) => None,
        Some(n) if n > 0 => Some(n),
        _ => Some(50),
    };
    let groups = journal
        .list_unresolved_groups(limit)
        .map_err(|e| format!("sqlite: {e}"))?;
    Ok(json!({
        "count": groups.len(),
        "groups": groups.iter().map(|g| json!({
            "representative": g.representative.to_string(),
            "rows": g.rows,
            "files": g.files,
            "label": g.label,
            "notice": g.group_key,
            "snippet": g.snippet,
            "suggested_spdx": g.suggested_spdx,
            "distinct_suggestions": g.distinct_suggestions,
        })).collect::<Vec<_>>(),
    }))
}

fn tool_pattern_list(journal: &Journal, args: &Value) -> Result<Value, String> {
    let status_str = opt_arg_string(args, "status");
    let patterns: Vec<Pattern> = if let Some(s) = status_str.as_deref() {
        let status = PatternStatus::parse(s).ok_or_else(|| {
            format!("unknown status {s:?}; expected one of: candidate, proposed, curated, retired")
        })?;
        journal
            .list_patterns_by_status(status)
            .map_err(|e| format!("sqlite: {e}"))?
    } else {
        journal
            .list_all_patterns()
            .map_err(|e| format!("sqlite: {e}"))?
    };
    Ok(json!({
        "count": patterns.len(),
        "patterns": patterns.iter().map(pattern_json).collect::<Vec<_>>(),
    }))
}

fn tool_pattern_inspect(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let id = PatternId::from(id_str.as_str());
    let pattern = journal
        .get_pattern(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("pattern {id_str:?} not found"))?;
    let events = journal
        .list_pattern_events(&id)
        .map_err(|e| format!("sqlite: {e}"))?;
    Ok(json!({
        "pattern": pattern_json(&pattern),
        "events": events.iter().map(pattern_event_json).collect::<Vec<_>>(),
    }))
}

fn tool_pattern_promote(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let note = opt_arg_string(args, "note");
    let id = PatternId::from(id_str.as_str());

    // Enforce the hit_count gate for Proposed -> Curated. The
    // journal accepts the promotion regardless; the policy lives
    // here so it's visible at the MCP boundary and easy to
    // override later (e.g. a `force: true` arg for operator-
    // initiated bulk curation).
    let current = journal
        .get_pattern(&id)
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("pattern {id_str:?} not found"))?;
    if current.status == PatternStatus::Proposed && current.hit_count < PROPOSED_TO_CURATED_MIN_HITS
    {
        return Err(format!(
            "refusing to promote {id_str:?} from Proposed to Curated: hit_count is \
             {hits}, need at least {min}. Wait until the pattern has fired against \
             real scans, or retire and re-propose if the snippet was wrong.",
            hits = current.hit_count,
            min = PROPOSED_TO_CURATED_MIN_HITS,
        ));
    }

    let updated = journal
        .promote_pattern(&id, &decided_by, note.as_deref())
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "pattern": pattern_json(&updated),
    }))
}

fn tool_pattern_retire(journal: &Journal, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let decided_by = arg_string(args, "decided_by")?;
    let reason = arg_string(args, "reason")?;
    let id = PatternId::from(id_str.as_str());
    let updated = journal
        .retire_pattern(&id, &decided_by, &reason)
        .map_err(|e| format!("{e}"))?;
    Ok(json!({
        "pattern": pattern_json(&updated),
    }))
}

pub(crate) fn tool_blacklist_add(journal: &Journal, args: &Value) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    blacklist_add_as(journal, args, &decided_by).map_err(|e| e.to_string())
}

pub(crate) fn blacklist_add_as(
    journal: &Journal,
    args: &Value,
    decided_by: &str,
) -> Result<Value, Error> {
    let token = required(args, "token")?;
    journal.add_blacklist_token(&token, decided_by)?;
    Ok(json!({ "token": token, "status": "active" }))
}

pub(crate) fn tool_blacklist_list(journal: &Journal, args: &Value) -> Result<Value, Error> {
    let include_retired = args
        .get("include_retired")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rows = journal.list_blacklist(include_retired)?;
    Ok(json!({
        "count": rows.len(),
        "tokens": rows.iter().map(blacklist_json).collect::<Vec<_>>(),
    }))
}

pub(crate) fn tool_blacklist_retire(journal: &Journal, args: &Value) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    blacklist_retire_as(journal, args, &decided_by).map_err(|e| e.to_string())
}

pub(crate) fn blacklist_retire_as(
    journal: &Journal,
    args: &Value,
    decided_by: &str,
) -> Result<Value, Error> {
    let token = required(args, "token")?;
    let reason = required(args, "reason")?;
    journal.retire_blacklist_token(&token, decided_by, &reason)?;
    Ok(json!({ "token": token, "status": "retired" }))
}

pub(crate) fn tool_translation_add(journal: &Journal, args: &Value) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    translation_add_as(journal, args, &decided_by).map_err(|e| e.to_string())
}

pub(crate) fn translation_add_as(
    journal: &Journal,
    args: &Value,
    decided_by: &str,
) -> Result<Value, Error> {
    let from_string = required(args, "from_string")?;
    let to_string = required(args, "to_string")?;
    // Validate `to_string` as SPDX. We don't validate
    // `from_string` -- the whole point is that loose strings
    // get mapped onto SPDX, so the from-side IS the loose
    // form.
    spdx::Expression::parse_mode(&to_string, crate::manifest::DECLARED).map_err(|e| {
        Error::BadRequest(format!("to_string {to_string:?} is not valid SPDX: {e}"))
    })?;
    journal.add_translation(&from_string, &to_string, decided_by)?;
    Ok(json!({
        "from_string": from_string,
        "to_string": to_string,
        "status": "active",
    }))
}

pub(crate) fn tool_translation_list(journal: &Journal, args: &Value) -> Result<Value, Error> {
    let include_retired = args
        .get("include_retired")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rows = journal.list_translations(include_retired)?;
    Ok(json!({
        "count": rows.len(),
        "translations": rows.iter().map(translation_json).collect::<Vec<_>>(),
    }))
}

pub(crate) fn tool_translation_retire(journal: &Journal, args: &Value) -> Result<Value, String> {
    let decided_by = arg_string(args, "decided_by")?;
    translation_retire_as(journal, args, &decided_by).map_err(|e| e.to_string())
}

pub(crate) fn translation_retire_as(
    journal: &Journal,
    args: &Value,
    decided_by: &str,
) -> Result<Value, Error> {
    let from_string = required(args, "from_string")?;
    let reason = required(args, "reason")?;
    journal.retire_translation(&from_string, decided_by, &reason)?;
    Ok(json!({ "from_string": from_string, "status": "retired" }))
}

fn blacklist_json(b: &BlacklistEntry) -> Value {
    json!({
        "token":         b.token,
        "decided_by":    b.decided_by,
        "decided_at":    b.decided_at,
        "retired_at":    b.retired_at,
        "retire_reason": b.retire_reason,
    })
}

fn translation_json(t: &TranslationEntry) -> Value {
    json!({
        "from_string":   t.from_string,
        "to_string":     t.to_string,
        "decided_by":    t.decided_by,
        "decided_at":    t.decided_at,
        "retired_at":    t.retired_at,
        "retire_reason": t.retire_reason,
    })
}

fn arg_string(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing required arg {key:?} (must be a string)"))
}

fn required(args: &Value, key: &str) -> Result<String, Error> {
    arg_string(args, key).map_err(Error::BadRequest)
}

fn opt_arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn pattern_json(p: &Pattern) -> Value {
    json!({
        "id":            p.id.to_string(),
        "snippet_text":  p.snippet_text,
        "spdx":          p.spdx,
        "status":        p.status.as_str(),
        "created_by":    p.created_by,
        "created_at":    p.created_at,
        "decided_by":    p.decided_by,
        "decided_at":    p.decided_at,
        "hit_count":     p.hit_count,
        "retired_at":    p.retired_at,
        "retire_reason": p.retire_reason,
    })
}

fn pattern_event_json(e: &PatternEvent) -> Value {
    json!({
        "id":          e.id.to_string(),
        "pattern_id":  e.pattern_id.to_string(),
        "event":       e.event,
        "from_status": e.from_status.map(|s| s.as_str()),
        "to_status":   e.to_status.as_str(),
        "decided_by":  e.decided_by,
        "decided_at":  e.decided_at,
        "note":        e.note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewPattern;
    use crate::scan::MAX_FILE_BYTES;

    fn fresh() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn ctx(j: &Journal) -> Context<'_> {
        Context::new(j)
    }

    fn insert(j: &Journal, snippet: &str, spdx: &str) -> PatternId {
        j.insert_pattern(&NewPattern {
            snippet_text: snippet.to_string(),
            spdx: spdx.to_string(),
            created_by: "test-agent".to_string(),
        })
        .unwrap()
    }

    /// Parse a response string and assert the JSON-RPC envelope
    /// is success-shaped, returning the inner `result` value.
    fn parse_success(s: &str) -> Value {
        let v: Value = serde_json::from_str(s).expect("response must be valid JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        assert!(v.get("error").is_none(), "expected success, got {s}");
        v["result"].clone()
    }

    /// Parse and assert error-shaped, returning (code, message).
    fn parse_error(s: &str) -> (i64, String) {
        let v: Value = serde_json::from_str(s).expect("response must be valid JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        let err = v["error"].as_object().expect("expected error object");
        let code = err["code"].as_i64().expect("error.code is i64");
        let msg = err["message"]
            .as_str()
            .expect("error.message is string")
            .to_string();
        (code, msg)
    }

    /// Parse a tools/call result and assert it's a tool-success
    /// (isError = false), returning the structuredContent.
    fn parse_tool_success(result: &Value) -> Value {
        assert_eq!(
            result["isError"], false,
            "expected tool success, got: {result}"
        );
        result["structuredContent"].clone()
    }

    /// Parse a tools/call result and assert it's a tool-error
    /// (isError = true), returning the text content.
    fn parse_tool_error(result: &Value) -> String {
        assert_eq!(
            result["isError"], true,
            "expected tool error, got: {result}"
        );
        result["content"][0]["text"]
            .as_str()
            .expect("error content must carry text")
            .to_string()
    }

    fn call_tool(ctx: &Context<'_>, name: &str, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp = handle_line(ctx, &req.to_string()).expect("tools/call must produce a response");
        parse_success(&resp)
    }

    #[test]
    fn malformed_json_returns_parse_error() {
        let j = fresh();
        let resp = handle_line(&ctx(&j), "this is not json").expect("response expected");
        let (code, _) = parse_error(&resp);
        assert_eq!(code, mcp_stdio::PARSE_ERROR);
    }

    #[test]
    fn notification_with_no_id_returns_no_response() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(handle_line(&ctx(&j), &req.to_string()).is_none());
    }

    #[test]
    fn ping_returns_empty_object() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 7, "method": "ping"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        assert_eq!(result, json!({}));
    }

    #[test]
    fn missing_method_returns_invalid_request() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": ""});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, mcp_stdio::INVALID_REQUEST);
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "no/such"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, mcp_stdio::METHOD_NOT_FOUND);
    }

    #[test]
    fn initialize_returns_protocol_version_and_server_info() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(result["serverInfo"]["version"], SERVER_VERSION);
        assert!(result["capabilities"]["tools"].is_object());
    }

    #[test]
    fn tools_list_includes_all_fourteen_tools() {
        let j = fresh();
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let result = parse_success(&resp);
        let tools = result["tools"].as_array().expect("tools array");
        let names: Vec<String> = tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        for expected in [
            "scan",
            "resolve_unknown",
            "exclude_unknown",
            "corpus_stats",
            "pattern_list",
            "unknown_group_list",
            "pattern_inspect",
            "pattern_promote",
            "pattern_retire",
            "blacklist_add",
            "blacklist_list",
            "blacklist_retire",
            "translation_add",
            "translation_list",
            "translation_retire",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "tools/list missing {expected}; got {names:?}"
            );
        }
    }

    #[test]
    fn unknown_tool_returns_method_not_found() {
        let j = fresh();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "no_such_tool", "arguments": {} }
        });
        let resp = handle_line(&ctx(&j), &req.to_string()).unwrap();
        let (code, _) = parse_error(&resp);
        assert_eq!(code, mcp_stdio::METHOD_NOT_FOUND);
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    const MIT_TAGGED_FILE: &[u8] =
        b"// SPDX-License-Identifier: MIT\nint main(void) { return 0; }\n";

    #[test]
    fn scan_with_no_submissions_returns_empty_report() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "scan", json!({"submissions": []}));
        let report = parse_tool_success(&result);
        assert_eq!(report["per_file"].as_array().unwrap().len(), 0);
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 0);
        assert_eq!(report["stats"]["submitted"], 0);
    }

    #[test]
    fn scan_classifies_spdx_tagged_file_via_tier_one() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": b64(MIT_TAGGED_FILE)}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["label"], "src/foo.c");
        assert_eq!(pf["source"], "spdx_tag");
        assert_eq!(pf["spdx"][0], "MIT");
        assert_eq!(report["stats"]["spdx_tag"], 1);
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn scan_emits_unknown_for_random_bytes_with_no_match() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"int main(void){ return 7; }\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["source"], "no_match");
        let unknowns = report["unknowns"].as_array().unwrap();
        assert_eq!(unknowns.len(), 1);
        assert_eq!(unknowns[0]["label"], "src/main.c");
        let id = unknowns[0]["id"].as_str().unwrap();
        assert_eq!(id.len(), 26, "ULID is 26 chars");
        assert_eq!(report["stats"]["unknowns"], 1);
    }

    #[test]
    fn scan_tier_three_matches_after_pattern_inserted_and_promoted() {
        // Insert a custom header pattern, promote it to
        // Proposed (so materialize_store includes it), then
        // scan the same bytes and confirm the verdict is
        // askalono_custom (not no_match).
        let j = fresh();
        let header = "Permission is hereby granted, free of charge, to anyone obtaining this file \
                      to use, modify and redistribute the software under the terms of the Frobnitz license. \
                      The software is provided as-is with no warranty of any kind, express or implied.";
        let id = insert(&j, header, "GPL-3.0");
        j.promote_pattern(&id, "alice", None).unwrap();

        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": b64(header.as_bytes())}
            ]}),
        );
        let report = parse_tool_success(&result);
        let pf = &report["per_file"][0];
        assert_eq!(pf["source"], "askalono_custom");
        assert_eq!(pf["spdx"][0], "GPL-3.0");
        assert_eq!(report["stats"]["askalono_custom"], 1);
    }

    #[test]
    fn scan_rejects_invalid_base64_per_submission() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": "this is not base64!"}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("base64"), "msg = {msg}");
    }

    #[test]
    fn scan_rejects_oversized_submission() {
        let j = fresh();
        // 1 MiB + 1 byte; bytes content doesn't matter.
        let big = vec![b'a'; MAX_FILE_BYTES + 1];
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "big.txt", "bytes_base64": b64(&big)}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("max"), "msg = {msg}");
    }

    #[test]
    fn scan_persists_scan_row_and_assigns_journal_ids_to_unknowns() {
        // The ids the client sees in the response MUST be the
        // ids the journal wrote, so a follow-up resolve_unknown
        // call works. Slice 5a returned synthetic in-memory
        // ulids; slice 5b replaces them with persisted row ids.
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"int main(void) { return 0; }\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        let scan_id_str = report["scan_id"].as_str().expect("scan_id present");
        assert_eq!(scan_id_str.len(), 26);
        // The scans row landed.
        let scan = j
            .get_scan(&crate::id::ScanId::from(scan_id_str))
            .unwrap()
            .expect("scan row present");
        assert_eq!(scan.submission_count, 1);
        assert_eq!(scan.unknown_count, 1);
        // The unknowns row landed and the report's id matches.
        let unknown_id_str = report["unknowns"][0]["id"].as_str().unwrap();
        let row = j
            .get_unknown(&crate::id::UnknownId::from(unknown_id_str))
            .unwrap()
            .expect("unknown row present");
        assert_eq!(row.label, "src/main.c");
        assert!(row.resolved_at.is_none());
    }

    #[test]
    fn scan_bumps_hit_count_on_tier_three_matches() {
        // Insert + promote a Proposed pattern; scan a matching
        // file; observe hit_count went from 0 to 1.
        let j = fresh();
        let header = "Permission is hereby granted, free of charge, to anyone obtaining this file \
                      to use, modify and redistribute the software under the terms of the Frobnitz license. \
                      The software is provided as-is with no warranty of any kind, express or implied.";
        let id = insert(&j, header, "GPL-3.0");
        j.promote_pattern(&id, "alice", None).unwrap();
        assert_eq!(j.get_pattern(&id).unwrap().unwrap().hit_count, 0);

        call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/foo.c", "bytes_base64": b64(header.as_bytes())}
            ]}),
        );
        assert_eq!(
            j.get_pattern(&id).unwrap().unwrap().hit_count,
            1,
            "tier-3 hit must bump the matched pattern's hit_count"
        );

        // A second scan against a non-matching file does NOT
        // bump.
        call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/other.c", "bytes_base64": b64(b"int x = 1;\n")}
            ]}),
        );
        assert_eq!(j.get_pattern(&id).unwrap().unwrap().hit_count, 1);
    }

    #[test]
    fn scan_without_policy_returns_no_aggregate_field() {
        // Slice 5a behavior preserved: when no policy is
        // supplied, the response has no `aggregate` field --
        // the report stays as it was.
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"// SPDX-License-Identifier: MIT\nint x;\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        assert!(
            report.get("aggregate").is_none(),
            "no aggregate without policy; got {report}"
        );
    }

    #[test]
    fn scan_with_empty_policy_returns_default_aggregate() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({
                "submissions": [
                    {"label": "src/a.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: MIT\nint a;\n")},
                    {"label": "vendor/lib/foo.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: GPL-2.0\nint f;\n")}
                ],
                "policy": {}
            }),
        );
        let report = parse_tool_success(&result);
        let agg = &report["aggregate"];
        assert_eq!(agg["spdx"], "MIT");
        assert_eq!(agg["included_count"], 1);
        assert_eq!(agg["excluded_count"], 1, "default policy skips vendor/");
        assert_eq!(agg["used_override"], false);
    }

    #[test]
    fn scan_with_override_aggregate_returns_override_plus_computed() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({
                "submissions": [
                    {"label": "src/a.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: MIT\nint a;\n")},
                    {"label": "src/b.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: Apache-2.0\nint b;\n")}
                ],
                "policy": {"override_aggregate": "MIT"}
            }),
        );
        let report = parse_tool_success(&result);
        let agg = &report["aggregate"];
        assert_eq!(agg["spdx"], "MIT");
        assert_eq!(agg["used_override"], true);
        assert_eq!(
            agg["computed_spdx_before_override"], "Apache-2.0 AND MIT",
            "the computed value is surfaced even when overruled"
        );
    }

    #[test]
    fn scan_with_extra_include_undoes_default_skip() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({
                "submissions": [
                    {"label": "src/main.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: MIT\nint x;\n")},
                    {"label": "vendor/sdl2/SDL.c",
                     "bytes_base64": b64(b"// SPDX-License-Identifier: Zlib\nint y;\n")}
                ],
                "policy": {"extra_include": ["vendor/sdl2/"]}
            }),
        );
        let report = parse_tool_success(&result);
        let agg = &report["aggregate"];
        assert_eq!(agg["spdx"], "MIT AND Zlib");
        assert_eq!(agg["included_count"], 2);
    }

    #[test]
    fn scan_with_invalid_policy_shape_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({
                "submissions": [],
                "policy": {"unknown_field": true}
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("policy"), "msg = {msg}");
    }

    #[test]
    fn scan_persists_zero_unknowns_when_everything_classifies() {
        // No unknowns -> no rows inserted into the unknowns
        // table. unknown_count on the scans row is 0.
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/a.c",
                 "bytes_base64": b64(b"// SPDX-License-Identifier: MIT\nint a;\n")},
                {"label": "src/b.c",
                 "bytes_base64": b64(b"// SPDX-License-Identifier: Apache-2.0\nint b;\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 0);
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM unknowns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let scan_id_str = report["scan_id"].as_str().unwrap();
        let scan = j
            .get_scan(&crate::id::ScanId::from(scan_id_str))
            .unwrap()
            .unwrap();
        assert_eq!(scan.unknown_count, 0);
        assert_eq!(scan.matched_count, 2);
    }

    #[test]
    fn scan_missing_submissions_arg_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "scan", json!({}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("submissions"), "msg = {msg}");
    }

    #[test]
    fn scan_submission_missing_label_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"bytes_base64": b64(b"hello")}
            ]}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("label"), "msg = {msg}");
    }

    fn scan_to_one_unknown(j: &Journal) -> String {
        let result = call_tool(
            &ctx(j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"int main(void) { return 0; }\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        report["unknowns"][0]["id"].as_str().unwrap().to_string()
    }

    #[test]
    fn resolve_unknown_inserts_candidate_pattern_and_marks_unknown_resolved() {
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
            }),
        );
        let body = parse_tool_success(&result);
        let new_pattern_id = body["pattern_id"].as_str().expect("pattern_id");
        assert_eq!(new_pattern_id.len(), 26);
        assert_eq!(body["status"], "candidate");
        assert_eq!(body["spdx"], "MIT");

        // Pattern row exists in Candidate state with the
        // snippet copied from the unknown row.
        let p = j
            .get_pattern(&crate::id::PatternId::from(new_pattern_id))
            .unwrap()
            .expect("pattern row");
        assert_eq!(p.status, PatternStatus::Candidate);
        assert_eq!(p.spdx, "MIT");
        assert_eq!(p.created_by, "alice");

        // Unknown row is stamped resolved.
        let u = j
            .get_unknown(&crate::id::UnknownId::from(unknown_id.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(
            u.resolved_by_pattern_id.map(|p| p.to_string()),
            Some(new_pattern_id.to_string())
        );
        assert!(u.resolved_at.is_some());
    }

    #[test]
    fn scan_low_confidence_hit_is_resolvable_and_seeds_candidate() {
        // The low-confidence curation path end-to-end: a partial
        // license file matches a builtin template below
        // HIGH_CONFIDENCE, surfaces as a resolvable unknown
        // carrying suggested_spdx + a persisted id, and
        // resolve_unknown seeds a candidate pattern from it.
        const MIT_PARTIAL: &[u8] = b"\
MIT License

Copyright (c) 2024 Example Project Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
";
        let j = fresh();
        let ctx = Context::new(&j).with_builtin_store(crate::builtin_store());

        let report = parse_tool_success(&call_tool(
            &ctx,
            "scan",
            json!({"submissions": [
                {"label": "LICENSE.partial", "bytes_base64": b64(MIT_PARTIAL)}
            ]}),
        ));
        assert_eq!(report["per_file"][0]["source"], "low_confidence");
        let u = &report["unknowns"][0];
        assert_eq!(u["suggested_spdx"], "MIT");
        let unknown_id = u["id"].as_str().expect("persisted unknown id").to_string();
        assert_eq!(unknown_id.len(), 26, "persisted ULID, not a synthetic one");

        // Confirm the suggestion -> a Candidate tier-3 pattern is
        // seeded from the file's header snippet.
        let res = call_tool(
            &ctx,
            "resolve_unknown",
            json!({"unknown_id": unknown_id, "spdx": "MIT", "decided_by": "alice"}),
        );
        assert_eq!(parse_tool_success(&res)["status"], "candidate");

        let stats = parse_tool_success(&call_tool(&ctx, "corpus_stats", json!({})));
        assert_eq!(stats["candidate"], 1);
    }

    #[test]
    fn resolve_unknown_does_not_make_pattern_active_until_promoted() {
        // A Candidate pattern must NOT participate in the
        // next scan; the human-gate is the whole point of the
        // lifecycle. Scan a matching file after resolve and
        // confirm it stays as a no_match.
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
            }),
        );
        // Same bytes; no SPDX tag; no askalono builtin loaded;
        // the new pattern is Candidate so it stays out of the
        // active store. Expect another no_match -> another
        // unknown row.
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c",
                 "bytes_base64": b64(b"int main(void) { return 0; }\n")}
            ]}),
        );
        let report = parse_tool_success(&result);
        assert_eq!(report["per_file"][0]["source"], "no_match");
        assert_eq!(report["unknowns"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn resolve_then_promote_makes_next_scan_hit_tier_three() {
        // Closes the curation loop end-to-end: scan ->
        // resolve_unknown -> pattern_promote -> scan again ->
        // tier-3 match.
        let j = fresh();
        let bytes = b"int main(void) { return 0; }\n";
        // First scan: unknown.
        let result = call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c", "bytes_base64": b64(bytes)}
            ]}),
        );
        let unknown_id = parse_tool_success(&result)["unknowns"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Resolve.
        let resolved = parse_tool_success(&call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
            }),
        ));
        let pattern_id = resolved["pattern_id"].as_str().unwrap().to_string();

        // Promote to Proposed.
        parse_tool_success(&call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({
                "id":         pattern_id,
                "decided_by": "alice",
            }),
        ));

        // Second scan of the same bytes -> tier-3 hit, no
        // unknown.
        let r2 = parse_tool_success(&call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/main.c", "bytes_base64": b64(bytes)}
            ]}),
        ));
        let pf = &r2["per_file"][0];
        assert_eq!(pf["source"], "askalono_custom");
        assert_eq!(pf["spdx"][0], "MIT");
        assert_eq!(pf["template_name"].as_str().unwrap(), pattern_id);
        assert_eq!(r2["unknowns"].as_array().unwrap().len(), 0);

        // The pattern's hit_count bumped from 0 to 1.
        let p = j
            .get_pattern(&crate::id::PatternId::from(pattern_id.as_str()))
            .unwrap()
            .unwrap();
        assert_eq!(p.hit_count, 1);
    }

    #[test]
    fn resolve_unknown_rejects_invalid_spdx() {
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "GPL-99.0 AND nope",
                "decided_by": "alice",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("SPDX") || msg.contains("spdx"), "msg = {msg}");
        // No pattern was inserted.
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM patterns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 0);
        // Unknown stays unresolved.
        let u = j
            .get_unknown(&crate::id::UnknownId::from(unknown_id.as_str()))
            .unwrap()
            .unwrap();
        assert!(u.resolved_at.is_none());
    }

    #[test]
    fn exclude_unknown_suppresses_the_snippet_for_later_scans() {
        let j = fresh();
        let uid = scan_to_one_unknown(&j);
        let missing = call_tool(&ctx(&j), "exclude_unknown", json!({ "unknown_id": uid }));
        assert!(parse_tool_error(&missing).contains("decided_by"));
        let nosuch = call_tool(
            &ctx(&j),
            "exclude_unknown",
            json!({ "unknown_id": "01NOPE00000000000000000000", "decided_by": "alice" }),
        );
        assert!(parse_tool_error(&nosuch).contains("not found"));

        let out = parse_tool_success(&call_tool(
            &ctx(&j),
            "exclude_unknown",
            json!({ "unknown_id": uid, "decided_by": "alice" }),
        ));
        assert_eq!(out["unknown_id"], uid.as_str());
        assert_eq!(out["cleared"], 1);
        assert!(!out["excluded_id"].as_str().unwrap().is_empty());

        let rescan = parse_tool_success(&call_tool(
            &ctx(&j),
            "scan",
            json!({"submissions": [
                {"label": "src/other.c", "bytes_base64": b64(b"int main(void) { return 0; }\n")}
            ]}),
        ));
        assert!(rescan["unknowns"].as_array().unwrap().is_empty(), "{rescan}");
        assert_eq!(rescan["per_file"][0]["source"], "excluded");
    }

    #[test]
    fn resolve_unknown_rejects_unknown_id() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": "01NOPE00000000000000000000",
                "spdx":       "MIT",
                "decided_by": "alice",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("not found"), "msg = {msg}");
    }

    #[test]
    fn resolve_unknown_rejects_already_resolved() {
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
            }),
        );
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "Apache-2.0",
                "decided_by": "bob",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("already resolved"), "msg = {msg}");
    }

    #[test]
    fn resolve_unknown_snippet_override_is_used() {
        // The agent may extract a tighter snippet than the
        // scan captured; the override lands as the pattern's
        // snippet_text.
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        let custom_snippet =
            "Permission is hereby granted, free of charge, under the MIT license terms.";
        let resolved = parse_tool_success(&call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
                "snippet":    custom_snippet,
            }),
        ));
        let pid = resolved["pattern_id"].as_str().unwrap();
        let p = j
            .get_pattern(&crate::id::PatternId::from(pid))
            .unwrap()
            .unwrap();
        assert_eq!(p.snippet_text, custom_snippet);
    }

    #[test]
    fn resolve_unknown_rejects_empty_snippet_override() {
        let j = fresh();
        let unknown_id = scan_to_one_unknown(&j);
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "MIT",
                "decided_by": "alice",
                "snippet":    "   ",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("snippet"), "msg = {msg}");
    }


    #[test]
    fn blacklist_add_and_list_roundtrips() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "blacklist_add",
            json!({"token": "BSD", "decided_by": "alice"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["token"], "BSD");
        assert_eq!(body["status"], "active");

        let listed = parse_tool_success(&call_tool(&ctx(&j), "blacklist_list", json!({})));
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["tokens"][0]["token"], "BSD");
        assert!(listed["tokens"][0]["retired_at"].is_null());
    }

    #[test]
    fn blacklist_retire_marks_token_inactive() {
        let j = fresh();
        call_tool(
            &ctx(&j),
            "blacklist_add",
            json!({"token": "GPL", "decided_by": "alice"}),
        );
        let result = call_tool(
            &ctx(&j),
            "blacklist_retire",
            json!({"token": "GPL", "decided_by": "alice", "reason": "obsolete"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["status"], "retired");
        // Active list now empty; include_retired sees the row.
        let active = parse_tool_success(&call_tool(&ctx(&j), "blacklist_list", json!({})));
        assert_eq!(active["count"], 0);
        let all = parse_tool_success(&call_tool(
            &ctx(&j),
            "blacklist_list",
            json!({"include_retired": true}),
        ));
        assert_eq!(all["count"], 1);
        assert_eq!(all["tokens"][0]["retire_reason"], "obsolete");
    }

    #[test]
    fn translation_add_validates_to_string_as_spdx() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "translation_add",
            json!({
                "from_string": "Apache 2.0",
                "to_string":   "totally not spdx",
                "decided_by":  "alice",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("SPDX") || msg.contains("spdx"), "msg = {msg}");
    }

    #[test]
    fn translation_add_succeeds_and_lookup_works() {
        let j = fresh();
        parse_tool_success(&call_tool(
            &ctx(&j),
            "translation_add",
            json!({
                "from_string": "Apache 2.0",
                "to_string":   "Apache-2.0",
                "decided_by":  "alice",
            }),
        ));
        let listed = parse_tool_success(&call_tool(&ctx(&j), "translation_list", json!({})));
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["translations"][0]["from_string"], "Apache 2.0");
        assert_eq!(listed["translations"][0]["to_string"], "Apache-2.0");
    }

    #[test]
    fn translation_retire_disables_rule() {
        let j = fresh();
        parse_tool_success(&call_tool(
            &ctx(&j),
            "translation_add",
            json!({
                "from_string": "GPLv3",
                "to_string":   "GPL-3.0",
                "decided_by":  "alice",
            }),
        ));
        let result = call_tool(
            &ctx(&j),
            "translation_retire",
            json!({"from_string": "GPLv3", "decided_by": "alice", "reason": "wrong-mapping"}),
        );
        assert_eq!(parse_tool_success(&result)["status"], "retired");
        let active = parse_tool_success(&call_tool(&ctx(&j), "translation_list", json!({})));
        assert_eq!(active["count"], 0);
    }


    #[test]
    fn resolve_unknown_translates_loose_string_before_validation() {
        // Operator pre-loaded a translation Apache 2.0 ->
        // Apache-2.0. The agent passes the loose form; the
        // server canonicalizes; the resulting pattern carries
        // the SPDX form.
        let j = fresh();
        j.add_translation("Apache 2.0", "Apache-2.0", "alice")
            .unwrap();
        let unknown_id = scan_to_one_unknown(&j);
        let resolved = parse_tool_success(&call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "Apache 2.0",
                "decided_by": "bob",
            }),
        ));
        // Response surfaces the canonical SPDX (not what the
        // agent typed). Pattern row carries the same.
        assert_eq!(resolved["spdx"], "Apache-2.0");
        let pid = resolved["pattern_id"].as_str().unwrap();
        let p = j
            .get_pattern(&crate::id::PatternId::from(pid))
            .unwrap()
            .unwrap();
        assert_eq!(p.spdx, "Apache-2.0");
    }

    #[test]
    fn resolve_unknown_rejects_blacklisted_value() {
        let j = fresh();
        j.add_blacklist_token("BSD", "alice").unwrap();
        let unknown_id = scan_to_one_unknown(&j);
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "BSD",
                "decided_by": "bob",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("blacklisted"), "msg = {msg}");
        // No pattern was created; unknown stays unresolved.
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM patterns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn resolve_unknown_rejects_after_translation_to_blacklisted() {
        // Translation collapses "BSD-style" to "BSD"; the
        // blacklist forbids "BSD"; the post-translation gate
        // catches it. Without the post-translation check, the
        // raw-form "BSD-style" wouldn't be on the blacklist
        // and the resolve would succeed -- showing the
        // ordering matters.
        let j = fresh();
        j.add_translation("BSD-style", "BSD", "alice").unwrap();
        j.add_blacklist_token("BSD", "alice").unwrap();
        let unknown_id = scan_to_one_unknown(&j);
        let result = call_tool(
            &ctx(&j),
            "resolve_unknown",
            json!({
                "unknown_id": unknown_id,
                "spdx":       "BSD-style",
                "decided_by": "bob",
            }),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("blacklisted"), "msg = {msg}");
        assert!(
            msg.contains("BSD"),
            "msg should name the canonical form: {msg}"
        );
    }


    #[test]
    fn corpus_stats_on_empty_journal_returns_zeros() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "corpus_stats", json!({}));
        let stats = parse_tool_success(&result);
        assert_eq!(stats["candidate"], 0);
        assert_eq!(stats["proposed"], 0);
        assert_eq!(stats["curated"], 0);
        assert_eq!(stats["retired"], 0);
        assert_eq!(stats["total"], 0);
    }

    fn seed_unknown(j: &Journal, label: &str, snippet: &str, occurrences: i64) {
        let scan_id = j
            .insert_scan(&NewScan {
                started_at: "2026-08-01T00:00:00.000Z".into(),
                finished_at: "2026-08-01T00:00:01.000Z".into(),
                submission_count: 1,
                matched_count: 0,
                unknown_count: 1,
            })
            .unwrap();
        j.insert_unknown_grouped(&scan_id, label, snippet, None, None, occurrences)
            .unwrap();
    }

    /// Before this tool the backlog was unreachable: resolve_unknown and
    /// exclude_unknown take an id the agent had no way to enumerate.
    #[test]
    fn unknown_group_list_collapses_shared_notices_biggest_first() {
        let j = fresh();
        seed_unknown(
            &j,
            "ring.c",
            "/* ring.c -- buffers.\n * Copyright (c) 2019 Alice.\n \
             * Licensed under the Apache License, Version 2.0 */",
            5,
        );
        seed_unknown(
            &j,
            "sha.c",
            "/* sha.c -- hashing.\n * Copyright 2024 Bob Corp.\n \
             * Licensed under the Apache License, Version 2.0 */",
            7,
        );
        seed_unknown(
            &j,
            "mit.c",
            "/* Permission is hereby granted, free of charge, to any person */",
            2,
        );

        let result = call_tool(&ctx(&j), "unknown_group_list", json!({}));
        let out = parse_tool_success(&result);
        assert_eq!(out["count"], 2, "{out}");
        let groups = out["groups"].as_array().unwrap();
        assert_eq!(groups[0]["files"], 12);
        assert_eq!(groups[0]["rows"], 2);
        assert!(groups[0]["notice"].as_str().unwrap().contains("apache"));
        // Evidence keeps its holder; the key drops both, which is why
        // the two files share a group at all. Which member represents
        // it is MIN(id) over ULIDs, so don't assert on which one.
        let evidence = groups[0]["snippet"].as_str().unwrap();
        assert!(evidence.contains("Alice") || evidence.contains("Bob"), "{evidence}");
        let notice = groups[0]["notice"].as_str().unwrap();
        assert!(!notice.contains("alice") && !notice.contains("bob"), "{notice}");
        assert_eq!(groups[1]["files"], 2);
        assert!(!groups[0]["representative"].as_str().unwrap().is_empty());
    }

    #[test]
    fn unknown_group_list_limit_caps_and_zero_lifts_the_cap() {
        let j = fresh();
        for (i, notice) in [
            "/* Licensed under the Apache License, Version 2.0 */",
            "/* Permission is hereby granted, free of charge */",
            "/* This Source Code Form is subject to the terms of the Mozilla Public License */",
        ]
        .iter()
        .enumerate()
        {
            seed_unknown(&j, &format!("f{i}.c"), notice, 1);
        }
        let capped = parse_tool_success(&call_tool(
            &ctx(&j),
            "unknown_group_list",
            json!({"limit": 2}),
        ));
        assert_eq!(capped["count"], 2);
        let all = parse_tool_success(&call_tool(
            &ctx(&j),
            "unknown_group_list",
            json!({"limit": 0}),
        ));
        assert_eq!(all["count"], 3);
    }

    /// Residue that grants nothing has no notice to key on, so it must
    /// stay one entry per distinct snippet rather than fusing into a
    /// single bucket a curator could mis-decide wholesale.
    #[test]
    fn unknown_group_list_does_not_fuse_evidence_without_a_grant() {
        let j = fresh();
        seed_unknown(&j, "a.spec", "Summary: hello\nVersion: 1.0\n", 1);
        seed_unknown(&j, "b.spec", "Summary: goodbye\nVersion: 2.0\n", 1);
        let out = parse_tool_success(&call_tool(&ctx(&j), "unknown_group_list", json!({})));
        assert_eq!(out["count"], 2, "{out}");
    }

    #[test]
    fn corpus_stats_counts_each_status_independently() {
        let j = fresh();
        let _cand = insert(&j, "candidate snippet", "MIT");
        let prop = insert(&j, "proposed snippet text content here", "MIT");
        j.promote_pattern(&prop, "alice", None).unwrap();
        let ret = insert(&j, "retired snippet", "MIT");
        j.retire_pattern(&ret, "alice", "false positive").unwrap();

        let result = call_tool(&ctx(&j), "corpus_stats", json!({}));
        let stats = parse_tool_success(&result);
        assert_eq!(stats["candidate"], 1);
        assert_eq!(stats["proposed"], 1);
        assert_eq!(stats["curated"], 0);
        assert_eq!(stats["retired"], 1);
        assert_eq!(stats["total"], 3);
    }


    #[test]
    fn pattern_list_without_filter_returns_every_row() {
        let j = fresh();
        let _a = insert(&j, "a snippet", "MIT");
        let _b = insert(&j, "b snippet", "Apache-2.0");
        let result = call_tool(&ctx(&j), "pattern_list", json!({}));
        let body = parse_tool_success(&result);
        assert_eq!(body["count"], 2);
        assert_eq!(body["patterns"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn pattern_list_with_status_filter_returns_only_matching() {
        let j = fresh();
        let _cand = insert(&j, "cand snippet", "MIT");
        let prop = insert(&j, "prop snippet", "MIT");
        j.promote_pattern(&prop, "alice", None).unwrap();
        let result = call_tool(&ctx(&j), "pattern_list", json!({"status": "candidate"}));
        let body = parse_tool_success(&result);
        assert_eq!(body["count"], 1);
        assert_eq!(body["patterns"][0]["status"], "candidate");
    }

    #[test]
    fn pattern_list_with_unknown_status_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "pattern_list", json!({"status": "nope"}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("unknown status"), "msg = {msg}");
    }


    #[test]
    fn pattern_inspect_returns_pattern_and_events() {
        let j = fresh();
        let id = insert(&j, "inspect target", "MIT");
        j.promote_pattern(&id, "alice", Some("ok")).unwrap();
        let result = call_tool(&ctx(&j), "pattern_inspect", json!({"id": id.to_string()}));
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["id"], id.to_string());
        assert_eq!(body["pattern"]["status"], "proposed");
        let events = body["events"].as_array().expect("events array");
        assert_eq!(events.len(), 2, "created + promoted");
        assert_eq!(events[0]["event"], "created");
        assert_eq!(events[1]["event"], "promoted");
        assert_eq!(events[1]["from_status"], "candidate");
        assert_eq!(events[1]["to_status"], "proposed");
    }

    #[test]
    fn pattern_inspect_unknown_id_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "pattern_inspect",
            json!({"id": "01NOPE00000000000000000000"}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("not found"), "msg = {msg}");
    }

    #[test]
    fn pattern_inspect_missing_id_arg_returns_tool_error() {
        let j = fresh();
        let result = call_tool(&ctx(&j), "pattern_inspect", json!({}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("missing required arg"), "msg = {msg}");
    }


    #[test]
    fn pattern_promote_candidate_to_proposed_succeeds() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "alice", "note": "ok"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "proposed");
        assert_eq!(body["pattern"]["decided_by"], "alice");
    }

    #[test]
    fn pattern_promote_proposed_to_curated_requires_hit_count_threshold() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        j.promote_pattern(&id, "alice", None).unwrap();
        // hit_count is 0 -- below threshold; refuse.
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "bob"}),
        );
        let msg = parse_tool_error(&result);
        assert!(
            msg.contains("hit_count"),
            "expected error to mention hit_count; got {msg}"
        );
        assert!(
            msg.contains(&PROPOSED_TO_CURATED_MIN_HITS.to_string()),
            "expected error to name the threshold; got {msg}"
        );
        // Status unchanged.
        assert_eq!(
            j.get_pattern(&id).unwrap().unwrap().status,
            PatternStatus::Proposed
        );
    }

    #[test]
    fn pattern_promote_proposed_to_curated_succeeds_once_threshold_met() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        j.promote_pattern(&id, "alice", None).unwrap();
        for _ in 0..PROPOSED_TO_CURATED_MIN_HITS {
            j.increment_pattern_hit_count(&id).unwrap();
        }
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": id.to_string(), "decided_by": "bob"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "curated");
    }

    #[test]
    fn pattern_promote_unknown_id_returns_tool_error() {
        let j = fresh();
        let result = call_tool(
            &ctx(&j),
            "pattern_promote",
            json!({"id": "01NOPE00000000000000000000", "decided_by": "alice"}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("not found"), "msg = {msg}");
    }

    #[test]
    fn pattern_promote_missing_decided_by_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to promote", "MIT");
        let result = call_tool(&ctx(&j), "pattern_promote", json!({"id": id.to_string()}));
        let msg = parse_tool_error(&result);
        assert!(msg.contains("decided_by"), "msg = {msg}");
    }


    #[test]
    fn pattern_retire_marks_retired_and_records_reason() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "false positive"}),
        );
        let body = parse_tool_success(&result);
        assert_eq!(body["pattern"]["status"], "retired");
        assert_eq!(body["pattern"]["retire_reason"], "false positive");
    }

    #[test]
    fn pattern_retire_empty_reason_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "   "}),
        );
        let msg = parse_tool_error(&result);
        assert!(msg.contains("reason"), "msg = {msg}");
    }

    #[test]
    fn pattern_retire_already_retired_returns_tool_error() {
        let j = fresh();
        let id = insert(&j, "to retire", "MIT");
        call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "first"}),
        );
        let result = call_tool(
            &ctx(&j),
            "pattern_retire",
            json!({"id": id.to_string(), "decided_by": "alice", "reason": "second"}),
        );
        let msg = parse_tool_error(&result);
        assert!(
            msg.contains("retired") || msg.contains("transition"),
            "msg = {msg}"
        );
    }
}
