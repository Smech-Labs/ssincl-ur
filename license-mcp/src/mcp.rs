//! The MCP tool list served by the license-mcp binary, plus the
//! blacklist and translation handlers license-api routes to.

use serde_json::{Value, json};

use crate::error::Error;
use crate::journal::Journal;
use crate::rows::{BlacklistEntry, TranslationEntry};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "license-mcp";
pub const SERVER_VERSION: &str = version_stamp::VERSION;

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

pub(crate) fn translation_add_as(
    journal: &Journal,
    args: &Value,
    decided_by: &str,
) -> Result<Value, Error> {
    let from_string = required(args, "from_string")?;
    let to_string = crate::journal::modern_gnu_ids(&required(args, "to_string")?);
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
