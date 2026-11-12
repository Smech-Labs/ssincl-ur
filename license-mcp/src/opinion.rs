//! The pure half of `license-opinion`: which review items to ask
//! about, how to ask, and how to read the answer. The binary does the
//! I/O (designer-api, license-api, the model call through
//! `opinion_llm`).
//!
//! The reader is an operator-side client, not part of license-api:
//! the server never calls a model. An opinion is advisory and is filed
//! through a Submitter-gated endpoint: it writes, but decides nothing.

use std::collections::HashSet;

use serde_json::{Value, json};

/// One review item: a distinct snippet from a needs_review scan.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The unknown row the opinion is filed against.
    pub unknown_id: String,
    pub labels: Vec<String>,
    pub files: i64,
    pub snippet: String,
    /// The fuzzy matcher's low-confidence suggestion, if any.
    pub suggested: Option<(String, f64)>,
    /// The reference picker's best candidates, filled in by the caller.
    pub candidates: Vec<(String, f64)>,
}

/// One answer from the reader.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub item: usize,
    pub spdx: Option<String>,
    pub confidence: f64,
    pub rationale: String,
}

/// The unresolved, opinion-less items of one scan detail (`GET
/// /license/v1/scans/<id>`) worth a reader's time: evidence that
/// grants something, in a file the aggregate keeps. Snippets already
/// in `seen` (from an earlier scan this run) are skipped; each new one
/// is added.
pub fn collect_items(scan: &Value, seen: &mut HashSet<String>) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    for u in scan["unknowns"].as_array().into_iter().flatten() {
        let snippet = u["snippet"].as_str().unwrap_or("");
        let label = u["label"].as_str().unwrap_or("");
        let files = u["occurrences"].as_i64().unwrap_or(1);
        if let Some(item) = out.iter_mut().find(|i| i.snippet == snippet) {
            item.labels.push(label.to_string());
            item.files += files;
            continue;
        }
        let id = u["id"].as_str().unwrap_or("");
        if id.is_empty() || !u["resolved_at"].is_null() || !u["opinion"].is_null() || seen.contains(snippet) {
            continue;
        }
        let suggested = u["suggested_spdx"]
            .as_str()
            .map(|s| (s.to_string(), u["suggested_score"].as_f64().unwrap_or(0.0)));
        let evidence = crate::Unknown {
            id: String::new(),
            label: label.to_string(),
            snippet: snippet.to_string(),
            suggested_spdx: suggested.as_ref().map(|(s, _)| s.clone()),
            suggested_score: None,
        };
        if snippet.trim().is_empty() || !crate::unknown_worth_persisting(&evidence) {
            continue;
        }
        out.push(Item {
            unknown_id: id.to_string(),
            labels: vec![label.to_string()],
            files,
            snippet: snippet.to_string(),
            suggested,
            candidates: Vec::new(),
        });
    }
    // A header every one of whose files the aggregate skips can never
    // be the package's license; not worth a reading.
    out.retain(|i| {
        let keep = !i.labels.iter().all(|l| crate::default_policy_skips(l));
        if keep {
            seen.insert(i.snippet.clone());
        }
        keep
    });
    out.sort_by_key(|i| std::cmp::Reverse(i.files));
    out
}

/// The needs_review scans worth reading, from designer's full
/// `license-scans` list: each recipe's newest scan only, and only when
/// that one is needs_review. An older verdict on sources a newer scan
/// has replaced will never be promoted; reading it is money spent on a
/// version nobody ships. Returns (recipe, scan_id), newest first.
pub fn current_review_scans(all: &Value) -> Vec<(String, String)> {
    let rows: Vec<&Value> = all["license_scans"].as_array().into_iter().flatten().collect();
    let mut newest: std::collections::HashMap<&str, &Value> = std::collections::HashMap::new();
    for r in &rows {
        let name = r["recipe"].as_str().unwrap_or("");
        let at = r["attached_at"].as_str().unwrap_or("");
        match newest.get(name) {
            Some(n) if n["attached_at"].as_str().unwrap_or("") >= at => {}
            _ => {
                newest.insert(name, r);
            }
        }
    }
    let mut out: Vec<(&str, &Value)> = newest
        .into_iter()
        .filter(|(_, r)| r["status"] == "needs_review")
        .collect();
    out.sort_by(|a, b| b.1["attached_at"].as_str().cmp(&a.1["attached_at"].as_str()));
    out.into_iter()
        .filter_map(|(name, r)| Some((name.to_string(), r["scan_id"].as_str()?.to_string())))
        .collect()
}

/// `scans` (newest first) with every recipe that has a pending
/// proposal moved to the front, order otherwise kept: a review that
/// gates a promotion is read before one nothing is waiting on.
pub fn gated_first(scans: Vec<(String, String)>, gated: &HashSet<String>) -> Vec<(String, String)> {
    let (mut first, rest): (Vec<_>, Vec<_>) = scans.into_iter().partition(|(r, _)| gated.contains(r));
    first.extend(rest);
    first
}

/// The target names of designer's pending proposals (`GET
/// /designer/v1/proposals?state=pending`).
pub fn pending_targets(proposals: &Value) -> HashSet<String> {
    proposals["proposals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some(p["target_name"].as_str()?.to_string()))
        .collect()
}

/// At most `max` items taken from each scan's list in turn, so one
/// scan with thousands of unknowns cannot hold every run.
pub fn round_robin(per_scan: Vec<Vec<Item>>, max: usize) -> Vec<Item> {
    let mut queues: Vec<std::vec::IntoIter<Item>> = per_scan.into_iter().map(Vec::into_iter).collect();
    let mut out = Vec::new();
    while out.len() < max {
        let before = out.len();
        for q in &mut queues {
            if out.len() >= max {
                break;
            }
            if let Some(it) = q.next() {
                out.push(it);
            }
        }
        if out.len() == before {
            break;
        }
    }
    out
}

/// The reader's standing instructions.
pub const SYSTEM_PROMPT: &str = "\
You review license evidence for a Linux distribution's compliance \
metadata. Each item is the license-bearing head of one source file \
that the deterministic scanner could not identify with confidence.

For each item, give the SPDX license expression the snippet itself \
grants for the file it came from.
- Use ids from the SPDX license list. Use LicenseRef-<Name> only when \
  no listed license matches the text.
- Keep the version clause exactly as written: \"or (at your option) \
  any later version\" is -or-later; a bare version is -only.
- Never drop a rider: an exception or additional permission is \
  `<license> WITH <exception-id>`, using an id from the exception list \
  below; never invent a license id for one. If the rider has no SPDX \
  exception id, say so in the rationale and lower your confidence.
- Alternatives the text offers are OR; licenses that all apply are AND.
- If the snippet grants no license -- a pointer to another file, a bare \
  copyright line, prose about licensing, changelog or documentation \
  text -- answer spdx null.
- `suggested` and `reference candidates` come from a fuzzy text \
  matcher and are often wrong; judge the text, not them.
- confidence: your probability that a careful human reviewer books \
  exactly this expression.
- rationale: one or two sentences quoting the words that decide it.

Answer every item, once, by its number.";

/// [`SYSTEM_PROMPT`] plus the SPDX exception ids: without the list the
/// reader books a rider it does not recognize as a made-up license
/// (iPXE's UBDL-exception came back as `OR UBDL-1.0`).
pub fn system_prompt() -> String {
    let ids: Vec<&str> = spdx::identifiers::EXCEPTIONS
        .iter()
        .filter(|e| e.flags & spdx::flags::IS_DEPRECATED == 0)
        .map(|e| e.name)
        .collect();
    format!("{SYSTEM_PROMPT}\n\nSPDX exception ids: {}", ids.join(", "))
}

/// Why license-api would refuse `spdx`, in one line naming the bad
/// term, or None when it parses.
pub fn spdx_refusal(spdx: &str) -> Option<String> {
    // license-api stores the modern GNU ids, so `GPL-2.0+` is not a refusal.
    let modern = crate::journal::modern_gnu_ids(spdx);
    let e = spdx::Expression::parse_mode(&modern, crate::manifest::DECLARED).err()?;
    let term = modern.get(e.span.clone()).unwrap_or(&modern);
    Some(format!("`{term}` in `{spdx}`: {}", e.reason))
}

/// The prompt re-asking the items whose answers were refused, each
/// with the refusal it earned, numbered from 1 like [`batch_prompt`].
pub fn retry_prompt(items: &[Item], refusals: &[String]) -> String {
    let mut p = String::from(
        "Your earlier answers to these items are not valid SPDX and were refused. \
         Answer them again using only ids from the SPDX license and exception lists.\n\n",
    );
    for (n, r) in refusals.iter().enumerate() {
        p.push_str(&format!("item {} was refused: {r}\n", n + 1));
    }
    p.push('\n');
    p.push_str(&batch_prompt(items));
    p
}

/// The JSON schema the reply is held to.
pub fn reply_schema() -> String {
    json!({
        "type": "object",
        "properties": {
            "opinions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "item": { "type": "integer" },
                        "spdx": { "type": ["string", "null"] },
                        "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
                        "rationale": { "type": "string" }
                    },
                    "required": ["item", "spdx", "confidence", "rationale"]
                }
            }
        },
        "required": ["opinions"]
    })
    .to_string()
}

/// Snippet cap per item in a prompt; the stored snippet is already
/// capped at 8 KiB and the license head is at the top.
const PROMPT_SNIPPET_CHARS: usize = 6000;

/// The prompt for one batch, items numbered from 1.
pub fn batch_prompt(items: &[Item]) -> String {
    let mut p = String::new();
    for (n, it) in items.iter().enumerate() {
        p.push_str(&format!("=== item {} ===\n", n + 1));
        let shown: Vec<&str> = it.labels.iter().take(5).map(String::as_str).collect();
        p.push_str(&format!("files: {} ({})\n", it.files, shown.join(", ")));
        if let Some((s, score)) = &it.suggested {
            p.push_str(&format!("suggested: {s} (score {score:.2})\n"));
        }
        if !it.candidates.is_empty() {
            let c: Vec<String> =
                it.candidates.iter().map(|(id, s)| format!("{id} {s:.2}")).collect();
            p.push_str(&format!("reference candidates: {}\n", c.join(", ")));
        }
        let snippet: String = it.snippet.chars().take(PROMPT_SNIPPET_CHARS).collect();
        p.push_str("snippet:\n");
        p.push_str(&snippet);
        p.push_str("\n\n");
    }
    p
}

/// Read the model's answers, each checked against the batch size. An
/// answer for an item number outside the batch, or a second answer for
/// one item, is dropped rather than trusted.
pub fn parse_reply(reply: &Value, batch: usize) -> Result<Vec<Answer>, String> {
    let opinions = reply["opinions"].as_array().ok_or("reply carries no opinions")?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for o in opinions {
        let Some(item) = o["item"].as_u64().map(|n| n as usize) else { continue };
        if item == 0 || item > batch || !seen.insert(item) {
            continue;
        }
        let Some(confidence) = o["confidence"].as_f64() else { continue };
        out.push(Answer {
            item: item - 1,
            spdx: o["spdx"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from),
            confidence: confidence.clamp(0.0, 1.0),
            rationale: o["rationale"].as_str().unwrap_or("").trim().to_string(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan() -> Value {
        json!({ "unknowns": [
            { "id": "U1", "label": "p/src/a.c", "occurrences": 3, "resolved_at": null, "opinion": null,
              "snippet": "/* licensed under the Frobnitz License */", "suggested_spdx": "MIT", "suggested_score": 0.6 },
            { "id": "U2", "label": "p/src/b.c", "occurrences": 2, "resolved_at": null, "opinion": null,
              "snippet": "/* licensed under the Frobnitz License */", "suggested_spdx": "MIT", "suggested_score": 0.6 },
            { "id": "U3", "label": "p/configure", "occurrences": 1, "resolved_at": null, "opinion": null,
              "snippet": "# This configure script is free software; permission granted" },
            { "id": "U4", "label": "p/x.c", "occurrences": 1, "resolved_at": "2026-09-23", "opinion": null,
              "snippet": "/* permission granted */" },
            { "id": "U5", "label": "p/y.c", "occurrences": 1, "resolved_at": null,
              "opinion": { "spdx": "MIT" }, "snippet": "/* permission to use */" },
            { "id": "U6", "label": "p/z.c", "occurrences": 9, "resolved_at": null, "opinion": null,
              "snippet": "/* Copyright 2001 Someone */" },
            { "id": "U7", "label": "p/w.c", "occurrences": 1, "resolved_at": null, "opinion": null,
              "snippet": "/* This file is in the public domain. */" }
        ]})
    }

    #[test]
    fn only_a_recipes_newest_scan_is_read() {
        let all = json!({ "license_scans": [
            { "recipe": "mesa", "scan_id": "S1", "status": "needs_review", "attached_at": "2026-07-29" },
            { "recipe": "mesa", "scan_id": "S2", "status": "auto", "attached_at": "2026-09-01" },
            { "recipe": "gvfs", "scan_id": "S3", "status": "needs_review", "attached_at": "2026-09-11" },
            { "recipe": "gvfs", "scan_id": "S4", "status": "needs_review", "attached_at": "2026-08-01" },
            { "recipe": "zlib", "scan_id": "S5", "status": "resolved", "attached_at": "2026-09-20" },
            { "recipe": "figlet", "scan_id": "S6", "status": "needs_review", "attached_at": "2026-08-30" }
        ]});
        assert_eq!(
            current_review_scans(&all),
            [("gvfs".to_string(), "S3".to_string()), ("figlet".to_string(), "S6".to_string())]
        );
    }

    fn item(id: &str) -> Item {
        Item {
            unknown_id: id.into(),
            labels: vec![id.into()],
            files: 1,
            snippet: id.into(),
            suggested: None,
            candidates: Vec::new(),
        }
    }

    fn ids(items: &[Item]) -> Vec<&str> {
        items.iter().map(|i| i.unknown_id.as_str()).collect()
    }

    #[test]
    fn a_huge_scan_does_not_starve_the_others() {
        let rustc: Vec<Item> = (0..100).map(|n| item(&format!("R{n}"))).collect();
        let picked = round_robin(vec![rustc, vec![item("D1"), item("D2")], vec![item("P1")]], 6);
        assert_eq!(ids(&picked), ["R0", "D1", "P1", "R1", "D2", "R2"]);
    }

    #[test]
    fn round_robin_stops_when_every_scan_is_drained() {
        let picked = round_robin(vec![vec![item("A")], vec![], vec![item("B"), item("C")]], 60);
        assert_eq!(ids(&picked), ["A", "B", "C"]);
        assert!(round_robin(vec![vec![item("A")]], 0).is_empty());
        assert!(round_robin(Vec::new(), 5).is_empty());
    }

    #[test]
    fn scans_gating_a_proposal_are_read_first() {
        let s = |r: &str| (r.to_string(), format!("S-{r}"));
        let scans = vec![s("rustc"), s("remmina"), s("postgresql"), s("dbus")];
        let gated: HashSet<String> = ["dbus", "remmina"].map(String::from).into();
        let order: Vec<String> = gated_first(scans, &gated).into_iter().map(|(r, _)| r).collect();
        assert_eq!(order, ["remmina", "dbus", "rustc", "postgresql"]);
    }

    #[test]
    fn pending_targets_reads_target_names() {
        let p = json!({ "proposals": [
            { "id": "P1", "target_name": "dbus" },
            { "id": "P2", "target_name": null },
            { "id": "P3", "target_name": "openexr" }
        ]});
        let mut names: Vec<String> = pending_targets(&p).into_iter().collect();
        names.sort();
        assert_eq!(names, ["dbus", "openexr"]);
        assert!(pending_targets(&json!({})).is_empty());
    }

    #[test]
    fn items_are_distinct_open_evidence_in_kept_files() {
        let mut seen = HashSet::new();
        let items = collect_items(&scan(), &mut seen);
        let ids: Vec<&str> = items.iter().map(|i| i.unknown_id.as_str()).collect();
        // U2 folds into U1; configure is policy-skipped; resolved, already
        // opined, and grant-less rows are left alone.
        assert_eq!(ids, ["U1", "U7"]);
        assert_eq!(items[0].files, 5);
        assert_eq!(items[0].labels.len(), 2);
        assert_eq!(items[0].suggested, Some(("MIT".into(), 0.6)));
        // A second scan carrying the same snippet asks nothing again.
        assert!(collect_items(&scan(), &mut seen).is_empty());
        let no_id = json!({ "unknowns": [
            { "label": "p/w.c", "resolved_at": null, "opinion": null,
              "snippet": "/* This file is in the public domain. */" }
        ]});
        assert!(collect_items(&no_id, &mut HashSet::new()).is_empty());
    }

    #[test]
    fn prompt_numbers_items_and_carries_the_hints() {
        let mut items = collect_items(&scan(), &mut HashSet::new());
        items[0].candidates = vec![("MIT".into(), 0.41)];
        let p = batch_prompt(&items);
        assert!(p.contains("=== item 1 ===\nfiles: 5 (p/src/a.c, p/src/b.c)\nsuggested: MIT (score 0.60)\n"));
        assert!(p.contains("reference candidates: MIT 0.41\n"));
        assert!(p.contains("=== item 2 ==="));
        let schema: Value = serde_json::from_str(&reply_schema()).unwrap();
        assert_eq!(schema["required"][0], "opinions");
    }

    #[test]
    fn replies_are_checked_against_the_batch() {
        let reply = json!({ "opinions": [
            { "item": 1, "spdx": "Apache-2.0", "confidence": 0.9, "rationale": " the appendix " },
            { "item": 1, "spdx": "MIT", "confidence": 0.9, "rationale": "dup" },
            { "item": 2, "spdx": null, "confidence": 1.4, "rationale": "a pointer" },
            { "item": 3, "spdx": "MIT", "confidence": 0.5, "rationale": "out of range" },
            { "item": 0, "spdx": "MIT", "confidence": 0.5, "rationale": "zero" }
        ]});
        let answers = parse_reply(&reply, 2).unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0], Answer { item: 0, spdx: Some("Apache-2.0".into()), confidence: 0.9, rationale: "the appendix".into() });
        assert_eq!(answers[1].spdx, None);
        assert_eq!(answers[1].confidence, 1.0);
        assert!(parse_reply(&json!({}), 2).is_err());
        assert!(parse_reply(&json!({ "opinions": {} }), 2).is_err());
    }

    #[test]
    fn a_malformed_entry_is_dropped_not_fatal() {
        let reply = json!({ "opinions": [
            { "item": "1", "spdx": "MIT", "confidence": 0.5 },
            { "item": -1, "spdx": "MIT", "confidence": 0.5 },
            { "item": 1.5, "spdx": "MIT", "confidence": 0.5 },
            { "item": 1, "spdx": "MIT", "confidence": "high" },
            { "item": 1, "spdx": "MIT" },
            { "item": 2, "spdx": "  ", "confidence": 1e308 },
            { "item": 3, "spdx": 7, "confidence": -2.0, "rationale": 9 }
        ]});
        let answers = parse_reply(&reply, 3).unwrap();
        assert_eq!(answers, [
            Answer { item: 1, spdx: None, confidence: 1.0, rationale: String::new() },
            Answer { item: 2, spdx: None, confidence: 0.0, rationale: String::new() },
        ]);
    }

    #[test]
    fn the_reader_is_told_the_exception_ids() {
        let p = system_prompt();
        assert!(p.starts_with(SYSTEM_PROMPT));
        assert!(p.contains("UBDL-exception, "), "{p}");
        assert!(p.contains("LLVM-exception"));
        assert!(!p.contains("Nokia-Qt-exception-1.1"), "deprecated ids stay out");
    }

    #[test]
    fn a_made_up_id_is_refused_with_its_term_and_retried() {
        assert_eq!(spdx_refusal("GPL-2.0-or-later WITH UBDL-exception"), None);
        assert_eq!(spdx_refusal("GPL-2.0+ OR LGPL-2.1"), None, "license-api stores these modernized");
        let r = spdx_refusal("GPL-2.0-or-later OR UBDL-1.0").unwrap();
        assert!(r.starts_with("`UBDL-1.0` in `GPL-2.0-or-later OR UBDL-1.0`: "), "{r}");
        assert!(spdx_refusal("UBDL-exception").is_some(), "a bare exception is not a license");
        let items = collect_items(&scan(), &mut HashSet::new());
        let p = retry_prompt(&items[1..], std::slice::from_ref(&r));
        assert!(p.contains(&format!("item 1 was refused: {r}\n")), "{p}");
        assert!(p.contains("=== item 1 ===\nfiles: 1 (p/w.c)\n"), "{p}");
    }
}
