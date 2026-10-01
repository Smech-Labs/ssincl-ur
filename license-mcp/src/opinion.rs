//! The pure half of `license-opinion`: which review items to ask
//! about, how to ask, and how to read the answer. The binary does the
//! I/O (designer-api, license-api, the `claude` subprocess).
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

/// The JSON schema `claude -p --json-schema` validates the reply against.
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

/// Read `claude -p --output-format json` output: the model that answered
/// and the answers, each checked against the batch size. An answer for
/// an item number outside the batch, or a second answer for one item,
/// is dropped rather than trusted.
pub fn parse_reply(reply: &Value, batch: usize) -> Result<(String, Vec<Answer>), String> {
    if reply["is_error"].as_bool() == Some(true) {
        return Err(format!("claude reported an error: {}", reply["result"]));
    }
    // A helper model can sit beside the one that answered; the answer
    // is the bulk of the output.
    let model = reply["modelUsage"]
        .as_object()
        .and_then(|m| {
            m.iter()
                .fold(None, |best: Option<(&String, f64)>, (name, usage)| {
                    let out = usage["outputTokens"].as_f64().unwrap_or(0.0);
                    match best {
                        Some((_, b)) if b >= out => best,
                        _ => Some((name, out)),
                    }
                })
                .map(|(name, _)| name.clone())
        })
        .unwrap_or_else(|| "claude".to_string());
    let opinions = reply["structured_output"]["opinions"]
        .as_array()
        .ok_or("reply carries no structured_output.opinions")?;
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
    Ok((model, out))
}

/// One `claude -p` call returning its JSON output. The prompt goes in
/// on stdin; the run is tool-less, keeps no session, reads no MCP
/// servers, and starts in an empty directory so no project CLAUDE.md
/// is loaded. `model` None leaves the choice to claude's own default.
/// A run still going after `timeout` is killed, so a hung login or
/// network stall cannot wedge the timer that drives this.
pub fn ask_claude(
    claude: &str,
    model: Option<&str>,
    prompt: &str,
    timeout: std::time::Duration,
) -> Result<Value, String> {
    use std::io::{Read as _, Write as _};
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(claude);
    cmd.current_dir(std::env::temp_dir())
        .args(["-p", "--output-format", "json", "--tools", "", "--no-session-persistence"])
        .args(["--strict-mcp-config", "--system-prompt", &system_prompt()])
        .args(["--json-schema", &reply_schema()]);
    if let Some(m) = model {
        cmd.args(["--model", m]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {claude}: {e}"))?;
    let drain = |mut pipe: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    };
    let stdout = drain(Box::new(child.stdout.take().ok_or("no stdout")?));
    let stderr = drain(Box::new(child.stderr.take().ok_or("no stderr")?));
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let written = stdin.write_all(prompt.as_bytes());
    drop(stdin);

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{claude} timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(format!("wait: {e}")),
        }
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "{claude} exited {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    written.map_err(|e| format!("write prompt: {e}"))?;
    serde_json::from_slice(&stdout).map_err(|e| format!("reply is not JSON: {e}"))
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
        let reply = json!({
            "is_error": false,
            "modelUsage": { "claude-opus-5-5": {} },
            "structured_output": { "opinions": [
                { "item": 1, "spdx": "Apache-2.0", "confidence": 0.9, "rationale": " the appendix " },
                { "item": 1, "spdx": "MIT", "confidence": 0.9, "rationale": "dup" },
                { "item": 2, "spdx": null, "confidence": 1.4, "rationale": "a pointer" },
                { "item": 3, "spdx": "MIT", "confidence": 0.5, "rationale": "out of range" },
                { "item": 0, "spdx": "MIT", "confidence": 0.5, "rationale": "zero" }
            ]}
        });
        let (model, answers) = parse_reply(&reply, 2).unwrap();
        assert_eq!(model, "claude-opus-5-5");
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0], Answer { item: 0, spdx: Some("Apache-2.0".into()), confidence: 0.9, rationale: "the appendix".into() });
        assert_eq!(answers[1].spdx, None);
        assert_eq!(answers[1].confidence, 1.0);
        assert!(parse_reply(&json!({ "is_error": true, "result": "x" }), 2).is_err());
        assert!(parse_reply(&json!({ "is_error": false }), 2).is_err());
    }

    #[test]
    fn the_opinion_is_credited_to_the_model_that_wrote_most_of_the_output() {
        let reply = |usage: Value| {
            json!({ "is_error": false, "modelUsage": usage, "structured_output": { "opinions": [] } })
        };
        let two = reply(json!({
            "claude-haiku-4": { "outputTokens": 40 },
            "claude-opus-5-5": { "outputTokens": 900 }
        }));
        assert_eq!(parse_reply(&two, 1).unwrap().0, "claude-opus-5-5");
        let helper_last = reply(json!({
            "claude-a": { "outputTokens": 900 },
            "claude-b": { "outputTokens": 40 }
        }));
        assert_eq!(parse_reply(&helper_last, 1).unwrap().0, "claude-a");
        assert_eq!(parse_reply(&reply(json!({})), 1).unwrap().0, "claude");
    }

    /// A stand-in `claude`: a shell script in its own temp dir.
    fn fake_claude(dir: &std::path::Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("claude");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// Another test thread forking while the script was open for
    /// writing makes the exec fail with ETXTBSY; that is not ours.
    fn ask(claude: &str, model: Option<&str>, prompt: &str, secs: u64) -> Result<Value, String> {
        for _ in 0..20 {
            match ask_claude(claude, model, prompt, std::time::Duration::from_secs(secs)) {
                Err(e) if e.contains("Text file busy") => {
                    std::thread::sleep(std::time::Duration::from_millis(50))
                }
                other => return other,
            }
        }
        panic!("{claude} stayed busy")
    }

    #[test]
    fn ask_claude_runs_tool_less_and_feeds_the_prompt_on_stdin() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().display();
        let claude = fake_claude(
            tmp.path(),
            &format!(
                "for a in \"$@\"; do printf '[%s]\\n' \"$a\" >> {d}/args; done\n\
                 cat > {d}/stdin\nprintf '{{\"ok\": true}}'"
            ),
        );
        let reply = ask(&claude, Some("m-1"), "the prompt", 30).unwrap();
        assert_eq!(reply["ok"], true);
        let args = std::fs::read_to_string(tmp.path().join("args")).unwrap();
        for want in ["[-p]", "[--tools]\n[]", "[--no-session-persistence]", "[--strict-mcp-config]", "[--model]\n[m-1]"] {
            assert!(args.contains(want), "{want} missing from {args}");
        }
        assert_eq!(std::fs::read_to_string(tmp.path().join("stdin")).unwrap(), "the prompt");
    }

    #[test]
    fn ask_claude_reports_a_failed_run_and_a_garbage_reply() {
        let tmp = tempfile::tempdir().unwrap();
        let failing = fake_claude(tmp.path(), "cat > /dev/null\necho 'not logged in' >&2\nexit 1");
        let e = ask(&failing, None, "p", 30).unwrap_err();
        assert!(e.contains("not logged in"), "{e}");
        let other = tempfile::tempdir().unwrap();
        let garbage = fake_claude(other.path(), "cat > /dev/null\necho 'hello there'");
        let e = ask(&garbage, None, "p", 30).unwrap_err();
        assert!(e.contains("not JSON"), "{e}");
        let third = tempfile::tempdir().unwrap();
        let deaf = fake_claude(third.path(), "exit 3");
        let e = ask(&deaf, None, &"x".repeat(1 << 20), 30).unwrap_err();
        assert!(e.contains("exited"), "{e}");
    }

    #[test]
    fn ask_claude_kills_a_run_that_outlives_its_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("pid");
        let claude = fake_claude(
            tmp.path(),
            &format!("cat > /dev/null\necho $$ > {}\nexec sleep 60", pidfile.display()),
        );
        let started = std::time::Instant::now();
        let e = ask(&claude, None, "p", 1).unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(started.elapsed() < std::time::Duration::from_secs(30), "{:?}", started.elapsed());
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{}", pid.trim())).exists(), "pid {pid} survived");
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
