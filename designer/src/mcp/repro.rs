//! `attempt_repro`: the files an attempt's reproducibility gate saw diverge.
//! The dispatcher keeps both runs' bytes of each beside the job's log
//! (`<job>.repro/{1,2}/<path>`, `index.json`); this lists them and compares
//! one path's two sides, so a fail_repro can be diagnosed without fetching
//! anything.

use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::id::AttemptId;

use super::{Context, arg_string};

/// Index rows listed when no `path` is given.
const LIST_MAX: usize = 200;
/// Larger sides are compared by offset and strings, never diffed as text.
const TEXT_DIFF_MAX: usize = 1 << 20;
const DIFF_LINES_MAX: usize = 400;
/// Printable runs at least this long count as a binary's strings.
const STRING_MIN: usize = 6;
const STRINGS_MAX: usize = 50;

pub(crate) fn tool_attempt_repro(ctx: &Context<'_>, args: &Value) -> Result<Value, String> {
    let id_str = arg_string(args, "id")?;
    let attempt = ctx
        .journal
        .get_attempt(&AttemptId::from(id_str.as_str()))
        .map_err(|e| format!("sqlite: {e}"))?
        .ok_or_else(|| format!("attempt {id_str:?} not found"))?;
    let job = attempt.job_id.clone();
    let fetch = |side: &str, path: &str| {
        job.as_deref().map(|j| format!("curl -s localhost:8081/api/v1/jobs/{j}/repro/{side}{path} -o {side}.out"))
    };
    let mut out = json!({ "id": attempt.id, "job_id": job, "verdict": attempt.verdict.map(|v| v.as_str()) });
    let Some(dir) = super::read_tools::attempt_log_path(ctx, &attempt).and_then(|l| kept_dir(&l)) else {
        out["note"] = json!("attempt has no log_path recorded: not dispatched yet, or its job is not known to the dispatcher");
        return Ok(out);
    };
    let index: Value = match std::fs::read(dir.join("index.json")) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", dir.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out["note"] = json!(
                "no diverging files were kept: the attempt did not fail the reproducibility gate, its job ran \
                 on a dispatcher that did not keep them yet, or they went with its log after the dispatcher's \
                 log_retention_days"
            );
            return Ok(out);
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let files = index["files"].as_array().cloned().unwrap_or_default();

    let Some(path) = super::opt_arg_string(args, "path") else {
        out["files_total"] = json!(files.len());
        out["truncated"] = json!(files.len() > LIST_MAX);
        out["files"] = Value::Array(files.into_iter().take(LIST_MAX).collect());
        out["kept_bytes"] = index["kept_bytes"].clone();
        out["not_kept"] = index["not_kept"].clone();
        out["fetch"] = json!(fetch("{1|2}", "<path>"));
        return Ok(out);
    };
    let path = format!("/{}", path.trim_start_matches('/'));
    let row = files
        .iter()
        .find(|r| r["path"] == path.as_str())
        .ok_or_else(|| format!("{path} is not among the {} diverging paths this attempt kept", files.len()))?;
    out["path"] = json!(path);
    out["change"] = row["change"].clone();
    out["first"] = row["first"].clone();
    out["second"] = row["second"].clone();
    let read = |side: &str| -> Option<Vec<u8>> {
        let rel = Path::new(path.trim_start_matches('/'));
        rel.components().all(|c| matches!(c, Component::Normal(_))).then_some(())?;
        std::fs::read(dir.join(side).join(rel)).ok()
    };
    match (read("1"), read("2")) {
        (Some(a), Some(b)) => {
            out["compare"] = compare(&a, &b);
            out["fetch"] = json!([fetch("1", &path), fetch("2", &path)]);
        }
        _ => {
            out["note"] = json!(
                "both sides' bytes are needed to compare and at least one was not kept; `first` and `second` say \
                 why, and a path one build did not ship has only the other side"
            );
        }
    }
    Ok(out)
}

/// `<job>.repro` beside `<job>.log`.
fn kept_dir(log_path: &str) -> Option<PathBuf> {
    let p = Path::new(log_path);
    Some(p.with_file_name(format!("{}.repro", p.file_stem()?.to_str()?)))
}

/// How two sides of one file differ: a unified diff for text, otherwise
/// the first differing offset with a hex window on each side and the
/// printable strings only one side has, where a leaked timestamp, build
/// path or random seed shows.
fn compare(a: &[u8], b: &[u8]) -> Value {
    let first_diff = a.iter().zip(b).position(|(x, y)| x != y).or((a.len() != b.len()).then(|| a.len().min(b.len())));
    let mut out = json!({ "sizes": [a.len(), b.len()], "identical": first_diff.is_none() });
    let Some(at) = first_diff else { return out };
    out["first_diff_offset"] = json!(at);
    if a.len() == b.len() {
        out["bytes_differing"] = json!(a.iter().zip(b).filter(|(x, y)| x != y).count());
    }
    if let (Ok(ta), Ok(tb)) = (std::str::from_utf8(a), std::str::from_utf8(b)) {
        if a.len().max(b.len()) <= TEXT_DIFF_MAX {
            let diff = similar::TextDiff::from_lines(ta, tb).unified_diff().context_radius(3).header("1", "2").to_string();
            let lines: Vec<&str> = diff.lines().collect();
            out["diff_truncated"] = json!(lines.len() > DIFF_LINES_MAX);
            out["diff"] = json!(lines.into_iter().take(DIFF_LINES_MAX).collect::<Vec<_>>().join("\n"));
            return out;
        }
    }
    let start = (at / 16).saturating_sub(1) * 16;
    out["hex"] = json!({ "1": hexdump(a, start), "2": hexdump(b, start) });
    let (sa, sb) = (strings(a), strings(b));
    let only = |x: &std::collections::BTreeSet<String>, y: &std::collections::BTreeSet<String>| {
        let v: Vec<&String> = x.difference(y).collect();
        json!({ "total": v.len(), "strings": v.into_iter().take(STRINGS_MAX).collect::<Vec<_>>() })
    };
    out["strings_only_in_1"] = only(&sa, &sb);
    out["strings_only_in_2"] = only(&sb, &sa);
    out
}

/// Four 16-byte lines from `start`, as `offset  hex  |ascii|`.
fn hexdump(data: &[u8], start: usize) -> Vec<String> {
    data.get(start..)
        .unwrap_or_default()
        .chunks(16)
        .take(4)
        .enumerate()
        .map(|(i, row)| {
            let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = row.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();
            format!("{:08x}  {:<47}  |{ascii}|", start + i * 16, hex.join(" "))
        })
        .collect()
}

fn strings(data: &[u8]) -> std::collections::BTreeSet<String> {
    data.split(|&b| !(b.is_ascii_graphic() || b == b' '))
        .filter(|run| run.len() >= STRING_MIN)
        .map(|run| String::from_utf8_lossy(run).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::NewAttempt;
    use crate::mcp::test_support::*;

    fn failed_attempt(j: &crate::journal::Journal, log: &Path) -> AttemptId {
        let c = seed_closure(j, "x");
        let t = seed_target(j, &c, "m4");
        let a = j
            .insert_attempt(&NewAttempt {
                target_id: t,
                parent_id: None,
                recipe_path: "/abs".into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        j.attempt_set_dispatch(&a, "01KAB000000000000000000000", Some("01KJOB00000000000000000000")).unwrap();
        j.attempt_finish(&a, crate::model::AttemptVerdict::FailRepro, Some("gate"), Some(log.to_str().unwrap()))
            .unwrap();
        a
    }

    fn keep(dir: &Path, path: &str, one: &[u8], two: &[u8]) {
        for (side, body) in [("1", one), ("2", two)] {
            let p = dir.join(side).join(path.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
    }

    #[test]
    fn a_repro_failure_lists_its_kept_files_and_diffs_a_text_one() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("01KJOB00000000000000000000.log");
        let dir = tmp.path().join("01KJOB00000000000000000000.repro");
        keep(&dir, "/usr/lib/pkgconfig/m4.pc", b"prefix=/usr\nbuilt=Mon\n", b"prefix=/usr\nbuilt=Tue\n");
        std::fs::write(
            dir.join("index.json"),
            json!({ "files": [{ "path": "/usr/lib/pkgconfig/m4.pc", "change": "changed",
                                "first": { "type": "file", "kept": true }, "second": { "type": "file", "kept": true } }],
                    "kept_bytes": 44, "not_kept": 0 })
            .to_string(),
        )
        .unwrap();
        let j = fresh();
        let a = failed_attempt(&j, &log);

        let list = payload(&call(&j, "attempt_repro", json!({ "id": a.as_str() })));
        assert_eq!(list["files_total"], 1);
        assert_eq!(list["files"][0]["path"], "/usr/lib/pkgconfig/m4.pc");
        assert!(list["fetch"].as_str().unwrap().contains("/api/v1/jobs/01KJOB00000000000000000000/repro/"));

        let one = payload(&call(&j, "attempt_repro", json!({ "id": a.as_str(), "path": "usr/lib/pkgconfig/m4.pc" })));
        let diff = one["compare"]["diff"].as_str().unwrap();
        assert!(diff.contains("-built=Mon") && diff.contains("+built=Tue"), "{diff}");
        assert_eq!(one["compare"]["first_diff_offset"], 18);

        let miss = call(&j, "attempt_repro", json!({ "id": a.as_str(), "path": "/etc/passwd" }));
        assert_eq!(miss["result"]["isError"], true);
    }

    #[test]
    fn a_binary_side_shows_where_it_differs_and_the_strings_only_it_has() {
        let a = b"\x7fELF\xff\x00built on 2026-10-28 by host-a\x00tail".to_vec();
        let b = b"\x7fELF\xff\x00built on 2026-10-29 by host-b\x00tail".to_vec();
        let c = compare(&a, &b);
        assert_eq!(c["identical"], false);
        assert_eq!(c["first_diff_offset"], 24);
        assert_eq!(c["bytes_differing"], 2);
        assert_eq!(c["strings_only_in_1"]["strings"][0], "built on 2026-10-28 by host-a");
        assert_eq!(c["strings_only_in_2"]["strings"][0], "built on 2026-10-29 by host-b");
        assert!(c["hex"]["1"][0].as_str().unwrap().starts_with("00000000  7f 45 4c 46"), "{c}");
        assert_eq!(compare(b"same", b"same")["identical"], true);
    }

    #[test]
    fn an_attempt_that_kept_nothing_says_why() {
        let tmp = tempfile::tempdir().unwrap();
        let j = fresh();
        let a = failed_attempt(&j, &tmp.path().join("J.log"));
        let v = payload(&call(&j, "attempt_repro", json!({ "id": a.as_str() })));
        assert!(v["note"].as_str().unwrap().starts_with("no diverging files were kept"), "{v}");
    }
}
