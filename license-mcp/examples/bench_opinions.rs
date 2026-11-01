//! Compare models as the license-opinion reader against items whose
//! answer is known, with exactly the production prompt, schema and
//! batching.
//!
//! Input is JSONL, one item per line: `{id, labels, files, snippet,
//! suggested: [spdx, score] | null, candidates: [[spdx, score]],
//! truth: spdx | null}` (null truth: the snippet grants no license).
//!
//!     cargo run -p license-mcp --example bench_opinions -- set.jsonl model-a model-b
//!
//! Each model is asked through `opinion_llm` as `--model`, with the
//! backend and command from `UR_LLM` and `UR_LLM_CMD` (default: the
//! Claude CLI). Cost is reported where the backend gives one.
//!
//! Writes every answer to `<set>.<model>.jsonl` and prints, per model:
//! exact matches, near misses (right license family, wrong variant or
//! version clause), accuracy on the no-license items, calibration by
//! stated confidence, and cost and wall time.

use std::collections::BTreeSet;
use std::io::Write as _;

use license_mcp::opinion::{self, Item};
use serde_json::{Value, json};

const BATCH: usize = 6;

struct Case {
    item: Item,
    truth: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let set = args.next().ok_or("usage: bench_opinions <set.jsonl> <model>...")?;
    let models: Vec<String> = args.collect();
    if models.is_empty() {
        return Err("name at least one model".into());
    }
    let cases: Vec<Case> = std::fs::read_to_string(&set)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| -> Result<Case, serde_json::Error> {
            let v: Value = serde_json::from_str(l)?;
            let pair = |p: &Value| Some((p[0].as_str()?.to_string(), p[1].as_f64().unwrap_or(0.0)));
            Ok(Case {
                item: Item {
                    unknown_id: v["id"].as_str().unwrap_or("").to_string(),
                    labels: v["labels"].as_array().into_iter().flatten()
                        .filter_map(|l| l.as_str().map(String::from)).collect(),
                    files: v["files"].as_i64().unwrap_or(1),
                    snippet: v["snippet"].as_str().unwrap_or("").to_string(),
                    suggested: pair(&v["suggested"]),
                    candidates: v["candidates"].as_array().into_iter().flatten()
                        .filter_map(pair).collect(),
                },
                truth: v["truth"].as_str().map(String::from),
            })
        })
        .collect::<Result<_, _>>()?;
    eprintln!("{} cases, {} model(s)", cases.len(), models.len());

    let results: Vec<(String, Vec<Value>, f64, f64)> = std::thread::scope(|s| {
        let handles: Vec<_> = models
            .iter()
            .map(|m| s.spawn(|| run_model(m, &cases, &set)))
            .collect();
        handles.into_iter().map(|h| h.join().expect("model thread")).collect()
    });

    println!(
        "{:<8} {:>6} {:>6} {:>6} {:>8} {:>8} {:>9} {:>7} {:>7}",
        "model", "exact", "near", "wrong", "null ok", "missing", "cal>=.8", "cost$", "secs"
    );
    for (model, rows, cost, secs) in &results {
        let (mut exact, mut near, mut wrong, mut missing) = (0, 0, 0, 0);
        let (mut null_ok, mut null_n) = (0, 0);
        let (mut hi_ok, mut hi_n) = (0, 0);
        for r in rows {
            let grade = r["grade"].as_str().unwrap_or("");
            match grade {
                "exact" => exact += 1,
                "near" => near += 1,
                "missing" => missing += 1,
                _ => wrong += 1,
            }
            if r["truth"].is_null() {
                null_n += 1;
                null_ok += (grade == "exact") as i32;
            }
            if r["confidence"].as_f64().unwrap_or(0.0) >= 0.8 {
                hi_n += 1;
                hi_ok += (grade == "exact") as i32;
            }
        }
        println!(
            "{model:<8} {exact:>6} {near:>6} {wrong:>6} {:>8} {missing:>8} {:>9} {cost:>7.2} {secs:>7.0}",
            format!("{null_ok}/{null_n}"),
            format!("{hi_ok}/{hi_n}"),
        );
    }
    Ok(())
}

/// Every batch through one model; returns graded rows, cost, seconds.
fn run_model(model: &str, cases: &[Case], set: &str) -> (String, Vec<Value>, f64, f64) {
    let start = std::time::Instant::now();
    let mut cost = 0.0;
    let mut rows = Vec::new();
    let mut out = std::fs::File::create(format!("{set}.{model}.jsonl")).expect("results file");
    for chunk in cases.chunks(BATCH) {
        let items: Vec<Item> = chunk.iter().map(|c| c.item.clone()).collect();
        let prompt = opinion::batch_prompt(&items);
        let mut answers = vec![None; chunk.len()];
        let mut served_by = String::new();
        let mut llm = opinion_llm::Llm::from_env(std::time::Duration::from_secs(300)).expect("UR_LLM");
        llm.model = Some(model.to_string());
        match llm.ask(&opinion::system_prompt(), &opinion::reply_schema(), &prompt).and_then(|r| {
            cost += r.cost_usd.unwrap_or(0.0);
            Ok((r.model, opinion::parse_reply(&r.output, chunk.len())?))
        }) {
            Ok((m, got)) => {
                served_by = m;
                for a in got {
                    let i = a.item;
                    answers[i] = Some(a);
                }
            }
            Err(e) => eprintln!("{model}: batch failed: {e}"),
        }
        for (c, a) in chunk.iter().zip(answers) {
            let (spdx, conf, why) = match &a {
                Some(a) => (a.spdx.clone(), a.confidence, a.rationale.clone()),
                None => (None, 0.0, String::new()),
            };
            let grade = if a.is_none() { "missing" } else { grade(c.truth.as_deref(), spdx.as_deref()) };
            let row = json!({
                "id": c.item.unknown_id, "label": c.item.labels.first(), "truth": c.truth,
                "answer": spdx, "confidence": conf, "grade": grade, "rationale": why,
                "model": served_by,
            });
            writeln!(out, "{row}").ok();
            rows.push(row);
        }
    }
    (model.to_string(), rows, cost, start.elapsed().as_secs_f64())
}

fn grade(truth: Option<&str>, answer: Option<&str>) -> &'static str {
    match (truth, answer) {
        (None, None) => "exact",
        (None, Some(_)) | (Some(_), None) => "wrong",
        (Some(t), Some(a)) if ids(t) == ids(a) => "exact",
        (Some(t), Some(a)) if families(t) == families(a) => "near",
        _ => "wrong",
    }
}

/// The license and exception ids of an expression, lowercased, with the
/// legacy `+` and bare deprecated GNU ids spelled the modern way.
/// Operand order and parentheses do not matter.
fn ids(expr: &str) -> BTreeSet<String> {
    expr.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|t| !t.is_empty() && !["and", "or", "with"].contains(&t.to_ascii_lowercase().as_str()))
        .map(|t| {
            let t = t.to_ascii_lowercase();
            if let Some(b) = t.strip_suffix('+') {
                format!("{b}-or-later")
            } else if ["gpl-", "lgpl-", "agpl-", "gfdl-"].iter().any(|p| t.starts_with(p))
                && !t.ends_with("-only")
                && !t.ends_with("-or-later")
            {
                format!("{t}-only")
            } else {
                t
            }
        })
        .collect()
}

/// The family of each id: its first dash-separated word (`mit` for
/// MIT-open-group, `bsd` for BSD-3-Clause, `gpl` for any GPL version).
fn families(expr: &str) -> BTreeSet<String> {
    ids(expr)
        .into_iter()
        .map(|t| t.split('-').next().unwrap_or("").to_string())
        .collect()
}
