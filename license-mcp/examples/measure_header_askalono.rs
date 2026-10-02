//! What the tier-2 store answers when it reads a file's leading comment
//! block instead of the whole file. Stored review snippets ARE those
//! header blocks, so replaying the store over them measures the pass.
//!
//!     cargo run --release -p license-mcp --example measure_header_askalono -- <scans-dir> <reference-dir> [--samples]
//!
//! `<scans-dir>` holds `GET /license/v1/scans/<id>` dumps;
//! `<reference-dir>` the `<id>.txt` bodies license-api loads at start.
//! Items the notice tier answers are skipped -- they never reach tier 2.

use std::collections::{BTreeMap, HashSet};

use license_mcp::StoreMatchOutcome;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let scans = args.next().ok_or("usage: <scans-dir> <reference-dir> [--samples]")?;
    let reference = args.next().ok_or("usage: <scans-dir> <reference-dir> [--samples]")?;
    let flag = args.next();
    let samples = flag.as_deref() == Some("--samples");
    let probe: Vec<String> = if flag.as_deref() == Some("--probe") { args.collect() } else { Vec::new() };

    let mut store = license_mcp::builtin_store();
    let loaded = store.extend_from_reference_dir(std::path::Path::new(&reference))?;
    eprintln!("store: bundled + {loaded} reference texts");
    if !probe.is_empty() {
        for f in probe {
            let bytes = std::fs::read(&f)?;
            println!("{f}: {:?}", autobuilder_license::match_text(&store, &bytes));
            if let Some(p) = autobuilder_license::PreparedText::from_bytes(&bytes) {
                println!("   top: {:?}", autobuilder_license::rank_prepared(&store, &p, 3));
            }
        }
        return Ok(());
    }

    let mut paths: Vec<_> = std::fs::read_dir(&scans)?.flatten().map(|e| e.path()).collect();
    paths.sort();
    let mut seen = HashSet::new();
    let (mut total, mut found, mut low, mut n, mut agree, mut disagree) = (0u64, 0u64, 0u64, 0usize, 0, 0);
    let mut by: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut shown: BTreeMap<String, usize> = BTreeMap::new();
    let mut spent = std::time::Duration::ZERO;
    for p in paths {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&p)?) else { continue };
        for u in v["unknowns"].as_array().into_iter().flatten() {
            let snippet = u["snippet"].as_str().unwrap_or("");
            let label = u["label"].as_str().unwrap_or("");
            let files = u["occurrences"].as_u64().unwrap_or(1);
            if !seen.insert(snippet.to_string()) {
                continue;
            }
            if license_mcp::notice::detect_notice(snippet.as_bytes()).is_some() {
                continue;
            }
            total += files;
            n += 1;
            let t = std::time::Instant::now();
            let outcome = autobuilder_license::match_text(&store, snippet.as_bytes());
            spent += t.elapsed();
            match outcome {
                StoreMatchOutcome::Found { spdx, score } => {
                    found += files;
                    let e = by.entry(spdx.clone()).or_default();
                    e.0 += 1;
                    e.1 += files;
                    if let Some(b) = u["resolved_spdx"].as_str() {
                        if b.eq_ignore_ascii_case(&spdx) {
                            agree += 1;
                        } else {
                            disagree += 1;
                            println!("DISAGREE {label} booked {b:?} read {spdx:?} ({score:.3})\n{}\n", head(snippet));
                        }
                    }
                    let k = shown.entry(spdx.clone()).or_default();
                    if samples && *k < 2 {
                        *k += 1;
                        println!("--- {spdx} {score:.3} ({files} files) {label}\n{}\n", head(snippet));
                    }
                }
                StoreMatchOutcome::LowConfidence { .. } => low += files,
                StoreMatchOutcome::None => {}
            }
        }
    }
    println!(
        "{n} distinct snippets, {total} files past the notice tier: {found} files Found ({:.1}%), {low} low-confidence; \
         curator bookings {agree} agree, {disagree} disagree; {:.2} ms/snippet",
        found as f64 * 100.0 / total.max(1) as f64,
        spent.as_secs_f64() * 1000.0 / n.max(1) as f64,
    );
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by_key(|(_, (_, f))| std::cmp::Reverse(*f));
    for (k, (g, f)) in rows.iter().take(40) {
        println!("  {f:>8} files {g:>6} rows  {k}");
    }
    Ok(())
}

fn head(s: &str) -> String {
    s.chars().take(900).collect()
}
