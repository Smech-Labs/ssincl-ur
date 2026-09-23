//! Score the short-form notice tier against stored review evidence,
//! weighted by the files behind each row.
//!
//! Input is either a dump of the review queue (`GET
//! /license/v1/unknowns/groups?limit=0`, snippet heads only) or a
//! directory of scan details (`GET /license/v1/scans/<id>`, full
//! snippets plus any curator booking to check the answers against).
//!
//!     cargo run -p license-mcp --example measure_notice_groups -- <groups.json|scans-dir> [--samples]

use std::collections::BTreeMap;

struct Row {
    label: String,
    snippet: String,
    files: u64,
    booked: Option<String>,
}

fn rows(path: &std::path::Path) -> Result<Vec<Row>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let files: Vec<std::path::PathBuf> = if path.is_dir() {
        let mut v: Vec<_> = std::fs::read_dir(path)?.flatten().map(|e| e.path()).collect();
        v.sort();
        v
    } else {
        vec![path.to_path_buf()]
    };
    for f in files {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&f)?) else {
            continue;
        };
        let (list, snippet_key, files_key) = match v.get("groups") {
            Some(g) => (g, "snippet_head", "files"),
            None => (&v["unknowns"], "snippet", "occurrences"),
        };
        for r in list.as_array().into_iter().flatten() {
            out.push(Row {
                label: r["label"].as_str().unwrap_or("").to_string(),
                snippet: r[snippet_key].as_str().unwrap_or("").to_string(),
                files: r[files_key].as_u64().unwrap_or(1),
                booked: r["resolved_spdx"].as_str().filter(|s| !s.starts_with('(')).map(String::from),
            });
        }
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or("usage: measure_notice_groups <groups.json|scans-dir> [--samples]")?;
    let samples = args.next().as_deref() == Some("--samples");

    let (mut total, mut answered) = (0u64, 0u64);
    let (mut agree, mut disagree) = (0usize, 0usize);
    let mut by: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut shown: BTreeMap<String, usize> = BTreeMap::new();
    for r in rows(std::path::Path::new(&path))? {
        total += r.files;
        let notice = license_mcp::notice::notice_applies(&r.label)
            .then(|| license_mcp::notice::detect_notice(r.snippet.as_bytes()))
            .flatten();
        let Some((kind, spdx)) = notice else {
            continue;
        };
        answered += r.files;
        if let Some(b) = &r.booked {
            if same_terms(b, &spdx) {
                agree += 1;
            } else {
                disagree += 1;
                println!("DISAGREE {} booked {b:?} read {spdx:?}\n{}\n", r.label, r.snippet);
            }
        }
        let key = format!("{kind:?} {spdx}");
        let e = by.entry(key.clone()).or_default();
        e.0 += 1;
        e.1 += r.files;
        let n = shown.entry(key.clone()).or_default();
        if samples && *n < 3 {
            *n += 1;
            println!("--- {key} ({} files) {}\n{}\n", r.files, r.label, r.snippet);
        }
    }
    println!(
        "answered {answered} of {total} files ({:.1}%); curator bookings: {agree} agree, {disagree} disagree",
        answered as f64 * 100.0 / total.max(1) as f64
    );
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by_key(|(_, (_, f))| std::cmp::Reverse(*f));
    for (k, (g, f)) in rows {
        println!("  {f:>8} files {g:>6} rows  {k}");
    }
    Ok(())
}

/// Equal up to operand order and case: `MIT OR Apache-2.0` is
/// `Apache-2.0 OR MIT`.
fn same_terms(a: &str, b: &str) -> bool {
    let key = |s: &str| {
        let mut t: Vec<String> = s.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
        t.sort();
        t
    };
    key(a) == key(b)
}
