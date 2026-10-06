//! What would a standard-header store resolve out of the unknown queue?
//!
//! Matches every unresolved unknown against a store built from the SPDX
//! `standardLicenseHeader` texts (see seed_header_corpus), and reports
//! the hit rate by confidence threshold. Read-only.
//!
//! Matching runs against the *notice* extracted by grant_key, not the
//! raw snippet: a five-line header inside an 8 KiB block scores near
//! nothing on whole-text similarity because the block is mostly code.
//!
//!     cargo run --release -p license-mcp --example measure_headers -- \
//!         <reference-headers dir> [journal.sqlite] [spdx-to-explain]
//!
//! TIER_SINCE=<RFC3339 prefix> splits the GNU-notice hits into rows
//! created before and after that time (when tier 1.5 was deployed).

use std::collections::HashMap;

use autobuilder_license::{
    MatchOutcome, PreparedText, Store, grant_key, match_prepared_with_thresholds,
};
use rusqlite::{Connection, OpenFlags};

const THRESHOLDS: &[f32] = &[0.5, 0.6, 0.7, 0.8, 0.9];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(headers) = args.next() else {
        eprintln!("usage: measure_headers <reference-headers dir> [journal.sqlite]");
        std::process::exit(2);
    };
    let journal = args
        .next()
        .unwrap_or_else(|| {
            deploy_env::Layout::system()
                .component("license")
                .join("journal.sqlite")
                .to_string_lossy()
                .into_owned()
        });
    // Optional: dump sample notices that matched this SPDX id, to check
    // a suspicious-looking bucket by eye.
    let explain = args.next();
    let mut samples: Vec<(f32, String)> = Vec::new();

    // Both sides go through grant_key. Feeding raw templates against
    // normalized queries compares different shapes -- the template
    // carries "Copyright [yyyy] [name of copyright owner]" that the
    // query side has already dropped.
    let mut store = Store::empty();
    let mut names: Vec<_> = std::fs::read_dir(&headers)?
        .flatten()
        .map(|e| e.file_name())
        .filter_map(|n| n.into_string().ok())
        .filter(|n| n.ends_with(".txt"))
        .collect();
    names.sort();
    let mut loaded = 0usize;
    for name in &names {
        let id = name.trim_end_matches(".txt");
        let text = std::fs::read_to_string(std::path::Path::new(&headers).join(name))?;
        let key = grant_key(&text);
        if key.is_empty() {
            continue;
        }
        store.add(id, &key);
        loaded += 1;
    }
    println!(
        "header store: {loaded} templates (of {} files)",
        names.len()
    );

    let conn = Connection::open_with_flags(&journal, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT snippet, occurrences, created_at FROM unknowns WHERE resolved_at IS NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;

    let mut hit_rows = vec![0i64; THRESHOLDS.len()];
    let mut hit_files = vec![0i64; THRESHOLDS.len()];
    let mut by_spdx: HashMap<String, i64> = HashMap::new();
    let (mut total_rows, mut total_files, mut no_notice) = (0i64, 0i64, 0i64);
    let (mut gnu_rows, mut gnu_files) = (0i64, 0i64);
    let tier_since = std::env::var("TIER_SINCE").ok();
    let (mut gnu_stale, mut gnu_fresh) = (0i64, 0i64);
    let mut gnu_by_spdx: HashMap<String, i64> = HashMap::new();

    for row in rows {
        let (snippet, occ, created) = row?;
        total_rows += 1;
        total_files += occ;
        // Tier 1.5 first: the GNU grammar reads version and
        // later-clause explicitly, where fuzzy matching cannot.
        if let Some(spdx) = license_mcp::gnu_notice::detect_gnu_notice(snippet.as_bytes()) {
            gnu_rows += 1;
            gnu_files += occ;
            match tier_since.as_deref() {
                Some(since) if created.as_str() < since => gnu_stale += 1,
                Some(_) => gnu_fresh += 1,
                None => {}
            }
            *gnu_by_spdx.entry(spdx).or_default() += occ;
        }
        let notice = grant_key(&snippet);
        if notice.is_empty() {
            no_notice += 1;
            continue;
        }
        let Some(prepared) = PreparedText::from_bytes(notice.as_bytes()) else {
            continue;
        };
        // Lowest threshold once; the score decides which buckets it lands in.
        let lowest = THRESHOLDS[0];
        let outcome = match_prepared_with_thresholds(&store, &prepared, lowest, lowest);
        let MatchOutcome::Found { spdx, score } = outcome else {
            continue;
        };
        for (i, t) in THRESHOLDS.iter().enumerate() {
            if score >= *t {
                hit_rows[i] += 1;
                hit_files[i] += occ;
            }
        }
        if score >= 0.8 {
            if explain.as_deref() == Some(spdx.as_str()) && samples.len() < 5 {
                samples.push((score, notice.chars().take(220).collect::<String>()));
            }
            *by_spdx.entry(spdx).or_default() += occ;
        }
    }

    if let Some(want) = &explain {
        println!("\nsample notices matched to {want} at >=0.80:");
        for (score, text) in &samples {
            println!("  [{score:.3}] {text}");
        }
    }

    println!(
        "\n{total_rows} unresolved rows / {total_files} files ({no_notice} rows carry no notice)\n"
    );
    println!("threshold   rows hit          files hit");
    for (i, t) in THRESHOLDS.iter().enumerate() {
        println!(
            "  {t:>5.2}   {:>7} ({:>5.1}%)   {:>7} ({:>5.1}%)",
            hit_rows[i],
            hit_rows[i] as f64 * 100.0 / total_rows.max(1) as f64,
            hit_files[i],
            hit_files[i] as f64 * 100.0 / total_files.max(1) as f64,
        );
    }

    println!(
        "\nGNU notice grammar (tier 1.5) alone: {gnu_rows} rows ({:.1}%) / {gnu_files} files ({:.1}%)",
        gnu_rows as f64 * 100.0 / total_rows.max(1) as f64,
        gnu_files as f64 * 100.0 / total_files.max(1) as f64,
    );
    if let Some(since) = &tier_since {
        println!("  of which {gnu_stale} predate {since} and {gnu_fresh} do not");
    }
    let mut gnu_top: Vec<_> = gnu_by_spdx.into_iter().collect();
    gnu_top.sort_by_key(|(_, files)| std::cmp::Reverse(*files));
    for (spdx, files) in gnu_top.iter().take(8) {
        println!("  {files:>7}  {spdx}");
    }

    let mut top: Vec<_> = by_spdx.into_iter().collect();
    top.sort_by_key(|(_, files)| std::cmp::Reverse(*files));
    println!("\nfiles resolved at >=0.80, by license:");
    for (spdx, files) in top.iter().take(15) {
        println!("  {files:>7}  {spdx}");
    }
    Ok(())
}
