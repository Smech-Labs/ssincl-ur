//! Recompute `group_key` for every unresolved unknown, then report what
//! the review queue collapses to.
//!
//! Rows written before migration 0008 carry an empty key, which reads as
//! "grants nothing" and leaves a backlog grouping byte-identically --
//! correct, but no better than before. Run this once after the schema
//! lands, and again after any `grant_key` change.
//!
//! The key is review-queue metadata: no verdict, pattern text, or
//! aggregate SPDX reads it, so a rewrite cannot change a licensing
//! answer. Idempotent.
//!
//!     cargo run -p license-mcp --example backfill_group_keys -- <journal.sqlite>          # dry run
//!     cargo run -p license-mcp --example backfill_group_keys -- <journal.sqlite> --apply
//!
//! Needs an existing journal. Dry run by default; `--apply` takes a write
//! lock, so point it at a copy first if the service is live.

use license_mcp::Journal;

const USAGE: &str = "usage: backfill_group_keys <journal.sqlite> [--apply]";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args)?)
}

fn run(args: &[String]) -> Result<i32, Box<dyn std::error::Error>> {
    let (path, apply) = match args {
        [p] => (p, false),
        [p, f] if f == "--apply" => (p, true),
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    };
    if !std::path::Path::new(path).is_file() {
        eprintln!("backfill_group_keys: no journal at {path}\n{USAGE}");
        return Ok(2);
    }

    let journal = Journal::open_or_init(std::path::Path::new(path))?;
    let (visited, changed) = journal.backfill_group_keys(apply)?;
    let verb = if apply { "rewrote" } else { "would rewrite" };
    println!("visited {visited} unresolved rows, {verb} {changed} keys");
    if !apply {
        println!("dry run -- nothing written, and the counts below use the old keys. re-run with --apply.");
    }

    let groups = journal.list_unresolved_groups(None)?;
    let files: i64 = groups.iter().map(|g| g.files).sum();
    let rows: i64 = groups.iter().map(|g| g.rows).sum();
    let inconsistent = groups.iter().filter(|g| g.distinct_suggestions > 1).count();
    println!(
        "{rows} rows / {files} files collapse to {} review items",
        groups.len()
    );
    if inconsistent > 0 {
        println!(
            "{inconsistent} groups carry more than one scanner suggestion -- check before deciding"
        );
    }

    let mut acc = 0i64;
    let mut marks = [50.0f64, 75.0, 90.0, 95.0].into_iter().peekable();
    println!("\nreview items to clear N% of the {files} files:");
    for (i, g) in groups.iter().enumerate() {
        acc += g.files;
        while let Some(&pct) = marks.peek() {
            if acc as f64 * 100.0 / files.max(1) as f64 >= pct {
                println!("  {pct:>5.0}%  {:>7} items", i + 1);
                marks.next();
            } else {
                break;
            }
        }
        if marks.peek().is_none() {
            break;
        }
    }

    println!("\ntop 10 by files behind one decision:");
    for g in groups.iter().take(10) {
        let shown: String = g.group_key.chars().take(100).collect();
        println!("  {:>7} files ({:>5} rows)  {shown}", g.files, g.rows);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stale_journal() -> (tempfile::TempDir, String) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let j = Journal::open_or_init(&path).unwrap();
        let scan = j
            .insert_scan(&license_mcp::NewScan {
                started_at: "2026-10-10T00:00:00.000Z".into(),
                finished_at: "2026-10-10T00:00:01.000Z".into(),
                submission_count: 1,
                matched_count: 0,
                unknown_count: 1,
            })
            .unwrap();
        j.insert_unknown(&scan, "a.c", "/* Licensed under the Apache License, Version 2.0 */", None, None)
            .unwrap();
        j.conn().execute("UPDATE unknowns SET group_key = ''", []).unwrap();
        (tmp, path.display().to_string())
    }

    fn keys(path: &str) -> Vec<String> {
        let j = Journal::open_or_init(std::path::Path::new(path)).unwrap();
        let mut stmt = j.conn().prepare("SELECT group_key FROM unknowns").unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    }

    #[test]
    fn a_dry_run_writes_nothing_and_apply_rewrites() {
        let (_tmp, path) = stale_journal();
        assert_eq!(run(std::slice::from_ref(&path)).unwrap(), 0);
        assert_eq!(keys(&path), [""]);
        assert_eq!(run(&[path.clone(), "--apply".into()]).unwrap(), 0);
        assert!(keys(&path)[0].contains("apache"), "{:?}", keys(&path));
    }

    #[test]
    fn a_bad_flag_or_missing_journal_is_refused_without_creating_one() {
        let (tmp, path) = stale_journal();
        assert_eq!(run(&[path.clone(), "--aply".into()]).unwrap(), 2);
        assert_eq!(keys(&path), [""]);
        let missing = tmp.path().join("typo.sqlite");
        assert_eq!(run(&[missing.display().to_string(), "--apply".into()]).unwrap(), 2);
        assert!(!missing.exists());
    }
}
