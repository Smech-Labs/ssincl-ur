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
//!     cargo run -p license-mcp --example backfill_group_keys -- <journal.sqlite>
//!
//! Takes a write lock. Point it at a copy first if the service is live.

use license_mcp::Journal;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: backfill_group_keys <journal.sqlite>");
        std::process::exit(2);
    };

    let journal = Journal::open_or_init(std::path::Path::new(&path))?;
    let (visited, changed) = journal.backfill_group_keys()?;
    println!("visited {visited} unresolved rows, rewrote {changed} keys");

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
    Ok(())
}
