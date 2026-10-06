//! Measure what normalized grouping would do to the live unknown queue.
//!
//! Read-only against the journal: reports how many distinct review items
//! the queue collapses to, and how much of the backlog the top groups
//! cover. Run before wiring normalization into the finish handler so the
//! collapse ratio is a measurement, not a hope.
//!
//!     cargo run -p license-mcp --example measure_grouping [-- <journal.sqlite>]

use std::collections::HashMap;

use autobuilder_license::{grant_key, normalize_for_grouping};
use rusqlite::{Connection, OpenFlags};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| {
            deploy_env::Layout::system()
                .component("license")
                .join("journal.sqlite")
                .to_string_lossy()
                .into_owned()
        });

    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT snippet, suggested_spdx, occurrences FROM unknowns WHERE resolved_at IS NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;

    let mut raw: HashMap<String, i64> = HashMap::new();
    let mut norm: HashMap<String, i64> = HashMap::new();
    let mut grant: HashMap<String, i64> = HashMap::new();
    let mut no_grant_rows = 0i64;
    let mut no_grant_occ = 0i64;
    let (mut total_rows, mut total_occ) = (0i64, 0i64);

    for row in rows {
        let (snippet, _spdx, occ) = row?;
        total_rows += 1;
        total_occ += occ;
        *raw.entry(snippet.clone()).or_default() += occ;
        *norm.entry(normalize_for_grouping(&snippet)).or_default() += occ;
        let g = grant_key(&snippet);
        if g.is_empty() {
            no_grant_rows += 1;
            no_grant_occ += occ;
            continue;
        }
        *grant.entry(g).or_default() += occ;
    }

    println!("unresolved rows        {total_rows:>9}");
    println!("files behind them      {total_occ:>9}");
    println!("distinct raw           {:>9}", raw.len());
    println!(
        "distinct normalized    {:>9}  ({:.2}x)",
        norm.len(),
        raw.len() as f64 / norm.len().max(1) as f64
    );
    println!(
        "distinct grant-span    {:>9}  ({:.2}x)",
        grant.len(),
        raw.len() as f64 / grant.len().max(1) as f64
    );
    println!("NO grant language      {no_grant_rows:>9} rows / {no_grant_occ} files  <- droppable");

    let mut by_occ: Vec<i64> = grant.values().copied().collect();
    by_occ.sort_unstable_by(|a, b| b.cmp(a));
    let covered = total_occ - no_grant_occ;
    println!("\nreview items to cover N% of the {covered} files that DO grant:");
    let mut acc = 0i64;
    let mut marks = [50.0f64, 75.0, 90.0, 95.0].into_iter().peekable();
    for (i, occ) in by_occ.iter().enumerate() {
        acc += occ;
        while let Some(&pct) = marks.peek() {
            if acc as f64 * 100.0 / covered.max(1) as f64 >= pct {
                println!("  {pct:>5.0}%  {:>8} items", i + 1);
                marks.next();
            } else {
                break;
            }
        }
        if marks.peek().is_none() {
            break;
        }
    }
    let mut top: Vec<(&String, &i64)> = grant.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1));
    println!("\ntop 20 groups (files -- key):");
    for (k, n) in top.iter().take(20) {
        let shown: String = k.chars().take(110).collect();
        println!("  {n:>7}  {shown}");
    }
    Ok(())
}
