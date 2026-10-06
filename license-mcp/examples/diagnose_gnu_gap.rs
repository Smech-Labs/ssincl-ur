//! Why does the GNU notice grammar decline the GPL-shaped rows still in
//! the queue?
//!
//! After re-triage, rows whose evidence plainly mentions a GNU license
//! remain unresolved. Some of that is correct (an exception rider the
//! parser must not erase); the rest is coverage. This buckets them by
//! the parser's own abstention conditions, against the same normalized
//! text the parser sees, and dumps samples per bucket. Read-only.
//!
//!     cargo run --release -p license-mcp --example diagnose_gnu_gap -- [journal.sqlite]

use std::collections::BTreeMap;

use license_mcp::gnu_notice::{detect_gnu_notice, normalize_notice};
use rusqlite::{Connection, OpenFlags};

// Copies of gnu_notice's private tables; keep in step with src/gnu_notice.rs.
const FAMILIES: &[&str] = &[
    "gnu lesser general public license",
    "gnu library general public license",
    "gnu affero general public license",
    "gnu general public license",
    "gnu free documentation license",
    "gnu public license",
    "gnu lgpl",
    "gnu agpl",
    "gnu gpl",
    "gnu fdl",
    "lgpl",
    "agpl",
    "gfdl",
    "gpl",
];
const EXCEPTION_CUES: &[&str] = &[
    "as a special exception",
    "additional permission",
    "in addition to the permissions",
    "unlimited permission to link",
    "runtime library exception",
    "licensed under separate terms",
    "separately licensed software",
];
const FOREIGN_CUES: &[&str] = &[
    "alternatively",
    "with the exception of",
    "mit license",
    "mit style",
    "bsd license",
    "bsd style",
    "apache license",
    "mozilla public license",
    "artistic license",
];
const DUAL_CUES: &[&str] = &["under either", "dual licensed", "terms of either"];
const GRANT_PREFIXES: &[&str] = &[
    "terms of the ",
    "terms and conditions of the ",
    "terms of either the ",
    "under either the ",
    "licensed under the ",
    "licensed under ",
    "licenced under the ",
    "licenced under ",
    "released under the ",
    "released under ",
    "distributed under the ",
    "distributed under ",
    "available under the ",
    "available under ",
    "provided under the ",
    "modify it under the ",
    "covered by the ",
];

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
    let mut stmt = conn
        .prepare("SELECT snippet, occurrences FROM unknowns WHERE resolved_at IS NULL")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;

    let mut buckets: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    let mut samples: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    for row in rows {
        let (snippet, occ) = row?;
        let norm = normalize_notice(&snippet);
        // Only rows that plainly name a GNU license are in scope.
        if !FAMILIES.iter().any(|f| norm.contains(f)) {
            continue;
        }
        if detect_gnu_notice(snippet.as_bytes()).is_some() {
            bump(&mut buckets, "0 answered (should be ~0 post-retriage)", occ);
            continue;
        }

        let bucket = classify(&norm);
        bump(&mut buckets, bucket, occ);
        let s = samples.entry(bucket).or_default();
        if s.len() < 3 {
            let at = norm.find("terms of").unwrap_or(0);
            s.push(norm.chars().skip(at.saturating_sub(40)).take(200).collect());
        }
    }

    println!("GNU-shaped rows the grammar declines:\n");
    let mut ordered: Vec<_> = buckets.iter().collect();
    ordered.sort_by_key(|(_, (_, files))| std::cmp::Reverse(*files));
    for (bucket, (rows, files)) in &ordered {
        println!("  {files:>7} files ({rows:>6} rows)  {bucket}");
    }

    println!("\nsamples:");
    for (bucket, s) in &samples {
        println!("\n[{bucket}]");
        for text in s {
            println!("  ...{text}");
        }
    }
    Ok(())
}

fn bump<'a>(m: &mut BTreeMap<&'a str, (i64, i64)>, k: &'a str, occ: i64) {
    let e = m.entry(k).or_insert((0, 0));
    e.0 += 1;
    e.1 += occ;
}

/// Names the first of the parser's gates that declines `norm`. The
/// version and grant-count checks are not replayed: those land in the
/// last bucket together.
fn classify(norm: &str) -> &'static str {
    if EXCEPTION_CUES.iter().any(|c| norm.contains(c)) {
        return "exception rider -- correct abstention, must not erase the WITH";
    }
    if FOREIGN_CUES.iter().any(|c| norm.contains(c)) {
        return "a non-GNU license is named too -- correct abstention";
    }
    if !has_grant(norm) {
        return "family mentioned, never granted (no grant phrasing before it)";
    }
    if norm.contains(" not licensed under") || norm.contains(" not released under") {
        return "negated grant -- correct abstention";
    }
    if DUAL_CUES.iter().any(|c| norm.contains(c)) {
        return "dual phrasing, but not exactly two readable GNU grants";
    }
    "grant found: version missing or unmapped, or several grants"
}

fn has_grant(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    FAMILIES.iter().any(|fam| {
        norm.match_indices(fam).any(|(i, _)| {
            (i == 0 || bytes[i - 1] == b' ')
                && (GRANT_PREFIXES.iter().any(|p| norm[..i].ends_with(p))
                    || norm[..i].ends_with(" of the ")
                        && (norm[..i].contains("terms of version") || norm[..i].contains("under version")))
        })
    })
}
