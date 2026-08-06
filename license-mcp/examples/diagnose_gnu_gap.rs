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

const ANCHOR: &str = "the terms of the gnu ";
const FAMILIES: &[&str] = &[
    "lesser general public license",
    "library general public license",
    "affero general public license",
    "general public license",
    "free documentation license",
];
const EXCEPTION_CUES: &[&str] = &[
    "as a special exception",
    "additional permissions",
    "runtime library exception",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/data/license/journal.sqlite".to_string());
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn
        .prepare("SELECT snippet, occurrences FROM unknowns WHERE resolved_at IS NULL")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;

    let mut buckets: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    let mut samples: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut unmapped: BTreeMap<String, i64> = BTreeMap::new();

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

        let bucket = classify(&norm, &mut unmapped);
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

    if !unmapped.is_empty() {
        println!("\nfamily+version pairs the id table has no entry for:");
        let mut u: Vec<_> = unmapped.iter().collect();
        u.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        for (k, n) in u.iter().take(12) {
            println!("  {n:>7}  {k}");
        }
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

/// Replays the parser's decision points in order and names the first one
/// that fails. Mirrors detect_gnu_notice; if that changes, this must.
fn classify(norm: &str, unmapped: &mut BTreeMap<String, i64>) -> &'static str {
    if EXCEPTION_CUES.iter().any(|c| norm.contains(c)) {
        return "exception rider -- correct abstention, must not erase the WITH";
    }
    if !norm.contains(ANCHOR) {
        return "anchor 'the terms of the GNU <family>' never appears";
    }

    let mut grants = 0usize;
    let mut anchored_no_family = true;
    let mut any_version_missing = false;
    let mut any_unmapped = false;
    let mut from = 0usize;
    while let Some(rel) = norm[from..].find(ANCHOR) {
        let after = from + rel + ANCHOR.len();
        from = after;
        let rest = &norm[after..];
        let Some(fam) = FAMILIES.iter().find(|f| rest.starts_with(**f)) else {
            continue;
        };
        anchored_no_family = false;
        let window_end = rest.len().min(fam.len() + 220);
        let window = &rest[fam.len()..window_end];
        let Some(version) = find_version(window) else {
            any_version_missing = true;
            continue;
        };
        let mapped = matches!(
            (*fam, version.as_str()),
            ("general public license", "1" | "2" | "3")
                | ("lesser general public license", "2.1" | "3")
                | ("library general public license", "2")
                | ("affero general public license", "1" | "3")
                | ("free documentation license", "1.1" | "1.2" | "1.3")
        );
        if !mapped {
            any_unmapped = true;
            *unmapped.entry(format!("{fam} version {version}")).or_default() += 1;
            continue;
        }
        grants += 1;
    }

    if anchored_no_family {
        return "anchor present but no known family name follows it";
    }
    if any_version_missing {
        return "family found, but no 'version N' within the 220-char window";
    }
    if any_unmapped {
        return "family + version pair not in the id table";
    }
    match grants {
        0 => "no usable grant after all checks",
        1 => "single grant parsed -- should have answered (investigate)",
        2 => "two grants without 'under either' / 'dual licensed' phrasing",
        _ => "three or more distinct grants in one file",
    }
}

fn find_version(window: &str) -> Option<String> {
    let idx = window.find("version ")?;
    let digits: String = window[idx + "version ".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let trimmed = digits.trim_end_matches('.');
    let trimmed = trimmed.strip_suffix(".0").unwrap_or(trimmed);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
