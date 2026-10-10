//! Replay the exact-parser tiers over the stored unknown queue and book
//! what they answer.
//!
//! Nothing re-runs detection over stored evidence when the ladder gains
//! a tier, so rows queued before that tier existed stay queued forever
//! even though a rescan today would never produce them. They are not
//! awaiting judgment; the parser has the answer.
//!
//! Only the SPDX-tag short-circuit and the short-form notice readers
//! (the standard-notice table and the GNU grammar) are replayed --
//! exact parsers, no corpus state, no scoring. It mints no
//! pattern and records no curator decision.
//!
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite>          # dry run
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite> --apply
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite> --undo
//!
//! Needs an existing journal. Dry run by default. `--undo` puts every re-triaged row back; curator
//! resolutions carry a pattern id and are never touched.

use license_mcp::Journal;

const USAGE: &str = "usage: retriage_backlog <journal.sqlite> [--apply|--undo]";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args)?)
}

fn run(args: &[String]) -> Result<i32, Box<dyn std::error::Error>> {
    // A misspelt --apply must not quietly become a dry run.
    let (path, mode) = match args {
        [p] => (p, ""),
        [p, m] if m == "--apply" || m == "--undo" => (p, m.as_str()),
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    };
    if !std::path::Path::new(path).is_file() {
        eprintln!("retriage_backlog: no journal at {path}\n{USAGE}");
        return Ok(2);
    }
    let journal = Journal::open_or_init(std::path::Path::new(&path))?;

    if mode == "--undo" {
        let restored = journal.undo_retriage()?;
        println!("put {restored} re-triaged rows back in the queue");
        return Ok(0);
    }

    let apply = mode == "--apply";
    let r = journal.retriage_unresolved(apply)?;
    let answered = r.by_spdx_tag + r.by_standard_notice + r.by_gnu_notice;

    println!(
        "{} {} unresolved rows",
        if apply {
            "re-triaged"
        } else {
            "would re-triage"
        },
        answered
    );
    println!(
        "  of {} visited ({:.1}%)",
        r.visited,
        answered as f64 * 100.0 / r.visited.max(1) as f64
    );
    println!("  {:>7} by SPDX tag", r.by_spdx_tag);
    println!("  {:>7} by standard notice", r.by_standard_notice);
    println!("  {:>7} by GNU notice grammar", r.by_gnu_notice);
    println!(
        "  {:>7} left queued -- no exact parser has an answer",
        r.left_unanswered
    );
    if r.left_tag_conflict > 0 {
        println!(
            "  {:>7} left queued -- two different SPDX tags declared, a real review question",
            r.left_tag_conflict
        );
    }

    println!("\nbooked as:");
    let mut by_spdx: Vec<_> = r.by_spdx.iter().collect();
    by_spdx.sort_by_key(|(spdx, n)| (std::cmp::Reverse(**n), (*spdx).clone()));
    for (spdx, n) in by_spdx.iter().take(20) {
        println!("  {n:>7}  {spdx}");
    }
    if by_spdx.len() > 20 {
        println!("  ... and {} more expressions", by_spdx.len() - 20);
    }

    if !apply {
        println!("\ndry run -- nothing written. re-run with --apply.");
    } else {
        println!("\nreversible: re-run with --undo.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GNU_NOTICE: &str = "/* This program is free software; you can redistribute it \
        and/or modify it under the terms of the GNU General Public License as published by \
        the Free Software Foundation; either version 2 of the License, or (at your option) \
        any later version. */";

    fn journal_with_backlog() -> (tempfile::TempDir, String) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let j = Journal::open_or_init(&path).unwrap();
        let scan = j
            .insert_scan(&license_mcp::NewScan {
                started_at: "2026-10-10T00:00:00.000Z".into(),
                finished_at: "2026-10-10T00:00:01.000Z".into(),
                submission_count: 2,
                matched_count: 0,
                unknown_count: 2,
            })
            .unwrap();
        j.insert_unknown(&scan, "gnu.c", GNU_NOTICE, None, None).unwrap();
        j.insert_unknown(&scan, "odd.c", "/* planet zorp license */", None, None).unwrap();
        (tmp, path.display().to_string())
    }

    fn open(path: &str) -> usize {
        let j = Journal::open_or_init(std::path::Path::new(path)).unwrap();
        j.list_unresolved_groups(None).unwrap().iter().map(|g| g.rows as usize).sum()
    }

    #[test]
    fn dry_run_apply_and_undo_against_a_temp_journal() {
        let (_tmp, path) = journal_with_backlog();
        assert_eq!(run(std::slice::from_ref(&path)).unwrap(), 0);
        assert_eq!(open(&path), 2, "dry run wrote");
        assert_eq!(run(&[path.clone(), "--apply".into()]).unwrap(), 0);
        assert_eq!(open(&path), 1);
        assert_eq!(run(&[path.clone(), "--undo".into()]).unwrap(), 0);
        assert_eq!(open(&path), 2);
    }

    #[test]
    fn a_bad_flag_or_missing_journal_is_refused_without_creating_one() {
        let (tmp, path) = journal_with_backlog();
        assert_eq!(run(&[path.clone(), "--aply".into()]).unwrap(), 2);
        assert_eq!(run(&[path.clone(), "--apply".into(), "x".into()]).unwrap(), 2);
        assert_eq!(open(&path), 2);
        let missing = tmp.path().join("typo.sqlite");
        assert_eq!(run(&[missing.display().to_string(), "--apply".into()]).unwrap(), 2);
        assert!(!missing.exists());
    }
}
