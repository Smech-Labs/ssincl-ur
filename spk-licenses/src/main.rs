#![forbid(unsafe_code)]
//! spk-licenses: record the DEP-5 stanzas of `spk/copyright` in `LICENSES.tsv`.
//!
//! ```text
//! spk-licenses [--root DIR] [--tsv FILE] [--check] [--complete] [PATH]...
//! ```
//! `--root` (default `.`) is what package labels are relative to; `--tsv` defaults to
//! `ROOT/LICENSES.tsv`; a PATH is a package or a tree of packages (default: the root).
//! `--check` writes nothing and exits 1 if the ledger is out of date. `--complete` exits 1 if any
//! stanza still has a placeholder copyright (`UNKNOWN`) or a `NOASSERTION` license.

use std::path::PathBuf;
use std::process::ExitCode;

use spk_licenses::{find, merge, rows_for};

fn main() -> ExitCode {
    let (mut root, mut tsv, mut check, mut complete, mut paths) = (PathBuf::from("."), None::<PathBuf>, false, false, Vec::<PathBuf>::new());
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--root" => root = args.next().map(PathBuf::from).unwrap_or(root),
            "--tsv" => tsv = args.next().map(PathBuf::from),
            "--check" => check = true,
            "--complete" => complete = true,
            "-h" | "--help" => {
                println!("usage: spk-licenses [--root DIR] [--tsv FILE] [--check] [--complete] [PATH]...");
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => {
                eprintln!("spk-licenses: unknown option `{s}`");
                return ExitCode::from(64);
            }
            _ => paths.push(PathBuf::from(a)),
        }
    }
    let tsv = tsv.unwrap_or_else(|| root.join("LICENSES.tsv"));
    if paths.is_empty() {
        paths.push(root.clone());
    }
    let mut ledger = std::fs::read_to_string(&tsv).unwrap_or_default();
    let original = ledger.clone();
    let (mut packages, mut rows_n, mut incomplete) = (0, 0, 0);
    for p in paths.iter().flat_map(|p| find(p)) {
        let label = p.strip_prefix(&root).unwrap_or(&p).to_string_lossy().trim_start_matches('/').to_string();
        match rows_for(&p, &label) {
            Ok(rows) => {
                packages += 1;
                rows_n += rows.len();
                incomplete += rows.iter().filter(|r| r.incomplete()).count();
                ledger = merge(&ledger, &label, &rows);
            }
            Err(e) => {
                eprintln!("spk-licenses: {e}");
                return ExitCode::from(1);
            }
        }
    }
    println!("spk-licenses: {packages} package(s), {rows_n} stanza(s), {incomplete} incomplete");
    if check {
        if ledger != original {
            eprintln!("spk-licenses: {} is out of date", tsv.display());
            return ExitCode::from(1);
        }
    } else if ledger != original {
        if let Err(e) = std::fs::write(&tsv, &ledger) {
            eprintln!("spk-licenses: {}: {e}", tsv.display());
            return ExitCode::from(1);
        }
        println!("spk-licenses: wrote {}", tsv.display());
    }
    if complete && incomplete > 0 {
        eprintln!("spk-licenses: {incomplete} stanza(s) have a placeholder copyright or NOASSERTION license");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
