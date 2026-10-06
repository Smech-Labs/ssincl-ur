//! Scan a real source tree through the detection ladder and report
//! wall-clock plus the per-tier verdict breakdown. A profiling harness
//! for "how long does a license scan of this tree take, and where do
//! the files land" -- the tool that surfaced the tokenize-once win on
//! gcc.
//!
//! Usage:
//!   cargo run --release --manifest-path license-mcp/Cargo.toml \
//!             --example scan_tree -- \
//!             <tree-dir> [skip-top-dir ...]
//!
//! `skip-top-dir` names top-level subdirectories to omit (e.g. `build`
//! for an in-tree-built source, to mirror a pristine unpacked tarball).
//! The builtin SPDX store is read from AUTOBUILDER_LICENSES_DIR (default
//! ../autobuilder-license/licenses). Set LICENSE_JOURNAL to a
//! /var/lib/dispatcher/license/journal.sqlite to load the real tier-3 custom store.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use license_mcp::{
    Journal, MAX_FILE_BYTES, ScanReport, Submission, TemplateStore, scan_submissions,
    unknown_worth_persisting,
};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let tree_dir = match args.next() {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("usage: scan_tree <tree-dir> [skip-top-dir ...]");
            return ExitCode::from(2);
        }
    };
    let skip_top: HashSet<String> = args.collect();

    if !tree_dir.is_dir() {
        eprintln!("tree dir {tree_dir:?} is not a directory");
        return ExitCode::FAILURE;
    }

    let licenses_dir = std::env::var("AUTOBUILDER_LICENSES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("../autobuilder-license/licenses"));
    // LICENSE_REFERENCE_DIR=<data>/license/reference builds the store
    // exactly as license-api does (bundled corpus + the reference set,
    // byte-identical texts dropped); otherwise the templates in
    // AUTOBUILDER_LICENSES_DIR are loaded as-is.
    let builtin = match std::env::var("LICENSE_REFERENCE_DIR") {
        Ok(dir) => {
            let mut store = license_mcp::builtin_store();
            if let Err(e) = store.extend_from_reference_dir(Path::new(&dir)) {
                eprintln!("LICENSE_REFERENCE_DIR: {e}");
                return ExitCode::FAILURE;
            }
            store
        }
        Err(_) => match load_builtin_store(&licenses_dir) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("load builtin SPDX store from {licenses_dir:?}: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let (custom, spdx_by_template) = match std::env::var("LICENSE_JOURNAL") {
        Ok(path) => match Journal::open_or_init(Path::new(&path)).and_then(|j| j.materialize_store())
        {
            Ok(snap) => {
                let map: HashMap<String, String> = snap
                    .by_template_name
                    .iter()
                    .map(|(name, (_pid, spdx))| (name.clone(), spdx.clone()))
                    .collect();
                (snap.store, map)
            }
            Err(e) => {
                eprintln!("load custom store from {path}: {e}");
                return ExitCode::FAILURE;
            }
        },
        Err(_) => (TemplateStore::empty(), HashMap::new()),
    };
    let excluded: HashSet<String> = HashSet::new();
    eprintln!(
        "builtin store: {} templates | custom store: {} templates",
        builtin.len(),
        custom.len()
    );

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    if let Err(e) = walk_tree(&tree_dir, &tree_dir, &skip_top, true, &mut entries) {
        eprintln!("walk tree: {e}");
        return ExitCode::FAILURE;
    }
    let total_bytes: usize = entries.iter().map(|(_, b)| b.len()).sum();
    eprintln!(
        "collected {} files ({:.1} MiB){}",
        entries.len(),
        total_bytes as f64 / (1024.0 * 1024.0),
        if skip_top.is_empty() {
            String::new()
        } else {
            format!(", skipping top dirs: {skip_top:?}")
        },
    );

    let submissions: Vec<Submission<'_>> = entries
        .iter()
        .map(|(label, bytes)| Submission { label, bytes: bytes.as_slice() })
        .collect();

    let t0 = Instant::now();
    let report = scan_submissions(&submissions, &builtin, &custom, &spdx_by_template, &excluded);
    // SCAN_TREE_DUMP=<path>: one `label<TAB>source<TAB>spdx` line per
    // file, for diffing two builds' verdicts over the same tree.
    if let Ok(dump) = std::env::var("SCAN_TREE_DUMP") {
        let mut lines: Vec<String> = report
            .per_file
            .iter()
            .map(|p| format!("{}\t{}\t{}", p.label, p.source.as_str(), p.spdx.join(" | ")))
            .collect();
        lines.sort();
        let _ = std::fs::write(dump, lines.join("\n") + "\n");
    }
    let dt = t0.elapsed();

    print_report(&report, dt.as_secs_f64());
    ExitCode::SUCCESS
}

fn print_report(report: &ScanReport, secs: f64) {
    let s = &report.stats;
    let persisted = report
        .unknowns
        .iter()
        .filter(|u| unknown_worth_persisting(u))
        .count();
    println!("\n============================================================");
    println!("scanned {} files in {:.2}s", s.submitted, secs);
    println!("============================================================");
    println!("  spdx_tag           {}", s.spdx_tag);
    println!("  spdx_tag_conflict  {}", s.spdx_tag_conflict);
    println!("  manifest           {}", s.manifest);
    println!("  standard_notice    {}", s.standard_notice);
    println!("  gnu_notice         {}", s.gnu_notice);
    println!("  askalono_builtin   {}", s.askalono_builtin);
    println!("  askalono_header    {}", s.askalono_header);
    println!("  askalono_custom    {}", s.askalono_custom);
    println!("  askalono_contained {}", s.askalono_contained);
    println!("  low_confidence     {}", s.low_confidence);
    println!("  excluded           {}", s.excluded);
    println!("  residue (no_match) {}", s.unknowns);
    println!("  -> persisted unknowns (worth review): {persisted}");
}

fn load_builtin_store(dir: &Path) -> Result<TemplateStore, String> {
    let mut store = TemplateStore::empty();
    let read = fs::read_dir(dir).map_err(|e| format!("readdir: {e}"))?;
    for ent in read {
        let ent = ent.map_err(|e| format!("read entry: {e}"))?;
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) != Some("txt") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("template {path:?} has no stem"))?;
        let body = fs::read_to_string(&path).map_err(|e| format!("read {path:?}: {e}"))?;
        store.add(stem, &body);
    }
    Ok(store)
}

fn walk_tree(
    root: &Path,
    dir: &Path,
    skip_top: &HashSet<String>,
    at_top: bool,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("readdir {dir:?}: {e}"))?;
    let mut subdirs = Vec::new();
    let mut files = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| format!("read entry under {dir:?}: {e}"))?;
        let path = ent.path();
        let ft = ent.file_type().map_err(|e| format!("file type {path:?}: {e}"))?;
        if ft.is_dir() {
            if at_top {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if skip_top.contains(name) {
                    continue;
                }
            }
            subdirs.push(path);
        } else if ft.is_file() {
            files.push(path);
        }
    }
    files.sort();
    subdirs.sort();
    for path in files {
        let meta = fs::metadata(&path).map_err(|e| format!("stat {path:?}: {e}"))?;
        if (meta.len() as usize) > MAX_FILE_BYTES {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| format!("read {path:?}: {e}"))?;
        let label = path
            .strip_prefix(root)
            .map_err(|_| format!("strip prefix: {path:?}"))?
            .to_string_lossy()
            .into_owned();
        out.push((label, bytes));
    }
    for sub in subdirs {
        walk_tree(root, &sub, skip_top, false, out)?;
    }
    Ok(())
}
