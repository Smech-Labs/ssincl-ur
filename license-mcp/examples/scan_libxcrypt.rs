//! End-to-end real-world driver for license-mcp.
//!
//! Walks an unpacked source tree, scans every file through the
//! detection ladder, prints the per-file verdict + unknowns +
//! aggregate. Optionally applies a TOML resolutions file (the
//! "human-in-the-loop" portion of the curation loop) and
//! re-scans to show how the residue collapses once patterns
//! are seeded.
//!
//! Usage:
//!   cargo run --manifest-path license-mcp/Cargo.toml \
//!             --example scan_libxcrypt -- \
//!             <unpacked-tree-dir> <data-dir> [resolutions.toml]
//!
//! `resolutions.toml` shape:
//!   [[resolve]]
//!   unknown_label = "LICENSING"          # substring match on label
//!   spdx          = "LGPL-2.1-or-later"
//!   # Optional: snippet override (defaults to the unknown's
//!   # auto-captured snippet).
//!
//! The driver bypasses the MCP JSON-RPC wire and calls the
//! library API directly. The wire is well-tested elsewhere; the
//! interesting question here is whether detection on real-world
//! source trees produces sensible results.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use license_mcp::{
    AggregationPolicy, Journal, MAX_FILE_BYTES, NewPattern, PerFile, ScanReport, ScanStats,
    Submission, TemplateStore, aggregate_report, scan_submissions,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ResolutionsFile {
    #[serde(default)]
    resolve: Vec<Resolution>,
}

#[derive(Debug, Deserialize)]
struct Resolution {
    /// Substring matched against the unknown's label. The
    /// first unknown whose label contains this string is
    /// resolved; subsequent matches log a warning.
    unknown_label: String,
    spdx: String,
    /// Override snippet text. Defaults to the unknown's
    /// auto-captured snippet.
    #[serde(default)]
    snippet: Option<String>,
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let tree_dir = match args.next() {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("usage: scan_libxcrypt <unpacked-tree-dir> <data-dir> [resolutions.toml]");
            return ExitCode::from(2);
        }
    };
    let data_dir = match args.next() {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("usage: scan_libxcrypt <unpacked-tree-dir> <data-dir> [resolutions.toml]");
            return ExitCode::from(2);
        }
    };
    let resolutions_path = args.next().map(PathBuf::from);

    if !tree_dir.is_dir() {
        eprintln!("tree dir {tree_dir:?} is not a directory");
        return ExitCode::FAILURE;
    }

    if let Err(e) = fs::create_dir_all(&data_dir) {
        eprintln!("create data dir {data_dir:?}: {e}");
        return ExitCode::FAILURE;
    }

    let journal = match Journal::open_or_init(&data_dir.join("journal.sqlite")) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Load the bundled SPDX corpus from autobuilder-license's
    // licenses/ directory. Post workspace-join this will come
    // via autobuilder_license::builtin_store(); for now we
    // read the files directly.
    let licenses_dir = std::env::var("AUTOBUILDER_LICENSES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("../autobuilder-license/licenses"));
    let builtin = match load_builtin_store(&licenses_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("load builtin SPDX store from {licenses_dir:?}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "loaded builtin SPDX store: {} templates from {}",
        builtin.len(),
        licenses_dir.display()
    );

    // Apply resolutions, if any: insert each as a Candidate
    // pattern and promote to Proposed so it participates in
    // matching. We act as both the agent (resolve) and the
    // human (promote) for this test.
    if let Some(rpath) = resolutions_path.as_ref() {
        match apply_resolutions(&journal, rpath, &builtin, &tree_dir) {
            Ok(applied) => {
                eprintln!("applied {} resolution(s) from {}", applied.len(), rpath.display());
            }
            Err(e) => {
                eprintln!("apply resolutions: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // Materialize the custom store from the journal's current
    // Proposed + Curated patterns.
    let snapshot = match journal.materialize_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("materialize custom store: {e}");
            return ExitCode::FAILURE;
        }
    };
    let spdx_by_template: HashMap<String, String> = snapshot
        .by_template_name
        .iter()
        .map(|(name, (_pid, spdx))| (name.clone(), spdx.clone()))
        .collect();
    eprintln!(
        "custom store has {} active pattern(s)",
        snapshot.store.len()
    );

    // Walk the tree, build submissions for every regular file
    // under the per-file size cap.
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    if let Err(e) = walk_tree(&tree_dir, &tree_dir, &mut entries) {
        eprintln!("walk tree: {e}");
        return ExitCode::FAILURE;
    }
    eprintln!("collected {} file(s) for scanning", entries.len());

    let submissions: Vec<Submission<'_>> = entries
        .iter()
        .map(|(label, bytes)| Submission {
            label,
            bytes: bytes.as_slice(),
        })
        .collect();

    let report = scan_submissions(
        &submissions,
        &builtin,
        &snapshot.store,
        &spdx_by_template,
        &std::collections::HashSet::new(),
    );

    print_report(&report);

    let policy = AggregationPolicy::default();
    let agg = aggregate_report(&report, &policy);
    println!();
    println!("============================================================");
    println!("aggregate SPDX (default policy):  {}", agg.spdx);
    println!("  included files:     {}", agg.included_count);
    println!("  excluded by policy: {}", agg.excluded_count);
    println!("  no-signal files:    {}", agg.no_signal_count);
    if !agg.excluded_sample.is_empty() {
        println!("  excluded sample:");
        for label in &agg.excluded_sample {
            println!("    - {label}");
        }
    }
    println!();
    println!("write this into recipe.toml's license_hint:");
    println!("    license_hint = {:?}", agg.spdx);
    println!();

    ExitCode::SUCCESS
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
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("readdir {dir:?}: {e}"))?;
    let mut subdirs = Vec::new();
    let mut files = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| format!("read entry under {dir:?}: {e}"))?;
        let path = ent.path();
        let ft = ent
            .file_type()
            .map_err(|e| format!("file type {path:?}: {e}"))?;
        if ft.is_dir() {
            subdirs.push(path);
        } else if ft.is_file() {
            files.push(path);
        }
    }
    // Sort for deterministic output.
    files.sort();
    subdirs.sort();
    for path in files {
        let meta = fs::metadata(&path).map_err(|e| format!("stat {path:?}: {e}"))?;
        if (meta.len() as usize) > MAX_FILE_BYTES {
            eprintln!(
                "skipping oversized file ({} bytes > {} cap): {}",
                meta.len(),
                MAX_FILE_BYTES,
                path.display()
            );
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
        walk_tree(root, &sub, out)?;
    }
    Ok(())
}

fn print_report(report: &ScanReport) {
    println!();
    println!("============================================================");
    println!("per-file verdicts ({} files)", report.per_file.len());
    println!("============================================================");

    let mut by_source: HashMap<&'static str, Vec<&PerFile>> = HashMap::new();
    for pf in &report.per_file {
        by_source.entry(pf.source.as_str()).or_default().push(pf);
    }

    for source in [
        "spdx_tag",
        "spdx_tag_conflict",
        "askalono_builtin",
        "askalono_custom",
        "low_confidence",
        "no_match",
    ] {
        let Some(rows) = by_source.get(source) else {
            continue;
        };
        println!();
        println!("[{source}]  {} file(s)", rows.len());
        for pf in rows.iter().take(50) {
            let spdx_str = if pf.spdx.is_empty() {
                if let Some(lc) = &pf.low_confidence {
                    format!("{} (low conf {:.2})", lc.spdx, lc.score)
                } else {
                    "--".to_string()
                }
            } else {
                pf.spdx.join(" / ")
            };
            let score_str = pf
                .score
                .map(|s| format!(" [{s:.2}]"))
                .unwrap_or_default();
            println!("    {:<60} {}{score_str}", pf.label, spdx_str);
        }
        if rows.len() > 50 {
            println!("    ... ({} more)", rows.len() - 50);
        }
    }

    print_stats(&report.stats);

    if !report.unknowns.is_empty() {
        println!();
        println!("============================================================");
        println!("unknowns to classify ({} files)", report.unknowns.len());
        println!("============================================================");
        for u in &report.unknowns {
            println!();
            println!("  id:    {}", u.id);
            println!("  label: {}", u.label);
            println!("  snippet:");
            let snippet_preview: String = u
                .snippet
                .lines()
                .take(8)
                .map(|l| format!("    | {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            println!("{snippet_preview}");
            if u.snippet.lines().count() > 8 {
                println!("    | ... (snippet truncated)");
            }
        }
    }
}

fn print_stats(stats: &ScanStats) {
    println!();
    println!("stats:");
    println!("  submitted:           {}", stats.submitted);
    println!("  spdx_tag:            {}", stats.spdx_tag);
    println!("  spdx_tag_conflict:   {}", stats.spdx_tag_conflict);
    println!("  askalono_builtin:    {}", stats.askalono_builtin);
    println!("  askalono_custom:     {}", stats.askalono_custom);
    println!("  low_confidence:      {}", stats.low_confidence);
    println!("  unknowns:            {}", stats.unknowns);
}

fn apply_resolutions(
    journal: &Journal,
    path: &Path,
    builtin: &TemplateStore,
    tree_dir: &Path,
) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path:?}: {e}"))?;
    let parsed: ResolutionsFile =
        toml::from_str(&text).map_err(|e| format!("parse {path:?}: {e}"))?;

    // We need a snapshot of "what counts as an unknown" to
    // match resolutions against. Do an initial scan with an
    // empty custom store; the resolutions reference labels
    // from those unknowns.
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    walk_tree(tree_dir, tree_dir, &mut entries)?;
    let submissions: Vec<Submission<'_>> = entries
        .iter()
        .map(|(label, bytes)| Submission {
            label,
            bytes: bytes.as_slice(),
        })
        .collect();
    let custom = TemplateStore::empty();
    let empty_lookup = HashMap::new();
    let report = scan_submissions(
        &submissions,
        builtin,
        &custom,
        &empty_lookup,
        &std::collections::HashSet::new(),
    );

    let mut applied = Vec::new();
    for res in &parsed.resolve {
        // Find the first unknown whose label contains the
        // resolution's unknown_label substring.
        let matching: Vec<_> = report
            .unknowns
            .iter()
            .filter(|u| u.label.contains(&res.unknown_label))
            .collect();
        if matching.is_empty() {
            eprintln!(
                "warning: resolution {:?} matched 0 unknowns; skipping",
                res.unknown_label
            );
            continue;
        }
        // Take the corresponding snippet (use override if given).
        let snippet = res
            .snippet
            .clone()
            .unwrap_or_else(|| matching[0].snippet.clone());
        // Insert as Candidate, then promote to Proposed so it
        // participates in matching. We're acting as both agent
        // and human for this test.
        let pid = journal
            .insert_pattern(&NewPattern {
                snippet_text: snippet,
                spdx: res.spdx.clone(),
                created_by: "scan_libxcrypt-driver".to_string(),
            })
            .map_err(|e| format!("insert pattern for {:?}: {e}", res.unknown_label))?;
        journal
            .promote_pattern(&pid, "scan_libxcrypt-driver", Some("auto-promote from resolutions file"))
            .map_err(|e| format!("promote pattern {pid} for {:?}: {e}", res.unknown_label))?;
        applied.push(res.unknown_label.clone());
    }
    Ok(applied)
}
