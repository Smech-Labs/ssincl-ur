use std::collections::BTreeSet;

use pkg_format::Manifest;
use pkg_resolve::PackageId;

use crate::cli::RepairArgs;
use crate::cmd::{Ctx, Error};
use crate::common::payload_store_for;
use crate::common::subpkg::expand_installed;
use crate::common::verbose;

use super::verify::check;

/// One drifted subpkg: its `name/subpkg`, manifest, and the paths that failed
/// verification (drove the re-lay).
struct Drifted {
    label: String,
    manifest: Manifest,
    failing: Vec<String>,
}

pub fn run(ctx: &Ctx, args: RepairArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    let wanted = expand_installed(&installed, &args.name).map_err(Error::Repair)?;

    let mut drifted = Vec::new();
    let p = verbose::phase(format!("scan {} subpkg(s) for drift", wanted.len()));
    for (id, m) in state.list() {
        if !wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            continue;
        }
        let mut failing: Vec<String> = Vec::new();
        for l in m.files.iter().map(|f| check(&args.root, f)).filter(|l| !l.ok) {
            if l.io {
                eprintln!("warning: cannot read {}; not repaired", l.path);
            } else {
                failing.push(l.path);
            }
        }
        for f in &failing {
            verbose::log(3, format!("drifted {}/{}: {f}", id.name, id.subpkg));
        }
        if !failing.is_empty() {
            verbose::log(
                2,
                format!("{}/{}: {} drifted file(s)", id.name, id.subpkg, failing.len()),
            );
            drifted.push(Drifted {
                label: format!("{}/{}", id.name, id.subpkg),
                manifest: m.clone(),
                failing,
            });
        }
    }
    p.done_with(format!(
        "{} subpkg(s) drifted, {} file(s)",
        drifted.len(),
        drifted.iter().map(|d| d.failing.len()).sum::<usize>()
    ));

    if drifted.is_empty() {
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true, "repaired": [], "restored": 0,
                }))
                .unwrap()
            );
        } else {
            println!("{} verifies clean; nothing to repair", args.name);
        }
        return Ok(());
    }

    if args.dry_run {
        return report_dry_run(ctx, &drifted);
    }

    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Repair, false, true)?;

    // Re-lay the whole payload of each drifted subpkg: extract_to verifies every
    // file's sha against the manifest before atomically renaming it into place,
    // so a successful extract leaves every file matching the manifest -- the
    // drifted ones restored, the clean ones rewritten identically.
    let store = payload_store_for(ctx)?;
    let mut restored = 0usize;
    let mut done = Vec::new();
    let p = verbose::phase(format!("restore {} subpkg(s)", drifted.len()));
    for d in &drifted {
        verbose::log(2, format!("restore {}: {} drifted file(s)", d.label, d.failing.len()));
        let reader = store.open(&d.manifest.payload.sha256).map_err(|e| {
            Error::Repair(format!("{}: fetch payload {}: {e}", d.label, d.manifest.payload.sha256))
        })?;
        pkg_payload::open(reader, &d.manifest)
            .extract_to(&args.root)
            .map_err(|e| Error::Repair(format!("{}: restore: {e}", d.label)))?;
        // Re-verify the previously-failing files: extract_to already hashes on
        // write, so a survivor here means a read-only or otherwise unwritable
        // path, which must surface rather than be reported repaired.
        let still: Vec<String> = d
            .manifest
            .files
            .iter()
            .filter(|f| d.failing.iter().any(|p| p == f.path()))
            .map(|f| check(&args.root, f))
            .filter(|l| !l.ok)
            .map(|l| l.path.clone())
            .collect();
        if !still.is_empty() {
            return Err(Error::Repair(format!(
                "{}: {} file(s) still failing after restore ({})",
                d.label,
                still.len(),
                still.join(", ")
            )));
        }
        restored += d.failing.len();
        done.push(d);
    }
    p.done_with(format!("{restored} file(s) restored"));

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "restored": restored,
                "repaired": done.iter().map(|d| serde_json::json!({
                    "package": d.label,
                    "files": d.failing,
                })).collect::<Vec<_>>(),
            }))
            .unwrap()
        );
    } else {
        for d in &done {
            println!("{}: restored {} file(s)", d.label, d.failing.len());
            for p in &d.failing {
                println!("  {p}");
            }
        }
        println!("repaired {restored} file(s)");
    }
    Ok(())
}

fn report_dry_run(ctx: &Ctx, drifted: &[Drifted]) -> Result<(), Error> {
    let would: usize = drifted.iter().map(|d| d.failing.len()).sum();
    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "dry_run": true,
                "would_restore": would,
                "repaired": drifted.iter().map(|d| serde_json::json!({
                    "package": d.label,
                    "files": d.failing,
                })).collect::<Vec<_>>(),
            }))
            .unwrap()
        );
    } else {
        for d in drifted {
            println!("{}: would restore {} file(s)", d.label, d.failing.len());
            for p in &d.failing {
                println!("  {p}");
            }
        }
        println!("would repair {would} file(s) (dry run; nothing written)");
    }
    Ok(())
}
