use pkg_install::PayloadStore;
use pkg_resolve::Goal;

use crate::cli::InstallArgs;
use crate::cmd::{Ctx, Error, parse_spec};
use crate::common::{payload_store_for, repo_index_for};

pub fn run(ctx: &Ctx, args: InstallArgs) -> Result<(), Error> {
    let goals: Vec<Goal> = args
        .specs
        .iter()
        .map(|s| parse_spec(s).map(Goal::Install))
        .collect::<Result<_, _>>()?;
    let repo_idx = repo_index_for(ctx)?;
    let store: Box<dyn PayloadStore> = payload_store_for(ctx)?;
    let mut engine = pkg_install::open(&ctx.state_root, &repo_idx, &*store)
        .map_err(|e| Error::Install(e.to_string()))?;
    let plan = engine
        .plan(&goals)
        .map_err(|e| Error::Install(e.to_string()))?;
    print_plan(&plan, ctx.json);
    if args.dry_run {
        return Ok(());
    }
    let result = engine
        .apply(plan)
        .map_err(|e| Error::Install(e.to_string()))?;
    print_result(&result, ctx.json);
    Ok(())
}

pub(crate) fn print_plan(plan: &pkg_install::Plan, json: bool) {
    if json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "plan",
            "install": plan.closure.install.iter().map(sel_json).collect::<Vec<_>>(),
            "remove":  plan.closure.remove.iter().map(sel_json).collect::<Vec<_>>(),
            "upgrade": plan.closure.upgrade.iter().map(|(o, n)| serde_json::json!({
                "from": sel_json(o),
                "to":   sel_json(n),
            })).collect::<Vec<_>>(),
            "fetches": plan.fetches.iter().map(|f| serde_json::json!({
                "sha256": f.data_sha256,
                "size":   f.data_size,
            })).collect::<Vec<_>>(),
            "estimated_disk_bytes": plan.estimated_disk,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!("Plan:");
    if !plan.closure.install.is_empty() {
        println!("  install:");
        for s in &plan.closure.install {
            println!("    + {}/{} {}", s.id.name, s.id.subpkg, s.version);
        }
    }
    if !plan.closure.remove.is_empty() {
        println!("  remove:");
        for s in &plan.closure.remove {
            println!("    - {}/{} {}", s.id.name, s.id.subpkg, s.version);
        }
    }
    if !plan.closure.upgrade.is_empty() {
        println!("  upgrade:");
        for (old, new) in &plan.closure.upgrade {
            println!(
                "    ~ {}/{} {} -> {}",
                old.id.name, old.id.subpkg, old.version, new.version
            );
        }
    }
    if !plan.fetches.is_empty() {
        println!("  fetch: {} blob(s), {} byte(s) estimated", plan.fetches.len(), plan.estimated_disk);
    }
}

pub(crate) fn print_result(r: &pkg_install::TxResult, json: bool) {
    if json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "tx-result",
            "installed_count": r.installed.len(),
            "removed_count":   r.removed.len(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!("Transaction complete: {} installed, {} removed", r.installed.len(), r.removed.len());
}

fn sel_json(s: &pkg_resolve::Selected) -> serde_json::Value {
    serde_json::json!({
        "name":    s.id.name,
        "subpkg":  s.id.subpkg,
        "version": s.version,
    })
}
