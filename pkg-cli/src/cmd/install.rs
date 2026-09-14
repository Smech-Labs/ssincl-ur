use pkg_install::PayloadStore;
use pkg_resolve::Goal;

use crate::cli::InstallArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{
    current_repo, payload_store_for, refuse_ambiguous, repo_index_for_history, repo_labels,
    sets::expand_set_specs, subpkg::expand_goals, verbose,
};

pub fn run(ctx: &Ctx, args: InstallArgs) -> Result<(), Error> {
    // A `+name` set reference expands to its chain-wide member package names
    // before the ordinary spec pipeline runs. A member no repo pins is held
    // and reported here; interactive install proceeds with the rest.
    let expansion = expand_set_specs(ctx, &args.specs)?;
    if !expansion.held.is_empty() {
        eprintln!(
            "held (no repo in the chain pins these set members): {}",
            expansion.held.join(", ")
        );
    }
    let specs = expansion.specs;

    // An explicit version (`name=x`) may target a superseded N-V-R that is no
    // longer current -- fold history so it resolves. Plain `install name` stays
    // on the bounded current set (the hot path): the named pointer, or a loud
    // refusal when a pointerless repo holds the name at several N-V-Rs.
    //
    // Goals are expanded against whichever index that picks, because a bare
    // name means every runtime subpkg the repo carries and only the index
    // knows which those are.
    let repos = repo_labels(ctx);
    let (goals, repo_idx) = if specs.iter().any(|s| s.contains('=')) {
        let idx = repo_index_for_history(ctx, crate::common::repo::Facet::Resolve)?;
        let goals = expand_spec_goals(&idx, &specs, &repos, ctx)?;
        (goals, idx)
    } else {
        let cr = current_repo(ctx, crate::common::repo::Facet::Resolve)?;
        let goals = expand_spec_goals(&cr.index, &specs, &repos, ctx)?;
        for g in &goals {
            if let Goal::Install(spec) = g {
                refuse_ambiguous(&cr, &spec.id)?;
            }
        }
        (goals, cr.index)
    };
    let store: Box<dyn PayloadStore> = payload_store_for(ctx)?;
    // The index above carries no file lists; the engine takes those, and the
    // canonical bytes it identifies a package by, from here.
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?;
    let mut engine =
        pkg_install::open_with_manifests(&ctx.state_root, &repo_idx, &*store, &manifests)
            .map_err(|e| Error::Install(e.to_string()))?;
    let p = verbose::phase("resolve + plan");
    let plan = engine
        .plan_with(&goals, pkg_install::PlanOptions { force: args.force })
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(plan_detail(&plan));
    log_plan_items(&plan);
    print_plan(&plan, ctx.json);
    if args.dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Install, args.force, confirm::plan_has_changes(&plan))?;
    // The store hands back a reader and no size; what the progress line knows
    // about how many payloads and how big they are, it knows from here.
    crate::common::progress::expect_fetches(&plan.fetches);
    let p = verbose::phase("apply");
    let result = engine
        .apply_with(
            plan,
            pkg_install::ApplyOptions { force: args.force, ..Default::default() },
        )
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(format!(
        "{} installed, {} removed",
        result.installed.len(),
        result.removed.len()
    ));
    println!("{}", render_result(&result, ctx.json));
    crate::common::triggers::report(&result.triggers_run);
    drop(engine);

    // Record what the operator asked for as selection roots: `+name` set refs
    // and explicit package names (bare name, version stripped). This is also
    // the "mark manual" valve -- naming an already-installed dependency
    // promotes it to an explicit root so a later converge will not orphan it.
    let package_roots: Vec<String> = args
        .specs
        .iter()
        .filter(|s| !pkg_set::is_set_ref(s))
        .map(|s| s.split('=').next().unwrap_or(s).to_string())
        .collect();
    crate::common::roots::add_roots(ctx, &expansion.set_roots, &package_roots)?;
    Ok(())
}

/// `expand_goals` under a phase, with the expanded goal list itemised at
/// `-vvv` -- a bare name fans out to every runtime subpkg the repo carries,
/// and which ones it picked is the first thing to check when an install
/// surprises you.
fn expand_spec_goals(
    idx: &pkg_resolve::RepoIndex,
    specs: &[String],
    repos: &[String],
    ctx: &Ctx,
) -> Result<Vec<Goal>, Error> {
    let p = verbose::phase(format!("expand {} spec(s)", specs.len()));
    let goals = expand_goals(idx, specs, repos, &ctx.include_subpkgs)?;
    p.done_with(format!("{} goal(s)", goals.len()));
    for g in &goals {
        verbose::log(3, format!("goal: {}", goal_label(g)));
    }
    Ok(goals)
}

pub(crate) fn goal_label(g: &Goal) -> String {
    let id = |id: &pkg_resolve::PackageId| format!("{}/{}", id.name, id.subpkg);
    match g {
        Goal::Install(s) => format!("install {}", id(&s.id)),
        Goal::Remove(i) => format!("remove {}", id(i)),
        Goal::RemoveOne(s) => format!("remove-one {} {}", id(&s.id), s.nvr()),
        Goal::Hold(i) => format!("hold {}", id(i)),
        Goal::Converge(s) => format!("converge {} {}", id(&s.id), s.nvr()),
    }
}

/// The `-v` outcome line for a plan: what the resolver decided to do.
pub(crate) fn plan_detail(plan: &pkg_install::Plan) -> String {
    format!(
        "{} install, {} upgrade, {} remove, {} to fetch, {}",
        plan.closure.install.len(),
        plan.closure.upgrade.len(),
        plan.closure.remove.len(),
        plan.fetches.len(),
        crate::common::units::bytes(plan.estimated_disk),
    )
}

/// The `-vvv` waterfall for a plan: every closure member and every blob the
/// apply will pull. The human plan print collapses nothing, but it goes to
/// stdout -- this is the same detail on the trace stream, where a `--json`
/// run can still see it.
pub(crate) fn log_plan_items(plan: &pkg_install::Plan) {
    if !verbose::enabled(3) {
        return;
    }
    for s in &plan.closure.install {
        verbose::log(3, format!("closure + {}/{} {}", s.id.name, s.id.subpkg, s.nvr()));
    }
    for (old, new) in &plan.closure.upgrade {
        verbose::log(
            3,
            format!("closure ~ {}/{} {} -> {}", old.id.name, old.id.subpkg, old.nvr(), new.nvr()),
        );
    }
    for s in &plan.closure.remove {
        verbose::log(3, format!("closure - {}/{} {}", s.id.name, s.id.subpkg, s.nvr()));
    }
    for f in &plan.fetches {
        verbose::log(
            3,
            format!(
                "fetch {}/{} {} ({})",
                f.selected.id.name,
                f.selected.id.subpkg,
                short_digest(&f.data_sha256),
                crate::common::units::bytes(f.data_size),
            ),
        );
    }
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
            "relaxed": plan.relaxed.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!("Plan:");
    if !plan.closure.install.is_empty() {
        println!("  install:");
        for s in &plan.closure.install {
            println!("    + {}/{} {}", s.id.name, s.id.subpkg, s.nvr());
        }
    }
    if !plan.closure.remove.is_empty() {
        println!("  remove:");
        for s in &plan.closure.remove {
            println!("    - {}/{} {}", s.id.name, s.id.subpkg, s.nvr());
        }
    }
    if !plan.closure.upgrade.is_empty() {
        println!("  upgrade:");
        for (old, new) in &plan.closure.upgrade {
            // A move between repos in the chain carries the same N-V-R on both
            // sides, so the label alone reads as a no-op. Show the digests that
            // actually differ.
            let detail = if old.nvr() == new.nvr() {
                format!(
                    " (rebuild {} -> {})",
                    short_digest(&old.digest),
                    short_digest(&new.digest)
                )
            } else {
                String::new()
            };
            println!(
                "    ~ {}/{} {} -> {}{}",
                old.id.name,
                old.id.subpkg,
                old.nvr(),
                new.nvr(),
                detail
            );
        }
    }
    if !plan.fetches.is_empty() {
        println!(
            "  fetch: {} package(s), {} to download",
            plan.fetches.len(),
            crate::common::units::bytes(plan.estimated_disk)
        );
    }
    if let Some(report) = relaxed_report(plan) {
        println!("{report}");
    }
}

/// The dependency edges `--force` dropped to make this plan resolvable,
/// or `None` for a strict plan.
///
/// Rendered last, after the package lists, because it is the part the
/// operator has to weigh: everything above is what they get, this is
/// what will be missing from it. The caller prints it with the rest of
/// the plan and so *before* the confirm prompt -- declining has to
/// still be an option, or the report is an apology rather than a
/// choice.
///
/// Named, never counted, for the same reason `describe_blockers`
/// exists: "3 refusal(s) overridden" tells an operator nothing they can
/// act on, and the only way to find out what broke would be to run the
/// thing they were unsure about.
pub(crate) fn relaxed_report(plan: &pkg_install::Plan) -> Option<String> {
    if plan.relaxed.is_empty() {
        return None;
    }
    let mut out = format!(
        "  --force is overriding {} resolution refusal(s); the closure will be incomplete:",
        plan.relaxed.len()
    );
    for e in &plan.relaxed {
        out.push_str(&format!("\n    ! {e}"));
    }
    Some(out)
}

/// Render the transaction-result summary. Pure so it is unit-testable
/// without driving a real `Engine::apply` (which targets rootfs `/` and
/// cannot be sandboxed from the CLI). Callers `println!` the result.
pub(crate) fn render_result(r: &pkg_install::TxResult, json: bool) -> String {
    if json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "tx-result",
            "installed_count": r.installed.len(),
            "removed_count":   r.removed.len(),
            "needs_restart": r.needs_restart.iter().map(|n| serde_json::json!({
                "pid":     n.pid,
                "command": n.command,
                "stale":   n.stale_mappings,
            })).collect::<Vec<_>>(),
            "needs_reboot": r.needs_reboot.iter().map(|n| serde_json::json!({
                "module": n.module,
                "path":   n.path,
            })).collect::<Vec<_>>(),
            "overridden_blockers": r.overridden_blockers.len(),
            "pkg_new": r.pkg_new.iter().map(|c| serde_json::json!({
                "path":   c.path,
                "pkgnew": c.pkgnew,
            })).collect::<Vec<_>>(),
        });
        return serde_json::to_string_pretty(&v).unwrap();
    }
    let mut out = format!(
        "Transaction complete: {} installed, {} removed",
        r.installed.len(),
        r.removed.len()
    );
    // A process still on the old inode keeps running the old code. This is the
    // signal that replaces the blocker an upgrade used to raise, so it has to
    // be visible or the operator simply never learns.
    if !r.needs_restart.is_empty() {
        out.push_str("\nneeds restart (still running the replaced files):");
        for n in &r.needs_restart {
            out.push_str(&format!("\n  pid {} {}", n.pid, n.command));
        }
    }
    // The module-level twin of the above: the .ko was overwritten under a
    // module that is still executing the old build. Nothing broke, and
    // nothing will report it later -- so it is said here or not at all.
    if !r.needs_reboot.is_empty() {
        out.push_str("\nneeds reboot (loaded modules whose files were replaced):");
        for n in &r.needs_reboot {
            out.push_str(&format!("\n  {}", n.module));
        }
    }
    // An /etc file that had been edited was kept and the incoming
    // default parked beside it. Nothing merges the two, so an operator
    // who never reads this line runs on the old config forever.
    if !r.pkg_new.is_empty() {
        out.push_str("\nconfig kept (edited since install; new default alongside):");
        for c in &r.pkg_new {
            out.push_str(&format!("\n  {} -> {}", c.path.display(), c.pkgnew.display()));
        }
    }
    if !r.overridden_blockers.is_empty() {
        out.push_str(&format!(
            "\n--force bypassed {} blocker(s):",
            r.overridden_blockers.len()
        ));
        // Named, not counted, and Display rather than Debug: the operator gets
        // "kernel module 'kvm_intel' is loaded", not
        // `KernelModuleHolds { module: "kvm_intel" }`.
        out.push_str(&pkg_install::describe_blockers(&r.overridden_blockers));
    }
    out
}

fn sel_json(s: &pkg_resolve::Selected) -> serde_json::Value {
    serde_json::json!({
        "name":    s.id.name,
        "subpkg":  s.id.subpkg,
        "version": s.version,
        "release": s.release,
        "digest":  s.digest,
    })
}

fn short_digest(d: &str) -> &str {
    &d[..d.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(installed: usize, removed: usize) -> pkg_install::TxResult {
        let mk = |n, who: &str| {
            (0..n)
                .map(|i| pkg_state::PackageId::new(format!("{who}{i}"), "bin"))
                .collect::<Vec<_>>()
        };
        pkg_install::TxResult {
            installed: mk(installed, "in"),
            removed: mk(removed, "rm"),
            ..Default::default()
        }
    }

    #[test]
    fn a_replaced_loaded_module_is_reported_as_needing_a_reboot() {
        // The signal that replaces the blocker a kernel-module upgrade used
        // to raise. Nothing else in the transaction mentions it, so if this
        // line is missing the operator simply never learns the running
        // kernel is still on the old build.
        let mut r = result(2, 1);
        r.needs_reboot = vec![pkg_install::NeedsReboot {
            module: "kvm_intel".into(),
            path: "/usr/lib/modules/7.1.5-stable/kernel/arch/x86/kvm/kvm-intel.ko".into(),
        }];
        let s = render_result(&r, false);
        assert!(s.contains("needs reboot"), "{s}");
        assert!(s.contains("kvm_intel"), "{s}");
    }

    #[test]
    fn a_kept_config_is_named_with_its_pkgnew() {
        // Nothing merges the two files, so an operator who never sees
        // this line keeps running the old config and never learns a new
        // default arrived. Same reasoning as needs_reboot above.
        let mut r = result(1, 1);
        r.pkg_new = vec![pkg_install::PkgNew {
            path: "/etc/nginx/nginx.conf".into(),
            pkgnew: "/etc/nginx/nginx.conf.pkgnew".into(),
        }];
        let s = render_result(&r, false);
        assert!(s.contains("config kept"), "{s}");
        assert!(s.contains("/etc/nginx/nginx.conf"), "{s}");
        assert!(s.contains("/etc/nginx/nginx.conf.pkgnew"), "{s}");
    }

    #[test]
    fn a_transaction_that_kept_nothing_says_nothing_about_configs() {
        let s = render_result(&result(2, 1), false);
        assert!(!s.contains("config kept"), "{s}");
    }

    #[test]
    fn kept_configs_reach_the_json_shape_too() {
        let mut r = result(1, 1);
        r.pkg_new = vec![pkg_install::PkgNew {
            path: "/etc/nginx/nginx.conf".into(),
            pkgnew: "/etc/nginx/nginx.conf.pkgnew".into(),
        }];
        let s = render_result(&r, true);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["pkg_new"][0]["path"], "/etc/nginx/nginx.conf");
        assert_eq!(v["pkg_new"][0]["pkgnew"], "/etc/nginx/nginx.conf.pkgnew");
    }

    #[test]
    fn render_result_human_reports_counts() {
        let s = render_result(&result(2, 1), false);
        assert_eq!(s, "Transaction complete: 2 installed, 1 removed");
    }

    fn plan_with_relaxed(relaxed: Vec<pkg_install::ResolutionError>) -> pkg_install::Plan {
        pkg_install::Plan {
            closure: Default::default(),
            fetches: Vec::new(),
            gc_checks: Vec::new(),
            estimated_disk: 0,
            relaxed,
        }
    }

    #[test]
    fn a_strict_plan_says_nothing_about_force() {
        assert!(relaxed_report(&plan_with_relaxed(Vec::new())).is_none());
    }

    #[test]
    fn relaxed_report_names_each_refusal_it_overrode() {
        use pkg_resolve::{Conflict, ConflictReason, PackageId};
        let plan = plan_with_relaxed(vec![
            pkg_install::ResolutionError::Conflict(Box::new(Conflict {
                requirer: PackageId::new("xrandr", "bin"),
                requirement: "interp:nickle *".into(),
                conflicting: PackageId::new("xrandr", "bin"),
                reason: ConflictReason::MissingProvider { missing: "interp:nickle".into() },
            })),
            pkg_install::ResolutionError::DependentBlocksRemoval {
                being_removed: PackageId::new("zlib", "lib"),
                dependent: PackageId::new("curl", "bin"),
                requirement: "soname:libz.so.1".into(),
            },
        ]);
        let out = relaxed_report(&plan).unwrap();
        assert!(out.contains("2 resolution refusal(s)"), "{out}");
        // Each one named, so the operator can see what will be broken
        // rather than only how many things will be.
        assert!(out.contains("interp:nickle"), "{out}");
        assert!(out.contains("curl/bin"), "{out}");
        assert!(out.contains("incomplete"), "{out}");
    }

    #[test]
    fn render_result_json_carries_counts() {
        let s = render_result(&result(3, 0), true);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["kind"], "tx-result");
        assert_eq!(v["installed_count"], 3);
        assert_eq!(v["removed_count"], 0);
    }
}
