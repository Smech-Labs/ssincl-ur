use pkg_install::PayloadStore;
use pkg_resolve::Goal;

use crate::cli::{Collapse, InstallArgs};
use crate::cmd::{Ctx, Error};
use crate::common::{
    collapse, current_repo, payload_store_for, refuse_ambiguous, repo_index_for_history,
    repo_labels, sets::expand_set_specs, subpkg::{expand_goals, split_subpkg, split_version},
    verbose,
};

pub fn run(ctx: &Ctx, args: InstallArgs) -> Result<(), Error> {
    run_at(ctx, args, std::path::Path::new("/"), std::path::Path::new("/proc"))
}

/// [`run`], landing the transaction under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn run_at(
    ctx: &Ctx,
    args: InstallArgs,
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
) -> Result<(), Error> {
    // A `+name` set reference expands to its chain-wide member package names
    // before the ordinary spec pipeline runs. A member no repo pins is held
    // and reported here; interactive install proceeds with the rest.
    let expansion = expand_set_specs(ctx, &args.specs)?;
    if !expansion.held.is_empty() {
        crate::common::progress::eprint_line(format_args!(
            "held (no repo in the chain pins these set members): {}",
            expansion.held.join(", ")
        ));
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
    let pinned: std::collections::BTreeSet<String> = specs
        .iter()
        .filter_map(|s| match split_version(s) {
            (spec, Some(_)) => Some(split_subpkg(spec).0.to_string()),
            (_, None) => None,
        })
        .collect();
    let (goals, repo_idx) = if !pinned.is_empty() {
        let cr = repo_index_for_history(ctx, crate::common::repo::Facet::Resolve, &pinned)?;
        cr.needs_newer.refuse()?;
        refuse_wholly_ambiguous(&cr, &specs)?;
        let goals = expand_spec_goals(&cr.index, &specs, &repos, ctx)?;
        for g in &goals {
            if let Goal::Install(spec) = g {
                if !pinned.contains(&spec.id.name) {
                    refuse_ambiguous(&cr, &spec.id)?;
                }
            }
        }
        (goals, cr.index)
    } else {
        let cr = current_repo(ctx, crate::common::repo::Facet::Resolve)?;
        cr.needs_newer.refuse()?;
        refuse_wholly_ambiguous(&cr, &specs)?;
        let goals = expand_spec_goals(&cr.index, &specs, &repos, ctx)?;
        for g in &goals {
            if let Goal::Install(spec) = g {
                refuse_ambiguous(&cr, &spec.id)?;
            }
        }
        (goals, cr.index)
    };
    let store: Box<dyn PayloadStore + Sync> = payload_store_for(ctx)?;
    // The index above carries no file lists; the engine takes those, and the
    // canonical bytes it identifies a package by, from here.
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?.trusting(&args.trust)?;
    let engine = pkg_install::Engine::open_full(
        &ctx.state_root,
        &repo_idx,
        &manifests,
        &*store,
        rootfs.to_path_buf(),
        proc_dir.to_path_buf(),
    )?;
    let p = verbose::phase("resolve + plan");
    let plan = engine
        .plan_with(&goals, pkg_install::PlanOptions { force: args.force })?;
    p.done_with(plan_detail(&plan));
    log_plan_items(&plan);
    crate::common::local_pins::load_quiet(ctx)?
        .refuse_moves(super::upgrade::planned_builds(&plan))?;
    print_plan(&plan, ctx.json, collapse::package_level(ctx.collapse)?);
    if args.dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Install, args.force, confirm::plan_has_changes(&plan))?;
    // The store hands back a reader and no size; what the progress line knows
    // about how many payloads and how big they are, it knows from here.
    super::stage_update::expect_unstaged(ctx, &plan.fetches);
    // Record what the operator asked for as selection roots, in the same
    // transaction: `+name` set refs and explicit package names (bare name,
    // version stripped). This is also the "mark manual" valve -- naming an
    // already-installed dependency promotes it to an explicit root so a
    // later converge will not orphan it.
    let roots = pkg_state::RootsEdit {
        add_packages: args
            .specs
            .iter()
            .filter(|s| !pkg_set::is_set_ref(s))
            .map(|s| s.split('=').next().unwrap_or(s).to_string())
            .collect(),
        add_sets: expansion.set_roots.clone(),
        ..Default::default()
    };
    // Pulled concurrently before extraction, as upgrade does: one after
    // another, every payload of a fresh closure pays its own round trip.
    drop(engine);
    let staged = super::upgrade::prefetch_payloads(ctx, &*store, &plan)?;
    let store: &(dyn PayloadStore + Sync) = match &staged {
        Some(s) => s,
        None => &*store,
    };
    let swap = super::upgrade::PkgSwap::prepare(ctx, rootfs, &plan)?;
    let mut engine = pkg_install::Engine::open_full(
        &ctx.state_root,
        &repo_idx,
        &manifests,
        store,
        rootfs.to_path_buf(),
        proc_dir.to_path_buf(),
    )?;
    let p = verbose::phase("apply");
    let result = engine
        .apply_with(
            plan,
            crate::common::history::apply_options("install", args.force, roots),
        )?;
    p.done_with(format!(
        "{} installed, {} removed",
        result.installed.len(),
        result.removed.len()
    ));
    println!("{}", render_result(&result, ctx.json));
    crate::common::triggers::report(&result.triggers_run);
    crate::common::history::after_commit(ctx, &result);
    if let Some(swap) = swap {
        swap.verify(ctx, result.seq, rootfs, proc_dir)?;
    }
    // install keeps nothing staged: the prefetch's copies are installed now.
    super::upgrade::reclaim_staged_quietly(ctx);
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
/// apply will pull. The human plan print collapses subpackages and goes to
/// stdout -- this is the uncollapsed detail on the trace stream, where a
/// `--json` run can still see it.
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

/// A name every build of which is ambiguous is absent from the current index,
/// so expansion would call it unknown. Say why instead.
fn refuse_wholly_ambiguous(cr: &crate::common::CurrentRepo, specs: &[String]) -> Result<(), Error> {
    for s in specs {
        let (spec, None) = split_version(s) else {
            continue;
        };
        let name = split_subpkg(spec).0;
        if cr.index.manifests().any(|m| m.package.name == name) {
            continue;
        }
        if let Some(id) = cr.ambiguous.keys().find(|id| id.name == name) {
            refuse_ambiguous(cr, id)?;
        }
    }
    Ok(())
}

/// A no-op plan: the empty plan document under --json, else `prose`.
pub(crate) fn print_nothing_to_do(json: bool, prose: &str) {
    crate::common::progress::clear();
    if !json {
        println!("{prose}");
        return;
    }
    let empty = pkg_install::Plan {
        closure: Default::default(),
        fetches: Vec::new(),
        gc_checks: Vec::new(),
        estimated_disk: 0,
        relaxed: Vec::new(),
    };
    print_plan(&empty, true, Collapse::Main);
}

/// The plan every transaction-applying command prints, collapsed as `level`
/// says (`main` by default, as a bare upgrade names hundreds of subpkgs).
pub(crate) fn print_plan(plan: &pkg_install::Plan, json: bool, level: Collapse) {
    print_plan_with(plan, json, level, &serde_json::Map::new());
}

/// [`print_plan`], with `extra` added to the JSON document. Added, never
/// overriding: a caller with more to say must not change what an existing
/// consumer of the plan document reads.
pub(crate) fn print_plan_with(
    plan: &pkg_install::Plan,
    json: bool,
    level: Collapse,
    extra: &serde_json::Map<String, serde_json::Value>,
) {
    crate::common::progress::clear();
    if json {
        let mut v = serde_json::json!({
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
            "blocked_by": plan.gc_checks.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
        });
        add_fields(&mut v, extra);
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!("Plan:");
    for (header, sigil, lines) in [
        ("install", '+', selected_lines(&plan.closure.install, level)),
        ("remove", '-', selected_lines(&plan.closure.remove, level)),
        ("upgrade", '~', upgrade_lines(&plan.closure.upgrade, level)),
    ] {
        if lines.is_empty() {
            continue;
        }
        println!("  {header}:");
        for l in lines {
            println!("    {sigil} {l}");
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
    if !plan.gc_checks.is_empty() {
        println!(
            "  blocked: applying this would be refused by {} gc check(s) (--force overrides):{}",
            plan.gc_checks.len(),
            pkg_install::describe_blockers(&plan.gc_checks)
        );
        let unscanned = plan
            .gc_checks
            .iter()
            .any(|b| matches!(b.reason, pkg_install::BlockerReason::ScanUnavailable { .. }));
        if unscanned {
            println!("  (a scan this user cannot perform may clear when run as root)");
        }
    }
}

/// Install and remove rows: one package, one N-V-R.
pub(crate) fn selected_lines(sels: &[pkg_resolve::Selected], level: Collapse) -> Vec<String> {
    if level == Collapse::None {
        return sels
            .iter()
            .map(|s| format!("{}/{} {}", s.id.name, s.id.subpkg, s.nvr()))
            .collect();
    }
    let rows =
        collapse::rows(sels, |s| (s.id.name.as_str(), s.id.subpkg.as_str()), |s| s.nvr());
    collapse::table(&rows, |r| r.first().nvr(), |_| String::new())
}

/// Upgrade rows: an N-V-R on each side, and the payload digests when the two
/// sides carry the same one.
///
/// A collapsed row stands for several subpackages, and each has its own
/// payload -- so the digest pair only appears when the row is about exactly
/// one of them. Otherwise it would name one subpackage's bytes and imply
/// they were every subpackage's. `--collapse=none` is how you get all of them.
fn upgrade_lines(
    ups: &[(pkg_resolve::Selected, pkg_resolve::Selected)],
    level: Collapse,
) -> Vec<String> {
    let rebuild = |old: &pkg_resolve::Selected, new: &pkg_resolve::Selected| {
        format!("(rebuild {} -> {})", short_digest(&old.digest), short_digest(&new.digest))
    };
    if level == Collapse::None {
        return ups
            .iter()
            .map(|(old, new)| {
                // A move between repos in the chain carries the same N-V-R on
                // both sides, so the label alone reads as a no-op. Show the
                // digests that actually differ.
                let detail = if old.nvr() == new.nvr() {
                    format!(" {}", rebuild(old, new))
                } else {
                    String::new()
                };
                format!(
                    "{}/{} {} -> {}{}",
                    old.id.name,
                    old.id.subpkg,
                    old.nvr(),
                    new.nvr(),
                    detail
                )
            })
            .collect();
    }
    let rows = collapse::rows(
        ups,
        |(old, _)| (old.id.name.as_str(), old.id.subpkg.as_str()),
        |(old, new)| (old.nvr(), new.nvr()),
    );
    collapse::table(
        &rows,
        |r| {
            let (old, new) = r.first();
            format!("{} -> {}", old.nvr(), new.nvr())
        },
        |r| {
            let (old, new) = r.first();
            match (old.nvr() == new.nvr(), r.items.len()) {
                (false, _) => String::new(),
                (true, 1) => rebuild(old, new),
                (true, _) => "(rebuild)".to_string(),
            }
        },
    )
}

/// The dependency edges `--force` dropped, each named, or `None` for a strict
/// plan. Printed before the confirm prompt so declining is still possible.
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

/// Render the transaction-result summary. Callers `println!` the result.
pub(crate) fn render_result(r: &pkg_install::TxResult, json: bool) -> String {
    render_result_with(r, json, &serde_json::Map::new())
}

/// [`render_result`], with `extra` added to the JSON document on the same
/// terms as [`print_plan_with`].
pub(crate) fn render_result_with(
    r: &pkg_install::TxResult,
    json: bool,
    extra: &serde_json::Map<String, serde_json::Value>,
) -> String {
    // This pkg is about to exit; restarting it is not something to do.
    let me = std::process::id() as i32;
    let restart: Vec<_> = r.needs_restart.iter().filter(|n| n.pid != me).collect();
    if json {
        let mut v = serde_json::json!({
            "ok": true,
            "kind": "tx-result",
            "seq": r.seq,
            "installed_count": r.installed.len(),
            "removed_count":   r.removed.len(),
            "needs_restart": restart.iter().map(|n| serde_json::json!({
                "pid":     n.pid,
                "command": n.command,
                "stale":   n.stale_mappings,
            })).collect::<Vec<_>>(),
            "restart_scan_unavailable": r.restart_scan_unavailable,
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
        add_fields(&mut v, extra);
        return serde_json::to_string_pretty(&v).unwrap();
    }
    let mut out = format!(
        "Transaction complete: {} installed, {} removed",
        r.installed.len(),
        r.removed.len()
    );
    if let Some(n) = r.seq {
        out.push_str(&format!(" (#{n}, see `pkg history info {n}`)"));
    }
    // A process still on the old inode keeps running the old code. This is the
    // signal that replaces the blocker an upgrade used to raise, so it has to
    // be visible or the operator simply never learns.
    if let Some(why) = &r.restart_scan_unavailable {
        out.push_str(&format!(
            "\nwarning: could not tell which processes still run the replaced files ({why})"
        ));
    }
    if !restart.is_empty() {
        out.push_str("\nneeds restart (still running the replaced files):");
        for n in &restart {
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

/// Merge `extra` into the object `v`, keeping any key `v` already has.
fn add_fields(v: &mut serde_json::Value, extra: &serde_json::Map<String, serde_json::Value>) {
    if let Some(obj) = v.as_object_mut() {
        for (k, x) in extra {
            obj.entry(k.clone()).or_insert_with(|| x.clone());
        }
    }
}

pub(crate) fn sel_json(s: &pkg_resolve::Selected) -> serde_json::Value {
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

    // The pkg doing the transaction is about to exit, so it is never told to
    // restart itself; every other process still is.
    #[test]
    fn the_running_pkg_is_never_listed_as_needing_a_restart() {
        let mut r = result(1, 1);
        let me = std::process::id() as i32;
        r.needs_restart = [(me, "pkg"), (me + 1, "sshd")]
            .into_iter()
            .map(|(pid, command)| pkg_install::NeedsRestart { pid, command: command.into(), stale_mappings: vec![] })
            .collect();
        let s = render_result(&r, false);
        assert!(s.contains(&format!("pid {} sshd", me + 1)), "{s}");
        assert!(!s.contains(&format!("pid {me} ")), "{s}");
        let j: serde_json::Value = serde_json::from_str(&render_result(&r, true)).unwrap();
        assert_eq!(j["needs_restart"].as_array().unwrap().len(), 1);
        assert_eq!(j["needs_restart"][0]["command"], "sshd");
        r.needs_restart.retain(|n| n.pid == me);
        assert!(!render_result(&r, false).contains("needs restart"), "no header for an empty list");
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

    fn sel(name: &str, subpkg: &str, release: u32, digest: &str) -> pkg_resolve::Selected {
        pkg_resolve::Selected::new(
            pkg_resolve::PackageId::new(name, subpkg),
            "1.0",
            release,
            digest.repeat(32),
        )
    }

    #[test]
    fn install_rows_collapse_runtime_subpkgs_and_keep_the_rest() {
        let sels = [
            sel("openssl", "bin", 1, "aa"),
            sel("openssl", "lib", 1, "bb"),
            sel("openssl", "dev", 1, "cc"),
        ];
        assert_eq!(
            selected_lines(&sels, Collapse::Main),
            ["openssl      1.0-1  [/bin, /lib]", "openssl/dev  1.0-1"]
        );
        // The flat list is one row per subpackage, in closure order.
        assert_eq!(
            selected_lines(&sels, Collapse::None),
            ["openssl/bin 1.0-1", "openssl/lib 1.0-1", "openssl/dev 1.0-1"]
        );
    }

    #[test]
    fn a_half_upgraded_name_keeps_one_row_per_nvr() {
        // Both rows are runtime content, but they are not at the same build,
        // so folding them would claim one N-V-R for all of it.
        let sels = [sel("tool", "bin", 1, "aa"), sel("tool", "lib", 2, "bb")];
        assert_eq!(
            selected_lines(&sels, Collapse::Main),
            ["tool  1.0-1  [/bin]", "tool  1.0-2  [/lib]"]
        );
    }

    #[test]
    fn a_collapsed_rebuild_drops_the_digests_a_single_row_keeps() {
        // Same N-V-R on both sides is a move between repos, and the digests
        // are the only thing that differ -- but each subpackage has its own,
        // so a row standing for several can only say that it is a rebuild.
        let pair = |subpkg, old, new| (sel("tool", subpkg, 1, old), sel("tool", subpkg, 1, new));
        let one = [pair("bin", "aa", "bb")];
        assert_eq!(
            upgrade_lines(&one, Collapse::Main),
            [format!(
                "tool  1.0-1 -> 1.0-1  [/bin]  (rebuild {} -> {})",
                "aa".repeat(6),
                "bb".repeat(6)
            )]
        );
        let two = [pair("bin", "aa", "bb"), pair("lib", "cc", "dd")];
        assert_eq!(
            upgrade_lines(&two, Collapse::Main),
            ["tool  1.0-1 -> 1.0-1  [/bin, /lib]  (rebuild)"]
        );
        // --collapse=none is how you get all of them back.
        assert_eq!(upgrade_lines(&two, Collapse::None).len(), 2);
        assert!(upgrade_lines(&two, Collapse::None)[1].contains(&"cc".repeat(6)));
    }

    #[test]
    fn an_upgrade_that_moves_the_nvr_needs_no_digests() {
        let ups = [(sel("tool", "bin", 1, "aa"), sel("tool", "bin", 2, "bb"))];
        assert_eq!(upgrade_lines(&ups, Collapse::Main), ["tool  1.0-1 -> 1.0-2  [/bin]"]);
    }

    #[test]
    fn nothing_to_show_is_no_rows_at_all() {
        assert!(selected_lines(&[], Collapse::Main).is_empty());
        assert!(upgrade_lines(&[], Collapse::Main).is_empty());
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
