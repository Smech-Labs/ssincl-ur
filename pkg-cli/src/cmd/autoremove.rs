//! `pkg autoremove` -- the converge orphan sweep: `remove = installed -
//! closure(roots)`. Everything installed that no selection root still reaches
//! is removed. See docs/design/package-sets.md "Converge algorithm".
//!
//! The sweep is shared with `pkg remove +name`: dropping a set root makes its
//! now-unreachable members removal candidates on the same converge.

use pkg_resolve::{Goal, Resolver, StateView};
use pkg_state::Roots;

use crate::cli::AutoremoveArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, roots::keep_names, store::FilesystemStore, verbose};

pub fn run(ctx: &Ctx, args: AutoremoveArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let roots = state.roots().clone();
    drop(state);
    sweep_with(ctx, &roots, args.dry_run, args.force)
}

/// Compute and apply the orphan sweep against the given selection roots. A held
/// set root (see [`keep_names`]) aborts before anything is removed. An empty
/// roots set is treated as "nothing to converge against" -- never as "orphan
/// everything" -- the safe posture for a system that predates root tracking.
///
/// Taking `roots` as an argument (rather than reading them from state) lets
/// `pkg remove +name` preview the sweep against the post-drop root set without
/// persisting the drop first.
pub fn sweep_with(ctx: &Ctx, roots: &Roots, dry_run: bool, force: bool) -> Result<(), Error> {
    sweep_at(ctx, roots, dry_run, force, std::path::Path::new("/"), std::path::Path::new("/proc"))
}

/// [`sweep_with`], landing the removal under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn sweep_at(
    ctx: &Ctx,
    roots: &Roots,
    dry_run: bool,
    force: bool,
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
) -> Result<(), Error> {
    if roots.is_empty() {
        // An early return still owes -v a line: silence would read as "the
        // command did nothing worth reporting" rather than "it declined".
        verbose::log(1, "autoremove: no selection roots -- nothing to converge against");
        // Deliberately not `installed - closure({}) = installed`: an empty
        // roots file (a legacy system, or one whose last root was just
        // dropped) must never trigger a wipe. Nothing is removed.
        if ctx.json {
            println!(
                "{}",
                serde_json::json!({ "ok": true, "kind": "autoremove", "removed": [] })
            );
        } else {
            println!(
                "no selection roots recorded -- nothing to converge against (0 removed). \
                 Mark what you want kept with `pkg install <name>`."
            );
        }
        return Ok(());
    }

    let chain = crate::common::build_chain(ctx, false, repo::Facet::Resolve)?;
    // May HOLD: an unresolvable set root aborts here, removing nothing.
    let p = verbose::phase(format!(
        "expand {} set + {} package root(s)",
        roots.sets().count(),
        roots.packages().count()
    ));
    let keep = keep_names(roots, &chain)?;
    p.done_with(format!("{} name(s) kept", keep.len()));
    for n in &keep {
        verbose::log(3, format!("keep {n}"));
    }

    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let view = StateView::from_manifests(state.list().map(|(_, m)| m.clone()));
    let p = verbose::phase("orphan sweep");
    let orphans = Resolver::from_state(&view)
        .orphans(&keep)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    p.done_with(format!("{} orphan(s)", orphans.len()));
    drop(state);

    if orphans.is_empty() {
        verbose::log(1, "autoremove: 0 orphans");
        if ctx.json {
            println!("{}", serde_json::json!({ "ok": true, "kind": "autoremove", "removed": [] }));
        } else {
            println!("0 orphans -- nothing to remove.");
        }
        return Ok(());
    }

    let goals: Vec<Goal> = orphans.iter().map(|s| Goal::Remove(s.id.clone())).collect();
    for g in &goals {
        verbose::log(3, format!("goal: {}", super::install::goal_label(g)));
    }
    let p = verbose::phase(format!("repo local {} (full history)", ctx.repo_dir.display()));
    let repo_idx = repo::load(&ctx.repo_dir, repo::Facet::Resolve)?;
    p.done_with(format!("{} ids", repo_idx.ids().count()));
    let store = FilesystemStore { dir: ctx.payload_dir.clone() };
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?;
    let mut engine = pkg_install::Engine::open_full(
        &ctx.state_root,
        &repo_idx,
        &manifests,
        &store,
        rootfs.to_path_buf(),
        proc_dir.to_path_buf(),
    )
    .map_err(|e| Error::Install(e.to_string()))?;
    let p = verbose::phase("resolve + plan");
    let plan = engine
        .plan_with(&goals, pkg_install::PlanOptions { force })
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(super::install::plan_detail(&plan));
    super::install::log_plan_items(&plan);
    super::install::print_plan(&plan, ctx.json, crate::common::collapse::package_level(ctx.collapse)?);
    if !plan.gc_checks.is_empty() && !force {
        return Err(Error::Install(format!(
            "orphan removal blocked by {} gc check(s); re-run with --force to override:{}",
            plan.gc_checks.len(),
            pkg_install::describe_blockers(&plan.gc_checks)
        )));
    }
    if dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Autoremove, force, confirm::plan_has_changes(&plan))?;
    let p = verbose::phase("apply");
    let result = engine
        .apply_with(plan, pkg_install::ApplyOptions { force, ..Default::default() })
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(format!("{} removed", result.removed.len()));
    println!("{}", super::install::render_result(&result, ctx.json));
    crate::common::triggers::report(&result.triggers_run);
    Ok(())
}
