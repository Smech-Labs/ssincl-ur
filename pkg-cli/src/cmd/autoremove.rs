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
use crate::common::{repo, roots::keep_names, store::FilesystemStore};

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
    if roots.is_empty() {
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

    let chain = crate::common::build_chain(ctx, false)?;
    // May HOLD: an unresolvable set root aborts here, removing nothing.
    let keep = keep_names(roots, &chain)?;

    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let view = StateView::from_manifests(state.list().map(|(_, m)| m.clone()));
    let orphans = Resolver::from_state(&view)
        .orphans(&keep)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    drop(state);

    if orphans.is_empty() {
        if ctx.json {
            println!("{}", serde_json::json!({ "ok": true, "kind": "autoremove", "removed": [] }));
        } else {
            println!("0 orphans -- nothing to remove.");
        }
        return Ok(());
    }

    let goals: Vec<Goal> = orphans.iter().map(|s| Goal::Remove(s.id.clone())).collect();
    let repo_idx = repo::load(&ctx.repo_dir)?;
    let store = FilesystemStore { dir: ctx.payload_dir.clone() };
    let mut engine = pkg_install::open(&ctx.state_root, &repo_idx, &store)
        .map_err(|e| Error::Install(e.to_string()))?;
    let plan = engine.plan(&goals).map_err(|e| Error::Install(e.to_string()))?;
    super::install::print_plan(&plan, ctx.json);
    if !plan.gc_checks.is_empty() && !force {
        return Err(Error::Install(format!(
            "orphan removal blocked by {} gc check(s); re-run with --force to override",
            plan.gc_checks.len()
        )));
    }
    if dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Autoremove, force, confirm::plan_has_changes(&plan))?;
    let result = engine
        .apply_with(plan, pkg_install::ApplyOptions { force, skip_triggers: false })
        .map_err(|e| Error::Install(e.to_string()))?;
    println!("{}", super::install::render_result(&result, ctx.json));
    Ok(())
}
