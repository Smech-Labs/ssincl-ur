use pkg_install::PayloadStore;
use pkg_resolve::Goal;
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error, parse_name};
use crate::common::{current_repo, payload_store_for, refuse_ambiguous};

pub fn run(ctx: &Ctx, args: UpgradeArgs) -> Result<(), Error> {
    let goals: Vec<Goal> = if args.names.is_empty() {
        let state: State = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
        state
            .list()
            .map(|(id, _)| pkg_resolve::PackageId::new(id.name.clone(), id.subpkg.clone()))
            .map(Goal::Upgrade)
            .collect()
    } else {
        args.names.iter().map(|n| Goal::Upgrade(parse_name(n))).collect()
    };
    // Route through the configured repo (honoring --tuf-root, which the old
    // direct repo::load bypassed) at its current-only index -- the named
    // pointer, never a max over the on-disk tree.
    let cr = current_repo(ctx)?;
    for g in &goals {
        if let Goal::Upgrade(id) = g {
            refuse_ambiguous(&cr, id)?;
        }
    }
    let repo_idx = cr.index;
    let store: Box<dyn PayloadStore> = payload_store_for(ctx)?;
    let mut engine = pkg_install::open(&ctx.state_root, &repo_idx, &*store)
        .map_err(|e| Error::Install(e.to_string()))?;
    let plan = engine
        .plan(&goals)
        .map_err(|e| Error::Install(e.to_string()))?;
    super::install::print_plan(&plan, ctx.json);
    if args.dry_run {
        return Ok(());
    }
    let result = engine
        .apply(plan)
        .map_err(|e| Error::Install(e.to_string()))?;
    println!("{}", super::install::render_result(&result, ctx.json));
    Ok(())
}
