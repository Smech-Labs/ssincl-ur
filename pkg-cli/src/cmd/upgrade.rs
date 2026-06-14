use pkg_resolve::Goal;
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error, parse_name};
use crate::common::{repo, store::FilesystemStore};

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
    let repo_idx = repo::load(&ctx.repo_dir)?;
    let store = FilesystemStore {
        dir: ctx.payload_dir.clone(),
    };
    let mut engine = pkg_install::open(&ctx.state_root, &repo_idx, &store)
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
