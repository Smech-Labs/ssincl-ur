use pkg_resolve::Goal;

use crate::cli::RemoveArgs;
use crate::cmd::{Ctx, Error, parse_name};
use crate::common::{repo, store::FilesystemStore};

pub fn run(ctx: &Ctx, args: RemoveArgs) -> Result<(), Error> {
    let goals: Vec<Goal> = args.names.iter().map(|n| Goal::Remove(parse_name(n))).collect();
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
    if !plan.gc_checks.is_empty() {
        return Err(Error::Install(format!(
            "removal blocked by {} gc check(s); use --force at apply time once supported",
            plan.gc_checks.len()
        )));
    }
    if args.dry_run {
        return Ok(());
    }
    let result = engine
        .apply_with(
            plan,
            pkg_install::ApplyOptions { force: args.force, skip_triggers: false },
        )
        .map_err(|e| Error::Install(e.to_string()))?;
    println!("{}", super::install::render_result(&result, ctx.json));
    Ok(())
}
