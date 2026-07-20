use std::collections::BTreeSet;

use pkg_resolve::{Goal, PackageId};

use crate::cli::RemoveArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, store::FilesystemStore, subpkg::expand_installed};

pub fn run(ctx: &Ctx, args: RemoveArgs) -> Result<(), Error> {
    // A bare name removes the package: every subpkg of it that is installed,
    // including the debug and dev ones an earlier install pulled in.
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    let mut goals: Vec<Goal> = Vec::new();
    for name in &args.names {
        goals.extend(
            expand_installed(&installed, name)
                .map_err(Error::State)?
                .into_iter()
                .map(Goal::Remove),
        );
    }
    drop(state);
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
