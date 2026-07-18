use std::collections::BTreeSet;

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, PackageSpec};
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error, parse_name};
use crate::common::{CurrentRepo, current_repo_for_upgrade, payload_store_for, refuse_ambiguous};

/// Upgrade converges the installed set onto the repo's PINNED current N-V-R --
/// the named pointer (`pins.json` / `provisional_pins.json` / `targets.json`),
/// never a `>version` inequality. urlinux packages advance mostly by release
/// at a stable version, so a version-greater constraint can never be satisfied
/// and, worse, the resolver synthesized an unsatisfiable `>4.1.4` even when the
/// installed build was already the pinned current. Instead we read the pin for
/// each id from the current-only index and drive an exact-version install
/// against it, reusing the install engine: already-at-pin is a clean no-op,
/// an older installed version moves to the pin, and nothing fabricates a
/// version comparison.
pub fn run(ctx: &Ctx, args: UpgradeArgs) -> Result<(), Error> {
    let cr = current_repo_for_upgrade(ctx, args.provisional)?;

    let state: State =
        pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();

    // Bare upgrade converges every installed package; a scoped upgrade
    // converges the named ones, which must already be installed (upgrade
    // touches installed packages only -- it never installs a fresh name).
    let target_ids: Vec<PackageId> = if args.names.is_empty() {
        installed.iter().cloned().collect()
    } else {
        let ids: Vec<PackageId> = args.names.iter().map(|n| parse_name(n)).collect();
        for id in &ids {
            if !installed.contains(id) {
                return Err(Error::Resolve(format!(
                    "{id} is not installed; upgrade only converges installed packages"
                )));
            }
        }
        ids
    };

    let mut goals: Vec<Goal> = Vec::new();
    for id in &target_ids {
        refuse_ambiguous(&cr, id)?;
        if let Some(version) = pinned_version(&cr, id) {
            goals.push(Goal::Install(PackageSpec::exact(id.clone(), version)));
        }
        // No pin for this id -> the repo names nothing current for it, so there
        // is nothing to converge onto. Skip it: a bare sweep must not fail on a
        // package the current pointer no longer carries.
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

/// The pinned current version for `id` in the current-only index -- the N-V-R
/// the pointer names. For a composed (multi-repo) union the newest by
/// `(version, release)` is the composed current; a single pointer-backed repo
/// carries exactly one candidate per id. `None` when the pointer names nothing
/// current for `id`.
fn pinned_version(cr: &CurrentRepo, id: &PackageId) -> Option<String> {
    cr.index
        .candidates(id)
        .iter()
        .max_by(|a, b| {
            pkg_resolve::cmp_nvr(
                &a.package.version,
                a.package.release.into(),
                &b.package.version,
                b.package.release.into(),
            )
        })
        .map(|m| m.package.version.clone())
}
