use std::collections::BTreeSet;

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error, parse_name};
use crate::common::{build_chain, payload_store_for};

/// Upgrade converges the installed set onto the artifact the chain's pin
/// names. A pin is a named pointer, so convergence is an identity check
/// against that artifact -- never a comparison against what is installed.
///
/// Three things follow, none of which a version comparison can express:
///
/// - The first repo in the chain that pins a name answers for it. Base
///   deleting `openssh` leaves it with no pin, so Common's pin is the pin;
///   Base's archived copy never wins by sorting higher.
/// - Identity is the payload digest. Two repos publish the same N-V-R built
///   against different buildroots, so moving Base -> Common is real work even
///   at an identical N-V-R; a release bump that reproduced identical bytes is
///   not work at all and is left alone.
/// - A subpkg the pin no longer carries is removed, since its files belong to
///   an N-V-R that is no longer current.
pub fn run(ctx: &Ctx, args: UpgradeArgs) -> Result<(), Error> {
    let chain = build_chain(ctx, args.provisional)?;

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
        let mut ids: Vec<PackageId> = Vec::new();
        for arg in &args.names {
            if arg.contains('/') {
                // An explicit name/subpkg targets exactly that subpkg.
                let id = parse_name(arg);
                if !installed.contains(&id) {
                    return Err(Error::Resolve(format!(
                        "{id} is not installed; upgrade only converges installed packages"
                    )));
                }
                ids.push(id);
                continue;
            }
            // A bare name means the package, not one guessed subpkg of it.
            // Defaulting to <name>/bin refused linux-kernel-stable, whose
            // installed subpkgs are boot, data and mod.
            let matching: Vec<PackageId> =
                installed.iter().filter(|id| &id.name == arg).cloned().collect();
            if matching.is_empty() {
                return Err(Error::Resolve(format!(
                    "{arg} is not installed; upgrade only converges installed packages"
                )));
            }
            ids.extend(matching);
        }
        ids
    };

    // Classify: a package with a pin converges; one whose name the chain no
    // longer pins is either a shed subpkg (removed) or fully orphaned (held).
    let mut orphaned: Vec<PackageId> = Vec::new();
    let mut goals: Vec<Goal> = Vec::new();
    for id in &target_ids {
        match chain.pinned(id) {
            // Converge EVERY installed target, even one already at its pin
            // digest. Upgrade makes the system match the pins AND their
            // dependency closures, not just each package's own identity:
            // converging an already-current package emits no work (the resolver
            // skips it on the digest match) but still walks its requires, which
            // is the only thing that pulls in a dependency the package gained,
            // or one an earlier install left behind, or a replacement provider
            // for a shed sibling (util-linux 2.42.2-8 dropped its lib subpkg
            // and the soname moved to a split-out util-linux-lib). Skipping
            // at-pin packages meant a newly-required dependency went uninstalled.
            Some(pinned) => goals.push(Goal::Converge(Selected::from_manifest(pinned))),
            None => {
                // Only drop a subpkg when the winning repo demonstrably carries
                // the pinned build WITHOUT it. An empty subpkg set means the
                // repo cannot answer for the name at all, which is a reason to
                // hold, never to remove.
                if chain.subpkgs_of(&id.name).is_empty() {
                    orphaned.push(id.clone());
                } else {
                    goals.push(Goal::Remove(id.clone()));
                }
            }
        }
    }
    report_orphaned(&orphaned, ctx.json);

    let repo_idx = chain.shadowed_index();
    let store: Box<dyn PayloadStore> = payload_store_for(ctx)?;
    let mut engine = pkg_install::open(&ctx.state_root, &repo_idx, &*store)
        .map_err(|e| Error::Install(e.to_string()))?;
    crate::common::verbose::log(
        1,
        format!(
            "goals: {} converge, {} remove, {} held",
            goals.iter().filter(|g| matches!(g, Goal::Converge(_))).count(),
            goals.iter().filter(|g| matches!(g, Goal::Remove(_))).count(),
            orphaned.len(),
        ),
    );
    let plan = crate::common::verbose::timed(1, "resolve + plan", || {
        engine.plan(&goals).map_err(|e| Error::Install(e.to_string()))
    })?;
    crate::common::verbose::log(
        1,
        format!(
            "closure: {} install, {} upgrade, {} remove, {} gc blocker(s)",
            plan.closure.install.len(),
            plan.closure.upgrade.len(),
            plan.closure.remove.len(),
            plan.gc_checks.len(),
        ),
    );
    super::install::print_plan(&plan, ctx.json);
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

/// Packages no repo in the chain pins any more. They are held, not removed:
/// no pin means no answer, and guessing one is how a system silently loses a
/// package that merely moved between repos.
fn report_orphaned(orphaned: &[PackageId], json: bool) {
    if orphaned.is_empty() {
        return;
    }
    let names: Vec<String> = orphaned.iter().map(|id| id.to_string()).collect();
    if json {
        println!(
            "{}",
            serde_json::json!({ "orphaned": names, "action": "held" })
        );
        return;
    }
    println!(
        "held (no repo in the chain pins these): {}",
        names.join(", ")
    );
}
