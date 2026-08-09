use std::collections::BTreeSet;

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, payload_store_for, subpkg::expand_installed};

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
///
/// ### Asking without converging
///
/// `--dry-run` here is a plan, not a query: it pays the full index build to
/// answer a question that is usually "no". `cmd::check_update` is
/// the read-only sibling for that, diffing pin maps instead of resolving, and
/// is what a timer should run.
///
/// ### What's not in here (yet): the notification surface
///
/// `pkg check-update` reports; nothing yet turns that into a signal a desktop
/// or a monitoring check notices without polling the command itself. The
/// intended shape is deliberately boring -- a systemd timer
/// (`Persistent=true` so a machine that was asleep still checks,
/// `RandomizedDelaySec` so a fleet does not stampede one repo server) running
/// the query and writing `/run/pkg/update-available.json`, which anything --
/// a motd drop-in, an applet, a Nagios check -- reads as a plain file. Not a
/// daemon and not a D-Bus service: nothing here needs a resident process, and
/// the repo stays a dumb static tree (`docs/design/repo.md`: no list or
/// search endpoint, so no server push either).
///
/// The unit files are packaging, not code, which is why they are not here.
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
        // A bare name means the package, not one guessed subpkg of it.
        // Defaulting to <name>/bin refused linux-kernel-stable, whose
        // installed subpkgs are boot, data and mod.
        let mut ids: Vec<PackageId> = Vec::new();
        for arg in &args.names {
            ids.extend(expand_installed(&installed, arg).map_err(|e| {
                Error::Resolve(format!("{e}; upgrade only converges installed packages"))
            })?);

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
    apply_goals(ctx, &repo_idx, &*store, goals, orphaned.len(), args.dry_run, args.force)
}

/// Plan a set of convergence goals and apply it: the half of an upgrade that
/// does not care where the pins came from.
///
/// `pkg offline upgrade` resolves against a hand-carried bundle rather than a
/// repo chain, but everything from here on -- the plan, the report, the
/// confirmation gate, the transaction, the triggers -- must be identical, or
/// the two paths would drift into answering the same question differently.
pub(crate) fn apply_goals(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    store: &dyn PayloadStore,
    goals: Vec<Goal>,
    held: usize,
    dry_run: bool,
    force: bool,
) -> Result<(), Error> {
    let mut engine = pkg_install::open(&ctx.state_root, repo_idx, store)
        .map_err(|e| Error::Install(e.to_string()))?;
    crate::common::verbose::log(
        1,
        format!(
            "goals: {} converge, {} remove, {held} held",
            goals.iter().filter(|g| matches!(g, Goal::Converge(_))).count(),
            goals.iter().filter(|g| matches!(g, Goal::Remove(_))).count(),
        ),
    );
    let plan = crate::common::verbose::timed("resolve + plan", || {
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
    if dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Upgrade, force, confirm::plan_has_changes(&plan))?;
    let result = engine
        .apply_with(plan, pkg_install::ApplyOptions { force, skip_triggers: false })
        .map_err(|e| Error::Install(e.to_string()))?;
    println!("{}", super::install::render_result(&result, ctx.json));
    crate::common::triggers::report(&result.triggers_run);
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
