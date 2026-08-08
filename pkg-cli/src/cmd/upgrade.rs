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
/// ### What's not in here (yet): asking without converging
///
/// There is no way to ask "are there updates?" short of building the whole
/// chain. `--dry-run` is a plan, not a query: it pays the full index build
/// (every repo's pins, sets, and one GET per pkg-meta -- ~5,500 requests
/// against Common) to answer a question that is usually "no". Nothing an
/// operator would run from a timer can afford that, so today there is no
/// update-available signal at all.
///
/// A cheap answer exists in the metadata already. `metadata/timestamp.json`
/// is 475 signed bytes carrying a monotonic version, and
/// `provisional_pins.json` is 4 KB (Base) / 25 KB (Common) and IS the
/// `name -> current N-V-R` map -- `docs/design/repo.md` says it exists so a
/// client can answer "what is current?" without parsing per-target hashes.
/// Diffing that against the installed set costs well under 60 KB for both
/// repos, and near zero when the timestamp version has not moved.
///
/// Proposed as `pkg check-update`, read-only, writing nothing, in two tiers:
///
/// - **Default (advisory).** Refresh the timestamp; if the version is
///   unchanged since the cached one, exit immediately. Otherwise fetch pins
///   and diff pinned N-V-R against installed. Zero pkg-meta fetches. Answers
///   "23 packages have moved."
/// - **`--exact`.** Build the full plan, dependency-complete, digest-identity
///   truth. Costs what `--dry-run` costs today.
///
/// Exit 0 for none / 100 for available (the `dnf check-update` convention),
/// plus `--json`. It must run unprivileged -- an operator's timer and a
/// desktop applet are the whole point -- which argues for
/// `pkg_state::open_readonly` and a cache directory it can actually write.
///
/// Two things the output has to carry beyond a count. Names no repo in the
/// chain pins are held, never dropped, so they are their own class rather
/// than silently absent. And once local pin overrides exist (see
/// `crate::common::repos`), pinned-below-current is a third class and the one
/// that rots a system quietly -- reporting it, ideally against the CVE feed,
/// is what keeps an override from becoming permanent by accident.
///
/// The tier-1 answer is a pin diff, so it is strictly advisory: convergence
/// is digest identity, and a same-N-V-R rebuild with different bytes would
/// not show up. Under the rebuild = N-V-R-only policy that is a non-case,
/// but the tiers differ in kind and `--exact` is the authoritative one.
///
/// The notification surface on top wants to stay boring: a systemd timer
/// (`Persistent=true` for machines that were asleep, `RandomizedDelaySec` so
/// a fleet does not stampede one repo server) running the query and writing
/// `/run/pkg/update-available.json`, which anything -- a motd drop-in, an
/// applet, a monitoring check -- reads as a plain file. Deliberately not a
/// daemon and not a D-Bus service: nothing here needs a resident process, and
/// the server stays a dumb static tree (`docs/design/repo.md`: no list or
/// search endpoint, so no push).
///
/// Blocked on the persistent metadata cache in `pkg-fetch-blob`'s
/// `tuf_client`. Without somewhere to keep the last-seen timestamp version,
/// the cheap tier has nothing to compare against and collapses into the
/// expensive one.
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
    if args.dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Upgrade, args.force, confirm::plan_has_changes(&plan))?;
    let result = engine
        .apply_with(
            plan,
            pkg_install::ApplyOptions { force: args.force, skip_triggers: false },
        )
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
