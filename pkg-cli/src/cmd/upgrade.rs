use std::collections::BTreeSet;

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, collapse, payload_store_for, subpkg::expand_installed};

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
    if let Some(file) = &args.to {
        return super::upgrade_to::run(ctx, &args, file);
    }
    let chain = build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;

    let state: State =
        pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let UpgradeGoals {
        goals,
        orphaned,
        held_roots,
    } = upgrade_goals(
        &chain,
        &state,
        &args.names,
        &ctx.include_subpkgs,
        "upgrade only converges installed packages",
    )?;
    report_orphaned(&orphaned, ctx.json);
    report_held_roots(&held_roots, ctx.json);

    let repo_idx = chain.shadowed_index();
    let store: Box<dyn PayloadStore + Sync> = payload_store_for(ctx)?;
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?;
    let mut plan_fields = JsonFields::new();
    plan_fields.insert(
        "orphaned".into(),
        orphaned.iter().map(|id| id.to_string()).collect::<Vec<_>>().into(),
    );
    plan_fields.insert("held_roots".into(), held_roots.clone().into());
    apply_goals_with(
        ctx,
        &repo_idx,
        &manifests,
        &*store,
        goals,
        &ApplyRun {
            held: orphaned.len() + held_roots.len(),
            dry_run: args.dry_run,
            force: args.force,
            keep_staged: args.keep_staged,
            // Online: the payloads cross a network, so pulling them
            // concurrently before extraction is the whole point.
            prefetch: true,
            plan_fields,
            ..ApplyRun::default()
        },
    )
}

/// Stage every payload the plan will extract, [`FETCH_STREAMS`](super::stage_update::FETCH_STREAMS) at a time,
/// and hand back a store that reads them off disk.
///
/// `Ok(None)` when there is nothing worth doing -- a plan with one fetch or
/// none gains nothing from concurrency and should not pay the disk round
/// trip. A staging failure is NOT fatal: the bytes are still reachable
/// through the original store, so apply proceeds and fetches them the old
/// way rather than failing a transaction over an optimization.
fn prefetch_payloads<'a>(
    ctx: &Ctx,
    store: &'a (dyn PayloadStore + Sync),
    plan: &pkg_install::Plan,
) -> Result<Option<crate::common::store::PrefetchedStore<'a>>, Error> {
    use crate::common::{cache, units, verbose};
    if plan.fetches.len() < 2 {
        return Ok(None);
    }
    let dir = cache::blobs_dir(&ctx.state_root);
    let missing: Vec<(String, u64)> = plan
        .fetches
        .iter()
        .filter(|f| !super::stage_update::is_staged(&dir, &f.data_sha256))
        .map(|f| (f.data_sha256.clone(), f.data_size))
        .collect();
    if missing.is_empty() {
        return Ok(None);
    }
    let p = verbose::phase(format!(
        "prefetch {} payload(s), {} stream(s)",
        missing.len(),
        super::stage_update::FETCH_STREAMS
    ));
    match super::stage_update::stage_all(store, &dir, &missing) {
        Ok((n, bytes)) => {
            p.done_with(format!("{n} package(s), {}", units::bytes(bytes)));
        }
        Err(e) => {
            // Whatever finished is still staged and will be used; the rest is
            // fetched by apply. Worth a line -- a silent fallback to the slow
            // path is exactly the kind of regression nobody notices.
            p.done_with(format!("incomplete: {e}; apply will fetch the rest"));
        }
    }
    Ok(Some(crate::common::store::PrefetchedStore {
        staged: crate::common::store::FilesystemStore { dir },
        fallback: store,
    }))
}

/// Drop staged blobs whose bytes are now installed.
///
/// Reached only after `apply_goals` returned `Ok`, which means the metadata
/// commit happened and the closure's payloads are on disk. At that point a
/// staged blob holding one of those payloads is the same bytes stored twice
/// and will never be read again; leaving them is how the cache grows until
/// someone remembers `stage-update --prune`.
///
/// Keyed on what is installed rather than on what this transaction fetched,
/// which is both simpler and stricter: it also reclaims blobs left behind by
/// an earlier run that staged more than it ended up applying. A failed apply
/// returns early via `?` and reaches none of this, so bytes stay staged for
/// the retry -- the moment they are most wanted. Trigger failures are not
/// apply failures; the transaction has committed and the payloads are
/// installed either way.
fn reclaim_staged(ctx: &Ctx, keep: bool) {
    use crate::common::{units, verbose};
    if keep {
        verbose::log(1, "keeping staged payloads (--keep-staged)");
        return;
    }
    let (dropped, freed) = reclaim_installed(&ctx.state_root);
    if dropped == 0 {
        return;
    }
    verbose::log(
        1,
        format!("reclaimed {dropped} staged package(s), {}", units::bytes(freed)),
    );
    // Worth one line even though it is the default: a cache quietly emptying
    // itself is the kind of thing that reads as a bug to whoever is watching
    // disk usage.
    if !ctx.json {
        println!(
            "reclaimed {dropped} staged package(s), freed {} (--keep-staged to retain)",
            units::bytes(freed)
        );
    }
}

/// Plan a set of convergence goals and apply it: the half of an upgrade that
/// does not care where the pins came from.
///
/// `pkg offline upgrade` resolves against a hand-carried bundle rather than a
/// repo chain, but everything from here on -- the plan, the report, the
/// confirmation gate, the transaction, the triggers, the staged-blob reclaim
/// -- must be identical, or the two paths would drift into answering the same
/// question differently.
///
/// The reclaim lives here rather than in each caller for exactly that reason.
/// It is keyed on what ends up installed, not on where the bytes came from, so
/// an offline apply correctly reclaims blobs an earlier online `stage-update`
/// left behind: those payloads are now on disk, and the staged copies are the
/// same bytes twice over regardless of which store served them.
pub(crate) fn apply_goals(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    manifests: &dyn pkg_install::ManifestSource,
    store: &(dyn PayloadStore + Sync),
    goals: Vec<Goal>,
    held: usize,
    dry_run: bool,
    force: bool,
    keep_staged: bool,
    prefetch: bool,
) -> Result<(), Error> {
    apply_goals_with(
        ctx,
        repo_idx,
        manifests,
        store,
        goals,
        &ApplyRun {
            held,
            dry_run,
            force,
            keep_staged,
            prefetch,
            ..ApplyRun::default()
        },
    )
}

pub(crate) type JsonFields = serde_json::Map<String, serde_json::Value>;
pub(crate) type VetFn<'a> =
    dyn Fn(&pkg_install::Plan) -> Result<Vec<pkg_resolve::ResolutionError>, Error> + 'a;
pub(crate) type AfterApplyFn<'a> = dyn Fn() -> Result<JsonFields, Error> + 'a;

/// How [`apply_goals_with`] runs, beyond the goals themselves.
///
/// The hooks are for a caller whose own policy sits on top of the shared
/// plan-and-apply: `pkg upgrade --to` refuses a plan that would break a
/// package it was told to leave alone, and reports which build it converged
/// to. They add to what every caller gets, never replace it, so the plan
/// and the transaction stay the one path.
pub(crate) struct ApplyRun<'a> {
    pub held: usize,
    pub dry_run: bool,
    pub force: bool,
    pub keep_staged: bool,
    pub prefetch: bool,
    /// Where the transaction lands. `/` and `/proc` outside of tests.
    pub rootfs: std::path::PathBuf,
    pub proc_dir: std::path::PathBuf,
    /// Refusals of the caller's own, found in the resolved plan. Refused
    /// outright unless `force`, which records them on `Plan.relaxed` so they
    /// are reported with everything else force gave up.
    pub vet: Option<&'a VetFn<'a>>,
    /// Fields added to the plan document under `--json`.
    pub plan_fields: JsonFields,
    /// Run after a committed transaction, before its result is printed; the
    /// fields it returns are added to the `tx-result` document.
    pub after_apply: Option<&'a AfterApplyFn<'a>>,
}

impl Default for ApplyRun<'_> {
    fn default() -> Self {
        Self {
            held: 0,
            dry_run: false,
            force: false,
            keep_staged: false,
            prefetch: false,
            rootfs: "/".into(),
            proc_dir: "/proc".into(),
            vet: None,
            plan_fields: serde_json::Map::new(),
            after_apply: None,
        }
    }
}

fn open_engine<'r, 's>(
    ctx: &Ctx,
    repo_idx: &'r pkg_resolve::RepoIndex,
    manifests: &'r dyn pkg_install::ManifestSource,
    store: &'s (dyn PayloadStore + Sync),
    run: &ApplyRun<'_>,
) -> Result<pkg_install::Engine<'r, 's>, Error> {
    pkg_install::Engine::open_full(
        &ctx.state_root,
        repo_idx,
        manifests,
        store,
        run.rootfs.clone(),
        run.proc_dir.clone(),
    )
    .map_err(|e| Error::Install(e.to_string()))
}

/// [`apply_goals`], with the hooks and target of [`ApplyRun`].
pub(crate) fn apply_goals_with(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    manifests: &dyn pkg_install::ManifestSource,
    store: &(dyn PayloadStore + Sync),
    goals: Vec<Goal>,
    run: &ApplyRun<'_>,
) -> Result<(), Error> {
    let (held, force) = (run.held, run.force);
    let engine = open_engine(ctx, repo_idx, manifests, store, run)?;
    crate::common::verbose::log(
        1,
        format!(
            "goals: {} install, {} converge, {} remove, {held} held",
            goals.iter().filter(|g| matches!(g, Goal::Install(_))).count(),
            goals.iter().filter(|g| matches!(g, Goal::Converge(_))).count(),
            goals.iter().filter(|g| matches!(g, Goal::Remove(_))).count(),
        ),
    );
    let mut plan = crate::common::verbose::timed("resolve + plan", || {
        engine
            .plan_with(&goals, pkg_install::PlanOptions { force })
            .map_err(|e| Error::Install(e.to_string()))
    })?;
    drop(engine);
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
    if let Some(vet) = run.vet {
        let refused = vet(&plan)?;
        if !refused.is_empty() && !force {
            let lines: Vec<String> = refused.iter().map(|e| format!("\n  {e}")).collect();
            return Err(Error::Resolve(format!(
                "refusing a plan that would break {} installed package(s) it does not \
                 name (--force to proceed anyway):{}",
                refused.len(),
                lines.concat()
            )));
        }
        plan.relaxed.extend(refused);
    }
    super::install::print_plan_with(
        &plan,
        ctx.json,
        collapse::package_level(ctx.collapse)?,
        &run.plan_fields,
    );
    if run.dry_run {
        return Ok(());
    }
    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Upgrade, force, confirm::plan_has_changes(&plan))?;
    super::stage_update::expect_unstaged(ctx, &plan.fetches);
    // Pull the payloads concurrently before extraction, rather than letting
    // apply pull each one as it reaches it. Serialized behind extraction, a
    // measured upgrade spent 175s of 207s downloading and 104s of that on a
    // single blob while 17 others waited; the link gives more in aggregate
    // than one flow does (repo-server's mirror pushes over 16 for the same
    // reason). The bytes are the ones the plan already committed to fetching,
    // so this costs no extra transfer -- only the disk to hold them until
    // `reclaim_staged` below drops the ones that end up installed.
    let staged = run
        .prefetch
        .then(|| prefetch_payloads(ctx, store, &plan))
        .transpose()?
        .flatten();
    let store: &(dyn PayloadStore + Sync) = match &staged {
        Some(s) => s,
        None => store,
    };
    let mut engine = open_engine(ctx, repo_idx, manifests, store, run)?;
    let result = engine
        .apply_with(plan, pkg_install::ApplyOptions { force, ..Default::default() })
        .map_err(|e| Error::Install(e.to_string()))?;
    drop(engine);
    let after = match run.after_apply {
        Some(f) => f()?,
        None => serde_json::Map::new(),
    };
    println!("{}", super::install::render_result_with(&result, ctx.json, &after));
    crate::common::triggers::report(&result.triggers_run);
    // Only reached on a committed transaction: a dry run returned above, and a
    // failed apply short-circuited on `?`, leaving the staged bytes for the
    // retry that is about to want them.
    reclaim_staged(ctx, run.keep_staged);
    Ok(())
}

/// Staged blobs whose bytes are now installed, dropped. Split out from
/// [`reclaim_staged`] so the rule -- keyed on the installed set, not on what
/// one transaction happened to fetch -- is testable without an apply, which
/// `pkg upgrade` cannot do against anything but the live filesystem.
fn reclaim_installed(state_root: &std::path::Path) -> (usize, u64) {
    let Ok(state) = pkg_state::open_readonly(state_root) else {
        return (0, 0);
    };
    let installed: Vec<String> =
        state.list().map(|(_, m)| m.payload.sha256.clone()).collect();
    crate::common::cache::drop_staged(state_root, &installed)
}

/// Packages no repo in the chain pins any more. They are held, not removed:
/// no pin means no answer, and guessing one is how a system silently loses a
/// package that merely moved between repos.
/// Under --json these ride in the plan document instead.
/// The goals an upgrade converges on, plus what it leaves alone: installed
/// names the chain no longer pins, and roots nothing can satisfy.
pub(crate) struct UpgradeGoals {
    pub goals: Vec<Goal>,
    pub orphaned: Vec<PackageId>,
    pub held_roots: Vec<String>,
}

/// Build `pkg upgrade`'s goal list. `names` scopes it to installed packages
/// (name or name/subpkg); an unknown name is an error ending in `refusal`.
/// Shared with stage-update so the staged set is the set upgrade will need.
pub(crate) fn upgrade_goals(
    chain: &crate::common::chain::RepoChain,
    state: &State,
    names: &[String],
    include_subpkgs: &[String],
    refusal: &str,
) -> Result<UpgradeGoals, Error> {
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    // Bare upgrade converges every installed package; a scoped upgrade
    // converges the named ones, which must already be installed (upgrade
    // touches installed packages only -- it never installs a fresh name).
    let target_ids: Vec<PackageId> = if names.is_empty() {
        installed.iter().cloned().collect()
    } else {
        // A bare name means the package, not one guessed subpkg of it.
        // Defaulting to <name>/bin refused linux-kernel-stable, whose
        // installed subpkgs are boot, data and mod.
        let mut ids: Vec<PackageId> = Vec::new();
        for arg in names {
            ids.extend(
                expand_installed(&installed, arg)
                    .map_err(|e| Error::Resolve(format!("{e}; {refusal}")))?,
            );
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
                // the pinned build WITHOUT it. No subpkgs at all, or an index
                // that dropped a manifest of this name, is a reason to hold.
                if chain.subpkgs_of(&id.name).is_empty() || chain.incomplete(&id.name) {
                    orphaned.push(id.clone());
                } else {
                    goals.push(Goal::Remove(id.clone()));
                }
            }
        }
    }

    // A bare upgrade is also the install side of converge
    // (docs/design/package-sets.md): what the re-expanded roots want and
    // nothing installed is. A scoped upgrade never installs a fresh name.
    let mut held_roots = Vec::new();
    if names.is_empty() {
        let wanted =
            crate::common::roots::wanted_missing(state.roots(), chain, &installed, include_subpkgs);
        goals.extend(wanted.goals);
        held_roots = wanted.held;
    }
    Ok(UpgradeGoals {
        goals,
        orphaned,
        held_roots,
    })
}

fn report_orphaned(orphaned: &[PackageId], json: bool) {
    if orphaned.is_empty() || json {
        return;
    }
    let names: Vec<String> = orphaned.iter().map(|id| id.to_string()).collect();
    println!(
        "held (no repo in the chain pins these): {}",
        names.join(", ")
    );
}

/// Selection roots a bare upgrade could not expand. Held like an orphan, and
/// never a reason to stop: the rest of the roots still converge.
fn report_held_roots(held: &[String], json: bool) {
    if held.is_empty() || json {
        return;
    }
    println!("held (selection roots the chain cannot answer): {}", held.join(", "));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::cache;

    fn stage_blob(state_root: &std::path::Path, sha: &str, body: &[u8]) {
        let p = repo_layout::data_path(&cache::blobs_dir(state_root), sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn install(state_root: &std::path::Path, name: &str, sha: &str) {
        let mut m = pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: sha.into(),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        m.package.arch = "x86_64".into();
        let mut state = pkg_state::open(state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m.clone()).unwrap();
        tx.commit().unwrap();
    }

    // The rule is "staged bytes that are now installed are duplicates", not
    // "whatever this transaction fetched" -- so a blob left over from an
    // earlier run that staged more than it applied is reclaimed too, while a
    // blob for something not installed is left alone.
    #[test]
    fn reclaims_installed_digests_and_leaves_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let installed_sha = "aa".repeat(32);
        let pending_sha = "bb".repeat(32);
        stage_blob(root, &installed_sha, b"now installed");
        stage_blob(root, &pending_sha, b"not installed!");
        install(root, "grep", &installed_sha);

        let (dropped, freed) = reclaim_installed(root);
        assert_eq!((dropped, freed), (1, 13));
        assert!(
            !repo_layout::data_path(&cache::blobs_dir(root), &installed_sha)
                .unwrap()
                .is_file()
        );
        assert!(
            repo_layout::data_path(&cache::blobs_dir(root), &pending_sha)
                .unwrap()
                .is_file(),
            "a blob for something not installed is still wanted"
        );
    }

    #[test]
    fn reclaiming_an_empty_cache_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        install(tmp.path(), "grep", &"cc".repeat(32));
        assert_eq!(reclaim_installed(tmp.path()), (0, 0));
    }

    #[test]
    fn reclaiming_without_a_state_root_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(reclaim_installed(&tmp.path().join("nope")), (0, 0));
    }

    #[test]
    fn reclaiming_from_an_unreadable_state_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("installed"), b"not a directory").unwrap();
        assert!(pkg_state::open_readonly(tmp.path()).is_err(), "the error branch is not reached");
        assert_eq!(reclaim_installed(tmp.path()), (0, 0));
    }
}
