use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::State;

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, collapse, payload_store_for};

/// Converge the installed set onto what the chain's pins name: identity by
/// payload digest, first pinning repo answers, a shed subpkg is removed.
pub fn run(ctx: &Ctx, args: UpgradeArgs) -> Result<(), Error> {
    if let Some(file) = &args.to {
        return super::upgrade_to::run(ctx, &args, file);
    }
    let chain = build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;
    let untouchable = if crate::common::is_self_upgrade(&args.names) {
        crate::common::self_upgrade_guard(&chain)?
    } else {
        crate::common::refuse_needs_newer(&chain.needs_newer_pkg())?;
        Default::default()
    };

    let state: State =
        pkg_state::open(&ctx.state_root)?;
    let UpgradeGoals {
        goals,
        orphaned,
        needs_newer,
        held_roots,
        skipped,
    } = upgrade_goals(
        &chain,
        &state,
        &args.names,
        &ctx.include_subpkgs,
        "upgrade only converges installed packages",
    )?;
    for s in &skipped {
        crate::common::progress::eprint_line(format_args!("note: {s}"));
    }
    report_orphaned(&orphaned, ctx.json);
    report_held_roots(&held_roots, ctx.json);
    let held_by_pin = crate::common::local_pins::held(
        &crate::common::local_pins::load_quiet(ctx)?,
        Some(state.list().map(|(id, _)| id.name.as_str()).collect()),
        crate::common::local_pins::below_full(&chain),
    );
    let held_report = crate::common::local_pins::report_held(&held_by_pin, ctx.json);
    if !held_report.is_empty() {
        crate::common::progress::clear();
        eprint!("{held_report}");
    }

    let repo_idx = chain.shadowed_index();
    let store: Box<dyn PayloadStore + Sync> = payload_store_for(ctx)?;
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?.trusting(&args.trust)?;
    let mut plan_fields = JsonFields::new();
    plan_fields.insert(
        "held_by_pin".into(),
        serde_json::to_value(&held_by_pin).unwrap_or_default(),
    );
    plan_fields.insert(
        "orphaned".into(),
        orphaned.iter().map(|id| id.to_string()).collect::<Vec<_>>().into(),
    );
    plan_fields.insert("held_roots".into(), held_roots.clone().into());
    plan_fields.insert("skipped".into(), skipped.into());
    apply_goals_with(
        ctx,
        &repo_idx,
        &manifests,
        &*store,
        goals,
        &ApplyRun {
            held: orphaned.len() + held_roots.len() + needs_newer.len(),
            dry_run: args.dry_run,
            force: args.force,
            keep_staged: args.keep_staged,
            // Online: the payloads cross a network, so pulling them
            // concurrently before extraction is the whole point.
            prefetch: true,
            plan_fields,
            untouchable,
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
pub(crate) fn prefetch_payloads<'a>(
    ctx: &Ctx,
    store: &'a (dyn PayloadStore + Sync),
    plan: &pkg_install::Plan,
) -> Result<Option<crate::common::store::StagedStore<&'a (dyn PayloadStore + Sync)>>, Error> {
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
    Ok(Some(crate::common::store::StagedStore {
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
    /// The history record's kind: the subcommand.
    pub kind: &'static str,
    /// Selection-root changes committed with the transaction.
    pub roots: pkg_state::RootsEdit,
    /// Handed to the apply once; see `pkg_install::ApplyOptions`.
    pub before_commit: std::cell::Cell<Option<pkg_install::BeforeCommit>>,
    /// Replaces the context `kind` would give, for fields only the caller
    /// knows (a rollback's target and pins).
    pub context: Option<pkg_state::TxnContext>,
    /// What the confirmation gate asks under.
    pub op: crate::common::confirm::Op,
    /// Names a plan must not install, upgrade or remove: what a self-upgrade
    /// cannot read. Refused outright, `--force` or not.
    pub untouchable: std::collections::BTreeMap<String, u32>,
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
            kind: "upgrade",
            roots: pkg_state::RootsEdit::default(),
            before_commit: std::cell::Cell::new(None),
            context: None,
            op: crate::common::confirm::Op::Upgrade,
            untouchable: Default::default(),
        }
    }
}

/// What a plan installs: fresh builds and the new side of each replacement.
pub(crate) fn planned_builds(plan: &pkg_install::Plan) -> impl Iterator<Item = &Selected> {
    plan.closure
        .install
        .iter()
        .chain(plan.closure.upgrade.iter().map(|(_, new)| new))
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
    .map_err(Error::from)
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
            .map_err(Error::from)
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
    refuse_untouched(&plan, &run.untouchable)?;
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
    // A rollback checks its own pin conflicts: it may undo an earlier
    // rollback's pins, which nothing else may walk past.
    if run.kind != "rollback" {
        crate::common::local_pins::load_quiet(ctx)?.refuse_moves(planned_builds(&plan))?;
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
    confirm::gate(ctx, run.op, force, confirm::plan_has_changes(&plan))?;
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
    let mut options = pkg_install::ApplyOptions {
        before_commit: run.before_commit.take(),
        ..crate::common::history::apply_options(run.kind, force, run.roots.clone())
    };
    if let Some(c) = &run.context {
        options.context = c.clone();
    }
    let busy = crate::common::progress::busy(format!("Applying {}", applying(run.op)));
    let result = engine
        .apply_with(plan, options)?;
    drop(engine);
    drop(busy);
    // The transaction is committed whatever the caller's check says, so its
    // result, triggers, history and reclaim all still happen; the check's
    // error is returned last.
    let (after, refused) = match run.after_apply.map(|f| f()) {
        Some(Ok(fields)) => (fields, None),
        Some(Err(e)) => (serde_json::Map::new(), Some(e)),
        None => (serde_json::Map::new(), None),
    };
    println!("{}", super::install::render_result_with(&result, ctx.json, &after));
    crate::common::triggers::report(&result.triggers_run);
    crate::common::history::after_commit(ctx, &result);
    // Only reached on a committed transaction: a dry run returned above, and a
    // failed apply short-circuited on `?`, leaving the staged bytes for the
    // retry that is about to want them.
    reclaim_staged(ctx, run.keep_staged);
    refused.map_or(Ok(()), Err)
}

/// What the line under a running transaction says it is applying.
fn applying(op: crate::common::confirm::Op) -> &'static str {
    use crate::common::confirm::Op;
    match op {
        Op::Install => "install",
        Op::Upgrade => "upgrade",
        Op::Remove => "removal",
        Op::Autoremove => "autoremove",
        Op::Repair => "repair",
        Op::Compose => "compose",
        Op::Rollback => "rollback",
    }
}

/// [`reclaim_staged`] without the stdout line, for a command whose operator
/// never asked for anything to be staged.
pub(crate) fn reclaim_staged_quietly(ctx: &Ctx) {
    let (dropped, freed) = reclaim_installed(&ctx.state_root);
    if dropped > 0 {
        crate::common::verbose::log(
            1,
            format!("reclaimed {dropped} staged package(s), {}", crate::common::units::bytes(freed)),
        );
    }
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

/// The goals an upgrade converges on, plus what it leaves alone: installed
/// names the chain no longer pins, and roots nothing can satisfy.
pub(crate) struct UpgradeGoals {
    pub goals: Vec<Goal>,
    pub orphaned: Vec<PackageId>,
    /// Installed subpkgs of names the chain publishes in a manifest schema
    /// this pkg cannot read, with that schema. Held whole, never converged in
    /// part.
    pub needs_newer: Vec<(PackageId, u32)>,
    pub held_roots: Vec<String>,
    /// One note per member of a named `+set` that is not converged.
    pub skipped: Vec<String>,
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
    let installed = crate::common::subpkg::installed_ids(state);
    let mut skipped = Vec::new();
    // Bare upgrade converges every installed package; a scoped upgrade
    // converges the named ones, which must already be installed (upgrade
    // touches installed packages only -- it never installs a fresh name).
    let target_ids: Vec<PackageId> = if names.is_empty() {
        installed.iter().cloned().collect()
    } else {
        // A bare name means the package, not one guessed subpkg of it.
        // Defaulting to <name>/bin refused linux-kernel-stable, whose
        // installed subpkgs are boot, data and mod.
        let refuse = |e: String| Error::Resolve(format!("{e}; {refusal}"));
        let (ids, notes) = crate::common::sets::select_installed(&installed, names, Some(chain), refuse)?;
        skipped.extend(notes);
        ids
    };

    // Classify: a package with a pin converges; one whose name the chain no
    // longer pins is either a shed subpkg (removed) or fully orphaned (held).
    let mut orphaned: Vec<PackageId> = Vec::new();
    let mut needs_newer: Vec<(PackageId, u32)> = Vec::new();
    let mut goals: Vec<Goal> = Vec::new();
    for id in &target_ids {
        // Before the pin: converging the subpkgs this pkg can read would skew
        // them against the ones it cannot.
        if let Some(schema) = chain.needs_schema(&id.name) {
            needs_newer.push((id.clone(), schema));
            continue;
        }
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
        needs_newer,
        held_roots,
        skipped,
    })
}

/// Packages no repo in the chain pins any more. They are held, not removed:
/// no pin means no answer, and guessing one is how a system silently loses a
/// package that merely moved between repos.
/// Under --json these ride in the plan document instead.
fn report_orphaned(orphaned: &[PackageId], json: bool) {
    if orphaned.is_empty() || json {
        return;
    }
    crate::common::progress::clear();
    let names: Vec<String> = orphaned.iter().map(|id| id.to_string()).collect();
    println!(
        "held (no repo in the chain pins these): {}",
        names.join(", ")
    );
}

/// Refuse a plan that installs, upgrades or removes any of `untouchable`.
pub(crate) fn refuse_untouched(
    plan: &pkg_install::Plan,
    untouchable: &std::collections::BTreeMap<String, u32>,
) -> Result<(), Error> {
    let touched: std::collections::BTreeMap<String, u32> = planned_builds(plan)
        .map(|s| &s.id)
        .chain(plan.closure.remove.iter().map(|s| &s.id))
        .filter_map(|id| untouchable.get(&id.name).map(|schema| (id.name.clone(), *schema)))
        .collect();
    if touched.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = touched.keys().map(String::as_str).collect();
    Err(Error::Resolve(format!(
        "upgrading pkg would also change {}, published in a manifest schema newer than this pkg reads \
         (up to {}); nothing was changed. Install a newer pkg by hand",
        names.join(", "),
        pkg_format::SCHEMA
    )))
}

/// Selection roots a bare upgrade could not expand. Held like an orphan, and
/// never a reason to stop: the rest of the roots still converge.
fn report_held_roots(held: &[String], json: bool) {
    if held.is_empty() || json {
        return;
    }
    crate::common::progress::clear();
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
    fn manifest(name: &str, subpkg: &str, version: &str, sha: &str) -> pkg_format::Manifest {
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef { algorithm: "tar.zst".into(), sha256: sha.into(), size: 0 },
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
        }
    }

    // foo 2 ships bin in a schema this pkg cannot read and lib in one it can.
    // Converging lib alone would leave foo split across two releases, so every
    // installed foo subpkg is held, and reported with the schema; bar, which
    // this pkg reads, converges as usual.
    #[test]
    fn a_name_published_in_a_newer_schema_is_held_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let installed = [
            manifest("foo", "bin", "1", &"a1".repeat(32)),
            manifest("foo", "lib", "1", &"a2".repeat(32)),
            manifest("bar", "bin", "1", &"b1".repeat(32)),
        ];
        let mut state = pkg_state::open(tmp.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        for m in &installed {
            tx.add(m.clone()).unwrap();
        }
        tx.commit().unwrap();

        let index = pkg_resolve::RepoIndex::from_manifests(vec![
            manifest("foo", "lib", "2", &"c2".repeat(32)),
            manifest("bar", "bin", "2", &"d1".repeat(32)),
        ]);
        let pins = [("foo", "2"), ("bar", "2")].iter().map(|(n, v)| (n.to_string(), (v.to_string(), 1))).collect();
        let mut incomplete = crate::common::chain::Incomplete::new();
        incomplete.insert("foo".to_string(), Some(2));
        let chain = crate::common::chain::RepoChain::new(vec![crate::common::chain::ChainRepo {
            name: "Common".into(),
            index,
            pins,
            sets: Default::default(),
            stream: None,
            incomplete,
        }]);

        let got = upgrade_goals(&chain, &state, &[], &[], "").unwrap();
        assert_eq!(
            got.needs_newer,
            vec![(PackageId::new("foo", "bin"), 2), (PackageId::new("foo", "lib"), 2)]
        );
        assert!(got.orphaned.is_empty(), "{:?}", got.orphaned);
        assert!(
            matches!(got.goals.as_slice(), [Goal::Converge(s)] if s.id == PackageId::new("bar", "bin")),
            "only bar is converged: {:?}",
            got.goals
        );
    }

    fn sel(name: &str, subpkg: &str) -> pkg_resolve::Selected {
        pkg_resolve::Selected::from_manifest(&manifest(name, subpkg, "2", &"e1".repeat(32)))
    }

    fn plan(closure: pkg_resolve::Closure) -> pkg_install::Plan {
        pkg_install::Plan { closure, fetches: vec![], gc_checks: vec![], estimated_disk: 0, relaxed: vec![] }
    }

    // A self-upgrade may change nothing pkg cannot read: not as an install,
    // an upgrade's new side, or a removal. --force has no say here.
    #[test]
    fn a_plan_touching_an_untouchable_name_is_refused_every_way() {
        let untouchable: std::collections::BTreeMap<String, u32> = [("foo".to_string(), 2)].into_iter().collect();
        let empty = plan(Default::default());
        assert!(refuse_untouched(&empty, &untouchable).is_ok());
        let only_pkg = plan(pkg_resolve::Closure { install: vec![sel("pkg", "bin")], ..Default::default() });
        assert!(refuse_untouched(&only_pkg, &untouchable).is_ok());
        for closure in [
            pkg_resolve::Closure { install: vec![sel("foo", "lib")], ..Default::default() },
            pkg_resolve::Closure { upgrade: vec![(sel("bar", "bin"), sel("foo", "lib"))], ..Default::default() },
            pkg_resolve::Closure { remove: vec![sel("foo", "doc")], ..Default::default() },
        ] {
            let err = refuse_untouched(&plan(closure), &untouchable).unwrap_err().to_string();
            assert!(err.contains("foo") && err.contains("nothing was changed"), "{err}");
        }
        assert!(refuse_untouched(&plan(Default::default()), &Default::default()).is_ok());
    }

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
