//! `pkg upgrade --to <FILE>`: converge onto one published build.
//!
//! A plain upgrade converges onto whatever the chain pins at the moment it
//! runs. A host that tests builds needs to land on the build it was told to
//! test, so this converges onto the entries of a pins file or an
//! `image.json` instead (see [`crate::common::upgrade_target`]) -- in one
//! transaction, each named `(name, subpkg)` at exactly the named payload
//! digest, whichever direction that moves it.
//!
//! The digests select; they confer nothing. Each manifest comes out of the
//! configured chain through the same verified reads a plain upgrade uses:
//! the entry's exact label from the current sets first, which answers every
//! entry when the build is the repos' current state, then from the history
//! of the names still missing; a build carrying the digest under another
//! label is accepted only when no repo serves the label itself. An entry no
//! configured repo serves is refused by name -- a silent skip, or a
//! different build of the same name, would leave the host reporting against
//! a build it is not running.
//!
//! What the file does not name is not this command's business. Installed
//! packages outside it are neither upgraded nor removed, and a plan that
//! would leave one of them with a require nothing satisfies is refused,
//! naming it, unless `--force`.
//!
//! Specification: `docs/design/image-testing.md`, "A host that updates in
//! place"; `docs/design/images.md`, `pins`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkg_format::Manifest;
use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, RepoIndex, ResolutionError, Selected};

use crate::cli::UpgradeArgs;
use crate::cmd::{Ctx, Error};
use crate::common::offline_pins::Entry;
use crate::common::upgrade_target::Target;
use crate::common::{build_chain, chain::RepoChain, payload_store_for, repo::Facet, verbose};

pub fn run(ctx: &Ctx, args: &UpgradeArgs, file: &Path) -> Result<(), Error> {
    run_at(ctx, args, file, Path::new("/"), Path::new("/proc"))
}

/// [`run`], landing the transaction under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn run_at(
    ctx: &Ctx,
    args: &UpgradeArgs,
    file: &Path,
    rootfs: &Path,
    proc_dir: &Path,
) -> Result<(), Error> {
    let target = Target::read(file)?;
    let chain = build_chain(ctx, false, Facet::Resolve)?;
    crate::common::NeedsNewer::of_chain(ctx, &chain).refuse()?;
    let located = locate(ctx, &chain, &target)?;

    let state =
        pkg_state::open_readonly(&ctx.state_root)?;
    let installed: Vec<Manifest> = state.list().map(|(_, m)| m.clone()).collect();
    drop(state);
    let named: BTreeSet<PackageId> = located.selected.iter().map(|s| s.id.clone()).collect();
    let untouched = installed
        .iter()
        .map(PackageId::from_manifest)
        .filter(|id| !named.contains(id))
        .collect::<BTreeSet<_>>()
        .len();
    let was_installed: BTreeSet<PackageId> =
        installed.iter().map(PackageId::from_manifest).collect();

    if !ctx.json {
        crate::common::progress::clear();
        println!("{}", summary_line(file, &target, &located, untouched));
    }
    let goals: Vec<Goal> = located
        .selected
        .iter()
        .cloned()
        .map(Goal::Converge)
        .collect();

    let index = &located.index;
    let vet = |plan: &pkg_install::Plan| vet_plan(plan, index, &installed, &named);
    // A build put these here, and nothing else asked for them: without a
    // root, the next `pkg autoremove` would take them back out. Rooted in
    // the same transaction that installs them.
    let fresh: Vec<String> = located
        .selected
        .iter()
        .filter(|s| !was_installed.contains(&s.id))
        .map(|s| s.id.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let after = || -> Result<serde_json::Map<String, serde_json::Value>, Error> {
        let converged = check_converged(ctx, &target.entries)?;
        let mut out = serde_json::Map::new();
        out.insert("target".into(), target_json(file, &target));
        out.insert("converged".into(), converged.into());
        out.insert("roots_added".into(), fresh.clone().into());
        Ok(out)
    };

    let mut plan_fields = serde_json::Map::new();
    plan_fields.insert("target".into(), target_json(file, &target));
    plan_fields.insert(
        "from_history".into(),
        located
            .from_history
            .iter()
            .map(super::install::sel_json)
            .collect::<Vec<_>>()
            .into(),
    );
    plan_fields.insert("untouched".into(), untouched.into());

    let store: Box<dyn PayloadStore + Sync> = payload_store_for(ctx)?;
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, index)?.trusting(&args.trust)?;
    super::upgrade::apply_goals_with(
        ctx,
        index,
        &manifests,
        &*store,
        goals,
        &super::upgrade::ApplyRun {
            held: 0,
            dry_run: args.dry_run,
            force: args.force,
            keep_staged: args.keep_staged,
            prefetch: true,
            rootfs: rootfs.to_path_buf(),
            proc_dir: proc_dir.to_path_buf(),
            vet: Some(&vet),
            plan_fields,
            after_apply: Some(&after),
            kind: "upgrade-to",
            roots: pkg_state::RootsEdit {
                add_packages: fresh.clone(),
                ..Default::default()
            },
            before_commit: Default::default(),
            context: None,
            op: crate::common::confirm::Op::Upgrade,
            untouchable: Default::default(),
            verify_pkg: true,
        },
    )?;
    if !args.dry_run && !ctx.json {
        println!(
            "converged onto {}: {} entr(ies) at their pinned digest",
            file.display(),
            target.entries.len()
        );
    }
    Ok(())
}

/// The index to resolve against and what each entry selected from it.
pub struct Located {
    /// The chain's shadowed current index, plus every selected manifest it
    /// did not already hold: a build from a lower repo the name-level shadow
    /// hides, or a superseded one out of history.
    pub index: RepoIndex,
    /// One per entry, in the file's order.
    pub selected: Vec<Selected>,
    /// The subset that only superseded history could answer.
    pub from_history: Vec<Selected>,
}

/// Find the manifest behind every entry, by payload digest.
///
/// The exact label the file states is looked up first in the chain's current
/// sets, in precedence order, from indexes the chain build has already paid
/// for -- so a build that equals the repos' current state costs nothing
/// beyond what a plain upgrade costs. History is read only for the names of
/// entries the current sets do not hold at their exact label, since reading
/// it at all is a several-MiB `archive.json` per repo plus a GET per build of
/// each name.
///
/// History is asked for the exact label before any digest-only match is
/// taken, current or superseded. A release bump often reproduces identical
/// bytes for one subpackage but not its siblings; relabelling that one onto
/// the current N-V-R would strand a sibling's `=` require on the old version.
/// The digest alone is accepted -- current first, then history -- only when
/// no repo serves the label any more, as after a GC.
pub fn locate(ctx: &Ctx, chain: &RepoChain, target: &Target) -> Result<Located, Error> {
    let p = verbose::phase(format!(
        "locate {} entr(ies) by digest",
        target.entries.len()
    ));
    let mut index = chain.shadowed_index();
    let mut selected: Vec<Option<Selected>> = Vec::with_capacity(target.entries.len());
    let mut missing: Vec<usize> = Vec::new();
    for (i, e) in target.entries.iter().enumerate() {
        match chain.repos.iter().find_map(|r| r.index.exact(&wanted(e))) {
            Some(m) => selected.push(Some(adopt(&mut index, m))),
            None => {
                selected.push(None);
                missing.push(i);
            }
        }
    }
    p.done_with(format!(
        "{} current, {} to look up in history",
        target.entries.len() - missing.len(),
        missing.len()
    ));

    let mut from_history = Vec::new();
    if !missing.is_empty() {
        let names: BTreeSet<String> = missing
            .iter()
            .map(|&i| target.entries[i].name.clone())
            .collect();
        let p = verbose::phase(format!("history of {} name(s)", names.len()));
        let history = crate::common::history_builds(ctx, Facet::Resolve, &names)?;
        let mut unserved = Vec::new();
        for &i in &missing {
            let want = wanted(&target.entries[i]);
            let current = || {
                chain
                    .repos
                    .iter()
                    .find_map(|r| r.index.by_digest(&want.id, &want.digest))
            };
            if let Some(m) = history.exact(&want) {
                let sel = adopt(&mut index, m);
                from_history.push(sel.clone());
                selected[i] = Some(sel);
            } else if let Some(m) = current() {
                selected[i] = Some(adopt(&mut index, m));
            } else if let Some(m) = history.by_digest(&want.id, &want.digest) {
                let sel = adopt(&mut index, m);
                from_history.push(sel.clone());
                selected[i] = Some(sel);
            } else {
                unserved.push(&target.entries[i]);
            }
        }
        p.done_with(format!("{} found", from_history.len()));
        if !unserved.is_empty() {
            return Err(Error::Resolve(refuse_unserved(&unserved)));
        }
    }
    Ok(Located {
        index,
        selected: selected.into_iter().flatten().collect(),
        from_history,
    })
}

fn wanted(e: &Entry) -> Selected {
    Selected::new(
        PackageId::new(&e.name, &e.subpkg),
        &e.version,
        e.release,
        &e.sha256,
    )
}

/// Put `m` in the resolution index unless it is already there, and select it.
fn adopt(index: &mut RepoIndex, m: &Manifest) -> Selected {
    let sel = Selected::from_manifest(m);
    if index.exact(&sel).is_none() {
        index.insert(m.clone());
    }
    sel
}

fn refuse_unserved(unserved: &[&Entry]) -> String {
    let mut out = format!(
        "{} entr(ies) name a digest no configured repo serves, current or superseded; \
         refusing rather than converging onto another build:",
        unserved.len()
    );
    for e in unserved {
        out.push_str(&format!(
            "\n  {}/{} {}-{} {}",
            e.name, e.subpkg, e.version, e.release, e.sha256
        ));
    }
    out
}

/// The caller's side of the plan: nothing the file does not name may move,
/// and nothing it does not name may be left broken.
///
/// Moving is refused outright. The resolver only reaches an installed package
/// the file does not name when a pinned entry requires a version of it that
/// is not installed, and the answer to that is a file that names it, not an
/// upgrade the build never had.
///
/// Breaking is the resolver's own question asked twice: resolve every
/// untouched installed package against the set as it is now and as the plan
/// leaves it, and report what fails only afterwards. A require that was
/// already unsatisfied is the system's problem, not this plan's.
pub fn vet_plan(
    plan: &pkg_install::Plan,
    index: &RepoIndex,
    installed: &[Manifest],
    named: &BTreeSet<PackageId>,
) -> Result<Vec<ResolutionError>, Error> {
    let moved: Vec<String> = plan
        .closure
        .upgrade
        .iter()
        .map(|(old, new)| (old, format!("{} {} -> {}", old.id, old.nvr(), new.nvr())))
        .chain(
            plan.closure
                .remove
                .iter()
                .map(|s| (s, format!("{} {} (remove)", s.id, s.nvr()))),
        )
        .filter(|(s, _)| !named.contains(&s.id))
        .map(|(_, line)| line)
        .collect();
    if !moved.is_empty() {
        return Err(Error::Resolve(format!(
            "the file does not name {} installed package(s) the plan would change; \
             a build that needs them changed has to name them:\n  {}",
            moved.len(),
            moved.join("\n  ")
        )));
    }
    if plan.closure.install.is_empty() && plan.closure.upgrade.is_empty() {
        return Ok(Vec::new());
    }

    let replaced: BTreeSet<(&PackageId, &str)> = plan
        .closure
        .upgrade
        .iter()
        .map(|(old, _)| (&old.id, old.digest.as_str()))
        .collect();
    let mut after: Vec<Manifest> = installed
        .iter()
        .filter(|m| {
            let id = PackageId::from_manifest(m);
            !replaced.contains(&(&id, m.payload.sha256.as_str()))
        })
        .cloned()
        .collect();
    for sel in plan
        .closure
        .install
        .iter()
        .chain(plan.closure.upgrade.iter().map(|(_, new)| new))
    {
        let m = index
            .exact(sel)
            .or_else(|| index.by_digest(&sel.id, &sel.digest))
            .ok_or_else(|| Error::Install(format!("{sel} is in the plan but not the index")))?;
        after.push(m.clone());
    }
    let keep: Vec<Goal> = installed
        .iter()
        .filter(|m| !named.contains(&PackageId::from_manifest(m)))
        .map(|m| Goal::Converge(Selected::from_manifest(m)))
        .collect();
    if keep.is_empty() {
        return Ok(Vec::new());
    }
    let p = verbose::phase(format!("check {} untouched package(s)", keep.len()));
    let before: BTreeSet<String> = unsatisfied(installed, &keep)
        .iter()
        .map(|e| e.to_string())
        .collect();
    let broken: Vec<ResolutionError> = unsatisfied(&after, &keep)
        .into_iter()
        .filter(|e| !before.contains(&e.to_string()))
        .collect();
    p.done_with(format!("{} newly unsatisfied", broken.len()));
    Ok(broken)
}

/// Every require the packages `keep` converges on leave unsatisfied within
/// `set` alone. The resolver's forced walk collects them instead of stopping
/// at the first; a goal it cannot place at all is reported the same way.
fn unsatisfied(set: &[Manifest], keep: &[Goal]) -> Vec<ResolutionError> {
    let idx = RepoIndex::from_manifests(set.iter().cloned());
    match pkg_resolve::from_repo(&idx).resolve_forced(keep) {
        Ok((_, relaxed)) => relaxed,
        Err(e) => vec![e],
    }
}

/// After the transaction: every entry installed at its digest, or an error
/// naming the ones that are not. The plan promised this; checking it costs a
/// read of the state the transaction just wrote.
fn check_converged(ctx: &Ctx, entries: &[Entry]) -> Result<usize, Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root)?;
    let mut have: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (_, m) in state.list() {
        have.entry((m.package.name.clone(), m.package.subpkg.clone()))
            .or_default()
            .insert(m.payload.sha256.clone());
    }
    let off: Vec<String> = entries
        .iter()
        .filter(|e| {
            !have
                .get(&(e.name.clone(), e.subpkg.clone()))
                .is_some_and(|d| d.contains(&e.sha256))
        })
        .map(|e| format!("{}/{} {}", e.name, e.subpkg, e.sha256))
        .collect();
    if !off.is_empty() {
        return Err(Error::Install(format!(
            "the transaction committed but {} entr(ies) are not at their pinned digest:\n  {}",
            off.len(),
            off.join("\n  ")
        )));
    }
    Ok(entries.len())
}

fn target_json(file: &Path, t: &Target) -> serde_json::Value {
    serde_json::json!({
        "file": file.display().to_string(),
        "format": t.format.as_str(),
        "entries": t.entries.len(),
        "composition": t.composition,
        "build_id": t.build_id,
    })
}

fn summary_line(file: &Path, t: &Target, located: &Located, untouched: usize) -> String {
    let build = match (&t.composition, &t.build_id) {
        (Some(c), Some(b)) => format!(", {c} build {b}"),
        (None, Some(b)) => format!(", build {b}"),
        _ => String::new(),
    };
    format!(
        "converging onto {} ({}, {} entr(ies){build}); {} from superseded history, \
         {untouched} installed package(s) it does not name left alone",
        file.display(),
        t.format.as_str(),
        t.entries.len(),
        located.from_history.len(),
    )
}
