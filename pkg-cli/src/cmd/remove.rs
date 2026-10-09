use std::collections::BTreeSet;

use pkg_format::Manifest;
use pkg_resolve::{Goal, PackageId};

use crate::cli::RemoveArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, store::FilesystemStore, subpkg::expand_installed, verbose};

pub fn run(ctx: &Ctx, args: RemoveArgs) -> Result<(), Error> {
    run_at(ctx, args, std::path::Path::new("/"), std::path::Path::new("/proc"))
}

/// [`run`], landing the transaction under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn run_at(
    ctx: &Ctx,
    args: RemoveArgs,
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
) -> Result<(), Error> {
    // A `+name` argument drops a *set root*, not an installed package: its
    // members that no other root reaches become removal candidates on the same
    // converge. A bare name removes the package (every installed subpkg) and
    // drops it as an explicit root.
    let mut set_names: Vec<String> = Vec::new();
    let mut pkg_names: Vec<String> = Vec::new();
    for name in &args.names {
        match crate::common::sets::set_ref(name)? {
            Some(s) => set_names.push(s.to_string()),
            None => pkg_names.push(name.clone()),
        }
    }

    // The root set the converge will run against once the requested drops
    // apply -- computed in memory so a dry run previews without persisting.
    let (original_roots, installed) = {
        let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
        let installed = crate::common::subpkg::installed_ids(&state);
        (state.roots().clone(), installed)
    };
    let mut effective_roots = original_roots.clone();
    for s in &set_names {
        effective_roots.remove_set(s);
    }

    // A named root nothing installed answers to is dropped, not refused: it is
    // the only handle on a dangling root, which a bare upgrade would reinstall.
    let (pkg_roots, targets): (Vec<String>, Vec<String>) = pkg_names
        .iter()
        .cloned()
        .partition(|n| effective_roots.contains_package(n) && expand_installed(&installed, n).is_err());
    // Every root the removal empties goes, not just the names typed: a
    // `vim/enhanced` root outliving `pkg remove vim`, or the root of a
    // dependent --cascade took, would be reinstalled by the next upgrade.
    // Computed from the plan, so the drops commit with the removal.
    let roots_for = |removed: &BTreeSet<PackageId>| {
        let remaining: BTreeSet<PackageId> = installed.difference(removed).cloned().collect();
        let mut drop = pkg_roots.clone();
        drop.extend(crate::common::roots::emptied_package_roots(
            &effective_roots,
            removed,
            &remaining,
        ));
        drop.sort();
        drop.dedup();
        pkg_state::RootsEdit {
            remove_packages: drop,
            remove_sets: set_names.clone(),
            ..Default::default()
        }
    };
    let removed = if targets.is_empty() {
        BTreeSet::new()
    } else {
        remove_packages(ctx, &args, &targets, rootfs, proc_dir, &roots_for)?
    };
    let edit = roots_for(&removed);
    if targets.is_empty() && !args.dry_run && !edit.is_empty() {
        let mut state =
            pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
        state
            .update_roots_with(crate::common::history::context("remove"), |r| edit.apply(r))
            .map_err(|e| Error::State(e.to_string()))?;
        crate::common::history::prune(ctx);
    }
    for s in &set_names {
        if !original_roots.contains_set(s) {
            eprintln!("+{s} was not a selection root");
        }
    }
    for p in &edit.remove_packages {
        effective_roots.remove_package(p);
    }
    if !edit.remove_packages.is_empty() {
        let verb = if args.dry_run { "would drop" } else { "dropped" };
        eprintln!("{verb} selection root(s): {}", edit.remove_packages.join(", "));
    }

    // Dropping a set root takes what the set pulled in and nothing else
    // needs. A plain package removal deliberately does not prune (that is a
    // separate follow-on), so the sweep runs only when a set root moved.
    if !set_names.is_empty() {
        super::autoremove::set_drop_at(
            ctx,
            &set_names,
            &effective_roots,
            args.dry_run,
            args.force,
            rootfs,
            proc_dir,
        )?;
    }
    Ok(())
}

/// The original package-removal flow: expand each name to its installed
/// subpkgs, optionally grow the reverse-dep closure, and apply. Returns what
/// the plan removes, which under `--dry-run` is what it would remove.
fn remove_packages(
    ctx: &Ctx,
    args: &RemoveArgs,
    names: &[String],
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
    roots_for: &RootsFor<'_>,
) -> Result<BTreeSet<PackageId>, Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let manifests: Vec<(PackageId, Manifest)> = state
        .list()
        .map(|(id, m)| (PackageId::new(id.name.clone(), id.subpkg.clone()), m.clone()))
        .collect();
    let installed = crate::common::subpkg::installed_ids(&state);
    let mut targets: BTreeSet<PackageId> = BTreeSet::new();
    for name in names {
        targets.extend(expand_installed(&installed, name).map_err(Error::State)?);
    }
    if args.cascade {
        let p = verbose::phase(format!("reverse-dep closure of {} target(s)", targets.len()));
        targets = reverse_dep_closure(&manifests, targets);
        p.done_with(format!("{} target(s)", targets.len()));
    }
    let goals: Vec<Goal> = targets.into_iter().map(Goal::Remove).collect();
    for g in &goals {
        verbose::log(3, format!("goal: {}", super::install::goal_label(g)));
    }
    drop(state);
    apply_removal(
        ctx,
        &goals,
        &Removal {
            force: args.force,
            dry_run: args.dry_run,
            op: crate::common::confirm::Op::Remove,
            noun: "removal",
            rootfs,
            proc_dir,
            kind: "remove",
            roots: Some(roots_for),
        },
    )
}

/// The selection-root changes a removal commits, given what its plan removes.
pub(crate) type RootsFor<'a> = dyn Fn(&BTreeSet<PackageId>) -> pkg_state::RootsEdit + 'a;

/// How [`apply_removal`] runs: the confirmation it asks under, and what the
/// gc refusal calls the operation.
pub(crate) struct Removal<'a> {
    pub force: bool,
    pub dry_run: bool,
    pub op: crate::common::confirm::Op,
    pub noun: &'a str,
    pub rootfs: &'a std::path::Path,
    pub proc_dir: &'a std::path::Path,
    /// The history record's kind: the subcommand.
    pub kind: &'a str,
    pub roots: Option<&'a RootsFor<'a>>,
}

/// Plan, gate and apply a set of removal goals. Returns what the plan removes,
/// which under `dry_run` is what it would remove.
pub(crate) fn apply_removal(
    ctx: &Ctx,
    goals: &[Goal],
    run: &Removal<'_>,
) -> Result<BTreeSet<PackageId>, Error> {
    let p = verbose::phase(format!("repo local {} (full history)", ctx.repo_dir.display()));
    let repo_idx = repo::load(&ctx.repo_dir, repo::Facet::Resolve)?;
    p.done_with(format!("{} ids", repo_idx.ids().count()));
    let store = FilesystemStore {
        dir: ctx.payload_dir.clone(),
    };
    let manifests = crate::common::full_manifests::FullManifests::new(ctx, &repo_idx)?;
    let mut engine = pkg_install::Engine::open_full(
        &ctx.state_root,
        &repo_idx,
        &manifests,
        &store,
        run.rootfs.to_path_buf(),
        run.proc_dir.to_path_buf(),
    )
    .map_err(|e| Error::Install(e.to_string()))?;
    let p = verbose::phase("resolve + plan");
    let plan = engine
        .plan_with(goals, pkg_install::PlanOptions { force: run.force })
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(super::install::plan_detail(&plan));
    super::install::log_plan_items(&plan);
    super::install::print_plan(&plan, ctx.json, crate::common::collapse::package_level(ctx.collapse)?);
    // A dry run shows what would block (the printed plan lists it) rather
    // than refusing: unprivileged, /proc is never fully readable, and a
    // preview that always fails previews nothing.
    if run.dry_run {
        return Ok(plan.closure.remove.iter().map(|s| s.id.clone()).collect());
    }
    if !plan.gc_checks.is_empty() && !run.force {
        return Err(Error::Install(format!(
            "{} blocked by {} gc check(s); re-run with --force to override:{}",
            run.noun,
            plan.gc_checks.len(),
            pkg_install::describe_blockers(&plan.gc_checks)
        )));
    }
    let changes = crate::common::confirm::plan_has_changes(&plan);
    crate::common::confirm::gate(ctx, run.op, run.force, changes)?;
    let planned: BTreeSet<PackageId> = plan.closure.remove.iter().map(|s| s.id.clone()).collect();
    let roots = run.roots.map(|f| f(&planned)).unwrap_or_default();
    let p = verbose::phase("apply");
    let result = engine
        .apply_with(
            plan,
            crate::common::history::apply_options(run.kind, run.force, roots),
        )
        .map_err(|e| Error::Install(e.to_string()))?;
    p.done_with(format!("{} removed", result.removed.len()));
    println!("{}", super::install::render_result(&result, ctx.json));
    crate::common::triggers::report(&result.triggers_run);
    crate::common::history::after_commit(ctx, &result);
    Ok(result.removed.into_iter().map(|id| PackageId::new(id.name, id.subpkg)).collect())
}

/// Grow `seed` into its reverse-dependency closure: repeatedly add every
/// installed package that requires a runtime capability (`soname:` / `package:`)
/// which, once the removal set is gone, nothing surviving still provides -- and
/// which a removed package does provide (so a pre-existing unsatisfied require
/// never drags a package in). Fixpoint over the installed set.
fn reverse_dep_closure(
    manifests: &[(PackageId, Manifest)],
    seed: BTreeSet<PackageId>,
) -> BTreeSet<PackageId> {
    use crate::common::depgraph::{runtime_provides as provides, runtime_requires as requires};

    let mut removal = seed;
    loop {
        let survivors_provide: BTreeSet<String> = manifests
            .iter()
            .filter(|(id, _)| !removal.contains(id))
            .flat_map(|(_, m)| provides(m))
            .collect();
        let removed_provide: BTreeSet<String> = manifests
            .iter()
            .filter(|(id, _)| removal.contains(id))
            .flat_map(|(_, m)| provides(m))
            .collect();

        let mut added = false;
        for (id, m) in manifests {
            if removal.contains(id) {
                continue;
            }
            let breaks = requires(m)
                .into_iter()
                .any(|cap| removed_provide.contains(&cap) && !survivors_provide.contains(&cap));
            if breaks {
                removal.insert(id.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    removal
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Capability, Deps, Drops, License, MultiInstallable, Namespace, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };

    fn m(name: &str, sub: &str, provides: &[&str], requires: &[&str]) -> (PackageId, Manifest) {
        let cap = |s: &str| {
            let (ns, n) = s.split_once(':').unwrap();
            Capability::new(Namespace::new(ns).unwrap(), n)
        };
        let mut deps = Deps::default();
        for p in provides {
            deps.provides.insert(cap(p), ProvideAttrs::default());
        }
        for r in requires {
            deps.requires.insert(cap(r), "*".into());
        }
        let man = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: sub.into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "00".repeat(32), size: 0 },
            deps,
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        (PackageId::new(name, sub), man)
    }

    #[test]
    fn closure_pulls_in_a_dependent_transitively() {
        // exo provides libexo; xfce4-panel needs libexo and provides libpanel;
        // whiskermenu needs libpanel. Removing exo must cascade to both.
        let all = vec![
            m("exo", "lib", &["soname:libexo-2.so.0"], &[]),
            m("xfce4-panel", "lib", &["soname:libxfce4panel.so.0"], &["soname:libexo-2.so.0"]),
            m("whiskermenu", "lib", &[], &["soname:libxfce4panel.so.0"]),
            m("mousepad", "bin", &[], &["soname:libc.so.6"]), // unrelated, stays
        ];
        let seed: BTreeSet<PackageId> = [PackageId::new("exo", "lib")].into_iter().collect();
        let out = reverse_dep_closure(&all, seed);
        assert!(out.contains(&PackageId::new("exo", "lib")));
        assert!(out.contains(&PackageId::new("xfce4-panel", "lib")));
        assert!(out.contains(&PackageId::new("whiskermenu", "lib")));
        assert!(!out.contains(&PackageId::new("mousepad", "bin")));
    }

    #[test]
    fn closure_follows_a_package_coordinate_require() {
        let all = vec![
            m("attr", "data", &[], &[]),
            m("attr", "bin", &[], &["package:attr/data"]),
            m("other", "bin", &[], &["package:other/data"]),
        ];
        let seed: BTreeSet<PackageId> = [PackageId::new("attr", "data")].into_iter().collect();
        let out = reverse_dep_closure(&all, seed);
        assert!(out.contains(&PackageId::new("attr", "bin")));
        assert!(!out.contains(&PackageId::new("other", "bin")));
    }

    #[test]
    fn closure_keeps_a_dependent_with_another_provider() {
        // Two packages provide libexo; removing one leaves the soname satisfied,
        // so the dependent is NOT dragged in.
        let all = vec![
            m("exo", "lib", &["soname:libexo-2.so.0"], &[]),
            m("exo-compat", "lib", &["soname:libexo-2.so.0"], &[]),
            m("xfce4-panel", "lib", &[], &["soname:libexo-2.so.0"]),
        ];
        let seed: BTreeSet<PackageId> = [PackageId::new("exo", "lib")].into_iter().collect();
        let out = reverse_dep_closure(&all, seed);
        assert!(!out.contains(&PackageId::new("xfce4-panel", "lib")));
    }
}
