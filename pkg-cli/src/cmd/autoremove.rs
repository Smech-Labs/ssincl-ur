//! `pkg autoremove` -- the converge orphan sweep: `remove = installed -
//! closure(roots)`. Everything installed that no selection root still reaches
//! is removed. See docs/design/package-sets.md "Converge algorithm".
//!
//! `pkg remove +name` runs a narrower sweep, [`set_drop_at`]: only what the
//! dropped set reaches is a candidate, so a set removal mirrors its install.

use std::collections::BTreeSet;

use pkg_format::Manifest;
use pkg_resolve::{Goal, RepoIndex, Resolver, Selected, StateView};
use pkg_state::Roots;

use crate::cli::AutoremoveArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, roots::keep_names, verbose};

pub fn run(ctx: &Ctx, args: AutoremoveArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(Error::from)?;
    let roots = state.roots().clone();
    drop(state);
    sweep_with(ctx, &roots, args.dry_run, args.force)
}

/// Compute and apply the orphan sweep against the given selection roots. A held
/// set root (see [`keep_names`]) aborts before anything is removed. An empty
/// roots set is treated as "nothing to converge against" -- never as "orphan
/// everything" -- the safe posture for a system that predates root tracking.
///
/// Taking `roots` as an argument (rather than reading them from state) lets
/// `pkg remove +name` preview the sweep against the post-drop root set without
/// persisting the drop first.
pub fn sweep_with(ctx: &Ctx, roots: &Roots, dry_run: bool, force: bool) -> Result<(), Error> {
    sweep_at(ctx, roots, dry_run, force, std::path::Path::new("/"), std::path::Path::new("/proc"))
}

/// [`sweep_with`], landing the removal under `rootfs`. Tests pass a scratch
/// directory; the binary always passes `/`.
pub fn sweep_at(
    ctx: &Ctx,
    roots: &Roots,
    dry_run: bool,
    force: bool,
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
) -> Result<(), Error> {
    if roots.is_empty() {
        // An early return still owes -v a line: silence would read as "the
        // command did nothing worth reporting" rather than "it declined".
        verbose::log(1, "autoremove: no selection roots -- nothing to converge against");
        // Deliberately not `installed - closure({}) = installed`: an empty
        // roots file (a legacy system, or one whose last root was just
        // dropped) must never trigger a wipe. Nothing is removed.
        report_nothing(
            ctx,
            "no selection roots recorded -- nothing to converge against (0 removed). \
             Mark what you want kept with `pkg install <name>`.",
        );
        return Ok(());
    }

    let chain = crate::common::build_chain(ctx, false, repo::Facet::Resolve)?;
    // May HOLD: an unresolvable set root aborts here, removing nothing.
    let p = verbose::phase(format!(
        "expand {} set + {} package root(s)",
        roots.sets().count(),
        roots.packages().count()
    ));
    let keep = keep_names(roots, &chain)?;
    p.done_with(format!("{} name(s) kept", keep.len()));
    for n in &keep {
        verbose::log(3, format!("keep {n}"));
    }

    let state = pkg_state::open(&ctx.state_root).map_err(Error::from)?;
    let view = StateView::from_manifests(state.list().map(|(_, m)| m.clone()));
    let p = verbose::phase("orphan sweep");
    let orphans = Resolver::from_state(&view)
        .orphans(&keep)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    p.done_with(format!("{} orphan(s)", orphans.len()));
    drop(state);

    if orphans.is_empty() {
        verbose::log(1, "autoremove: 0 orphans");
        report_nothing(ctx, "0 orphans -- nothing to remove.");
        return Ok(());
    }

    let goals: Vec<Goal> = orphans.iter().map(|s| Goal::Remove(s.id.clone())).collect();
    for g in &goals {
        verbose::log(3, format!("goal: {}", super::install::goal_label(g)));
    }
    super::remove::apply_removal(
        ctx,
        &goals,
        &super::remove::Removal {
            force,
            dry_run,
            op: crate::common::confirm::Op::Autoremove,
            noun: "orphan removal",
            rootfs,
            proc_dir,
            kind: "autoremove",
            roots: None,
        },
    )?;
    Ok(())
}

/// The removal side of `pkg remove +name`: what the dropped sets reach among
/// the installed packages, less whatever the remaining roots or any installed
/// package outside that reach still needs. Unlike [`sweep_at`] it never takes
/// an orphan the sets did not pull in, and needs no remaining root at all.
pub fn set_drop_at(
    ctx: &Ctx,
    dropped: &[String],
    remaining: &Roots,
    dry_run: bool,
    force: bool,
    rootfs: &std::path::Path,
    proc_dir: &std::path::Path,
) -> Result<(), Error> {
    let chain = crate::common::build_chain(ctx, false, repo::Facet::Resolve)?;
    let merged = chain.merged_sets();
    let mut members: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let mut unresolvable = Vec::new();
    for set in dropped {
        // Without the membership the set's reach is unknown: drop the root,
        // remove nothing it pulled in. Another dropped set is still swept:
        // what only this one reached is installed outside that sweep's
        // candidates, so it anchors them.
        let expanded = merged.contains(set).then(|| merged.expand(set));
        let Some(Ok(expanded)) = expanded else {
            unresolvable.push(format!(
                "+{set} is not resolvable in the current chain; its members are left installed"
            ));
            continue;
        };
        members.extend(expanded.iter().map(|m| {
            let (name, sub) = pkg_set::split_package_member(m);
            (name.to_string(), sub.map(str::to_string))
        }));
    }
    if members.is_empty() {
        report_nothing(ctx, &unresolvable.join("\n"));
        return Ok(());
    }
    for note in &unresolvable {
        crate::common::progress::eprint_line(format_args!("note: {note}"));
    }
    let keep = keep_names(remaining, &chain)?;

    let state = pkg_state::open(&ctx.state_root).map_err(Error::from)?;
    let installed: Vec<Manifest> = state.list().map(|(_, m)| m.clone()).collect();
    drop(state);
    let p = verbose::phase(format!("set drop sweep over {} member(s)", members.len()));
    let doomed = set_drop_orphans(&installed, &members, &keep)?;
    p.done_with(format!("{} orphan(s)", doomed.len()));

    if doomed.is_empty() {
        report_nothing(ctx, "0 orphans -- nothing to remove.");
        return Ok(());
    }
    let goals: Vec<Goal> = doomed.into_iter().map(|s| Goal::Remove(s.id)).collect();
    super::remove::apply_removal(
        ctx,
        &goals,
        &super::remove::Removal {
            force,
            dry_run,
            op: crate::common::confirm::Op::Autoremove,
            noun: "orphan removal",
            rootfs,
            proc_dir,
            kind: "autoremove",
            roots: None,
        },
    )?;
    Ok(())
}

/// `reach(members) - reach(keep roots + installed outside reach(members))`. A
/// bare member anchors every installed subpkg of its name, a coordinate only
/// that subpkg; `keep` is name-level, as the full sweep's is.
fn set_drop_orphans(
    installed: &[Manifest],
    members: &BTreeSet<(String, Option<String>)>,
    keep: &BTreeSet<String>,
) -> Result<Vec<Selected>, Error> {
    let is_member = |m: &Manifest| {
        members.iter().any(|(name, sub)| {
            *name == m.package.name && sub.as_ref().is_none_or(|s| *s == m.package.subpkg)
        })
    };
    let candidates = reach(installed, installed.iter().filter(|m| is_member(m)))?;
    let kept = reach(
        installed,
        installed.iter().filter(|m| {
            keep.contains(&m.package.name) || !candidates.contains(&Selected::from_manifest(m))
        }),
    )?;
    Ok(candidates.difference(&kept).cloned().collect())
}

/// Every installed instance the anchors reach. Forced so one already-broken
/// package cannot fail the walk: an edge it relaxes had no installed provider.
fn reach<'a>(
    installed: &[Manifest],
    anchors: impl Iterator<Item = &'a Manifest>,
) -> Result<BTreeSet<Selected>, Error> {
    let goals: Vec<Goal> = anchors.map(|m| Goal::Converge(Selected::from_manifest(m))).collect();
    if goals.is_empty() {
        return Ok(BTreeSet::new());
    }
    let repo = RepoIndex::from_manifests(installed.iter().cloned());
    let (closure, _) = Resolver::from_repo(&repo)
        .resolve_forced(&goals)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    Ok(closure.install.into_iter().collect())
}

/// The sweep removed nothing; `human` says why.
fn report_nothing(ctx: &Ctx, human: &str) {
    crate::common::progress::clear();
    if ctx.json {
        println!("{}", serde_json::json!({ "ok": true, "kind": "autoremove", "removed": [] }));
    } else {
        println!("{human}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, subpkg: &str) -> Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "aa".repeat(32), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature { algorithm: "ed25519".into(), public_key: "00".repeat(32), value: "00".repeat(64) },
        }
    }

    /// T6 (review 2026-10-27): a coordinate member takes its own subpkg, not
    /// every subpkg of the name.
    #[test]
    fn a_coordinate_member_drops_only_its_subpkg() {
        let installed = [manifest("vim", "minimal"), manifest("vim", "bin")];
        let members = BTreeSet::from([("vim".to_string(), Some("minimal".to_string()))]);
        let doomed = set_drop_orphans(&installed, &members, &BTreeSet::new()).unwrap();
        let ids: Vec<_> = doomed.iter().map(|s| (s.id.name.as_str(), s.id.subpkg.as_str())).collect();
        assert_eq!(ids, [("vim", "minimal")]);

        let bare = BTreeSet::from([("vim".to_string(), None)]);
        assert_eq!(set_drop_orphans(&installed, &bare, &BTreeSet::new()).unwrap().len(), 2);
    }
}
