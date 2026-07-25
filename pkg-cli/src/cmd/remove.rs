use std::collections::BTreeSet;

use pkg_format::Manifest;
use pkg_resolve::{Goal, PackageId};

use crate::cli::RemoveArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, store::FilesystemStore, subpkg::expand_installed};

pub fn run(ctx: &Ctx, args: RemoveArgs) -> Result<(), Error> {
    // A bare name removes the package: every subpkg of it that is installed,
    // including the debug and dev ones an earlier install pulled in.
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let manifests: Vec<(PackageId, Manifest)> = state
        .list()
        .map(|(id, m)| (PackageId::new(id.name.clone(), id.subpkg.clone()), m.clone()))
        .collect();
    let installed: BTreeSet<PackageId> = manifests.iter().map(|(id, _)| id.clone()).collect();
    let mut targets: BTreeSet<PackageId> = BTreeSet::new();
    for name in &args.names {
        targets.extend(expand_installed(&installed, name).map_err(Error::State)?);
    }
    if args.cascade {
        targets = reverse_dep_closure(&manifests, targets);
    }
    let goals: Vec<Goal> = targets.into_iter().map(Goal::Remove).collect();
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

/// Grow `seed` into its reverse-dependency closure: repeatedly add every
/// installed package that requires a runtime capability (`soname:` / `package:`)
/// which, once the removal set is gone, nothing surviving still provides -- and
/// which a removed package does provide (so a pre-existing unsatisfied require
/// never drags a package in). Fixpoint over the installed set.
fn reverse_dep_closure(
    manifests: &[(PackageId, Manifest)],
    seed: BTreeSet<PackageId>,
) -> BTreeSet<PackageId> {
    let is_runtime = |ns: &str| ns == "soname" || ns == "package";
    let provides = |m: &Manifest| -> Vec<String> {
        m.deps.provides.keys().filter(|c| is_runtime(c.namespace.as_str())).map(|c| c.to_string()).collect()
    };
    let requires = |m: &Manifest| -> Vec<String> {
        m.deps.requires.keys().filter(|c| is_runtime(c.namespace.as_str())).map(|c| c.to_string()).collect()
    };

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
