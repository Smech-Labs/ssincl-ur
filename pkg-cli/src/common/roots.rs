//! Selection roots: what the operator explicitly asked for. Everything
//! installed that no root reaches is a dependency, removable by the orphan
//! sweep. See docs/design/package-sets.md "Client model: sets are selection
//! roots".
//!
//! Roots are persisted by pkg-state (atomic, independent of the manifest
//! transaction). This module is the CLI-side glue: record roots after an
//! install, drop them on remove, and compute the keep-set the converge sweep
//! retains -- holding the whole converge when a set root cannot be resolved.
//!
//! Both mutators open their own `State` and go through `update_roots`, which
//! takes the store lock. Every caller must therefore have dropped its install
//! transaction first (`install.rs` does, before `add_roots`); flock is not
//! recursive and holding both would deadlock.

use std::collections::BTreeSet;

use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::Roots;

use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;

/// Promote the given set names and package names to selection roots. Idempotent
/// (a name already a root is left as-is); this is the "mark manual" valve, so
/// `pkg install <already-installed-dep>` records the root even when the install
/// itself is a no-op. Writes only when something changed.
pub fn add_roots(ctx: &Ctx, set_roots: &[String], package_roots: &[String]) -> Result<(), Error> {
    let mut state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    state
        .update_roots(|roots| {
            for s in set_roots {
                roots.add_set(s.clone());
            }
            for p in package_roots {
                roots.add_package(p.clone());
            }
        })
        .map_err(|e| Error::State(e.to_string()))
}

/// The roots a list of install specs records, spelled the way `pkg install`
/// records them: `+name` as the bare set name, anything else as the package
/// name or coordinate with any `=version` dropped. A composition's
/// `[packages].needed` goes through this so an installed image carries the
/// same intent an install on the running system would have left.
pub fn roots_of(specs: &[String]) -> Roots {
    let mut roots = Roots::default();
    for s in specs {
        match pkg_set::set_ref_name(s) {
            Some(set) => roots.add_set(set),
            None => roots.add_package(s.split('=').next().unwrap_or(s)),
        };
    }
    roots
}

/// The roots [`drop_roots`] found and removed.
pub struct Dropped {
    pub sets: Vec<String>,
    pub packages: Vec<String>,
}

/// Drop the given set names and package names from the selection roots. Returns
/// which of each were actually present (so the caller can report a no-op) --
/// read under the store lock, so it never claims a root a concurrent process
/// had already dropped.
pub fn drop_roots(
    ctx: &Ctx,
    set_names: &[String],
    package_names: &[String],
) -> Result<Dropped, Error> {
    let mut state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    state
        .update_roots(|roots| {
            let mut dropped = Dropped { sets: Vec::new(), packages: Vec::new() };
            for s in set_names {
                if roots.remove_set(s) {
                    dropped.sets.push(s.clone());
                }
            }
            for p in package_names {
                if roots.remove_package(p) {
                    dropped.packages.push(p.clone());
                }
            }
            dropped
        })
        .map_err(|e| Error::State(e.to_string()))
}

/// The package names the converge must keep alive: every explicit-package root,
/// plus the flattened members of every set root (nested `+refs` expanded).
///
/// A set root the chain cannot resolve -- the set is absent from the merged
/// view (its `sets.json` is unreachable, or the set was removed), or its
/// expansion errors (a cycle) -- HOLDS the whole converge: this returns `Err`
/// rather than letting the set contribute nothing, which would wrongly orphan
/// everything the set wanted. "Never act on absence of information."
pub fn keep_names(roots: &Roots, chain: &RepoChain) -> Result<BTreeSet<String>, Error> {
    let merged = chain.merged_sets();
    // `pkg install pkg/man` records the coordinate, and the orphan sweep
    // matches package names: unsplit, that root anchored nothing.
    let mut keep: BTreeSet<String> =
        roots.packages().map(|p| pkg_set::split_package_member(p).0.to_string()).collect();
    for set in roots.sets() {
        if !merged.contains(set) {
            return Err(Error::Set(format!(
                "set root +{set} is not resolvable in the current chain \
                 (its sets.json is unreachable, or the set was removed); \
                 holding the converge -- nothing removed"
            )));
        }
        let members = merged.expand(set).map_err(|e| Error::Set(format!("+{set}: {e}")))?;
        // A coordinate member keeps its package name: the keep set is
        // name-level, and a set naming vim/minimal still wants vim alive.
        keep.extend(
            members.iter().map(|m| pkg_set::split_package_member(m).0.to_string()),
        );
    }
    Ok(keep)
}

/// The install side of converge. `keep_names` is the removal side.
pub struct Wanted {
    pub goals: Vec<Goal>,
    pub held: Vec<String>,
}

/// Every id the re-expanded roots name that nothing installed is, as a goal
/// at its pin, plus the roots the chain cannot answer. Expansion is `pkg
/// install`'s (a bare name to runtime subpkgs plus `include`, a coordinate to
/// that subpkg) but over the subpkgs the winning pin carries, never index
/// history, or a subpkg the pin shed would come back. An unresolvable set root
/// holds only itself: skipping an addition acts on nothing. An installed name
/// no repo pins is left to upgrade's orphan report rather than held twice.
pub fn wanted_missing(
    roots: &Roots,
    chain: &RepoChain,
    installed: &BTreeSet<PackageId>,
    include: &[String],
) -> Wanted {
    let mut held = Vec::new();
    let mut specs: BTreeSet<String> = roots.packages().map(str::to_string).collect();
    let merged = chain.merged_sets();
    for set in roots.sets() {
        match merged.contains(set).then(|| merged.expand(set)) {
            Some(Ok(members)) => specs.extend(members),
            _ => held.push(format!("+{set}")),
        }
    }
    let mut want: BTreeSet<PackageId> = BTreeSet::new();
    for spec in &specs {
        let (name, subpkg) = pkg_set::split_package_member(spec);
        let pinned = chain.subpkgs_of(name);
        let present: BTreeSet<&str> = pinned.iter().map(|id| id.subpkg.as_str()).collect();
        if present.is_empty() {
            if !installed.iter().any(|id| id.name == name) {
                held.push(spec.clone());
            }
            continue;
        }
        match subpkg {
            Some(s) if present.contains(s) => {
                want.insert(PackageId::new(name, s));
            }
            Some(_) => held.push(spec.clone()),
            // Nothing runtime and nothing selected: the root wants nothing new.
            None => want.extend(
                crate::common::subpkg::select_runtime(name, &present, include).unwrap_or_default(),
            ),
        }
    }
    let mut goals = Vec::new();
    for id in want.difference(installed) {
        match chain.pinned(id) {
            Some(m) => goals.push(Goal::Converge(Selected::from_manifest(m))),
            None => held.push(id.to_string()),
        }
    }
    held.sort();
    held.dedup();
    Wanted { goals, held }
}

/// Package roots a removal leaves naming nothing installed: a coordinate
/// whose subpkg went, a bare name with no subpkg left. A root the removal did
/// not touch is left alone, dangling or not. `remaining` is what is installed
/// once `removed` is gone.
pub fn emptied_package_roots(
    roots: &Roots,
    removed: &BTreeSet<PackageId>,
    remaining: &BTreeSet<PackageId>,
) -> Vec<String> {
    roots
        .packages()
        .filter(|p| match pkg_set::split_package_member(p) {
            (name, Some(s)) => removed.contains(&PackageId::new(name, s)),
            (name, None) => {
                removed.iter().any(|id| id.name == name)
                    && !remaining.iter().any(|id| id.name == name)
            }
        })
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn roots_of_spells_specs_the_way_install_records_them() {
        let specs: Vec<String> = ["+sys", "openssh/server", "pkg=1.2-3"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let r = super::roots_of(&specs);
        assert_eq!(r.sets().collect::<Vec<_>>(), vec!["sys"]);
        assert_eq!(r.packages().collect::<Vec<_>>(), vec!["openssh/server", "pkg"]);
    }

    use super::*;
    use crate::common::chain::{ChainRepo, Pins};
    use pkg_resolve::RepoIndex;

    fn manifest(name: &str, subpkg: &str, version: &str) -> pkg_format::Manifest {
        let seed: String =
            format!("{name}/{subpkg}/{version}").bytes().map(|b| format!("{b:02x}")).collect();
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: format!("{seed:0<64}"),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn chain_of(
        manifests: &[pkg_format::Manifest],
        pins: &[(&str, &str)],
        sets: &[(&str, &[&str])],
    ) -> RepoChain {
        let mut index = RepoIndex::new();
        for m in manifests {
            index.insert(m.clone());
        }
        let mut sj = pkg_set::SetsJson::default();
        for (name, members) in sets {
            sj.sets.insert(
                name.to_string(),
                pkg_set::SetEntry {
                    description: None,
                    members: members.iter().map(|m| m.to_string()).collect(),
                },
            );
        }
        let pins: Pins = pins.iter().map(|(n, v)| (n.to_string(), (v.to_string(), 1))).collect();
        RepoChain::new(vec![ChainRepo { name: "Common".into(), index, pins, sets: sj, stream: None, incomplete: Default::default() }])
    }

    /// (goals as "name/subpkg N-V-R", held) for the roots against the chain.
    fn wanted(
        roots: &Roots,
        chain: &RepoChain,
        installed: &[&str],
        include: &[&str],
    ) -> (Vec<String>, Vec<String>) {
        let installed: BTreeSet<PackageId> = installed
            .iter()
            .map(|i| {
                let (n, s) = i.split_once('/').unwrap();
                PackageId::new(n, s)
            })
            .collect();
        let include: Vec<String> = include.iter().map(|s| s.to_string()).collect();
        let w = wanted_missing(roots, chain, &installed, &include);
        let goals = w
            .goals
            .iter()
            .map(|g| match g {
                Goal::Converge(s) => format!("{} {}", s.id, s.nvr()),
                _ => panic!("expected a converge goal"),
            })
            .collect();
        (goals, w.held)
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn wanted_missing_installs_a_member_added_to_a_set_root() {
        let chain = chain_of(
            &[manifest("vim", "bin", "9.1"), manifest("htop", "bin", "3.4")],
            &[("vim", "9.1"), ("htop", "3.4")],
            &[("console", &["vim", "htop"])],
        );
        let mut roots = Roots::default();
        roots.add_set("console");
        assert_eq!(wanted(&roots, &chain, &["vim/bin"], &[]), (strings(&["htop/bin 3.4-1"]), strings(&[])));
    }

    /// `lib` rather than `perl` as the gained subpkg: an interpreter class is
    /// not runtime content, so a bare root declines it and it would test the
    /// opposite of what this is about. See compose_disk::NON_RUNTIME.
    #[test]
    fn wanted_missing_adds_runtime_content_a_bare_root_gained_plus_the_config() {
        let chain = chain_of(
            &["bin", "lib", "dev", "man"].map(|s| manifest("openssl", s, "3.5")),
            &[("openssl", "3.5")],
            &[],
        );
        let mut roots = Roots::default();
        roots.add_package("openssl");
        assert_eq!(wanted(&roots, &chain, &["openssl/bin"], &[]).0, strings(&["openssl/lib 3.5-1"]));
        assert_eq!(
            wanted(&roots, &chain, &["openssl/bin"], &["man"]).0,
            strings(&["openssl/lib 3.5-1", "openssl/man 3.5-1"])
        );
    }

    /// The same root, with the interpreter split openssl actually ships: a
    /// bare `openssl` root does not quietly acquire perl.
    #[test]
    fn a_bare_root_does_not_gain_an_interpreter_subpkg() {
        let chain = chain_of(
            &["bin", "perl"].map(|s| manifest("openssl", s, "3.5")),
            &[("openssl", "3.5")],
            &[],
        );
        let mut roots = Roots::default();
        roots.add_package("openssl");
        assert_eq!(wanted(&roots, &chain, &["openssl/bin"], &[]).0, strings(&[]));
    }

    // A subpkg the pinned build shed is still in the index; it must not come
    // back through the root that once covered it.
    #[test]
    fn wanted_missing_expands_over_the_pinned_build_not_index_history() {
        let chain = chain_of(
            &[
                manifest("openssl", "bin", "3.4"),
                manifest("openssl", "legacy", "3.4"),
                manifest("openssl", "bin", "3.5"),
            ],
            &[("openssl", "3.5")],
            &[],
        );
        let mut roots = Roots::default();
        roots.add_package("openssl");
        assert_eq!(wanted(&roots, &chain, &["openssl/bin"], &[]), (strings(&[]), strings(&[])));
    }

    #[test]
    fn wanted_missing_takes_a_coordinate_alone_and_holds_one_the_pin_lacks() {
        let chain = chain_of(
            &["bin", "enhanced", "man"].map(|s| manifest("vim", s, "9.1")),
            &[("vim", "9.1")],
            &[],
        );
        let mut roots = Roots::default();
        roots.add_package("vim/enhanced");
        roots.add_package("vim/gone");
        assert_eq!(
            wanted(&roots, &chain, &[], &["man"]),
            (strings(&["vim/enhanced 9.1-1"]), strings(&["vim/gone"]))
        );
    }

    #[test]
    fn wanted_missing_holds_what_the_chain_cannot_answer_and_proceeds() {
        let chain = chain_of(
            &[manifest("htop", "bin", "3.4")],
            &[("htop", "3.4")],
            &[("console", &["htop", "ghost"])],
        );
        let mut roots = Roots::default();
        roots.add_set("console");
        roots.add_set("gone");
        roots.add_package("nope");
        assert_eq!(
            wanted(&roots, &chain, &[], &[]),
            (strings(&["htop/bin 3.4-1"]), strings(&["+gone", "ghost", "nope"]))
        );
    }

    #[test]
    fn wanted_missing_leaves_an_installed_unpinned_name_to_the_orphan_report() {
        let mut roots = Roots::default();
        roots.add_package("foo");
        assert_eq!(
            wanted(&roots, &RepoChain::default(), &["foo/bin"], &[]),
            (strings(&[]), strings(&[]))
        );
    }

    fn ids(v: &[&str]) -> BTreeSet<PackageId> {
        v.iter()
            .map(|i| {
                let (n, s) = i.split_once('/').unwrap();
                PackageId::new(n, s)
            })
            .collect()
    }

    #[test]
    fn emptied_package_roots_drops_a_bare_root_only_when_nothing_of_it_is_left() {
        let mut roots = Roots::default();
        roots.add_package("vim");
        assert!(emptied_package_roots(&roots, &ids(&["vim/man"]), &ids(&["vim/bin"])).is_empty());
        assert_eq!(
            emptied_package_roots(&roots, &ids(&["vim/bin", "vim/man"]), &ids(&["htop/bin"])),
            ["vim"]
        );
    }

    #[test]
    fn emptied_package_roots_drops_a_coordinate_root_whose_subpkg_went() {
        let mut roots = Roots::default();
        roots.add_package("vim/enhanced");
        roots.add_package("vim/minimal");
        assert_eq!(
            emptied_package_roots(&roots, &ids(&["vim/enhanced"]), &ids(&["vim/minimal"])),
            ["vim/enhanced"]
        );
    }

    // What this removal emptied, nothing more: an already-dangling root is
    // cleared by naming it, not swept up by an unrelated removal.
    #[test]
    fn emptied_package_roots_leaves_roots_the_removal_did_not_touch() {
        let mut roots = Roots::default();
        roots.add_package("ghost");
        roots.add_package("ghost/bin");
        roots.add_package("htop");
        assert!(emptied_package_roots(&roots, &ids(&["vim/bin"]), &ids(&["htop/bin"])).is_empty());
    }

    fn ctx_at(state_root: &std::path::Path) -> Ctx {
        Ctx {
            state_root: state_root.to_path_buf(),
            repo_dir: state_root.to_path_buf(),
            payload_dir: state_root.to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: std::path::PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: crate::common::confirm::Level::default(),
            license: crate::common::config::LicenseConfig::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }

    #[test]
    fn add_roots_persists_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_at(tmp.path());
        add_roots(&ctx, &["dev".into()], &["vim".into()]).unwrap();
        // Adding the same names again is a no-op that still succeeds.
        add_roots(&ctx, &["dev".into()], &["vim".into()]).unwrap();
        let state = pkg_state::open(tmp.path()).unwrap();
        assert!(state.roots().contains_set("dev"));
        assert!(state.roots().contains_package("vim"));
    }

    #[test]
    fn drop_roots_reports_only_what_was_present() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_at(tmp.path());
        add_roots(&ctx, &["dev".into()], &["vim".into()]).unwrap();
        let dropped =
            drop_roots(&ctx, &["dev".into(), "ghost".into()], &["vim".into()]).unwrap();
        assert_eq!(dropped.sets, vec!["dev"]); // ghost was never a root
        assert_eq!(dropped.packages, vec!["vim"]);
        let state = pkg_state::open(tmp.path()).unwrap();
        assert!(!state.roots().contains_set("dev"));
        assert!(!state.roots().contains_package("vim"));
    }

    // The lost update this used to have: `pkg install vim` and `pkg install
    // gcc` each recorded their root from the snapshot taken before their own
    // install transaction, so whichever wrote second dropped the other's
    // root -- demoting an explicitly-requested package to a dependency the
    // next converge sweep may sweep away.
    #[test]
    fn concurrent_add_roots_lose_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..8).map(|i| format!("pkg{i}")).collect();
        std::thread::scope(|scope| {
            for n in &names {
                let root = tmp.path().to_path_buf();
                scope.spawn(move || {
                    add_roots(&ctx_at(&root), &[format!("set-{n}")], std::slice::from_ref(n))
                        .unwrap();
                });
            }
        });
        let state = pkg_state::open(tmp.path()).unwrap();
        for n in &names {
            assert!(state.roots().contains_package(n), "{n} was lost");
            assert!(state.roots().contains_set(&format!("set-{n}")), "set-{n} was lost");
        }
    }

    // The report is computed from what the lock read, not from a snapshot
    // taken before it: a root that was there once can be reported dropped
    // exactly once, however many droppers race for it.
    #[test]
    fn only_one_dropper_reports_a_root_that_existed_once() {
        let tmp = tempfile::tempdir().unwrap();
        for _ in 0..20 {
            add_roots(&ctx_at(tmp.path()), &["dev".into()], &["vim".into()]).unwrap();
            let reports: Vec<Dropped> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..2)
                    .map(|_| {
                        let root = tmp.path().to_path_buf();
                        scope.spawn(move || {
                            drop_roots(&ctx_at(&root), &["dev".into()], &["vim".into()]).unwrap()
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let pkgs: usize = reports.iter().map(|d| d.packages.len()).sum();
            let sets: usize = reports.iter().map(|d| d.sets.len()).sum();
            assert_eq!(pkgs, 1, "vim was reported dropped {pkgs} times");
            assert_eq!(sets, 1, "dev was reported dropped {sets} times");
        }
    }

    fn chain_with_set(set: &str, members: &[&str]) -> RepoChain {
        let mut sj = pkg_set::SetsJson::default();
        sj.sets.insert(
            set.to_string(),
            pkg_set::SetEntry {
                description: None,
                members: members.iter().map(|m| m.to_string()).collect(),
            },
        );
        RepoChain::new(vec![ChainRepo {
            name: "Common".into(),
            index: RepoIndex::new(),
            pins: Pins::new(),
            sets: sj,
            stream: None,
            incomplete: Default::default(),
        }])
    }

    #[test]
    fn keep_names_unions_package_and_set_roots() {
        let mut roots = Roots::default();
        roots.add_package("vim");
        roots.add_set("dev");
        let chain = chain_with_set("dev", &["gcc", "make"]);
        let keep = keep_names(&roots, &chain).unwrap();
        assert!(keep.contains("vim"));
        assert!(keep.contains("gcc"));
        assert!(keep.contains("make"));
    }

    // `pkg install pkg/man` records the coordinate. Matched unsplit against
    // package names it anchored nothing, and autoremove planned pkg itself.
    #[test]
    fn keep_names_splits_a_coordinate_package_root() {
        let mut roots = Roots::default();
        roots.add_package("vim/enhanced");
        roots.add_package("coreutils/lang/de");
        let keep = keep_names(&roots, &RepoChain::default()).unwrap();
        assert_eq!(keep, ["coreutils".to_string(), "vim".to_string()].into_iter().collect());
    }

    #[test]
    fn unresolvable_set_root_holds_the_converge() {
        let mut roots = Roots::default();
        roots.add_set("ghost"); // no repo in the chain defines it
        let chain = chain_with_set("dev", &["gcc"]);
        let err = keep_names(&roots, &chain).unwrap_err();
        assert!(err.to_string().contains("holding the converge"), "{err}");
    }

    #[test]
    fn only_package_roots_needs_no_chain_sets() {
        let mut roots = Roots::default();
        roots.add_package("gcc");
        let chain = RepoChain::default();
        assert_eq!(
            keep_names(&roots, &chain).unwrap(),
            ["gcc".to_string()].into_iter().collect()
        );
    }
}
