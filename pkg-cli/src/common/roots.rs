//! Selection roots: what the operator explicitly asked for. Everything
//! installed that no root reaches is a dependency, removable by the orphan
//! sweep. See docs/design/package-sets.md "Client model: sets are selection
//! roots".
//!
//! Roots are persisted by pkg-state and commit inside the transaction that
//! changes them (`ApplyOptions.roots`), so a history record shows the roots
//! a transaction left. This module is the CLI-side glue: the roots a spec
//! list records, the roots a removal empties, and the keep-set the converge
//! sweep retains -- holding the whole converge when a set root cannot be
//! resolved.

use std::collections::BTreeSet;

use pkg_resolve::{Goal, PackageId, Selected};
use pkg_state::Roots;

use crate::cmd::Error;
use crate::common::chain::RepoChain;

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
        // Some of its subpkgs are in a schema this pkg cannot read; installing
        // the rest would split the package across releases.
        if chain.needs_schema(name).is_some() {
            held.push(spec.clone());
            continue;
        }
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
        RepoChain::new(vec![ChainRepo { name: "Common".into(), index, pins, sets: sj, stream: None, incomplete: Default::default(), min_pkg: None }])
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
            min_pkg: None,
        }])
    }

    // Installing the subpkgs this pkg can read would put the package at two
    // releases at once; the root is held whole instead.
    #[test]
    fn a_root_the_chain_publishes_in_a_newer_schema_is_held_whole() {
        let mut chain = chain_of(&[manifest("vim", "lib", "2.0")], &[("vim", "2.0")], &[]);
        chain.repos[0].incomplete.insert("vim".into(), Some(2));
        let mut roots = Roots::default();
        roots.add_package("vim");
        roots.add_package("vim/lib");
        let (goals, held) = wanted(&roots, &chain, &[], &[]);
        assert!(goals.is_empty(), "{goals:?}");
        assert_eq!(held, vec!["vim".to_string(), "vim/lib".to_string()]);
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
