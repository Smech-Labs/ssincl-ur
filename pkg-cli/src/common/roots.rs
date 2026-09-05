//! Selection roots: what the operator explicitly asked for. Everything
//! installed that no root reaches is a dependency, removable by the orphan
//! sweep. See docs/design/package-sets.md "Client model: sets are selection
//! roots".
//!
//! Roots are persisted by pkg-state (atomic, independent of the manifest
//! transaction). This module is the CLI-side glue: record roots after an
//! install, drop them on remove, and compute the keep-set the converge sweep
//! retains -- holding the whole converge when a set root cannot be resolved.

use std::collections::BTreeSet;

use pkg_state::Roots;

use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;

/// Promote the given set names and package names to selection roots. Idempotent
/// (a name already a root is left as-is); this is the "mark manual" valve, so
/// `pkg install <already-installed-dep>` records the root even when the install
/// itself is a no-op. Writes only when something changed.
pub fn add_roots(ctx: &Ctx, set_roots: &[String], package_roots: &[String]) -> Result<(), Error> {
    let mut state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let mut roots = state.roots().clone();
    let mut changed = false;
    for s in set_roots {
        changed |= roots.add_set(s.clone());
    }
    for p in package_roots {
        changed |= roots.add_package(p.clone());
    }
    if changed {
        state.write_roots(&roots).map_err(|e| Error::State(e.to_string()))?;
    }
    Ok(())
}

/// Drop the given set names and package names from the selection roots. Returns
/// which of each were actually present (so the caller can report a no-op).
pub struct Dropped {
    pub sets: Vec<String>,
    pub packages: Vec<String>,
}

pub fn drop_roots(
    ctx: &Ctx,
    set_names: &[String],
    package_names: &[String],
) -> Result<Dropped, Error> {
    let mut state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let mut roots = state.roots().clone();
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
    if !dropped.sets.is_empty() || !dropped.packages.is_empty() {
        state.write_roots(&roots).map_err(|e| Error::State(e.to_string()))?;
    }
    Ok(dropped)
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
    let mut keep: BTreeSet<String> = roots.packages().map(str::to_string).collect();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::chain::{ChainRepo, Pins};
    use pkg_resolve::RepoIndex;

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
            assume_yes: false,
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
