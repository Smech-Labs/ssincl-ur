//! The image's package database.
//!
//! Extraction puts files in place; this is what makes them *packages*. An
//! image without it boots fine and then reports an empty system to its own
//! `pkg`: `list` shows nothing, `info` and `verify` find nothing, and `upgrade`
//! has no baseline to diff against -- so the image cannot update itself, which
//! is most of what a package-managed distribution is for.
//!
//! This was not a design decision so much as a gap. The bring-up builder that
//! produced the first bootable VM materialized through `compose_fhs` (and so
//! through `pkg_install::Engine`, which records as part of its transaction);
//! when that builder was lifted into a library, the assembly came along and the
//! recording did not.
//!
//! It lived in compose-disk until compose-oci turned out to have inherited the
//! identical hole from the identical lift -- a composed OCI image answered
//! `pkg list` with nothing. Two backends needing the same step is what
//! compose-core is for, and a private copy in each is the "almost the same"
//! anti-pattern by name, so it moved up a layer to sit beside
//! `extract_closure` and `run_prebake_triggers`. compose-fhs does not call it:
//! it materializes through `pkg_install::Engine`, which records for itself.

use std::path::Path;

use pkg_format::Manifest;

use crate::{Closure, Error, RepoIndex, Roots, Selected};

/// Where the guest's own `pkg` looks for its package database.
///
/// The same path the client defaults to (`--state-root`) and the same one
/// `pkg install` writes on a running system. Not a compose-time preference: an
/// image that records its packages anywhere else has a database nothing reads.
pub const STATE_DIR: &str = "var/lib/pkg";

/// Record `closure` as the installed set of the tree at `staging`.
///
/// Deliberately the same transaction shape `pkg_install::Engine` uses on a live
/// system -- `begin_transaction` -> `add` per package -> `commit` -- so the
/// record a composed image carries is indistinguishable from one an install
/// produced. Anything else and the guest's first `upgrade` would be diffing
/// against a database written by a second, subtly different writer.
///
/// Selection roots are not recorded here: a [`Closure`] has already flattened
/// "asked for" and "pulled in" into one list. The caller that still has the
/// descriptor's `[packages].needed` records them with [`record_roots`].
pub fn record_installed(staging: &Path, closure: &Closure, repo: &RepoIndex) -> Result<(), Error> {
    let root = staging.join(STATE_DIR);
    std::fs::create_dir_all(&root).map_err(|e| Error::State {
        path: root.clone(),
        detail: e.to_string(),
    })?;
    let state_err = |e: pkg_state::Error| Error::State {
        path: root.clone(),
        detail: e.to_string(),
    };
    let mut state = pkg_state::open(&root).map_err(state_err)?;
    let mut txn = state.begin_transaction().map_err(state_err)?;
    for sel in installed_set(closure) {
        let manifest =
            manifest_for(repo, sel).ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
        txn.add(manifest.clone()).map_err(state_err)?;
    }
    txn.commit().map_err(state_err)
}

/// Record `roots` as the selection roots of the tree at `staging`.
///
/// Without them the guest cannot tell what its operator asked for from what
/// was pulled in: `pkg list` has no intent to collapse onto and `pkg
/// autoremove` refuses to act. Merged rather than replaced, so a second call
/// against the same tree only adds.
pub fn record_roots(staging: &Path, roots: &Roots) -> Result<(), Error> {
    if roots.is_empty() {
        return Ok(());
    }
    let root = staging.join(STATE_DIR);
    std::fs::create_dir_all(&root).map_err(|e| Error::State {
        path: root.clone(),
        detail: e.to_string(),
    })?;
    let state_err = |e: pkg_state::Error| Error::State {
        path: root.clone(),
        detail: e.to_string(),
    };
    let mut state = pkg_state::open(&root).map_err(state_err)?;
    state
        .update_roots(|r| {
            for s in roots.sets() {
                r.add_set(s);
            }
            for p in roots.packages() {
                r.add_package(p);
            }
        })
        .map_err(state_err)
}

/// The install set plus the new side of each upgrade -- exactly what
/// `extract_closure` puts on disk, so the record and the files cannot disagree.
fn installed_set(closure: &Closure) -> impl Iterator<Item = &Selected> {
    closure
        .install
        .iter()
        .chain(closure.upgrade.iter().map(|(_, new)| new))
}

/// The manifest the resolver picked, matched by version. The index holds every
/// candidate for an id; a [`Selected`] names which one.
fn manifest_for<'a>(repo: &'a RepoIndex, sel: &Selected) -> Option<&'a Manifest> {
    repo.candidates(&sel.id)
        .iter()
        .find(|m| m.package.version == sel.version)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path is the contract with the client, so pin it rather than trust
    /// that nobody edits it into something the guest does not read.
    #[test]
    fn the_state_dir_is_where_the_client_looks() {
        assert_eq!(STATE_DIR, "var/lib/pkg");
    }

    #[test]
    fn the_installed_set_is_installs_plus_the_new_side_of_upgrades() {
        let closure = Closure {
            install: vec![sel("a", "1")],
            remove: vec![sel("gone", "1")],
            upgrade: vec![(sel("b", "1"), sel("b", "2"))],
        };
        let got: Vec<String> = installed_set(&closure)
            .map(|s| format!("{}-{}", s.id.name, s.version))
            .collect();
        assert_eq!(got, vec!["a-1".to_string(), "b-2".to_string()]);
    }

    /// The removed set and the OLD side of an upgrade are what a wrong
    /// implementation would sweep in; both would put a package in the database
    /// that is not on disk.
    #[test]
    fn the_installed_set_excludes_removals_and_superseded_versions() {
        let closure = Closure {
            install: vec![],
            remove: vec![sel("gone", "1")],
            upgrade: vec![(sel("b", "1"), sel("b", "2"))],
        };
        let names: Vec<String> = installed_set(&closure)
            .map(|s| format!("{}-{}", s.id.name, s.version))
            .collect();
        assert!(!names.contains(&"gone-1".to_string()), "{names:?}");
        assert!(!names.contains(&"b-1".to_string()), "{names:?}");
    }

    /// Read back through pkg-state, the same reader the guest's `pkg` uses, so
    /// a path or format drift fails here rather than on an installed disk.
    #[test]
    fn roots_land_where_the_guest_reads_them_and_merge() {
        let d = tempfile::tempdir().unwrap();
        let mut first = Roots::default();
        first.add_set("sys");
        first.add_package("openssh/server");
        record_roots(d.path(), &first).unwrap();
        let mut second = Roots::default();
        second.add_package("pkg");
        record_roots(d.path(), &second).unwrap();

        let state = pkg_state::open(&d.path().join(STATE_DIR)).unwrap();
        let r = state.roots();
        assert_eq!(r.sets().collect::<Vec<_>>(), vec!["sys"]);
        assert_eq!(r.packages().collect::<Vec<_>>(), vec!["openssh/server", "pkg"]);
    }

    #[test]
    fn empty_roots_write_nothing() {
        let d = tempfile::tempdir().unwrap();
        record_roots(d.path(), &Roots::default()).unwrap();
        assert!(!d.path().join(STATE_DIR).exists());
    }

    fn sel(name: &str, version: &str) -> Selected {
        Selected::new(pkg_resolve::PackageId::new(name, "bin"), version, 1, "")
    }
}
