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

use std::path::{Path, PathBuf};

use crate::verify::{install_side, repo_manifest};
use crate::{Closure, Error, RepoIndex, Roots};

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
    let (root, mut state) = open_state(staging)?;
    let state_err = state_err::<pkg_state::Error>(&root);
    let mut txn = state.begin_transaction().map_err(state_err)?;
    for sel in install_side(closure) {
        let manifest =
            repo_manifest(repo, sel).ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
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
    let (root, mut state) = open_state(staging)?;
    let state_err = state_err::<pkg_state::Error>(&root);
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

fn open_state(staging: &Path) -> Result<(PathBuf, pkg_state::State), Error> {
    let root = staging.join(STATE_DIR);
    std::fs::create_dir_all(&root).map_err(state_err(&root))?;
    let state = pkg_state::open(&root).map_err(state_err(&root))?;
    Ok((root, state))
}

fn state_err<E: std::error::Error + Send + Sync + 'static>(
    path: &Path,
) -> impl Fn(E) -> Error + Copy + '_ {
    move |e| Error::State {
        path: path.to_path_buf(),
        source: Box::new(e),
    }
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
}
