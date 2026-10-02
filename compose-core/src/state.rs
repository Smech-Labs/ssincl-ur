//! The composed tree's package database, so the guest's own `pkg` sees what was installed.

use std::path::{Path, PathBuf};

use crate::verify::{install_side, repo_manifest};
use crate::{Closure, Error, RepoIndex, Roots};

/// Where the guest's `pkg` (and `--state-root`'s default) reads its database.
pub const STATE_DIR: &str = "var/lib/pkg";

/// Same begin/add/commit shape as `pkg_install::Engine`, so the guest's first
/// `upgrade` diffs against a record indistinguishable from a live install's.
/// Roots are recorded separately by [`record_roots`].
pub fn record_installed(staging: &Path, closure: &Closure, repo: &RepoIndex) -> Result<(), Error> {
    let (root, mut state) = open_state(staging)?;
    let state_err = state_err::<pkg_state::Error>(&root);
    let mut txn = state.begin_transaction().map_err(state_err)?;
    txn.set_context(compose_context());
    for sel in install_side(closure) {
        let manifest =
            repo_manifest(repo, sel).ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
        txn.add(manifest.clone()).map_err(state_err)?;
    }
    txn.commit().map(drop).map_err(state_err)
}

/// The history context for anything a composer commits. The image carries
/// the record, so it is timed like the image's other stamps and names no
/// build-host user or command (docs/design/history.md).
pub fn compose_context() -> pkg_state::TxnContext {
    let mut ctx = pkg_state::TxnContext::new("compose");
    if std::env::var_os("SOURCE_DATE_EPOCH").is_none() {
        ctx.time = crate::PREBAKE_SOURCE_DATE_EPOCH as i64;
    }
    ctx
}

/// Merged, not replaced: a second call against the same tree only adds.
pub fn record_roots(staging: &Path, roots: &Roots) -> Result<(), Error> {
    if roots.is_empty() {
        return Ok(());
    }
    let (root, mut state) = open_state(staging)?;
    let state_err = state_err::<pkg_state::Error>(&root);
    state
        .update_roots_with(compose_context(), |r| {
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

    // A wall clock or the builder's login in the image's history would make
    // two composes of one closure differ.
    #[test]
    fn a_compose_records_no_host_identity_and_no_wall_clock() {
        let ctx = compose_context();
        assert_eq!(ctx.kind, "compose");
        assert_eq!((ctx.user, ctx.sudo_user, ctx.command), (None, None, None));
        if std::env::var_os("SOURCE_DATE_EPOCH").is_none() {
            assert_eq!(ctx.time, crate::PREBAKE_SOURCE_DATE_EPOCH as i64);
        }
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
