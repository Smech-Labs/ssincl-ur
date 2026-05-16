#![forbid(unsafe_code)]

//! Catalog parser and validator for the urlinux orchestrator.
//!
//! Loads a checked-out `urlinux-catalog` repo, verifies the detached
//! Ed25519 signature against a caller-supplied owner key, loads and
//! verifies TUF trust roots, cross-checks every reference declared in
//! `catalog.toml`, and emits a typed [`Catalog`] value.
//!
//! Pure parser/validator. No network I/O, no subprocess, no git
//! operations -- the caller (orchestrator binary, CLI) owns fetching
//! the repo to disk and points this crate at the resulting directory.
//!
//! See `docs/components/catalog.md` for the authoritative component
//! spec and `docs/design/catalog.md` for the catalog format.

mod decl;
mod error;
mod types;

use std::path::Path;

pub use decl::{
    Catalog, ImageRegistryDecl, RecipeRegistryDecl, ReleaseRepoDecl, SigningDecl,
    StageRepoDecl, TrustRoot,
};
pub use error::Error;
pub use types::{
    Arch, KeyFingerprint, RegistryName, RegistryShape, RepoName, RepoSnapshotRef, Stage,
};

/// Load and fully validate a catalog from a local checkout.
///
/// Returns either a fully-validated [`Catalog`] or a typed [`Error`].
/// No partial-`Catalog` state is ever exposed: if any validation rule
/// fails, the error is returned and nothing in the returned value is
/// partially populated.
///
/// The caller is responsible for:
///
/// - fetching the catalog repo to `root` (e.g. `git clone`);
/// - supplying the `owner_key` it expects (compiled into the
///   orchestrator binary; flag-supplied for CLI dry-runs);
/// - supplying `expected_schema` so the parser refuses a catalog
///   whose schema doesn't match what this caller knows how to
///   consume.
///
/// This function performs no I/O beyond reading files under `root`.
pub fn load(
    root: &Path,
    owner_key: &pkg_sign::PublicKey,
    expected_schema: u32,
) -> Result<Catalog, Error> {
    let _ = (root, owner_key, expected_schema);
    Err(Error::NotImplemented)
}
