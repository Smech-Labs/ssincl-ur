#![forbid(unsafe_code)]
//! Assemble a sysroot tree from a stage repo.
//!
//! Given a stage repo (the layout the dispatcher's
//! `FilesystemPublisher` writes: content-addressed payloads under
//! `data/<sha[0:2]>/<sha[2:4]>/<sha>` + name-addressed manifests at
//! `pkgs/<n>/<subpkg>/<v>/<r>/<arch>/pkg-meta`) and a list of
//! packages to install, this crate populates a target directory with
//! the union of those packages' files. Each manifest's
//! `[[files]] sha256` is verified by `pkg-payload`'s extractor
//! before commit.
//!
//! Out of scope for v0:
//!
//! - Closure expansion. Callers pass an explicit list; transitive
//!   `[deps.requires]` walking is a `pkg-resolve` concern and will
//!   layer on top once stage repos populate real Requires (today's
//!   stage0 has empty Requires by design -- the closure was pre-
//!   resolved by dnf in `bootstrap-assets/scripts/regen-closure.sh`).
//! - Constraint-driven version selection. A caller-supplied pin binds
//!   a name to one N-V-R (named-pointer selection); absent a pin, the
//!   highest N-V-R per `pkg_resolve::cmp_nvr` (then arch) in the
//!   owning repo is taken. Resolving
//!   constraints rather than being handed the answer is still
//!   pkg-resolve's job.
//!
//! A bare name in the install list expands by [`Context`]: a tool the build
//! runs stages [`HOST_SUBPKGS`], a dependency it compiles against stages
//! every build-relevant subpackage. [`expand`] is the same rule for callers
//! that need the specs before assembly.
//!
//! Two packages may share a path only as directories or with identical
//! content, and none may ship entries beneath a path another ships as a file
//! or symlink (a usrmerge compat link such as `/usr/lib64 -> lib`). Any other
//! overlap is refused up front (`Error::PathConflict`) before anything is
//! extracted: the parallel extraction would otherwise let whichever worker
//! commits first or last decide the sysroot's bytes.
//!
//! The returned summary and deferred-chmod list are in canonical package order.
//!
//! Authoritative spec: `docs/components/pkg-sysroot.md`.

mod assemble;
mod error;
mod expand;
mod layout;
mod pkgconfig;

pub use assemble::{
    AssembleRequest, AssembleSummary, InstalledPackage, apply_dir_chmod_pass, assemble,
    assemble_deferred_dir_chmod,
};
pub use error::{Error, ExtractFailure};
pub use expand::{
    Context, Expansion, HOST_SUBPKGS, Skipped, expand, expand_reporting, is_build_relevant_subpkg,
    max_available_nvr, sole_unpinned_nvr, subpackages_of,
};
pub use pkgconfig::{inherited_pkgconfig_reqs, is_pkgconfig_dep, pkgconfig_closure};
