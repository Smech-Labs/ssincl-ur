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
//! - Version selection. Stage repos that hold multiple
//!   `<version>/<release>` directories per package take the first
//!   by lexicographic sort. Constraint-driven selection lands when
//!   pkg-resolve plugs in.
//! - Conflict detection between packages. If two packages' payloads
//!   both touch `/usr/share/man/man1/foo.1`, the second write wins
//!   (pkg-payload's tmp+rename gives atomic per-file commits, not
//!   atomic cross-file). Real conflict semantics belong in a
//!   compose-time merge, not here.
//!
//! Authoritative spec: `docs/components/pkg-sysroot.md`.

mod assemble;
mod error;

pub use assemble::{
    AssembleRequest, AssembleSummary, InstalledPackage, apply_dir_chmod_pass, assemble,
    assemble_deferred_dir_chmod,
};
pub use error::Error;
