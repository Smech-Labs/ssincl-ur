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
//!   a name to one N-V-R (named-pointer selection); absent a pin, a
//!   repo holding several `<version>/<release>` directories for a
//!   package takes the first by lexicographic sort. Resolving
//!   constraints rather than being handed the answer is still
//!   pkg-resolve's job.
//! - Conflict detection between packages. Extraction assumes packages
//!   own disjoint leaf files within one install set and only co-own
//!   ancestor directories, which is what makes the extraction fan-out
//!   safe (see `assemble.rs`). Nothing verifies it. If two packages
//!   really do ship `/usr/share/man/man1/foo.1` with different
//!   content, which one survives is decided by whichever worker
//!   commits last -- a genuine race, not a documented policy, and one
//!   the canonical ordering below does NOT resolve. Real conflict
//!   semantics belong in a compose-time merge, not here.
//!
//! What IS ordered: the `AssembleSummary` this crate returns, and the
//! deferred-chmod list beside it. Workers finish in scheduling order;
//! both are put back into canonical package order before returning,
//! because consumers read them positionally -- `abi_floor_for` takes
//! the first closure manifest providing a soname, and the floor cache
//! records the list verbatim. See `assemble_deferred_dir_chmod`.
//!
//! Authoritative spec: `docs/components/pkg-sysroot.md`.

mod assemble;
mod error;

pub use assemble::{
    AssembleRequest, AssembleSummary, InstalledPackage, apply_dir_chmod_pass, assemble,
    assemble_deferred_dir_chmod,
};
pub use error::{Error, ExtractFailure};
