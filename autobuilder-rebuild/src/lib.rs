#![forbid(unsafe_code)]
//! ABI-rebuild propagation. Detect soname-level ABI breaks in
//! newly-built packages and enumerate the downstream rebuild jobs
//! that must follow.
//!
//! Pure metadata. The crate reads manifests + a reverse-dep index
//! and emits `RebuildJob` records. It never spawns a sandbox,
//! never reads tarballs, never invokes the build pipeline.
//!
//! Specified in `docs/components/autobuilder-rebuild.md` and
//! `docs/design/abi-rebuild.md`.

mod diff;
mod error;
mod filter;
mod index;
mod jobs;
mod propagate;
mod soname;
mod types;

pub use diff::{AbiDiff, diff_abi, is_abi_break};
pub use error::Error;
pub use filter::{AbiSymbolsFilter, FilterCtx, NoopFilter};
pub use index::{AffectedConsumers, ReverseDepIndex, affected_consumers};
pub use jobs::{JobId, RebuildJob, rebuild_jobs};
pub use propagate::propagate;
pub use soname::{Soname, classify_provides, classify_requires};
pub use types::{PackageName, RecipeName};
