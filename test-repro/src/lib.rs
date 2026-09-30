#![forbid(unsafe_code)]

//! Reproducibility CI gate for Ur Project builds.
//!
//! Given a [`pkg_build::BuildPlan`], `verify_repro` runs the build N times
//! in fresh sandboxes (each with a distinct staging directory) and
//! byte-compares the resulting staging trees. Drift produces a
//! non-deterministic [`ReproReport`] with per-file mismatches; identical
//! outputs across all N rebuilds produce a deterministic report.
//!
//! The same `plan.source_tree` is used for every rebuild; only staging
//! varies. Builds that mutate their source tree therefore need a fresh
//! source copy per rebuild, which is the caller's responsibility.
//!
//! See `docs/components/test-repro.md` for the authoritative spec.

mod entry_digest;
mod error;
mod report;
mod verify;

pub use error::Error;
pub use report::{Mismatch, ReproReport};
pub use verify::{DEFAULT_N_REBUILDS, MIN_N_REBUILDS, verify_repro};
