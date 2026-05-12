#![deny(unsafe_code)]

//! Reproducibility CI gate for urlinux builds.
//!
//! Given a [`pkg_build::BuildPlan`], `verify_repro` runs the build N times
//! in fresh sandboxes (each with distinct scratch directories) and
//! byte-compares the resulting staging trees. Drift produces a
//! non-deterministic [`ReproReport`] with per-file mismatches; identical
//! outputs across all N rebuilds produce a deterministic report.
//!
//! See `docs/components/test-repro.md` for the authoritative spec.

mod error;
mod report;
mod verify;

pub use error::Error;
pub use report::{Mismatch, ReproReport};
pub use verify::{DEFAULT_N_REBUILDS, MIN_N_REBUILDS, verify_repro};
