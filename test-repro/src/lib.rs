#![forbid(unsafe_code)]

//! Reproducibility CI gate: `verify_repro` rebuilds a [`pkg_build::BuildPlan`]
//! N times with distinct staging dirs and reports per-file drift. Spec:
//! `docs/components/test-repro.md`.

mod entry_digest;
mod error;
mod report;
mod verify;

pub use error::Error;
pub use report::{Mismatch, ReproReport};
pub use verify::{DEFAULT_N_REBUILDS, MIN_N_REBUILDS, verify_repro};
