//! Mutation gate runner: checks cargo-mutants `outcomes.json` against
//! the kill-rate targets in `test-mutation/ci/schedule.toml`.
//! kill_rate = caught / (caught + missed + timeout) * 100; Unviable is excluded.

#![forbid(unsafe_code)]

mod config;
mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod outcomes;
mod verify;

pub use config::{CrateTarget, Schedule, load_schedule};
pub use error::Error;
pub use outcomes::{Counts, Outcomes, parse_outcomes};
pub use verify::{CrateVerdict, Verdict, verify_all, verify_crate};
