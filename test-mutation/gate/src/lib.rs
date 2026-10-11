//! Mutation gate runner.
//!
//! Reads the per-crate kill-rate targets declared in
//! `test-mutation/ci/schedule.toml` and a cargo-mutants `outcomes.json`
//! export, then emits a verdict per crate. Used by CI (gating PR /
//! push-to-main) and by humans running the gate locally; both paths
//! consume the same library.
//!
//! Entry points:
//!
//! - [`load_schedule`] -- parse `ci/schedule.toml`.
//! - [`parse_outcomes`] -- parse one cargo-mutants `outcomes.json`.
//! - [`verify_crate`] -- compare one crate's outcomes against its target.
//! - [`verify_all`] -- run [`verify_crate`] across every crate in the
//!   schedule, reading per-crate outcomes files from a directory.
//!
//! Kill-rate denominator excludes `Unviable` mutants; `Timeout` counts
//! as missed (a hung suite did not catch the mutant):
//!
//! ```text
//! kill_rate = caught / (caught + missed + timeout) * 100
//! ```

mod config;
mod error;
mod outcomes;
mod verify;

pub use config::{CrateTarget, Schedule, load_schedule};
pub use error::Error;
pub use outcomes::{Counts, Outcomes, parse_outcomes};
pub use verify::{CrateVerdict, Verdict, verify_all, verify_crate};
