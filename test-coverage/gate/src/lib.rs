//! Coverage gate runner.
//!
//! Reads the per-crate floors declared in `test-coverage/config.toml`
//! and one or more `cargo-llvm-cov` JSON exports, then emits a verdict
//! per crate. Used by CI (gating PR / push-to-main) and by humans
//! running the gate locally; both paths consume the same library.
//!
//! Entry points:
//!
//! - [`load_config`] -- parse `config.toml`.
//! - [`parse_config`] -- parse config text; `path` only labels errors.
//! - [`parse_llvm_cov_report`] -- parse one llvm-cov JSON export.
//! - [`load_report`] -- read and parse one llvm-cov JSON export file.
//! - [`verify_crate`] -- compare one crate's report against its floor.
//! - [`verify_all`] -- run [`verify_crate`] across every crate in the
//!   config, reading per-crate JSON exports from a directory.

mod config;
mod error;
mod metric;
mod report;
mod verify;

pub use config::{Config, CrateThreshold, Defaults, load_config, parse_config};
pub use error::Error;
pub use metric::Metric;
pub use report::{CoverageReport, MetricSummary, load_report, parse_llvm_cov_report};
pub use verify::{CrateVerdict, MetricResult, Verdict, verify_all, verify_crate};
