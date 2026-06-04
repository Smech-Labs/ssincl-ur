#![deny(unsafe_code)]

//! Trigger runner for urlinux.
//!
//! Takes a slice of `triggers_core::TriggerRule` references (the affected
//! rules computed by `triggers_core::affected_rules`) and dispatches each
//! one through `pkg_sandbox::spawn_command`. Two modes:
//!
//! - **Online:** runs against the live filesystem after a package
//!   transaction. Failure semantics are the consumer's: the transaction
//!   has already committed, so failures are warnings.
//! - **Prebake:** runs against a staged tree under `root` during
//!   composition. Rule paths (the program and the sandbox `read_paths`/
//!   `write_paths`) are translated by joining beneath `root`. Failure
//!   semantics are again the consumer's: prebake failure should fail the
//!   composition.
//!
//! The runner itself is mode-agnostic for the spawn path -- both modes
//! use the same path-translation rule (`root.join(p.strip_prefix('/'))`).
//! In Online mode, callers pass `root = "/"`; the join is a no-op. The
//! re-root is the Prebake security boundary, so a path that would not
//! stay confined under `root` (an absolute escape or a `..` component)
//! is rejected as `ExecError::PathEscape` and the rule fires zero times
//! rather than reaching above the staging tree.
//!
//! Output capture: `pkg_sandbox::spawn_command` returns an `Output` with
//! `stdout` and `stderr` as `Vec<u8>`. The runner forwards those bytes
//! verbatim into `TriggerResult`. stdin is wired to /dev/null by the
//! sandbox; triggers must not expect interactive input.

mod resolver;
mod runner;
mod uid;

pub use runner::{ExecError, ExecStatus, RunMode, Runner, TriggerResult, open};
