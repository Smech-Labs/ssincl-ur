#![deny(unsafe_code)]

//! Trigger runner for urlinux.
//!
//! Takes a slice of `triggers_core::TriggerRule` references (the affected
//! rules computed by `triggers_core::affected_rules`) and dispatches each
//! one. Two modes:
//!
//! - **Online:** runs against the live filesystem after a package
//!   transaction, directly and unsandboxed. Failure semantics are the
//!   consumer's: the transaction has already committed, so failures are
//!   warnings.
//! - **Prebake:** runs against a staged tree under `root` during
//!   composition, in a `pkg_sandbox` sandbox. Rule paths (the program and
//!   the sandbox `read_paths`/`write_paths`) are translated by joining
//!   beneath `root`. Failure semantics are again the consumer's: prebake
//!   failure should fail the composition.
//!
//! Why only one of them is sandboxed is a design decision, not an
//! omission -- see the Sandbox section of `docs/design/triggers.md`. The
//! short form: online, the caller is already root and the trigger binary
//! came from the transaction that just committed, so the sandbox defends
//! nothing while making the `systemctl` rules impossible; in prebake the
//! tool is operating on a tree that is not the running system and the
//! confinement is the point. The exemption is keyed on `root` as well as
//! the mode, so an Online runner aimed at an alternate root stays
//! sandboxed.
//!
//! Path translation (`root.join(p.strip_prefix('/'))`) applies in both
//! modes; in Online mode `root = "/"` makes it a no-op. The re-root is
//! the Prebake security boundary, so a path that would not stay confined
//! under `root` (an absolute escape or a `..` component) is rejected as
//! `ExecError::PathEscape` and the rule fires zero times rather than
//! reaching above the staging tree.
//!
//! A rule whose command is not installed yields `ExecStatus::Skipped`
//! rather than a failure: the ruleset is fixed and system-wide, but no
//! single image carries every tool it names.
//!
//! Output capture: both paths return `stdout`/`stderr` as `Vec<u8>`,
//! forwarded verbatim into `TriggerResult`. stdin is /dev/null in either
//! mode; triggers must not expect interactive input.

mod direct;
mod resolver;
mod runner;
mod uid;

pub use runner::{ExecError, ExecStatus, RunMode, Runner, TriggerResult, open};
