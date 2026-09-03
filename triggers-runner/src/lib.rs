#![deny(unsafe_code)]

//! Trigger runner for the Ur Project.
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
//!   composition, in a `pkg_sandbox` sandbox that presents that tree as
//!   `/`. Failure semantics are again the consumer's: prebake failure
//!   should fail the composition.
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
//! Rule paths are canonical FHS paths in both modes -- confined runs get
//! the staged tree bind-mounted over `/usr`, `/etc` and `/var`, so
//! `/etc/ld.so.cache` means the staged one without any rewriting. The
//! confinement boundary is that only those subtrees come from the stage:
//! a rule naming anything else would reach the host, and is rejected as
//! `ExecError::PathEscape`. A stage that cannot be presented as `/` at
//! all is refused with `ExecError::SysrootIncomplete` rather than run
//! against the host.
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
