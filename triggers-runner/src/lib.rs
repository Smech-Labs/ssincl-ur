#![deny(unsafe_code)]

//! Dispatches `triggers_core` rules. Online runs them directly against the
//! live `/`; Prebake runs each in a `pkg_sandbox` sandbox that presents the
//! staged tree as `/`. Why only one is sandboxed: the Sandbox section of
//! `docs/design/triggers.md`.

mod direct;
mod resolver;
mod runner;
mod tail;
mod uid;

pub use runner::{ExecError, ExecStatus, RunMode, Runner, STAGED_EPOCH_SECS, TriggerResult, open};
