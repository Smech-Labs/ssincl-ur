#![forbid(unsafe_code)]

//! Trigger ruleset for the Ur Project.
//!
//! A trigger is a `(watch-glob, command)` pair that runs after a package
//! transaction. The default ruleset replaces the RPM scriptlets that
//! historically did "regenerate this cache when X changes" -- packages drop
//! files, the system observes the changed paths, and the ruleset selects
//! which commands to run. This crate is pure data: types, the default
//! ruleset, and a small glob matcher. Execution lives in
//! `triggers-runner`.

pub mod glob;
mod affected;
mod default;
mod ghost;
mod rule;

pub use affected::affected_rules;
pub use default::default_ruleset;
pub use ghost::ghost_paths;
pub use rule::{Command, PathPattern, Priority, SandboxSpec, TriggerRule};
