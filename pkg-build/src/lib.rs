#![forbid(unsafe_code)]

//! Build phase runner for urlinux.
//!
//! Executes a sequence of phases (configure -> build -> check -> install,
//! with a Lua escape hatch) against a declared `BuildPlan`. Each phase
//! runs in a fresh `pkg-sandbox` sandbox; the install phase populates a
//! staging directory whose contents become the input to manifest
//! emission downstream (`pkg-payload`, `pkg-format`).
//!
//! This crate is in early scaffold: the public types and validation are
//! in place, but `run` is not implemented yet.

mod error;
mod output;
mod plan;

pub use error::Error;
pub use output::{BuildOutput, EnvHash};
pub use plan::{BuildPlan, LuaScript, Phase};

pub use pkg_sandbox::{Command, NetMode};
