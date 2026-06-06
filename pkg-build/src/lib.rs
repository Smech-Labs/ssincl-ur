#![deny(unsafe_code)]

//! Build phase runner for urlinux.
//!
//! Executes a sequence of phases (configure -> build -> check -> install,
//! with a Lua escape hatch) against a declared `BuildPlan`. Each phase
//! runs in a fresh `pkg-sandbox` sandbox; the install phase populates a
//! staging directory whose contents become the input to manifest
//! emission downstream (`pkg-payload`, `pkg-format`).
//!
//! `run` dispatches command phases through
//! `pkg_sandbox::spawn_command_streaming`, applies the canonical
//! reproducibility-friendly base env (`LC_ALL=LANG=C.UTF-8`, `TZ=UTC`,
//! a pinned `PATH`, `HOME=/build`), requires `SOURCE_DATE_EPOCH` in
//! `plan.env`, and
//! tightens `NetMode` per phase. `Phase::Lua` is rejected at runtime
//! until `pkg-lua` is implemented.

mod canonical;
mod error;
mod output;
mod plan;
mod run;
mod staging;
mod strip;
mod uid;

pub use canonical::{canonical_build_hostname, is_reserved_env_key};
pub use error::Error;
pub use output::{BuildOutput, EnvHash};
pub use plan::{BuildPlan, LuaScript, Phase};
pub use run::{run, run_with_strip, run_with_timeout, run_with_timeout_hostname};
pub use staging::entry_digest_bytes;
pub use strip::StripPolicy;

pub use pkg_sandbox::{Command, NetMode};
