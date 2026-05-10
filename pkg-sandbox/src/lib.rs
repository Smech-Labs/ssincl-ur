#![forbid(unsafe_code)]

//! Hermetic sandbox specification for urlinux.
//!
//! `pkg-sandbox` is the sandbox crate used by `pkg-build` for build phases
//! and by `triggers-runner` for trigger execution. It owns the spec
//! ("declared isolation envelope") and the launcher ("apply spec to a
//! cloned process via userns + landlock + seccomp"). No external
//! `bubblewrap`/`firejail` shellouts; pure Rust over kernel features.
//!
//! This initial slice ships the spec and its validation rules only. The
//! launcher (clone, userns mappings, landlock ruleset apply, seccomp
//! filter apply, exec, wait) is implemented in subsequent slices behind
//! the same public types -- callers can construct and validate specs now
//! and run them once the launcher lands.

mod error;
mod spec;

pub use error::Error;
pub use spec::{FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap};
