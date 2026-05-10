#![deny(unsafe_code)]

//! Hermetic sandbox specification and launcher for urlinux.
//!
//! `pkg-sandbox` is the sandbox crate used by `pkg-build` for build phases
//! and by `triggers-runner` for trigger execution. It owns the spec
//! ("declared isolation envelope") and the launcher ("apply spec to a
//! cloned process via userns + landlock + seccomp"). No external
//! `bubblewrap`/`firejail` shellouts; pure Rust over kernel features.
//!
//! The current launcher slice enforces userns isolation only -- landlock
//! filesystem rules and seccomp syscall filters land in subsequent slices
//! behind the same `spawn_command` entry point.
//!
//! Crate-level safety policy: unsafe is `deny`'d everywhere except inside
//! `run`, which calls `unshare(2)`, writes `/proc/self/uid_map`, and uses
//! `Command::pre_exec`. That module locally allows unsafe and isolates it
//! to a small, audited surface.

mod error;
mod landlock_apply;
mod run;
mod spec;

pub use error::Error;
pub use run::{Command, ExitStatus, spawn_command};
pub use spec::{FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap};
