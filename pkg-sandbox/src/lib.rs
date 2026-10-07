#![deny(unsafe_code)]

//! Hermetic sandbox specification and launcher for the Ur Project.
//!
//! `pkg-sandbox` is the sandbox crate used by `pkg-build` for build phases
//! and by `triggers-runner` for trigger execution. It owns the spec
//! ("declared isolation envelope") and the launcher ("apply spec to a
//! cloned process via userns + landlock + seccomp"). No external
//! `bubblewrap`/`firejail` shellouts; pure Rust over kernel features.
//!
//! The launcher enforces userns + landlock + netns (NetMode::None and
//! Loopback) + seccomp isolation. The seccomp filter has a deny layer for
//! known-dangerous syscalls and a gap layer for everything not in
//! `SandboxSpec.syscall_allow`; what each does to a blocked call is set by
//! `SeccompDenyAction`. The launcher pipes and captures the child's
//! stdout/stderr into `Output`; stdin is wired to /dev/null.
//!
//! Crate-level safety policy: unsafe is `deny`'d everywhere except five
//! modules that locally allow it and isolate it to a small, audited surface:
//! `run` (`unshare(2)`, `/proc/self/uid_map`, `Command::pre_exec`),
//! `landlock_apply` (the `landlock_*` syscalls and `open(O_PATH)` the child
//! issues post-fork), `netns_loopback` (raw netlink `socket`/`send`/`recv` to
//! bring `lo` up), `uts_notify` (the `uname` seccomp listener and the
//! `/proc/<pid>/mem` write that answers it), and `coverage` (the profile
//! runtime's buffer dump, compiled in only under `cfg(coverage)`).

mod coverage;
mod error;
mod landlock_apply;
mod netns_loopback;
mod run;
mod seccomp_apply;
mod spec;
mod uts_notify;

pub use error::Error;
pub use run::{Command, ExitStatus, Output, spawn_command, spawn_command_streaming};
pub use spec::{
    FsAccess, FsRule, IdRange, KernelIdentity, NetMode, SandboxSpec, SeccompDenyAction, SyscallProfile, UidMap,
};
