#![forbid(unsafe_code)]

//! qemu-based test harness for kernel-touching integration tests.
//! See [`docs/components/test-vm.md`](../../docs/components/test-vm.md)
//! for the authoritative spec and
//! [`docs/design/testing.md`](../../docs/design/testing.md) for the
//! component-class to test-category map that pulls this crate in.
//!
//! boot / snapshot / restore / shutdown are wired against the QMP
//! socket; exec / copy_to / copy_from are still scaffolded and
//! return [`Error::NotImplemented`] pending the ssh-key-management
//! decision.

mod error;
mod qemu;
mod qemu_proc;
mod qmp;
mod qmp_conn;
mod ssh;
mod vm;

pub use error::Error;
pub use vm::{ExecResult, Vm, boot};
