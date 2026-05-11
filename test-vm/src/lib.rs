#![forbid(unsafe_code)]

//! qemu-based test harness for kernel-touching integration tests.
//! See [`docs/components/test-vm.md`](../../docs/components/test-vm.md)
//! for the authoritative spec and
//! [`docs/design/testing.md`](../../docs/design/testing.md) for the
//! component-class to test-category map that pulls this crate in.
//!
//! This is the scaffold. The public surface from the spec is locked
//! in; every method that would touch qemu, qmp, or ssh returns
//! [`Error::NotImplemented`] until the wiring lands.

mod error;
mod qemu;
mod qemu_proc;
mod qmp;
mod qmp_conn;
mod ssh;
mod vm;

pub use error::Error;
pub use vm::{ExecResult, Vm, boot};
