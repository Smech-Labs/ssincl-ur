#![forbid(unsafe_code)]

//! qemu-based test harness for kernel-touching integration tests.
//! See [`docs/components/test-vm.md`](../../docs/components/test-vm.md)
//! for the authoritative spec and
//! [`docs/design/testing.md`](../../docs/design/testing.md) for the
//! component-class to test-category map that pulls this crate in.
//!
//! All six Vm methods are wired. boot picks arch from
//! `TEST_VM_ARCH` (x86_64 default, aarch64 also supported); for
//! aarch64 the UEFI firmware path comes from `TEST_VM_FIRMWARE`.
//! The harness ssh key is `TEST_VM_SSH_KEY` or the convention
//! `~/.ssh/test-vm-id_ed25519`; ssh user defaults to root,
//! overridable via `TEST_VM_SSH_USER`.

mod error;
pub mod libvirt;
mod qemu;
mod qemu_proc;
mod qmp;
mod qmp_conn;
pub mod seed;
mod ssh;
mod vm;

pub use error::Error;
pub use seed::{Layout, Seed};
pub use vm::{ConsoleVm, DirectBoot, ExecResult, ImageBoot, Vm, boot, boot_console, boot_image};
