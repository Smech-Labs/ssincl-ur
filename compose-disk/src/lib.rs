#![forbid(unsafe_code)]

//! Bootable disk-image composition backend for urlinux.
//!
//! Produces a complete bootable image: GPT partition table, ESP
//! holding bootloader + kernel + initramfs, signed erofs `/usr` (built
//! by `compose-slice`), and writable filesystems for `/etc` and
//! `/var`. systemd-boot for UEFI, GRUB for BIOS legacy.
//!
//! Spec: [`docs/components/compose-disk.md`](../../docs/components/compose-disk.md).
//!
//! ## Scaffold status
//!
//! This crate is currently a scaffold: types and the `Composer` trait
//! surface are defined so dependents can compile against it, but every
//! method returns [`Error::Unimplemented`]. See `STATUS.toml` for the
//! design questions that block the move to `implementing`.

use std::path::Path;

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};

mod error;
mod gpt;
mod writable_root;

pub use error::Error;
pub use gpt::{
    build_root_ext4, create_raw, esp_copy, esp_list, esp_mkdir, format_esp, partition, to_qcow2,
    GptLayout, ALIGN, ROOT_PARTUUID, SECTOR,
};
pub use writable_root::{
    build_ext4, open_writable_root, PayloadStore, RepoIndex, WritableRootComposer,
    DEFAULT_SIZE_BYTES,
};

/// Disk image total size. `Smallest` lets the backend pick the
/// smallest viable size for the given closure; `Bytes(n)` pins it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSize {
    Smallest,
    Bytes(u64),
}

/// Bootloader to install on the ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bootloader {
    /// systemd-boot on a UEFI ESP. The MVP target.
    SystemdBoot,
    /// GRUB on a BIOS legacy boot partition. Tracked but not MVP.
    Grub,
}

/// Partition layout. Scaffold-level: the only shape so far is the spec
/// default (GPT + ESP + erofs /usr + writable /etc + /var). Other
/// shapes will land as named variants as the design firms up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionLayout {
    /// GPT + ESP + erofs /usr + writable /etc + writable /var.
    Default,
}

/// Caller-supplied description of the image to build. Mirrors the
/// public fields of [`DiskImageComposer`] so callers can fill in a
/// spec value-style and hand it to [`open`].
#[derive(Debug, Clone)]
pub struct DiskImageSpec {
    pub size: DiskSize,
    pub bootloader: Bootloader,
    pub layout: PartitionLayout,
}

/// Disk-image composer. Drives the pipeline via the [`Composer`]
/// trait; the produced artifact is a single image file.
#[derive(Debug)]
pub struct DiskImageComposer {
    pub size: DiskSize,
    pub bootloader: Bootloader,
    pub layout: PartitionLayout,
}

/// Construct a [`DiskImageComposer`] from a spec.
///
/// Infallible in the scaffold; once the real implementation lands the
/// signature will likely grow a `repo` + `PayloadStore` seam (compose-
/// slice precedent) and become `Result<_, Error>` -- the open question
/// is recorded in `STATUS.toml`.
pub fn open(spec: DiskImageSpec) -> DiskImageComposer {
    DiskImageComposer {
        size: spec.size,
        bootloader: spec.bootloader,
        layout: spec.layout,
    }
}

impl Composer for DiskImageComposer {
    fn write_files(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::Unimplemented("write_files").into_compose_core())
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::Unimplemented("apply_drops").into_compose_core())
    }

    fn run_triggers(
        &mut self,
        _mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        Err(Error::Unimplemented("run_triggers").into_compose_core())
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        Err(Error::Unimplemented("finalize").into_compose_core())
    }
}

/// Write the produced image to `out`. Scaffold-only signature; the
/// real shape may move this into `finalize` (slice precedent) once
/// the design is settled.
pub fn write_image(_out: &Path, _composer: DiskImageComposer) -> Result<(), Error> {
    Err(Error::Unimplemented("write_image"))
}
