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
//! ## Trigger model
//!
//! A disk image is an offline backend, so the caller passes
//! [`compose_core::TriggerMode::Prebake`]: the ruleset runs during
//! composition, sandboxed, against the staged tree, and the caches it
//! generates (ld.so.cache, depmod output, vendor-preset enablement, ...) are
//! part of the image rather than a tax on first boot. `run_triggers` returns
//! the per-rule results. `systemctl-daemon-reload` addresses a live service
//! manager and is skipped offline by `triggers-runner`.
//!
//! Prebake alone cannot survive a factory reset, since several of those
//! outputs live in `/etc` and `/var`; the first-boot regeneration pass that
//! heals that case is a separate unit, not this crate's job.
//!
//! ## Scaffold status
//!
//! Partly scaffold. `write_files` / `apply_drops` / `run_triggers` are real,
//! and `gpt` builds the partitioned image; `finalize` (the spec layout: signed
//! erofs `/usr` + writable `/etc`,`/var` + UKI) still returns
//! [`Error::Unimplemented`]. See `STATUS.toml`.

use std::path::{Path, PathBuf};

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};

mod error;
mod repo;
mod gpt;
mod writable_root;

pub use error::Error;
pub use repo::{chain_index, check_pins_agree, load_pinned, ChainRepo, ChainStore, RepoChain};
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
///
/// Staged like the other offline backends: `write_files` extracts the closure
/// into `staging_dir`, `run_triggers` prebakes against it, and `finalize`
/// turns the finished tree into the image. Only `finalize` is still scaffold.
pub struct DiskImageComposer<'r, 's> {
    pub size: DiskSize,
    pub bootloader: Bootloader,
    pub layout: PartitionLayout,
    staging_dir: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// Construct a [`DiskImageComposer`] over a staging tree.
///
/// The `repo` + `PayloadStore` seam is the compose-slice/compose-fhs
/// precedent, and it is what the scaffold's signature was missing: a closure
/// carries manifest references, not bytes, so no composer can materialize one
/// without it (PATH-TO-BOOTABLE-VM Q1).
pub fn open<'r, 's>(
    spec: DiskImageSpec,
    staging_dir: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> DiskImageComposer<'r, 's> {
    DiskImageComposer {
        size: spec.size,
        bootloader: spec.bootloader,
        layout: spec.layout,
        staging_dir: staging_dir.to_path_buf(),
        repo,
        store,
    }
}

impl DiskImageComposer<'_, '_> {
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Run the ruleset against the staged tree. Rules match FHS paths, so the
    /// changed set is `/`-rooted; `triggers-runner` roots execution at the
    /// staging dir and presents it as `/`.
    fn prebake(&self) -> Result<TriggerResults, Error> {
        let changed = writable_root::collect_changed(&self.staging_dir)?;
        Ok(compose_core::run_prebake_triggers(&self.staging_dir, &changed))
    }
}

impl Composer for DiskImageComposer<'_, '_> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        compose_core::extract_closure(closure, self.repo, self.store, &self.staging_dir)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // sysusers/tmpfiles/preset drops are realized by the trigger pass and
        // by first boot; nothing backend-specific to place here yet.
        Ok(())
    }

    fn run_triggers(
        &mut self,
        mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        // A disk image is an offline backend: the caller passes Prebake, and
        // the generated caches become part of the image rather than a tax on
        // first boot. An Online request has nothing to do against a tree that
        // has never booted -- the live-system run is pkg-install's path.
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        self.prebake().map_err(Error::into_compose_core)
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        Err(Error::Unimplemented("finalize").into_compose_core())
    }
}

/// Write the produced image to `out`. Scaffold-only signature; the
/// real shape may move this into `finalize` (slice precedent) once
/// the design is settled.
pub fn write_image(_out: &Path, _composer: DiskImageComposer<'_, '_>) -> Result<(), Error> {
    Err(Error::Unimplemented("write_image"))
}
