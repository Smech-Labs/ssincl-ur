#![forbid(unsafe_code)]

//! Bootable disk-image composition backend for the Ur Project.
//!
//! Produces a complete bootable image: GPT partition table, ESP holding
//! systemd-boot, kernel and initramfs, and a root that is either writable
//! (ext4, xfs, btrfs) or a read-only erofs built with `mkfs.erofs`. A disk
//! image boots UEFI only; an ISO also boots BIOS through isolinux.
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
//! ## Unimplemented
//!
//! GRUB, BIOS boot of a disk image, and `DiskSize::Smallest` outside the
//! erofs live path return [`Error::Unimplemented`]. See `STATUS.toml`.

use std::path::{Path, PathBuf};

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};

mod assemble;
mod crypt;
mod device;
mod error;
mod guest;
mod initramfs;
mod iso;
mod mounted;
mod mtime;
mod selection;
mod repo;
mod gpt;
mod seed;

pub use assemble::{
    assemble_live_raw, assemble_raw, copy_boot_to_esp, copy_tree_to_esp,
    install_bootloader, LiveImage, WritableImage, PERSIST_LABEL,
};
pub use crypt::{mapper_node, Passphrase, RootEncryption, PASSPHRASE_MAX};
pub use device::{inspect as inspect_device, is_block_device, open_target, DeviceTarget, Refusal};
pub use error::Error;
pub use initramfs::build as build_initramfs;
pub use iso::{assemble_iso, Firmware, IsoImage, ISO_ROOT_IMAGE};
pub use guest::{
    apply as apply_guest_config, cmdline_for, default_cmdline, live_cmdline, seed_boot_entries,
    iso_cmdline, GuestConfig, Initrd, RootShape, DEFAULT_ISO_LABEL, DRACUT_TEMPLATE, LIVE_INITRAMFS, LIVE_INIT_BIN,
    LIVE_INIT_STATIC,
};
pub use selection::{expand_selection, is_runtime, NON_RUNTIME};
pub use repo::{chain_index, check_pins_agree, load_pinned, ChainRepo, ChainStore, RepoChain};
pub use gpt::{
    align_down, align_up, build_btrfs_image, build_erofs_image, build_root_ext4, build_xfs_image,
    create_raw, esp_copy,
    esp_list, esp_mkdir, format_esp, format_persist, format_seed, min_esp_bytes, partition,
    partition_with, DiskIdentity,
    place_root_image, seed_copy, seed_list, to_qcow2, to_raw, GptLayout, ALIGN,
    BTRFS_HOME_SUBVOL, BTRFS_ROOT_SUBVOL, DEFAULT_ROOT_COMPRESSION, PERSIST_PARTUUID,
    ROOT_PARTUUID, ROOT_SOURCE_DATE_EPOCH, SECTOR,
};
pub use seed::{
    write_seed, SeedLayout, SeedSpec, DEFAULT_SEED_BYTES, INSTANCE_SETUP_BIN,
    NOCLOUD_LABEL,
};
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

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

/// What the composer writes into.
///
/// A file target stages the closure, builds each filesystem at its offset
/// inside a sparse image, and publishes the result. A device target with a
/// writable root does neither: the disk is partitioned, formatted and mounted
/// first, and the closure is installed straight onto it -- see
/// [`DiskImageComposer::prepare`]. Its size comes from the device rather than
/// from [`DiskImageSpec::size`], and there is no image to publish. A read-only
/// erofs root on a device still stages, because the erofs has to exist before
/// its partition can be cut.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ImageTarget {
    /// A raw image file beside the staging tree, for the caller to publish.
    #[default]
    File,
    /// An existing block device, written in place. Check it with
    /// [`open_target`] before composing: the "empty disks only" rule is
    /// enforced next to the write, not only by whatever UI chose the disk.
    Device(PathBuf),
}

/// Caller-supplied description of the image to build, filled in value-style
/// and handed to [`open`]. Not `Clone`: it can carry a passphrase.
#[derive(Debug)]
pub struct DiskImageSpec {
    pub size: DiskSize,
    pub bootloader: Bootloader,
    /// BIOS as well as UEFI. [`Firmware::Hybrid`] is implemented for an ISO
    /// only, where isolinux is the BIOS loader.
    pub firmware: Firmware,
    /// ESP size in bytes. The ESP holds the kernel (16 MiB of it) plus the
    /// bootloader and BLS entries, so it is sized independently of the disk.
    pub esp_bytes: u64,
    /// Filesystem labels. The root label is what a `root=LABEL=` cmdline would
    /// resolve, though the images this produces boot by PARTUUID because a
    /// bare kernel with no initramfs cannot resolve a label.
    pub esp_label: String,
    pub root_label: String,
    /// Guest configuration and boot-menu seeding. `None` skips both.
    pub guest: Option<GuestConfig>,
    /// A NoCloud seed partition to provision from, or a seed baked into the
    /// installed root (see [`SeedLayout`]). `None` omits the partition,
    /// leaving the two-partition layout byte-identical to what it was.
    pub seed: Option<SeedSpec>,
    /// Which root filesystem shape to build. See [`RootShape`].
    pub root: RootShape,
    /// erofs compression for a read-only root. Ignored by the writable shape.
    pub root_compression: String,
    /// Where the image is written. See [`ImageTarget`].
    pub target: ImageTarget,
    /// LUKS2 around a writable root installed onto a device. See
    /// [`RootEncryption`].
    pub encryption: Option<RootEncryption>,
    /// The selection roots the image records as its operator's intent: the
    /// descriptor's `[packages].needed`. Empty records none.
    pub roots: compose_core::Roots,
}

impl Default for DiskImageSpec {
    fn default() -> Self {
        DiskImageSpec {
            size: DiskSize::Bytes(DEFAULT_DISK_BYTES),
            bootloader: Bootloader::SystemdBoot,
            firmware: Firmware::Uefi,
            esp_bytes: GptLayout::DEFAULT_ESP_BYTES,
            esp_label: "ESP".to_string(),
            root_label: "ur-root".to_string(),
            guest: None,
            seed: None,
            root: RootShape::WritableExt4,
            root_compression: DEFAULT_ROOT_COMPRESSION.to_string(),
            target: ImageTarget::File,
            encryption: None,
            roots: compose_core::Roots::default(),
        }
    }
}

impl DiskImageSpec {
    /// Whether this compose installs into the mounted target instead of
    /// staging a tree and imaging it: a writable root on a device. The staging
    /// directory handed to [`open`] is then only a mountpoint.
    pub fn installs_in_place(&self) -> bool {
        installs_in_place(&self.target, self.root)
    }

    fn boot_timeout(&self) -> u32 {
        self.guest.as_ref().map_or(guest::DEFAULT_BOOT_TIMEOUT, |g| g.boot_timeout)
    }
}

/// The guest facts an installed disk gets: its own root PARTUUID wherever the
/// descriptor named the pinned one, and its own ESP named by PARTUUID rather
/// than by a label the medium answers to as well.
///
/// The cmdline is rewritten rather than rebuilt, because a descriptor's
/// cmdline is reviewed content -- consoles, `audit=0`, `rootflags=` -- and the
/// only part of it this may touch is the identifier that has to change.
fn installed_guest(guest: &GuestConfig, id: &DiskIdentity) -> GuestConfig {
    let cmdline = match &id.luks {
        Some(u) => guest
            .cmdline
            .replace(&pinned_root_token(), &crypt::root_tokens(u)),
        None => guest.cmdline.replace(ROOT_PARTUUID, &id.root),
    };
    GuestConfig {
        cmdline,
        luks_uuid: id.luks.clone(),
        root_partuuid: id.root.clone(),
        esp_partuuid: Some(id.esp.clone()),
        // systemd generates the machine-id on this disk's first boot, so no
        // two machines installed from one medium claim the same identity. The
        // BLS namespace is pinned to this disk's own token instead, which is
        // what keeps the entries written now valid once the id appears.
        generate_machine_id: true,
        entry_token: id
            .entry_token
            .clone()
            .unwrap_or_else(|| guest.entry_token.clone()),
        ..guest.clone()
    }
}

/// What dracut's systemd-cryptsetup module needs from the installed tree.
const SYSTEMD_CRYPTSETUP: &str = "usr/bin/systemd-cryptsetup";

/// The `root=` token a descriptor names the root by, which an encrypted
/// install replaces with the tokens that unlock it.
fn pinned_root_token() -> String {
    format!("root=PARTUUID={ROOT_PARTUUID}")
}

fn installs_in_place(target: &ImageTarget, root: RootShape) -> bool {
    matches!(target, ImageTarget::Device(_)) && root.is_writable()
}

/// Default total image size when the caller does not pin one.
pub const DEFAULT_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Disk-image composer. Drives the pipeline via the [`Composer`]
/// trait; the produced artifact is a single image file.
///
/// Staged like the other offline backends: `write_files` extracts the closure
/// into `staging_dir`, `run_triggers` prebakes against it, and `finalize`
/// turns the finished tree into the image.
pub struct DiskImageComposer<'r, 's> {
    pub spec: DiskImageSpec,
    staging_dir: PathBuf,
    /// Where `finalize` writes the raw image: a sibling of `staging_dir`, so
    /// it is never nested inside the tree being imaged.
    output: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    /// The mounted target of an in-place install, once prepared.
    mounted: Option<mounted::Mounted>,
    /// What the disk being written identifies itself by. Pinned for an image;
    /// [`prepare`](DiskImageComposer::prepare) replaces it with fresh
    /// identifiers for an install. See [`DiskIdentity`].
    identity: DiskIdentity,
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
    let output = match &spec.target {
        ImageTarget::File if spec.root == RootShape::LiveIso => sibling(staging_dir, "iso"),
        ImageTarget::File => raw_output_path(staging_dir),
        // The device *is* the artifact: there is no intermediate to publish.
        ImageTarget::Device(dev) => dev.clone(),
    };
    DiskImageComposer {
        spec,
        output,
        staging_dir: staging_dir.to_path_buf(),
        repo,
        store,
        mounted: None,
        identity: DiskIdentity::pinned(),
    }
}

/// Where the raw image lands for a given staging tree: a sibling named
/// `<name>.raw`. Never inside `staging_dir`, which is about to be imaged.
fn raw_output_path(staging_dir: &Path) -> PathBuf {
    sibling(staging_dir, "raw")
}

/// `<dir>.<ext>`, beside `dir` rather than inside it.
fn sibling(dir: &Path, ext: &str) -> PathBuf {
    let name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk".to_string());
    match dir.parent() {
        Some(parent) => parent.join(format!("{name}.{ext}")),
        None => PathBuf::from(format!("{name}.{ext}")),
    }
}

impl DiskImageComposer<'_, '_> {
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Where `finalize` will write the raw image.
    pub fn output_path(&self) -> &Path {
        &self.output
    }

    /// See [`DiskImageSpec::installs_in_place`].
    pub fn installs_in_place(&self) -> bool {
        installs_in_place(&self.spec.target, self.spec.root)
    }

    /// Partition, format and mount the target of an in-place install, after
    /// which [`Self::staging_dir`] is the mounted root. Idempotent, and a
    /// no-op for every other compose.
    ///
    /// `write_files` calls it, being the first step that needs the disk; it is
    /// public for a caller that places content without a closure.
    pub fn prepare(&mut self) -> Result<(), Error> {
        // Before the early returns, and so before the table is written and
        // before write_files extracts a single payload: a cmdline that cannot
        // mount the root being composed beside it is refused while the target
        // disk is still untouched and nothing has been downloaded. It used to
        // be caught in the bake, which is after both.
        if let Some(guest) = &self.spec.guest {
            guest::check_root_cmdline(self.spec.root, &guest.cmdline)?;
        }
        self.check_seed()?;
        self.check_medium()?;
        self.check_encryption()?;
        if !self.installs_in_place() || self.mounted.is_some() {
            return Ok(());
        }
        let ImageTarget::Device(disk) = &self.spec.target else {
            return Ok(());
        };
        let layout = self.gpt_layout()?;
        let work = sibling(&self.staging_dir, "work");
        // Its own, before the table is written: an installed disk that
        // answers to the medium's identifiers is one the firmware and the
        // kernel cannot tell from it.
        let mut identity = DiskIdentity::fresh()?;
        if self.spec.encryption.is_some() {
            identity.luks = Some(gpt::random_uuid()?);
        }
        let mounted = mounted::Mounted::prepare(&mounted::Prepare {
            disk,
            layout: &layout,
            shape: self.spec.root,
            root: &self.staging_dir,
            work: &work,
            esp_label: &self.spec.esp_label,
            root_label: &self.spec.root_label,
            identity: &identity,
            encryption: self.spec.encryption.as_ref(),
        })?;
        self.identity = identity;
        self.mounted = Some(mounted);
        Ok(())
    }

    /// Finish an in-place install: the guest facts, a baked seed, the ESP over
    /// `/boot`, the bootloader and boot menu written straight onto it, a
    /// NoCloud seed, and every mount taken down.
    ///
    /// [`Self::assemble`]'s order with the copies removed. The ESP is mounted
    /// only now, after the triggers, and whatever they left in `/boot` is moved
    /// onto it rather than shadowed by it.
    fn install_in_place(&mut self) -> Result<PathBuf, Error> {
        self.prepare()?;
        let Some(mut m) = self.mounted.take() else {
            return Err(Error::Layout(
                "an in-place install reached finalize with nothing mounted".into(),
            ));
        };
        let root = self.staging_dir.clone();
        self.check_installed_unlock(&root)?;
        let guest = self
            .spec
            .guest
            .as_ref()
            .map(|g| installed_guest(g, &self.identity));
        if let Some(guest) = &guest {
            guest::apply(&root, guest)?;
        }
        if let Some(seed) = self.spec.seed.as_ref().filter(|s| s.layout == SeedLayout::Baked) {
            seed::bake(&root, m.work(), seed)?;
        }
        m.mount_esp()?;
        assemble::install_bootloader_into(&root.join("boot"), &root, self.spec.bootloader)?;
        if let Some(guest) = &guest {
            if guest.seed_boot_entries {
                guest::seed_boot_entries(&root, m.work(), guest)?;
            }
        }
        m.finish(self.spec.seed.as_ref())?;
        Ok(self.output.clone())
    }

    /// Lay out and fill the raw image. Shared by [`Composer::finalize`] and
    /// [`write_image`] so the two cannot drift.
    fn assemble(&self) -> Result<PathBuf, Error> {
        self.check_seed()?;
        self.check_medium()?;
        // Its own directory beside the staging tree: the staging tree's parent
        // is the caller's output directory or a shared /var/tmp, and the steps
        // below clear fixed names in their work directory.
        let work = sibling(&self.staging_dir, "work");
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).map_err(|e| Error::io(&work, e))?;
        let built = self.assemble_in(&work);
        let _ = std::fs::remove_dir_all(&work);
        built
    }

    fn assemble_in(&self, work: &Path) -> Result<PathBuf, Error> {
        // The initramfs goes in before the guest facts, because boot-manager's
        // template copies it and boot-manager runs during seeding.
        if !self.spec.root.is_writable() {
            self.stage_initramfs()?;
        }

        // Guest facts and the boot menu go in before assembly, because both
        // write into <staging>/boot and the assembly mirrors that onto the ESP
        // and clears it. Anything written afterwards is baked into the root
        // filesystem where the ESP mount permanently shadows it.
        if let Some(guest) = &self.spec.guest {
            guest::apply(&self.staging_dir, guest)?;
            if guest.seed_boot_entries {
                guest::seed_boot_entries(&self.staging_dir, work, guest)?;
            }
        }

        if self.spec.root == RootShape::LiveIso {
            iso::assemble_iso(&IsoImage {
                out: &self.output,
                staging: &self.staging_dir,
                work,
                firmware: self.spec.firmware,
                label: &self.spec.root_label,
                esp_label: &self.spec.esp_label,
                compression: &self.spec.root_compression,
                timeout_secs: self.spec.boot_timeout(),
            })?;
            return Ok(self.output.clone());
        }

        let layout = match self.spec.root {
            shape if shape.is_writable() => {
                let layout = self.gpt_layout()?;
                assemble::assemble_raw(&assemble::WritableImage {
                    raw: &self.output,
                    layout: &layout,
                    staging: &self.staging_dir,
                    work,
                    bootloader: self.spec.bootloader,
                    esp_label: &self.spec.esp_label,
                    root_label: &self.spec.root_label,
                    root: shape,
                })?;
                layout
            }
            // No layout beforehand: the erofs has to exist before its
            // partition can be sized, so assemble_live_raw returns the layout
            // it resolved to rather than taking one.
            _ => assemble::assemble_live_raw(&assemble::LiveImage {
                raw: &self.output,
                staging: &self.staging_dir,
                work,
                bootloader: self.spec.bootloader,
                size: self.total_size()?,
                esp_bytes: self.spec.esp_bytes,
                seed_bytes: self.spec.seed.as_ref().map_or(0, SeedSpec::partition_bytes),
                esp_label: &self.spec.esp_label,
                compression: &self.spec.root_compression,
            })?,
        };

        // After assemble_raw, not inside it: the seed is provisioning input,
        // not part of the boot chain, and keeping it out of assemble_raw means
        // the seed can be rewritten on an already-built image without
        // reformatting anything else.
        if let Some(seed) = &self.spec.seed {
            seed::write_seed(&self.output, &layout, &work.join("seed-staging"), seed)?;
        }
        Ok(self.output.clone())
    }

    /// Build the initramfs from the staged live-init and put it where
    /// boot-manager's template will look for it.
    ///
    /// The init comes from the closure, like the bootloader and the kernel do.
    /// A staged tree without it is refused by name rather than producing an
    /// image that boots to a kernel panic with no init.
    fn stage_initramfs(&self) -> Result<(), Error> {
        let Some(init) = [guest::LIVE_INIT_STATIC, guest::LIVE_INIT_BIN]
            .iter()
            .map(|p| self.staging_dir.join(p))
            .find(|p| p.exists())
        else {
            return Err(Error::Layout(format!(
                "a read-only root needs an init at /{} or /{}, and the staged closure has \
                 neither; add live-init/bin-static to the composition",
                guest::LIVE_INIT_STATIC,
                guest::LIVE_INIT_BIN
            )));
        };
        // The archive holds this one file: no ld.so and no libc. A dynamic
        // init composes cleanly and panics the guest with "No working init
        // found", which is what every packaged live-init up to 0.1.3-1 did.
        if initramfs::interpreter(&init)? {
            return Err(Error::Layout(format!(
                "{} is dynamically linked, and the initramfs carries no loader or libc to run \
                 it; add live-init/bin-static to the composition",
                init.display()
            )));
        }
        initramfs::build(&self.staging_dir.join(guest::LIVE_INITRAMFS), &init)?;
        Ok(())
    }

    /// How large the image is, which is not always what the caller asked for.
    ///
    /// A device target has a size of its own and `size_mib` is simply not the
    /// answer: a 4 GiB descriptor written onto a 1 TB disk must lay its backup
    /// GPT at the true end of the device, not 4 GiB in. So the descriptor's
    /// size is ignored rather than checked -- `size_mib` is documented as a
    /// floor for the file case, and a device has no such freedom.
    fn total_size(&self) -> Result<DiskSize, Error> {
        match &self.spec.target {
            ImageTarget::File => Ok(self.spec.size),
            // Floored to a whole MiB, because a device's size is a physical
            // fact and almost never one: a 2 TB disk is 4000797360 sectors,
            // 344 KiB past a MiB boundary. The layout wants aligned
            // partitions, so the remainder joins the 1 MiB tail the backup
            // GPT already reserves rather than failing the install.
            ImageTarget::Device(dev) => Ok(DiskSize::Bytes(align_down(device::size_bytes(dev)?))),
        }
    }

    /// Refuse a root filesystem that cannot be built byte-identically, when
    /// the artifact is one somebody could publish.
    ///
    /// `xfs` and `btrfs` are not byte-reproducible with the packaged
    /// xfsprogs and btrfs-progs, and not for want of pinning: mkfs.xfs draws
    /// every inode's `di_gen` from `getrandom(2)` with no knob to seed it,
    /// and mkfs.btrfs generates a `chunk_tree_uuid` plus a UUID per subvolume
    /// and stamps the wall clock into the objects it invents, reading no
    /// `SOURCE_DATE_EPOCH`. Everything that has a knob is pinned and both
    /// superblocks are stable, but roughly 2 KiB per 512 MiB still moves.
    ///
    /// The gate exists so a third party can rebuild a published artifact and
    /// get the same bytes. That argument does not reach an install: nobody
    /// rebuilds the disk in a laptop and diffs it, and there is no artifact
    /// to verify. So the line is drawn at the target rather than at the
    /// filesystem -- a device is the installer writing to one machine, a file
    /// is something the image store can carry.
    ///
    /// Closing it properly needs upstream work in xfsprogs and btrfs-progs.
    fn check_reproducible_root(&self) -> Result<(), Error> {
        let reproducible = matches!(
            self.spec.root,
            RootShape::WritableExt4 | RootShape::ReadOnlyErofs | RootShape::LiveIso
        );
        if reproducible || matches!(self.spec.target, ImageTarget::Device(_)) {
            return Ok(());
        }
        Err(Error::Layout(format!(
            "{:?} is not byte-reproducible with the packaged mkfs, so it is \
             refused for an image file, which is an artifact somebody can \
             publish and expect to rebuild. It is allowed for a device target, \
             where nothing is published. Use ext4 or erofs for an image.",
            self.spec.root
        )))
    }

    /// An ISO is a file, carries no seed, and is found by the volume id its
    /// cmdline must name; BIOS boot exists for an ISO only.
    fn check_medium(&self) -> Result<(), Error> {
        if self.spec.root != RootShape::LiveIso {
            if self.spec.firmware == Firmware::Hybrid {
                return Err(Error::Unimplemented("BIOS boot of a disk image"));
            }
            return Ok(());
        }
        if let ImageTarget::Device(d) = &self.spec.target {
            return Err(Error::Layout(format!(
                "an ISO is an image file to upload or write whole, not an install onto {}",
                d.display()
            )));
        }
        if self.spec.seed.is_some() {
            return Err(Error::Layout(
                "an ISO has nowhere to carry a seed; attach it as a second ISO labelled cidata"
                    .into(),
            ));
        }
        if let Some(guest) = &self.spec.guest {
            guest::check_iso_cmdline(&guest.cmdline, &self.spec.root_label)?;
        }
        Ok(())
    }

    /// A baked seed needs a mounted writable root to run instance-setup
    /// against; an image file is also a published artifact, where an account
    /// is a shared credential.
    fn check_seed(&self) -> Result<(), Error> {
        let Some(seed) = self.spec.seed.as_ref().filter(|s| s.layout == SeedLayout::Baked) else {
            return Ok(());
        };
        if seed.bytes != 0 {
            return Err(Error::Layout(format!(
                "a baked seed is written into the installed root and has no partition, \
                 but {} bytes were reserved for one",
                seed.bytes
            )));
        }
        if !self.installs_in_place() {
            return Err(Error::Layout(format!(
                "a baked seed needs a writable root installed in place on a device \
                 ({:?} onto {}); an image file or a read-only root cannot be baked into, \
                 so use a nocloud seed partition there",
                self.spec.root,
                match &self.spec.target {
                    ImageTarget::File => "an image file".to_string(),
                    ImageTarget::Device(d) => d.display().to_string(),
                }
            )));
        }
        Ok(())
    }

    /// An encrypted root is a writable root installed onto a device, booted
    /// through dracut, whose cmdline names the root the way the installer
    /// rewrites it. Anything else would compose and then never unlock.
    fn check_encryption(&self) -> Result<(), Error> {
        if self.spec.encryption.is_none() {
            return Ok(());
        }
        if !self.installs_in_place() {
            return Err(Error::Layout(format!(
                "an encrypted root is for a writable root installed onto a device ({:?} onto {}); \
                 every copy of an image file would share its key",
                self.spec.root,
                match &self.spec.target {
                    ImageTarget::File => "an image file".to_string(),
                    ImageTarget::Device(d) => d.display().to_string(),
                }
            )));
        }
        let Some(guest) = &self.spec.guest else {
            return Err(Error::Layout(
                "an encrypted root needs [guest] facts: the cmdline that unlocks it".into(),
            ));
        };
        if guest.initrd != Initrd::Dracut {
            return Err(Error::Layout(
                "an encrypted root is opened by systemd-cryptsetup in the initrd, and the kernel \
                 cannot open it unaided; set initrd = dracut"
                    .into(),
            ));
        }
        let token = pinned_root_token();
        if !guest.cmdline.split_whitespace().any(|t| t == token) {
            return Err(Error::Layout(format!(
                "an encrypted root replaces {token} on the cmdline with the tokens that unlock \
                 it, and this cmdline does not carry it: {}",
                guest.cmdline
            )));
        }
        Ok(())
    }

    /// The installed tree of an encrypted root carries what its initrd
    /// unlocks it with. A missing one composes and then never boots.
    fn check_installed_unlock(&self, root: &Path) -> Result<(), Error> {
        if self.spec.encryption.is_some() && !root.join(SYSTEMD_CRYPTSETUP).exists() {
            return Err(Error::Layout(format!(
                "an encrypted root is unlocked by systemd-cryptsetup, and the installed closure \
                 has no {SYSTEMD_CRYPTSETUP}; add systemd-cryptsetup to the packages"
            )));
        }
        Ok(())
    }

    /// The partition layout this spec resolves to.
    ///
    /// `DiskSize::Smallest` is refused here: sizing to content needs a
    /// measured staging tree, and only the erofs live path has one.
    pub fn gpt_layout(&self) -> Result<GptLayout, Error> {
        self.check_reproducible_root()?;
        let total = match self.total_size()? {
            DiskSize::Bytes(n) => n,
            DiskSize::Smallest => return Err(Error::Unimplemented("DiskSize::Smallest")),
        };
        let seed_bytes = self.spec.seed.as_ref().map_or(0, SeedSpec::partition_bytes);
        GptLayout::new_with_seed(total, self.spec.esp_bytes, seed_bytes)
    }
}

impl Composer for DiskImageComposer<'_, '_> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        self.prepare().map_err(Error::into_compose_core)?;
        compose_core::extract_closure(closure, self.repo, self.store, &self.staging_dir)?;
        // Files alone are not packages. Without this the guest's own `pkg` sees
        // an empty system and has no baseline to upgrade from.
        compose_core::record_installed(&self.staging_dir, closure, self.repo)?;
        compose_core::record_roots(&self.staging_dir, &self.spec.roots)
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
        compose_core::prebake_staged(&self.staging_dir)
    }

    /// Lay out and fill the raw disk image from the staged tree.
    ///
    /// Everything boot-related must already be in `<staging>/boot`: this
    /// mirrors it onto the ESP and clears it, and anything arriving later is
    /// baked into the root filesystem where the ESP mount permanently shadows
    /// it. Seeding the boot menu is the caller's step, run before this one --
    /// it writes into the staging tree, not the image.
    fn finalize(mut self) -> Result<CompositionOutput, compose_core::Error> {
        let artifact = if self.installs_in_place() {
            self.install_in_place()
        } else {
            self.assemble()
        }
        .map_err(Error::into_compose_core)?;
        if let ImageTarget::Device(dev) = &self.spec.target {
            device::settle(dev).map_err(Error::into_compose_core)?;
        }
        Ok(CompositionOutput {
            artifact,
            triggers: TriggerResults::default(),
        })
    }
}

/// The shape the finished image is published in.
///
/// Not a cosmetic choice: a VM consumes qcow2 and a physical medium consumes
/// raw, and handing either the other one produces a file that boots nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageFormat {
    /// What libvirt takes, and what keeps a mostly-empty disk from costing its
    /// full size on the host.
    #[default]
    Qcow2,
    /// What `dd` and every USB writer take: the image *is* the disk.
    Raw,
    /// A hybrid ISO9660 image, for providers that take nothing else. Only
    /// [`RootShape::LiveIso`] composes one, and it composes nothing else.
    Iso,
}

/// Assemble the image and write it to `out` as qcow2.
///
/// `finalize` produces the raw image beside the staging tree; this converts it
/// to qcow2 at `out`, which is what a VM actually consumes and what keeps a
/// mostly-empty 20 GiB disk from costing 20 GiB on disk. The raw file is left
/// in place: it is the thing `mtools` and `debugfs` can still inspect at an
/// offset, which is how the image is verified.
pub fn write_image(out: &Path, composer: DiskImageComposer<'_, '_>) -> Result<(), Error> {
    write_image_as(out, composer, ImageFormat::Qcow2)
}

/// As [`write_image`], in the caller's choice of format.
pub fn write_image_as(
    out: &Path,
    composer: DiskImageComposer<'_, '_>,
    format: ImageFormat,
) -> Result<(), Error> {
    // A device target has already been written in place, so there is no
    // intermediate to publish and `out` describes nothing. Refused by name:
    // copying a whole disk to a second path is not what the caller meant.
    if let ImageTarget::Device(dev) = &composer.spec.target {
        return Err(Error::Layout(format!(
            "{} is a device target: it is written in place, so there is no image to publish at {}",
            dev.display(),
            out.display()
        )));
    }
    check_format(composer.spec.root, format)?;
    let raw = composer.assemble()?;
    match format {
        ImageFormat::Qcow2 => gpt::to_qcow2(&raw, out),
        ImageFormat::Raw | ImageFormat::Iso => gpt::to_raw(&raw, out),
    }
}

/// An ISO is its own assembly, not a conversion of a disk image, so the root
/// shape and the format have to agree.
pub fn check_format(root: RootShape, format: ImageFormat) -> Result<(), Error> {
    if (root == RootShape::LiveIso) == (format == ImageFormat::Iso) {
        return Ok(());
    }
    Err(Error::Layout(format!(
        "{root:?} cannot be published as {format:?}: an ISO is assembled as one from the \
         start, and a disk image cannot become one"
    )))
}

/// Write an executable stand-in script and wait until it can be exec'd: a
/// sibling test thread forking while the write fd was open holds it until its
/// own exec, and running the script before then fails with ETXTBSY.
#[cfg(test)]
pub(crate) fn write_stand_in(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    let (shebang, rest) = script.split_once('\n').unwrap_or((script, ""));
    let body = format!("{shebang}\n[ -n \"$STAND_IN_PROBE\" ] && exit 0\n{rest}");
    std::fs::write(path, body).expect("stand-in");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    for _ in 0..500 {
        match std::process::Command::new(path).env("STAND_IN_PROBE", "1").status() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => return,
        }
    }
    panic!("{} stayed busy", path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoStore;

    impl PayloadStore for NoStore {
        fn open(&self, sha256: &str) -> std::io::Result<Box<dyn std::io::Read + '_>> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, sha256.to_string()))
        }
    }

    fn on_device(dev: &Path, root: RootShape) -> DiskImageSpec {
        DiskImageSpec {
            root,
            target: ImageTarget::Device(dev.to_path_buf()),
            ..DiskImageSpec::default()
        }
    }

    #[test]
    fn a_spec_without_a_guest_waits_as_long_as_the_default_guest() {
        let bare = DiskImageSpec { root: RootShape::LiveIso, ..DiskImageSpec::default() };
        let guested = DiskImageSpec {
            root: RootShape::LiveIso,
            guest: Some(GuestConfig::default()),
            ..DiskImageSpec::default()
        };
        assert_eq!(bare.boot_timeout(), guested.boot_timeout());
        assert_eq!(bare.boot_timeout(), 2);
    }

    #[test]
    fn the_default_disk_is_four_gib() {
        assert_eq!(DEFAULT_DISK_BYTES, 4_294_967_296);
    }

    #[test]
    fn only_a_writable_root_on_a_device_installs_in_place() {
        let dev = Path::new("/nonexistent/disk");
        assert!(on_device(dev, RootShape::WritableExt4).installs_in_place());
        assert!(!on_device(dev, RootShape::ReadOnlyErofs).installs_in_place());
        assert!(!DiskImageSpec::default().installs_in_place());
    }

    #[test]
    fn an_installed_guest_answers_to_its_own_identifiers() {
        let id = DiskIdentity::fresh().unwrap();
        let guest = GuestConfig {
            cmdline: format!("root=PARTUUID={ROOT_PARTUUID} ro quiet"),
            ..GuestConfig::default()
        };
        let g = installed_guest(&guest, &id);
        assert_eq!(g.cmdline, format!("root=PARTUUID={} ro quiet", id.root));
        assert_eq!(g.root_partuuid, id.root);
        assert_eq!(g.esp_partuuid.as_deref(), Some(id.esp.as_str()));
        assert!(g.generate_machine_id);
    }

    #[test]
    fn an_encrypted_install_names_its_root_by_the_mapping_that_unlocks_it() {
        let mut id = DiskIdentity::fresh().unwrap();
        assert_eq!(id.luks, None);
        id.luks = Some("8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60".into());
        let guest = GuestConfig {
            cmdline: format!("root=PARTUUID={ROOT_PARTUUID} rw quiet"),
            initrd: Initrd::Dracut,
            ..GuestConfig::default()
        };
        let g = installed_guest(&guest, &id);
        assert_eq!(
            g.cmdline,
            "rd.luks.uuid=8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60 \
             root=/dev/mapper/luks-8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60 rw quiet"
        );
        assert_eq!(g.luks_uuid, id.luks);
    }

    fn encrypted(spec: DiskImageSpec) -> DiskImageSpec {
        DiskImageSpec {
            encryption: Some(RootEncryption {
                passphrase: Passphrase::new(b"correct horse").unwrap(),
            }),
            guest: Some(GuestConfig {
                initrd: Initrd::Dracut,
                ..GuestConfig::default()
            }),
            ..spec
        }
    }

    fn refusal(spec: DiskImageSpec) -> String {
        let t = tempfile::tempdir().unwrap();
        let repo = RepoIndex::new();
        let mut c = open(spec, &t.path().join("staging"), &repo, &NoStore);
        c.prepare().unwrap_err().to_string()
    }

    #[test]
    fn an_encrypted_root_is_refused_anywhere_but_an_install() {
        let dev = Path::new("/dev/absent-disk");
        let e = refusal(encrypted(DiskImageSpec::default()));
        assert!(e.contains("image file") && e.contains("share its key"), "{e}");
        let e = refusal(encrypted(on_device(dev, RootShape::ReadOnlyErofs)));
        assert!(e.contains("ReadOnlyErofs"), "{e}");
    }

    #[test]
    fn an_encrypted_install_without_its_unlock_path_is_refused_before_the_disk() {
        let dev = Path::new("/dev/absent-disk");
        let no_guest = DiskImageSpec { guest: None, ..encrypted(on_device(dev, RootShape::WritableExt4)) };
        assert!(refusal(no_guest).contains("[guest]"));

        let mut no_initrd = encrypted(on_device(dev, RootShape::WritableExt4));
        no_initrd.guest.as_mut().unwrap().initrd = Initrd::None;
        assert!(refusal(no_initrd).contains("initrd = dracut"));

        let mut by_label = encrypted(on_device(dev, RootShape::WritableExt4));
        by_label.guest.as_mut().unwrap().cmdline = "root=LABEL=ur-root rw".into();
        let e = refusal(by_label);
        assert!(e.contains(&pinned_root_token()) && e.contains("root=LABEL=ur-root"), "{e}");
    }

    #[test]
    fn an_encrypted_install_without_systemd_cryptsetup_is_refused_by_name() {
        let t = tempfile::tempdir().unwrap();
        let repo = RepoIndex::new();
        let dev = t.path().join("disk");
        let plain = open(on_device(&dev, RootShape::WritableExt4), t.path(), &repo, &NoStore);
        plain.check_installed_unlock(t.path()).unwrap();

        let c = open(encrypted(on_device(&dev, RootShape::WritableExt4)), t.path(), &repo, &NoStore);
        let e = c.check_installed_unlock(t.path()).unwrap_err().to_string();
        assert!(e.contains(SYSTEMD_CRYPTSETUP), "{e}");
        let bin = t.path().join(SYSTEMD_CRYPTSETUP);
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"").unwrap();
        c.check_installed_unlock(t.path()).unwrap();
    }

    #[test]
    fn an_image_lands_beside_the_staging_tree_named_for_its_shape() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("disk.staging");
        let repo = RepoIndex::new();
        let c = open(DiskImageSpec::default(), &staging, &repo, &NoStore);
        assert_eq!(c.output_path(), t.path().join("disk.staging.raw"));
        let iso = DiskImageSpec {
            root: RootShape::LiveIso,
            ..DiskImageSpec::default()
        };
        let c = open(iso, &staging, &repo, &NoStore);
        assert_eq!(c.output_path(), t.path().join("disk.staging.iso"));
    }

    #[test]
    fn preparing_a_read_only_root_on_a_device_leaves_the_device_alone() {
        let t = tempfile::tempdir().unwrap();
        let repo = RepoIndex::new();
        let dev = t.path().join("absent-disk");
        let spec = on_device(&dev, RootShape::ReadOnlyErofs);
        let mut c = open(spec, &t.path().join("staging"), &repo, &NoStore);
        c.prepare().unwrap();
        assert!(!dev.exists());
    }

    #[test]
    fn an_install_that_cannot_prepare_its_target_fails_the_finalize() {
        let t = tempfile::tempdir().unwrap();
        let repo = RepoIndex::new();
        let dev = t.path().join("disk");
        std::fs::File::create(&dev).unwrap().set_len(8 << 30).unwrap();
        let staging = t.path().join("staging");
        std::fs::create_dir_all(staging.join("occupied")).unwrap();
        let c = open(on_device(&dev, RootShape::WritableExt4), &staging, &repo, &NoStore);
        let r = c.finalize();
        assert!(matches!(&r, Err(e) if e.to_string().contains("not empty")), "{r:?}");
    }

    fn static_init() -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        b[0x12] = 0x3e;
        b[0x20] = 64;
        b[0x36] = 56;
        b[0x38] = 1;
        b[64] = 1;
        b
    }

    fn read_only<'r>(staging: &Path, repo: &'r RepoIndex) -> DiskImageComposer<'r, 'static> {
        let spec = DiskImageSpec {
            root: RootShape::ReadOnlyErofs,
            esp_bytes: 16 * ALIGN,
            size: DiskSize::Bytes(256 * ALIGN),
            ..DiskImageSpec::default()
        };
        open(spec, staging, repo, &NoStore)
    }

    #[test]
    fn a_read_only_root_without_an_init_is_refused_by_name() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("staging");
        std::fs::create_dir_all(staging.join("usr")).unwrap();
        let repo = RepoIndex::new();
        let r = read_only(&staging, &repo).assemble();
        assert!(
            matches!(&r, Err(Error::Layout(m)) if m.contains("live-init/bin-static")),
            "{r:?}"
        );
    }

    #[test]
    fn a_read_only_root_is_assembled_live_with_its_initramfs() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("staging");
        let init = staging.join(guest::LIVE_INIT_STATIC);
        std::fs::create_dir_all(init.parent().unwrap()).unwrap();
        std::fs::write(&init, static_init()).unwrap();
        let repo = RepoIndex::new();
        let r = read_only(&staging, &repo).assemble();
        assert!(r.is_err(), "no closure, no bootloader: {r:?}");
        assert!(
            !matches!(&r, Err(Error::Layout(m)) if m.contains("assemble_raw")),
            "{r:?}"
        );
        assert!(staging.join(guest::LIVE_INITRAMFS).is_file());
    }

    /// boot-manager's live template copies the initramfs out of the staged
    /// tree, so it has to be there before seeding runs.
    #[test]
    fn a_read_only_roots_initramfs_is_staged_before_boot_manager_runs() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("staging");
        let init = staging.join(guest::LIVE_INIT_STATIC);
        std::fs::create_dir_all(init.parent().unwrap()).unwrap();
        std::fs::write(&init, static_init()).unwrap();
        let entries = staging.join("boot/loader/entries");
        let bin = staging.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        write_stand_in(
            &bin,
            &format!(
                "#!/bin/sh\ntest -f {1} || exit 9\nmkdir -p {0}\n\
                 printf 'linux /tok/6.0/linux\\ninitrd /tok/6.0/initrd\\n' > {0}/tok-6.0.conf\n",
                entries.display(),
                staging.join(guest::LIVE_INITRAMFS).display()
            ),
        );
        let repo = RepoIndex::new();
        let mut c = read_only(&staging, &repo);
        c.spec.guest = Some(GuestConfig {
            seed_boot_entries: true,
            ..GuestConfig::for_root(RootShape::ReadOnlyErofs)
        });
        let work = t.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let _ = c.assemble_in(&work);
        let conf = std::fs::read_to_string(work.join("boot-stash/loader/entries/tok-6.0.conf"))
            .expect("the entry was stashed for the ESP");
        assert!(conf.contains("initrd /tok/6.0/initrd"), "{conf}");
    }
}
