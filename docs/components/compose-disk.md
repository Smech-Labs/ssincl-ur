# compose-disk

**Layer:** Composition
**Status:** Implementing (~87%); `api_stable = false`. See [`STATUS.toml`](../../compose-disk/STATUS.toml).

## Purpose

Bootable disk image composer. Produces a GPT image (or writes a GPT onto an empty block device) with an ESP carrying systemd-boot, the kernel and boot-manager's BLS entries, an optional NoCloud seed partition, and one root filesystem in a chosen shape:

- a writable ext4, XFS or btrfs root filling its partition, mounted directly by the kernel with no initramfs;
- a read-only compressed erofs root assembled under an overlay by live-init from a compose-built initramfs, with a small persistence partition that systemd-repart grows onto the medium on first boot;
- the same erofs carried as `/live/root.erofs` on a hybrid ISO9660 medium.

An install onto a device can put its writable root inside a LUKS2 volume; see "An encrypted root is for an install only".

The kernel, the bootloader binary and the init all come from the closure as packages. The originally planned layout -- signed erofs `/usr` from compose-slice plus separate writable `/etc` and `/var` filesystems, a UKI, and GRUB for BIOS -- was not built: there is no signing or dm-verity, the root is one filesystem, and `Bootloader::Grub` returns `Error::Unimplemented`. BIOS boot exists for the ISO only, via isolinux.

## Position in architecture

- **Depends on:** compose-core (`Composer` pipeline, `extract_closure`, `record_installed`, `record_roots`, `run_prebake_triggers`), pkg-install (`PayloadStore`), pkg-resolve (`RepoIndex`), pkg-set (`+set` expansion), pkg-format, pkg-tuf and repo-layout (reading a repo's signed pointer and pkg-meta in `repo.rs`). It does not link compose-slice or pkg-payload: the erofs root is built by shelling out to `mkfs.erofs`. External tools at runtime: `sgdisk`, `mkfs.fat`/mtools, `mke2fs`, `mkfs.erofs`, `mkfs.xfs`, `mkfs.btrfs`, `qemu-img`, `xorriso` (ISO), `cryptsetup` (an encrypted install), and the staged `boot-manager` for seeding the menu.
- **Depended on by:** pkg-cli (`pkg compose`, `cmd/compose.rs`). No signing-farm-controller consumer exists.

## Public API surface

```rust
pub fn open<'r, 's>(spec: DiskImageSpec, staging_dir: &Path,
                    repo: &'r RepoIndex, store: &'s dyn PayloadStore) -> DiskImageComposer<'r, 's>;

pub struct DiskImageSpec {        // Default: 4 GiB ext4, UEFI, systemd-boot, file target
    pub size: DiskSize,           // Smallest | Bytes(u64); Smallest -> Error::Unimplemented
    pub bootloader: Bootloader,   // SystemdBoot | Grub (Grub unimplemented)
    pub firmware: Firmware,       // Uefi | Hybrid (Hybrid: ISO only)
    pub layout: PartitionLayout,  // Default only
    pub esp_bytes: u64, pub esp_label: String, pub root_label: String,
    pub guest: Option<GuestConfig>,
    pub seed: Option<SeedSpec>,   // SeedLayout::NoCloud partition | Baked into an install
    pub root: RootShape,          // WritableExt4 | WritableXfs | WritableBtrfs | ReadOnlyErofs | LiveIso
    pub root_compression: String,
    pub target: ImageTarget,      // File | Device(PathBuf)
    pub encryption: Option<RootEncryption>, // writable root on a device only
    pub roots: compose_core::Roots,
}

pub struct RootEncryption {       // LUKS2 around the root partition
    pub passphrase: Passphrase,   // zeroized on drop; Debug prints nothing
}

impl Composer for DiskImageComposer<'_, '_> { /* write_files, apply_drops, run_triggers, finalize */ }
impl DiskImageComposer<'_, '_> {
    pub fn prepare(&mut self) -> Result<(), Error>;
    pub fn gpt_layout(&self) -> Result<GptLayout, Error>;
    pub fn installs_in_place(&self) -> bool;
    pub fn output_path(&self) -> &Path;
}

pub enum ImageFormat { Qcow2, Raw, Iso }
pub fn write_image(out: &Path, composer: DiskImageComposer<'_, '_>) -> Result<(), Error>; // qcow2
pub fn write_image_as(out: &Path, composer: DiskImageComposer<'_, '_>, format: ImageFormat) -> Result<(), Error>;
pub fn check_format(root: RootShape, format: ImageFormat) -> Result<(), Error>;

pub fn open_target(path: &Path, force: bool) -> Result<DeviceTarget, Error>;   // + inspect_device, Refusal
pub fn expand_selection(selection: &[String], sets: &pkg_set::MergedSets, repo: &RepoIndex)
    -> Result<Vec<PackageId>, Error>;                                           // + is_runtime, NON_RUNTIME
pub struct RepoChain; pub fn load_pinned(dir: &Path) -> Result<RepoIndex, Error>; // + check_pins_agree, chain_index
```

Also exported for callers and the gated tests: `GuestConfig` (`for_root`, `apply_guest_config`, `seed_boot_entries`, `cmdline_for`/`live_cmdline`/`iso_cmdline`), `SeedSpec`/`write_seed`, the `gpt` building blocks (`GptLayout`, `DiskIdentity`, `create_raw`, `partition`, `format_esp`, `build_*_image`, `to_qcow2`, `to_raw`, ...), `assemble_raw`/`assemble_live_raw`/`assemble_iso`, `build_initramfs`, and the Milestone A spike `WritableRootComposer` (`open_writable_root`, a bare ext4 root with no partition table). `Error` is one enum; it reaches the pipeline boxed as `compose_core::Error::Backend`.

## Key invariants

- Output is a bootable disk image. "Bootable" means it boots to a login prompt, not just that it composed; that is verified by `ur-test` (outside this repo) booting the published image.
- **The image records what it carries.** Every package materialized into the tree is committed to the image's own pkg-state database at `<root>/var/lib/pkg` -- the same path a live system uses, written through the same transaction `pkg-install` uses, so the record is indistinguishable from one an install produced. Files without records is not a lighter image: it is a system that believes nothing is installed, cannot answer `pkg list`, and has no baseline for `pkg upgrade` to diff against, which forfeits self-update. Failure to record is fatal to the compose, because the alternative surfaces only on the guest.
- **Selection roots are recorded from the descriptor.** `DiskImageSpec::roots` carries the descriptor's `[packages].needed` and `write_files` records it with `compose_core::record_roots`; the resolved closure alone cannot be used, since it has already flattened "asked for" into "pulled in". An empty `roots` records none, and `pkg autoremove` declines to act on an empty roots file.
- **Triggers are prebaked.** A disk image is an offline backend: `run_triggers(Prebake)` runs the ruleset against the staged tree so ld.so.cache, depmod output and preset enablement are in the image; any other mode is a no-op.
- **A writable root on a device is installed into the mounted disk, never staged.** The disk is partitioned, every partition is formatted empty on its own node, the root is mounted (btrfs as `@` with `@home` over its `/home`), and the closure is extracted, the triggers prebaked and the boot menu seeded straight onto it, with the ESP mounted over `/boot` after the triggers. Nothing is staged anywhere else: on the live medium the scratch space is RAM or a small persistence partition, and a staged tree -- let alone a second copy of it as an XFS or btrfs root image -- is the size of the install. This runs as real root; pkg gives it a private mount namespace so no mount outlives the process, and every mount is also undone on drop. Image files keep the unprivileged, mount-free, reproducible staging path, and a read-only erofs root on a device still stages, since the erofs has to exist before its partition is cut.
- **An installed disk carries its own identifiers; only an image pins them.** The GPT disk GUID, the ESP, seed and root partition GUIDs, the filesystem UUIDs and the FAT volume ids are pinned for an image file, because a published artifact has to rebuild byte-identically. An install generates them instead, and the cmdline and fstab it writes name its own root and ESP by PARTUUID rather than the pinned constant and `LABEL=ESP`. Sharing them is not cosmetic: a disk installed from the medium carried the medium's GUIDs, so with the stick still attached the firmware resolved the boot entry -- short-form `HD(1,GPT,<esp guid>)`, which is what efibootmgr writes -- to whichever ESP came first, and `root=PARTUUID=` resolved to the medium's read-only erofs root, which the kernel then panicked mounting `rw`.
- **A root filesystem that cannot rebuild byte-identically is refused for an image file.** mkfs.xfs draws per-inode generation numbers from `getrandom(2)` and mkfs.btrfs generates tree UUIDs and stamps the wall clock, with no knob for either; so `WritableXfs` and `WritableBtrfs` are refused for `ImageTarget::File` and allowed for a device, where nothing is published.
- **A cmdline carrying root mount data must name the root filesystem.** `rootflags=` is data only the filesystem it was written for understands, and a kernel told no `rootfstype=` walks `/proc/filesystems` offering it to each in turn, where an unknown parameter is fatal rather than a reason to try the next one. A btrfs install composed with `rootflags=subvol=@` and no type hung on first boot in `ext3: unknown parameter subvol`, several filesystems before btrfs was reached. Both that and a `rootfstype=` disagreeing with the filesystem being built are refused in `prepare()`, ahead of its early returns -- so before the partition table is written and before a single payload is extracted. The descriptor that got it wrong came from the installer and the failure surfaces only on the guest's first boot, so the refusal has to cost neither the download nor the target disk.
- **An encrypted root is for an install only.** `DiskImageSpec::encryption` puts a writable root inside a LUKS2 volume on the root partition, and is refused in `prepare()` for an image file (every copy of a published image would share one key, so the encryption would protect nothing), for a read-only or ISO root, and for a guest without `Initrd::Dracut` (the kernel cannot open a LUKS volume unaided; the target's dracut includes systemd-cryptsetup, so the closure must carry `systemd-cryptsetup` and `cryptsetup`, and a staged tree missing `usr/bin/systemd-cryptsetup` is refused by name like a missing sd-boot). After partitioning, `cryptsetup luksFormat --type luks2` formats the root partition, `cryptsetup open` maps it, and the root filesystem is made, mounted and filled on `/dev/mapper/<name>` exactly as an unencrypted root is on the partition node; drop unmounts and then closes the mapping, so no mapping outlives the process either. The passphrase reaches cryptsetup on a pipe as `--key-file=-`, never in argv, the environment, a file, the descriptor or a log, and the spec holds it only in memory that is zeroized on drop. The cmdline names the volume, not the filesystem: `rd.luks.uuid=<luks uuid> root=/dev/mapper/luks-<luks uuid>` replaces `root=PARTUUID=`, and fstab mounts `/` from the same mapper path. No `/etc/crypttab` is written: systemd-cryptsetup-generator builds the unlock unit from the cmdline, so the install seeds nothing into `/etc`. The passphrase is asked for at boot by whichever systemd password agent is running, the console one by default. The LUKS UUID and the volume key are generated per install like every other install identifier; the key-derivation cost is cryptsetup's benchmark on the installing machine.
- **A device target is written only if the disk is empty.** `create_raw` is skipped, the total size comes from the device (floored to a whole MiB) rather than from `size_mib`, and there is no finalize copy; `write_image_as` refuses a device target by name. The target is refused unless it is a block device, a whole disk, unmounted, holder-free, and carrying no partition table or filesystem signature; `--force` is the one override, and everything it waives is reported. Refusal is on *state*, never on device kind -- a loop device is a legitimate target, and is how the path is tested.
- **An install generates its own entry token and leaves `/etc/machine-id` empty.** systemd's documented first-boot marker: it commits a unique id on the first boot, so no two machines installed from one medium claim the same identity. Safe only in this order -- the token is pinned first, independently of the id, or the entries composed onto the ESP are orphaned by the id the guest generates. An image keeps its pinned machine-id and uses it as the token, because it should be the same machine on every boot.
- **The staged `/etc/boot-manager.toml` pins `entry_token`.** Resolving the BLS namespace from `/etc/machine-id` at runtime agrees with the compose-time offline run only while the baked id is the value that run used, so an installed system that regenerates its machine-id orphans the composed entry one kernel upgrade later.
- **A baked seed is for an in-place install only.** `SeedLayout::Baked` runs the target's instance-setup offline against the mounted root and reserves no partition; it is refused for an image file or a read-only root, where a NoCloud partition is the channel.
- **An ISO is the live medium in a third container, not a disk.** `ImageFormat::Iso` with `RootShape::LiveIso` writes an ISO9660 tree carrying the erofs as `/live/root.erofs`, a FAT image sized to its content as the El Torito EFI entry (appended as a GPT `EF00` partition too), and for `Firmware::Hybrid` isolinux as the BIOS entry with `isohdpfx.bin` as the MBR. The root is found by `root=live:LABEL=<root_label>`, not by PARTUUID, because Linux never scans a CD for partitions; a cmdline naming another label is refused in `prepare()`. There is no persistence, no seed partition and no `/boot` in fstab; an ISO onto a device, a seed, `Hybrid` on a disk shape, and a shape/format disagreement (`check_format`) are all refused. Timestamps and volume identifiers are pinned so the ISO rebuilds byte-identically. See `bootable-images.md`, "The hybrid ISO".
- **A read-only root boots through a static init.** The initramfs is built by this crate from the closure's `live-init/bin-static` (`/usr/lib/live-init/init`) and holds that one file, no loader or libc; a missing init or a dynamically linked one is refused by name.
- Kernel, bootloader binary and init come from the package closure; no special-cased "bootloader package." A tree without sd-boot is refused for every target -- file image, installed disk and ISO alike -- naming `usr/lib/systemd/boot/efi/systemd-bootx64.efi`; such an image would compose and then not boot under UEFI. The package set must bring `systemd/boot`.
- Per-host setup is not systemd-firstboot's: every cmdline carries `systemd.firstboot=off`, and provisioning comes from instance-setup reading a NoCloud seed (or a baked one). `GuestConfig` covers the rest -- root password hash, serial and gdm autologin, DHCP, the boot timeout.

## Test requirements

- **Boot test:** `ur-test` boots each published image to a login prompt under qemu (UEFI) on its test hosts. Not an in-repo test.
- **Partition layout:** `gpt.rs` unit tests cover the arithmetic (ESP, seed, root, persist, alignment); `tests/live_persist.rs` checks `sgdisk` writes the partitions the layout describes.
- **Refusals:** `tests/smoke.rs` covers the format/shape, reproducibility, seed, cmdline and encryption refusals and root recording; `tests/live_device.rs` the device checks.
- **Encrypted install:** `tests/live_device.rs` installs an encrypted root onto a loop device, then checks the LUKS2 header, that the passphrase opens it, the cmdline and fstab it wrote, that no mapping survives the compose, and that the passphrase appears in no argv, log or file it leaves behind.
- **Reproducibility:** `tests/live_iso.rs` rebuilds an ISO and byte-compares; `tests/live_persist.rs` rebuilds the root and persistence ext4 and byte-compares; `tests/live_root_fs.rs` pins the XFS/btrfs superblocks and bounds their residue.
- **Gated tests:** the `live_*` tests need real repos, tools or root (`COMPOSE_DISK_LIVE_REPO`, `COMPOSE_DISK_SCRATCH`, ...) and pass as skips without them.

## Acceptance criteria for MVP

- [x] UEFI boot reaches login prompt (verified by `ur-test` and the maintainer's VM on published images).
- [ ] BIOS boot reaches login prompt. Only the hybrid ISO has a BIOS path (isolinux); GRUB for a disk is unimplemented.
- [ ] systemd-firstboot completes on first boot. Superseded: images boot with `systemd.firstboot=off` and provision through instance-setup.
- [ ] Reproducibility: same inputs -> same image bytes. Byte-identical for the ISO (tested); identifiers, FAT/ext4 timestamps and the ext4 htree hash seed (`mke2fs -E hash_seed=`, random per run otherwise) are pinned for disk images, and the root and persistence ext4 are verified byte-identical, but a full disk image is not yet verified byte-identical, and XFS/btrfs cannot be.
- [ ] Coverage >=85%. Measured 63% lines (61% regions) with the gated tests skipped.

## References

- systemd-boot: https://systemd.io/BOOT/
- `docs/design/bootable-images.md`, `docs/design/install.md`.
- mkosi for partition-image-building precedent.
