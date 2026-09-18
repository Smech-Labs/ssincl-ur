# compose-disk

**Layer:** Composition
**Sizing:** L (~8 weeks)
**Status:** Not started

## Purpose

Bootable disk image composer. Produces a complete image: GPT partition table + ESP + signed erofs `/usr` + writable filesystem for `/etc` and `/var`. systemd-boot for UEFI, GRUB for BIOS legacy. Kernel + initramfs are pulled from the closure as packages.

## Position in architecture

- **Depends on:** compose-core, compose-slice (the slice provides `/usr`), triggers-runner.
- **Depended on by:** pkg-cli (for `pkg image` subcommand), signing-farm-controller (for release-image generation).

## Public API surface (planned)

```rust
pub struct DiskImageComposer {
    pub size: DiskSize,                  // explicit or "smallest viable"
    pub bootloader: Bootloader,          // SystemdBoot | Grub
    pub layout: PartitionLayout,
}

pub fn open(spec: DiskImageSpec) -> DiskImageComposer;

impl Composer for DiskImageComposer { /* ... */ }

pub fn write_image(out: &Path, composer: DiskImageComposer) -> Result<(), Error>;
```

## Key invariants

- Output is a bootable disk image. "Bootable" means it boots to a login prompt, not just that it composed; that is verified by `ur-test` (outside this repo) booting the published image.
- **The image records what it carries.** Every package materialized into the tree is committed to the image's own pkg-state database at `<root>/var/lib/pkg` -- the same path a live system uses, written through the same transaction `pkg-install` uses, so the record is indistinguishable from one an install produced. Files without records is not a lighter image: it is a system that believes nothing is installed, cannot answer `pkg list`, and has no baseline for `pkg upgrade` to diff against, which forfeits self-update. Failure to record is fatal to the compose, because the alternative surfaces only on the guest.
- Selection roots are *not* recorded: a resolved closure has already flattened "asked for" into "pulled in". Recording them needs the descriptor's selection threaded to the backend. Safe meanwhile -- `pkg autoremove` declines to act on an empty roots file.
- **A writable root on a device is installed into the mounted disk, never staged.** The disk is partitioned, every partition is formatted empty on its own node, the root is mounted (btrfs as `@` with `@home` over its `/home`), and the closure is extracted, the triggers prebaked and the boot menu seeded straight onto it, with the ESP mounted over `/boot` after the triggers. Nothing is staged anywhere else: on the live medium the scratch space is RAM or a small persistence partition, and a staged tree -- let alone a second copy of it as an XFS or btrfs root image -- is the size of the install. This runs as real root; pkg gives it a private mount namespace so no mount outlives the process, and every mount is also undone on drop. Image files keep the unprivileged, mount-free, reproducible staging path, and a read-only erofs root on a device still stages, since the erofs has to exist before its partition is cut.
- **An installed disk carries its own identifiers; only an image pins them.** The GPT disk GUID, the ESP, seed and root partition GUIDs, the filesystem UUIDs and the FAT volume ids are pinned for an image file, because a published artifact has to rebuild byte-identically. An install generates them instead, and the cmdline and fstab it writes name its own root and ESP by PARTUUID rather than the pinned constant and `LABEL=ESP`. Sharing them is not cosmetic: a disk installed from the medium carried the medium's GUIDs, so with the stick still attached the firmware resolved the boot entry -- short-form `HD(1,GPT,<esp guid>)`, which is what efibootmgr writes -- to whichever ESP came first, and `root=PARTUUID=` resolved to the medium's read-only erofs root, which the kernel then panicked mounting `rw`.
- **A cmdline carrying root mount data must name the root filesystem.** `rootflags=` is data only the filesystem it was written for understands, and a kernel told no `rootfstype=` walks `/proc/filesystems` offering it to each in turn, where an unknown parameter is fatal rather than a reason to try the next one. A btrfs install composed with `rootflags=subvol=@` and no type hung on first boot in `ext3: unknown parameter subvol`, several filesystems before btrfs was reached. Both that and a `rootfstype=` disagreeing with the filesystem being built are refused in `prepare()`, ahead of its early returns -- so before the partition table is written and before a single payload is extracted. The descriptor that got it wrong came from the installer and the failure surfaces only on the guest's first boot, so the refusal has to cost neither the download nor the target disk.
- **A device target is written only if the disk is empty.** `create_raw` is skipped, the total size comes from the device rather than from `size_mib`, and there is no finalize copy. The target is refused unless it is a block device, a whole disk, unmounted, holder-free, and carrying no partition table or filesystem signature; `--force` is the one override, and everything it waives is reported. Refusal is on *state*, never on device kind -- a loop device is a legitimate target, and is how the path is tested.
- **An install generates its own entry token and leaves `/etc/machine-id` empty.** systemd's documented first-boot marker: it commits a unique id on the first boot, so no two machines installed from one medium claim the same identity. Safe only in this order -- the token is pinned first, independently of the id, or the entries composed onto the ESP are orphaned by the id the guest generates. An image keeps its pinned machine-id and uses it as the token, because it should be the same machine on every boot.
- **The staged `/etc/boot-manager.toml` pins `entry_token`.** Resolving the BLS namespace from `/etc/machine-id` at runtime agrees with the compose-time offline run only while the baked id is the value that run used, so an installed system that regenerates its machine-id orphans the composed entry one kernel upgrade later.
- **An ISO is the live medium in a third container, not a disk.** `ImageFormat::Iso` with `RootShape::LiveIso` writes an ISO9660 tree carrying the erofs as `/live/root.erofs`, a FAT image sized to its content as the El Torito EFI entry (appended as a GPT `EF00` partition too), and for `Firmware::Hybrid` isolinux as the BIOS entry with `isohdpfx.bin` as the MBR. The root is found by `root=live:LABEL=<root_label>`, not by PARTUUID, because Linux never scans a CD for partitions; a cmdline naming another label is refused in `prepare()`. There is no persistence, no seed partition and no `/boot` in fstab. Timestamps and volume identifiers are pinned so the ISO rebuilds byte-identically. See `bootable-images.md`, "The hybrid ISO".
- Kernel and initramfs come from the package closure; no special-cased "bootloader package."
- ESP contains bootloader binary + kernel + initramfs (or systemd-boot stub combined).
- `systemd-firstboot` handles per-host setup (machine-id, root password prompt, hostname, locale).

## Test requirements

- **Boot test:** `ur-test` boots each published image to a login prompt under qemu (UEFI) on its test hosts. Not an in-repo test.
- **Partition layout:** verify GPT + ESP + erofs `/usr` + writable `/etc` + `/var`.
- **Reproducibility:** same closure produces byte-identical image (modulo intentional embedded UUIDs/timestamps, which are hash-derived).
- **Bootloader switching:** UEFI (systemd-boot) and BIOS (GRUB) paths both produce bootable images.

## Acceptance criteria for MVP

- [ ] UEFI boot reaches login prompt (verified by `ur-test`).
- [ ] BIOS boot reaches login prompt (legacy path; verified by `ur-test`).
- [ ] systemd-firstboot completes on first boot.
- [ ] Reproducibility: same inputs -> same image bytes.
- [ ] Coverage >=85%.

## References

- systemd-boot: https://systemd.io/BOOT/
- erofs + dm-verity for read-only `/usr` integrity.
- mkosi for partition-image-building precedent.
