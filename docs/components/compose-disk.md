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

- Output is a bootable disk image. "Bootable" verified by the test suite via qemu boot to login prompt -- not just successful compose.
- Kernel and initramfs come from the package closure; no special-cased "bootloader package."
- ESP contains bootloader binary + kernel + initramfs (or systemd-boot stub combined).
- `systemd-firstboot` handles per-host setup (machine-id, root password prompt, hostname, locale).

## Test requirements

- **qemu boot test (CI gate):** image must boot to a login prompt under qemu (UEFI). Failed boot blocks merge.
- **Partition layout:** verify GPT + ESP + erofs `/usr` + writable `/etc` + `/var`.
- **Reproducibility:** same closure produces byte-identical image (modulo intentional embedded UUIDs/timestamps, which are hash-derived).
- **Bootloader switching:** UEFI (systemd-boot) and BIOS (GRUB) paths both produce bootable images.

## Acceptance criteria for MVP

- [ ] qemu UEFI boot reaches login prompt.
- [ ] qemu BIOS boot reaches login prompt (legacy path).
- [ ] systemd-firstboot completes on first boot.
- [ ] Reproducibility: same inputs -> same image bytes.
- [ ] Coverage >=85%; qemu integration tests in CI.

## References

- systemd-boot: https://systemd.io/BOOT/
- erofs + dm-verity for read-only `/usr` integrity.
- mkosi for partition-image-building precedent.
