# Composition

Composition turns a closure of `.pkg-meta` + `.pkg-data` artifacts into a deployable shape. Four backends share a common pipeline; each diverges at materialize / triggers / finalize.

## Common pipeline

```
selected_packages
  -> resolver expands to closure
  -> fetch + verify each .pkg-meta signature
  -> pull .pkg-data by hash, verify per-file hashes
  -> materializer.write_files()
  -> materializer.apply_drops()       // sysusers/tmpfiles/preset/factory
  -> materializer.run_triggers()      // online OR pre-bake
  -> materializer.finalize_and_sign()
```

The `Composer` trait in `compose-core` defines this surface. Each backend implements it.

## Backend matrix

| Aspect | FHS install | Slice | OCI image | Disk image |
|---|---|---|---|---|
| Target | live `/` | mountable read-only artifact | OCI registry artifact | block-device image file |
| Atomicity | per-tx (snapshot or 2-phase) | atomic mount swap | layer merge in image | whole-image swap |
| Drop handling | live `/etc/sysusers.d`, systemd reacts | staged tree, effective on mount | image tree, effective on container start | image tree, effective on first boot |
| Trigger timing | online, after install | **prebake during compose** | prebake during compose | prebake during compose |
| Output signing | per-package sigs already verified | Ed25519 over slice manifest | sigstore-compatible | detached signature |

A WSL distribution is not a fifth backend. It is the OCI merged layer
written as a gzip tar rather than wrapped in an image layout, so it
shares compose-oci's materializer end to end; see `wsl` in
[`images.md`](images.md).

Triggers are where mode genuinely matters. For online installs, run on the live system after the transaction. For all three offline modes, run in a sandbox against the staged tree during composition -- generated caches (ldconfig, icon, font, mime, schema, gtk, dconf, ca-trust, ...) bake into the output and get hashed in. The target never runs them.

Side effect: offline composition is deterministic given the same input set, so reproducibility extends past the build layer.

## Slice format: erofs

erofs (kernel-mainline since 5.4) is the on-disk format for slices:

- Modern, smaller and faster than squashfs.
- Native zstd compression.
- Single signed file per slice.
- Mountable directly.
- Designed for exactly this use case (Android's read-only system partition).

## Slice composition: stackable, conservative

A slice is one closed package set. Slices stack via overlayfs at activation time:

- Base slice (typically the OS).
- N additive slices (GNOME, dev-tools, nvidia, etc.).
- **No overrides between slices** -- any path is owned by exactly one slice. Conflicts are compose-time errors.
- This mirrors the "non-overlapping probes" theme from the autobuilder; matches Clear Linux's bundle model.

Activation: read-only erofs mounts plus a writable tmpfs/overlay for `/etc` and `/var`.

## OCI granularity

Match the source structure:

- Composing OCI from slices -> one layer per slice.
- Composing OCI from a flat package set -> one merged layer.

Don't impose structure that isn't already present in the source.

## Disk image

GPT + ESP + signed erofs `/usr` (read-only) + a small writable filesystem for `/var` and `/etc` overlay.

- **systemd-boot** for UEFI (default; simpler than GRUB).
- **GRUB** for BIOS legacy (reluctantly; supported because the audience is shrinking but real).
- Kernel + initramfs are just packages; the disk-image composer pulls them from the closure.
- `systemd-firstboot` handles per-host setup.
- No MBR, no BIOS-only modes for new designs.

## Acceptance / round-trip testing

For each composition target:

- **FHS install**: install onto a Fedora VM, verify file hashes against manifest entries.
- **Slice**: compose, mount the erofs file, walk the mounted tree, hash-compare against manifest.
- **OCI image**: compose, run via podman/runc, verify expected files in the container.
- **WSL rootfs**: structural checks of the tarball here; `wsl --import` to a shell with a working `pkg` is a manual check on a Windows host, since no host in the fleet runs one.
- **Disk image**: actually qemu-boot the image to a login prompt. Not just successful compose -- must boot.
