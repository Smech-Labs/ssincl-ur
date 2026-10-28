# Bootable images

[`images.md`](images.md) specifies the descriptor: what a `composition.toml`
may say and how the runner reads it. This doc is the other half -- the facts
about a `type = "disk"` composition that are not in the schema and that a
descriptor gets wrong silently. Every one of them was found by composing an
image and booting it.

Two shapes anchor the discussion, because their differences are all forced:

| | headless cloud image | live USB image |
|---|---|---|
| target | a hypervisor that attaches a config drive | a machine nobody enumerated in advance |
| format | qcow2 | raw |
| root device | virtio, present when the kernel looks | USB, enumerated asynchronously |
| last `console=` | `ttyS0` | `tty0` |
| seed arrives | attached by the hypervisor | a third GPT partition in the image |

## The cmdline

### The last `console=` is the one that matters

The kernel prints to every console named on the cmdline, but `/dev/console` --
what PID 1 and every unit with `StandardOutput=journal+console` writes to -- is
the **last** one. So the order is not cosmetic: it decides where the
provisioning report, and every failure in it, comes out.

A headless instance has nothing but the serial port, so `console=ttyS0,115200`
goes last. A laptop usually has no serial port at all, so ending with `ttyS0`
sends the whole boot report somewhere nobody can read, and `console=tty0` goes
last instead. Both are listed either way; only the order changes.

This matters most on an image with a locked root, where the console is the only
channel that can report a failed seed.

`[guest].cmdline` is also written to `/etc/kernel/cmdline` in the image, so
`boot-manager update` restamps it into the BLS entry on the next kernel and the
ordering is not quietly lost at upgrade time.

### `rootwait` on any removable root

These images carry no initramfs, so the kernel opens the root device itself.
USB enumeration is asynchronous and slower than the kernel takes to reach that
point, so without `rootwait` the boot ends at `VFS: Unable to mount root fs`
before the stick exists. A SATA or NVMe root never needs it; a USB root always
does.

**An install cannot tell which of those it is, so it always sets it.** The
medium is knowably removable; the disk someone installs onto is not. Measured
on a composed disk attached as `usb-storage`: the root enumerates at 1.861s
and the kernel gives up at 0.778s with
`VFS: Cannot open root device "PARTUUID=..." or unknown-block(0,0)`, naming a
PARTUUID that is entirely correct, then panics. The same image boots over
virtio, and boots over USB once `rootwait` is added. sysfs `removable` is not
the discriminator it looks like -- a USB SSD or an enclosure reports 0 while
enumerating just as slowly -- and the flag costs nothing where the device is
already present (0.734s to mount with it, 0.771s without). The installer that
writes the cmdline is where this is applied; see live-install's DESIGN.md.

No initramfs is a deliberate choice and it holds because the USB root path is
builtin rather than modular -- `USB_XHCI_HCD`, `USB_STORAGE`, `USB_UAS`, `SCSI`,
`BLK_DEV_SD`, `EFI_PARTITION`, and the root filesystem itself: `EXT4_FS`,
`XFS_FS`, `BTRFS_FS` and `EROFS_FS` are all `=y`. A modular root driver cannot
be loaded before root is mounted, so any filesystem `filesystem_root` offers
that is not builtin is an unbootable image. Verify that in the kernel package's
payload, not in a config fragment: a fragment names what it sets, not what it
inherited.

## The kernel is one file

`linux-kernel-stable/data` ships the whole kernel as
`/usr/lib/kernels/<kver>.erofs`: `vmlinuz`, `System.map`, `config` and the
depmod'd module tree in a single image. The loose deliveries are still
supported -- `boot` for the files under `/boot`, `mod` for the tree under
`/usr/lib/modules` -- and anything that reads a path rather than mounting an
image wants them.

A disk image usually wants the erofs instead, for two reasons: `/boot` is the
ESP mount point, so a copy on the root filesystem is shadowed the moment the ESP
mounts, and boot-manager serves the modules out of the erofs anyway. The same
shadowing hides `mod`: boot-manager mounts each kernel's overlay over
`/usr/lib/modules/<kver>`, so `mod` -- including the `build` and `source` links
into `/usr/src` -- is only for a system without boot-manager.

`dev` ships the kernel's build tree twice: as `/usr/lib/kernels/<kver>.devel.erofs`
(boot-manager contract section 4.3), and loose under `/usr/src/linux-<kver>`. The
erofs is the one that matters on a boot-manager system: boot-manager copies it
into its cache beside the kernel and reaps it with it, so a kept kernel can still
be built against after `/usr` has dropped its package, and dkms mounts it at
`/lib/modules/<kver>/build` for the length of a build. The image itself keeps an
empty `build/` as that mount point. The loose tree stays only until nothing reads
`/usr/src`, and is planned to be dropped. Nothing requires `dev`: dkms names no
kernel flavor, and when a build tree is missing it prints the
`sudo pkg install <package>/dev` line for the package that owns that kernel.

Two things unpack it, at opposite ends of the image's life:

| when | what | result |
|---|---|---|
| compose time | `boot-manager update --offline` | kernel copied onto the ESP, BLS entry written, erofs imported under `/var/lib/boot-manager/kernels/<kver>/` |
| every boot | `boot-manager-modules.service` | erofs loop-mounted read-only, overlay stacked, bound onto `/lib/modules/<kver>` |

Both halves are required. `update` leaves its work in the composing process's
mount table, which a reboot discards, so an image that names `data` without the
per-boot unit comes up with `/lib/modules/<kver>` empty -- and then every
`modprobe`, every udev `MODALIAS` hotplug and every in-kernel `request_module`
fails. Check that the unit is enabled in the composed artifact, not that the
package is installed.

## The seed

At boot, `instance-setup` finds its seed as a block device, by filesystem
label under `/dev/disk/by-label`, before the network is up. Everything below
follows from that.

`[seed].layout` picks one of two ways to get the documents to it:

- **`nocloud`** writes them onto a FAT partition labelled `cidata`, sized by
  `[disk].seed_mib`, which is then required to be nonzero. Generic cloud images
  and the live stick use this.
- **`baked`** partitions nothing. After the closure is installed onto the
  mounted target root, compose-disk runs the *target's* instance-setup
  offline against it -- `<root>/usr/bin/instance-setup --offline --root <root>
  -u <seed>/user-data` -- and the account lands in the root's `/etc` for good.
  `[disk].seed_mib` must be 0 and `[seed].label` absent, since there is no
  volume for either to describe. The installer uses this.

### Why nocloud re-reads its seed on every boot

In its default mode instance-setup writes what it reads into `/run/credstore`,
a tmpfs recreated empty on every boot, and the unit carries no
`ConditionFirstBoot`. The administrator is a credential-backed user record whose
credentials live in `/run`, so a `nocloud` seed partition has to stay attached
for the account to keep existing. That suits a stick, whose seed is meant to be
edited, and is wrong for an installed disk: an account that exists only while a
small FAT partition survives is one `mkfs` away from a machine nobody can log
into.

### Baked is for a device install only

`--offline` is the persistent counterpart, as `boot-manager --offline` is for
the boot menu: what it writes lands in the root and the seed is read once, at
install time. It runs against the root compose-disk has mounted writable on a
device target, after the triggers and the guest facts and before anything is
unmounted. An image file is refused before anything is written (a `--dry-run`,
which writes nothing, is let through): it is a published artifact, an account
baked into one is a shared credential (see "The generic image bakes nobody"
below), and the unprivileged staging path, mapped to a single uid, cannot give
anything to an account's uid. A read-only erofs
root is refused as it is for every descriptor. A target root with no
`usr/bin/instance-setup`, or an offline run that exits nonzero, fails the
install with instance-setup's own error: an installed disk missing its account
is the failure this layout exists to remove.

### A hypervisor attaches one; a USB stick has to carry one (nocloud)

Nothing attaches a config drive to a stick, so the seed travels inside the image
as its own FAT partition labelled `cidata`. That also makes it editable without
a rebuild: plug the stick into any machine and the volume mounts with
`user-data` at the top of it.

`seed/` beside a descriptor is layout-neutral source, not a config drive.
Whichever tool builds the volume arranges the documents into the layout the
guest expects -- NoCloud (`cidata`: `user-data`, `meta-data`) or OpenStack
(`config-2`: `meta_data.json`). Same facts, two spellings.

### What is substituted and what is not

Placeholders in a seed are substituted when the volume is built.
`@SSH_AUTHORIZED_KEY@` and `@REPO_BASE_URL@` are the two in use. Both must be
quoted in YAML: `@` is a reserved indicator and a plain scalar may not begin
with one.

The repository **URL** is a placeholder because it is a fact about the network
the guest was booted on, not about the seed: libvirt's default network puts the
host at one address and SLIRP puts it at `10.0.2.2`. Derive it from the network
rather than hardcoding, or editing the network leaves the seed pointing
somewhere unreachable.

The trust **anchors** are deliberately literal. An anchor is a pin. It belongs
in a document that can be reviewed, and a repository that rotates its root
should fail loudly rather than have the new one substituted in behind you.

`repos` in a seed carries the anchor's *content* where
[`pkg-repos.d(5)`](../man/pkg/pkg-repos.d.5) takes a path, because a seed cannot
name a file that does not exist on the target yet: instance-setup writes the
bytes to `/etc/pkg/<name>.root.json` and puts that path in the drop-in. A config
drive is out-of-band with respect to the repository URL, which is exactly what
an anchor requires -- one fetched over the URL it authenticates proves nothing.

## The hybrid ISO

Some providers take nothing but an uploaded ISO -- Vultr's custom ISO, the
Hetzner and OVH consoles, and most small VPS hosts running SeaBIOS. The ISO
boots as a CD beside the instance's own blank disk, so it is the live medium
in a third container, not a cloud image: installing onto that disk is
live-install's job, over whatever remote console the provider offers.
`[disk] format = "iso"` with `filesystem_root = "erofs"` composes one.

### One file, four ways to boot

The same file boots as a CD and when written to a stick with `dd`, under UEFI
and under BIOS:

| boot | how |
|---|---|
| CD, UEFI | El Torito EFI entry: a FAT image holding systemd-boot, the BLS entries, the kernel and the initrd |
| CD, BIOS | El Torito entry: `isolinux.bin`, with the kernel and initrd beside it in the ISO9660 tree |
| disk, UEFI | the same FAT image, appended as a GPT partition of type `EF00` |
| disk, BIOS | `isohdpfx.bin` as the MBR, chaining to isolinux |

`firmware = "hybrid"` is all four and needs `syslinux/data` in the closure;
`firmware = "uefi"` drops the two BIOS rows. The FAT image is sized to what it
holds rather than to `esp_mib`, and the ISO to what the tree holds rather than
to `size_mib`; neither setting applies. The kernel and initrd are therefore on
the medium twice, once for each loader -- 20 MiB, against a firmware reading
the other loader's filesystem.

isolinux shows a plain `boot:` prompt rather than a menu, listening on both
VGA and the first serial port. A menu module draws with box characters that a
serial console renders as noise, and the prompt reads the same on both.

### The root is a file, found by label

Linux never scans a CD for partitions, so `root=PARTUUID=` cannot name
anything on one. The ISO9660 tree carries the erofs as `/live/root.erofs`,
and the cmdline names the medium instead:

```
root=live:LABEL=<volume id> ro rootfstype=erofs
```

live-init reads the volume identifier off every block device -- a CD, a whole
stick, a partition -- mounts the one that matches read-only at
`/run/live/medium`, and mounts the erofs straight from the file
(`CONFIG_EROFS_FS_BACKED_BY_FILE`, no loop device). live-init runs as the
initramfs's only file, with no loader and no libc beside it, so it has to be
the static build: `live-init/bin-static` puts one at `/usr/lib/live-init/init`,
and compose-disk refuses a dynamically linked init by name rather than
composing an image that panics with "No working init found". The volume id is
`[disk].root_label`, and a cmdline that names any other label is refused
before anything is extracted: the mismatch otherwise surfaces as a live-init
timeout on the guest.

### Always volatile, and seeded from a second ISO

A CD has nowhere to write, so the upper is always tmpfs: no persistence
partition, no repart policy, and no `/boot` line in fstab, because on a CD the
ESP exists only inside the El Torito image. `[seed]` must be absent. The seed
arrives the way NoCloud already spells it for this case -- a second ISO with
volume id `cidata`, attached beside the medium -- and instance-setup finds it
by label as it finds a partition. live-init cannot mistake one for the other,
because it matches the medium's label exactly.

### The last `console=` is `tty0`

Every one of these providers offers a VNC console and not all offer serial,
so `tty0` goes last, the live-USB order. Serial is still listed.

## Identity and posture

### The generic image bakes nobody

No user, no password, no ssh key, no hostname. One artifact serves every
instance and the seed is the only thing that differs between them. Root is
locked and there is no autologin, so an image whose seed provisions nobody has
no way in. That is the property: an image that bakes an administrator is not a
generic image, it is a shared credential.

A consequence that reads as a defect and is not: both consoles carry everything
and neither can be logged into, because a seeded account gets an ssh key and no
password. The consoles are for watching the firmware, the boot menu, the kernel
and the provisioning report. Getting *in* is ssh. Opting out means putting a
password hash in the seed (`lock-passwd: false` plus `passwd:`), which is a hash
in whatever git repo the seed is archived in.

### The live image is the opposite, for a reason

A live account has no password and no ssh key -- it is reached by sitting at the
machine, and a password shared by every stick built from one image is not a
credential. It does get full passwordless sudo, because installing,
partitioning, inspecting and repairing the machine the stick was carried to is
the whole job and all of it is root's. `ALL=(ALL) ALL` would prompt for a
password the account does not have, which is not a stricter policy but a broken
one.

The boundary that matters here is physical possession: anyone who can boot their
own medium already owns the machine.

### Autologin costs one duplicated fact

The account is created in the seed; the display manager is pointed at it by
`[guest].graphical_autologin`, which bakes `/etc/gdm/custom.conf`. Two files
have to agree. They are separate only because the published `instance-setup`
cannot write files yet -- pointing gdm at an account is a `write_files` job -- and
the `[guest]` setting goes away once a release implementing that keyword is
promoted.

Until then a seed must not carry the `write_files` block anyway: the keyword is
recognised and reported as unimplemented, so the file would never appear and the
image would stop at a login prompt for an account with no password.

Enabling gdm itself needs nothing, which looks like an omission and is not.
`gdm.service` carries `[Install] Alias=display-manager.service` and no
`WantedBy=`, and systemd's `graphical.target` has
`Wants=display-manager.service`. The alias the preset pass writes at install
time *is* the enablement; nothing needs a `.wants` symlink.

## Composing one

`pkg compose` puts itself in a user namespace as uid 0 before it does anything,
so no `unshare -Ur` wrapper is needed. Forgetting the wrapper used not to fail:
it produced an image whose whole `/usr` was owned by the invoking user and whose
setuid binaries were not setuid, which looks fine until it is booted.

The namespace maps the invoking user's `/etc/subuid` and `/etc/subgid` ranges
above uid 0, through `newuidmap` and `newgidmap`, so a file owned by any other
id keeps its owner: util-linux ships wall and write setgid tty (gid 5).
Extraction drops a set-id bit it cannot give its owner, so without a range
`pkg compose` maps uid 0 alone and warns that such files lose their bits.
The erofs builders keep the staged owners for the same reason, rather than
forcing every file to root.

**Never fakeroot.** It makes `getuid()` report 0 while the process is genuinely
unprivileged, after which `unshare(CLONE_NEWUSER)` writes an identity uid_map
that the kernel refuses, and every prebake trigger dies at spawn with `EPERM`.

Size a physical-medium image to the medium, not to its nominal capacity. An
image larger than the device does not fail loudly, because what falls off the
end is the GPT backup header: the medium still boots off the primary header and
the damage surfaces much later. Leave margin.

Write a raw image to the whole device, not to a partition on it, with nothing on
it mounted:

```
dd if=<image> of=/dev/sdX bs=4M status=progress conv=fsync
```

## Verify in the artifact, not in the log

A compose that exits 0 has resolved a closure and written bytes. It has not
shown that the bytes boot. The checks that have actually caught things:

- image size in bytes against the intended size, and the partition table against
  the design;
- `BOOTX64.EFI` at the removable-media fallback path, which is what makes a
  stick boot on a machine that has never seen it, plus `loader.conf` and a BLS
  entry;
- the BLS entry's `options` line: `rootwait` present where required, the
  intended `console=` last, and its `root=PARTUUID` matching the root
  partition's actual unique GUID read out of the table, not the descriptor;
- for `nocloud`, the seed partition's label, since the label is the entire
  mechanism instance-setup uses; for `baked`, that there is no seed partition
  and the account's records are in the installed root;
- `display-manager.service` resolving to the intended unit, and
  `boot-manager-modules.service` enabled;
- the package database the image ships, read the way the shipped client reads it
  by default. An image where only an explicit `--state-root` answers boots and
  serves perfectly well while reporting that nothing is installed, and has no
  baseline for `pkg upgrade` to diff against;
- for a driver bump, the modules themselves out of the payload. Kernel 7.x
  splits `SND_HDA_CODEC_REALTEK` into per-ALC modules and moved the HDA tree
  from `kernel/sound/pci/hda/` to `kernel/sound/hda/`, so a grep for the old
  name or the old path finds nothing and means nothing.

## Standing gaps

Not defects in any one descriptor; each needs work elsewhere before a descriptor
can close it.

- **No root filesystem growth.** `systemd-repart` and `systemd-growfs-root` ship
  but neither is enabled and there is no `repart.d` config, so a root filesystem
  stays at its composed size on a larger disk. instance-setup deliberately does
  no disk fixing.
- **No CPU microcode yet, on either vendor.** `CONFIG_MICROCODE_LATE_LOADING`
  is off, so the kernel takes microcode only from an early cpio at the front of
  the initrd. boot-manager builds that cpio from
  `/usr/lib/firmware/{intel,amd}-ucode` in the image and prepends it to every
  entry's initrd on every tier (for tier `none` it is the whole initrd), and
  compose-disk runs every shape's `[initrd]` section offline with `--sysroot`
  so it applies at compose time too. It closes once that boot-manager is
  published and the compositions name `intel-ucode` and
  `linux-firmware/data` (which carries `amd-ucode`): today none name
  `intel-ucode`, so an image has nothing to prepend.
- **Secure Boot must be off.** Our systemd-boot is unsigned and enrolled in no
  vendor chain, so firmware with Secure Boot enabled refuses it.
- **No installer GUI.** A live image is a live system only. The seam is in
  place as of 2026-09-12: `compose-disk` takes a device target, enforces the
  empty-disk rule, and -- since 2026-09-14, for a writable root -- partitions
  and formats the disk, mounts it, and installs the closure straight onto it
  with nothing staged; `pkg compose --target <device>` drives it. The
  probe, the seed authoring and the GUI live in the `live-install`
  repository, out of tree per [`source-layout.md`](source-layout.md), and
  its `docs/DESIGN.md` is where that design is written down.
- **An installed system's `machine-id` is unique as of 2026-09-15; an
  image's is still pinned.** A `type = "disk"` descriptor pins
  `[guest] machine_id`, which is right for an image that should be the same
  machine on every boot and was wrong for one an installer writes to a disk,
  where every machine installed from one medium claimed the same identity.
  An install now writes `/etc/machine-id` empty -- systemd's documented
  first-boot marker, so a unique one is generated on first boot -- and takes
  a generated `entry_token` of its own. The ordering is load-bearing and is
  what took two changes to get right: `machine_id` is also boot-manager's
  entry token, which namespaces the BLS entries, so blanking it alone would
  orphan the composed entry one kernel upgrade later, with nothing failing at
  install or at first boot. `compose-disk` writes `entry_token` into the
  staged `/etc/boot-manager.toml` first, pinning that namespace
  independently, and only then blanks the id.
- **`runcmd` / `fbootcmd` are inert.** They are seeded into
  `/run/instance-setup/commands.json` and the commands unit runs, but the
  published instance-setup reports the keyword as unimplemented.
- **Compose writes no `/etc/pkg`.** `pkg-repos.d(5)` describes that layout as
  "what an image bake writes", and compose-disk writes none. Repository
  configuration reaches an instance through the seed instead, so the doc still
  claims a compose behaviour the code does not have.
