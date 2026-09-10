# live-usb

A GNOME desktop on a USB stick, booted on real Intel hardware.

Every other composition here targets a hypervisor. This one targets a machine
nobody enumerated in advance, and almost all of its differences from
`generic-cloud` follow from that single fact.

## What makes it a USB image rather than a disk image

**`rootwait` on the cmdline.** The one that actually decides whether it boots.
These images carry no initramfs, so the kernel opens the root device itself.
USB enumeration is asynchronous and slow -- slower than the kernel takes to
reach that point -- so without `rootwait` it panics with `VFS: Unable to mount
root fs` before the stick exists. A SATA or NVMe root never needs it; a USB
root always does.

**`console=tty0` last.** The kernel prints to every console on the line, but
`/dev/console` -- what PID 1 and every unit with `StandardOutput=...+console`
writes to -- is the *last* one. `generic-cloud` ends with `ttyS0` because a
headless instance has nothing else. A laptop usually has no serial port at all,
so ending with `ttyS0` sends the whole boot report somewhere nobody can read.
Both are listed; only the order changed.

**Raw output, not qcow2.** The image is written to the medium byte for byte.

**A third partition.** See below.

## Where the kernel comes from

The whole kernel is one file: `/usr/lib/kernels/<kver>.erofs`, shipped by
`linux-kernel-stable/data`. It carries `vmlinuz`, `System.map`, `config` and
the depmod'd module tree -- 2489 modules, the same set the package's `mod`
subpackage ships loose.

Those loose deliveries are still there and still supported: `boot` for the
files under `/boot`, `mod` for the tree under `/usr/lib/modules`. Anything
that reads a path rather than mounting an image wants them. This image does
not, for two specific reasons -- `/boot` is the ESP mount point here, so a
copy on the root filesystem is shadowed the moment the ESP mounts, and
boot-manager already serves the modules out of the erofs.

Two things unpack it, and they run at opposite ends of the image's life:

| when | what | result |
|---|---|---|
| compose time | `boot-manager update --offline` | kernel copied onto the ESP, BLS entry written, erofs imported to `/var/lib/boot-manager/kernels/<kver>/` |
| every boot | `boot-manager-modules.service` | erofs mounted read-only, overlay stacked, bound onto `/lib/modules/<kver>` |

The second one is why this image can leave `mod` out, and why it could not
have any earlier: `update` leaves its work in the kernel's mount table, which
a reboot discards, so without a per-boot unit `/lib/modules/<kver>` comes up
empty and every `modprobe`, every udev `MODALIAS` hotplug and every in-kernel
`request_module` fails. That unit ships in `boot-manager/data` from release
10; before it, the package installed only the binary.

## The seed partition

`instance-setup` is what creates `live-usb-user`, and it finds its seed as a
block device by filesystem label under `/dev/disk/by-label`. On a cloud
instance the hypervisor attaches one. Nothing attaches one to a USB stick, so
the seed travels inside the image as its own FAT partition labelled `cidata`.

It could not instead be baked into the root at compose time, which is the part
worth knowing before trying: instance-setup writes what it reads into
`/run/credstore`, a tmpfs recreated empty on every boot. That is the opposite
of `boot-manager --offline`, whose output lands on the ESP and persists.

Being a separate partition also means the seed is editable. Plug the stick into
any machine and `cidata` mounts as its own volume with `user-data` at the top
of it -- change the username, add an ssh key, tighten the sudo grant, and
reboot the stick. No rebuild.

## Logging in

`gdm` logs `live-usb-user` in automatically. That takes two agreeing settings
in two files, which is the one piece of duplication here:

| what | where |
|---|---|
| the account is created | `seed/user-data` |
| gdm is pointed at it | `composition.toml`, `[guest] graphical_autologin` |

They are separate because the *published* `instance-setup` (0.3.0) cannot write
files -- pointing gdm at an account is a `write_files` job. That keyword is now
implemented upstream (`instance-setup` d44a502), so once 0.4.0 is cut and
promoted the `[guest]` setting goes away and the seed owns the whole live-USB
posture:

```
write_files:
  - path: /etc/gdm/custom.conf
    permissions: "0644"
    content: |
      [daemon]
      AutomaticLoginEnable=True
      AutomaticLogin=live-usb-user
```

Until then the seed must not carry that block: 0.3.0 recognises `write_files`
and reports it as unimplemented, so the file would simply never appear and the
stick would stop at a login prompt for an account with no password.

Enabling gdm needs nothing at all, which looks like an omission and is not:
`gdm.service` carries `[Install] Alias=display-manager.service` and no
`WantedBy=`, and systemd's `graphical.target` has
`Wants=display-manager.service`. The alias the preset pass writes at install
time *is* the enablement.

The account has no password and no ssh key -- it is reached by sitting at the
machine, and a password shared by every stick built from this image is not a
credential. It does have full passwordless sudo (`sudo: ALL=(ALL)
NOPASSWD:ALL` in `seed/user-data`, plus `wheel`), because installing,
partitioning, inspecting and repairing the machine the stick was carried to is
the whole job and all of it is root's. `ALL=(ALL) ALL` would prompt for a
password this account does not have, which is not a stricter policy but a
broken one. The boundary that matters here is physical possession of the
stick: anyone who can boot their own medium already owns the machine.

## Known gaps

**No Intel CPU microcode.** `linux-firmware` ships `amd-ucode` and no
`intel-ucode` -- Intel publishes it from a separate repository that is not
packaged here. The machine runs whatever microcode its firmware loaded.
Closing it needs a new recipe *and* an early-cpio initrd (or
`CONFIG_EXTRA_FIRMWARE`), because `CONFIG_MICROCODE_LATE_LOADING` is off.

**Secure Boot must be off.** Our systemd-boot is unsigned and enrolled in no
vendor chain, so firmware with Secure Boot enabled will refuse it.

**Kernel 7.1.5-7 is not published into Common yet.** It is the release that
moves the erofs into `linux-kernel-stable/data`; against an older repo that
name resolves the `/boot` copies and no erofs at all, and the compose produces
an unbootable image. 7.1.5-5 (published) is where `IWLWIFI`,
`SND_HDA_CODEC_REALTEK` and `SND_HDA_CODEC_HDMI` first turn on -- they were
unset before it not by decision but by inheriting `x86_64_defconfig`, since
the Clear config fragment names none of them.

**`boot-manager mount-modules` has not been exercised on real hardware.** Its
suite is green and the compose-time half is verified end to end, but the
runtime half -- loop-mounting the erofs, stacking the overlay, binding it onto
`/lib/modules/<kver>` -- needs root and a real boot. Until a stick has come up
and shown modules, treat the first boot as the test.

## Building it

```
cargo run -p pkg-cli --bin pkg -- compose \
    --composition=composition/live-usb/composition.toml \
    --output=/var/tmp/live-usb.img
```

No `unshare -Ur` wrapper: `pkg compose` enters a user namespace as uid 0
itself. Never fakeroot -- it reports uid 0 without the namespace, and every
prebake trigger then dies at spawn.

Takes a few minutes and produces an 8 GiB raw image (~3.7 GiB on disk; it is
sparse, and `dd` writes the holes as zeroes).

## Writing the stick

The composed artifact is a raw image. Write it to the whole device, not to a
partition on it, and make sure nothing on the stick is mounted first.

```
sudo dd if=live-usb.img of=/dev/sdX bs=4M status=progress conv=fsync
```
