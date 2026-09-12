# Installer

The live medium installs the distribution onto a disk. This doc specifies
what that means, and it is short on purpose: nearly all of it is machinery
that already exists for composing a disk image, pointed at a device node
instead of a file.

[`bootable-images.md`](bootable-images.md) listed "no installer" as a
standing gap. This doc closes it.

## The framing: a composition with one variable

The installer is not a partitioner, not a package picker, and not a system
configuration tool. It is a **composition runner**. What an installed system
is comes from a `composition.toml` that ships inside the installer package;
the person running it supplies exactly:

- the target device,
- a hostname,
- a user name and password.

Everything else -- the package list, the partition layout, the bootloader,
the kernel cmdline -- is fixed by the descriptor and reviewed the way every
other composition is. This is what keeps the component small enough to be
worth having, and it is the property to defend when the first feature
request arrives: a knob that is not one of those three belongs in the
descriptor, not in the GUI.

## Target eligibility

The installer offers **whole disks that are entirely empty**. Nothing else,
and no partition editor: there is no case where this installer takes a disk
apart, so there is nothing to get wrong.

### Enumerate everything, enable what qualifies

Every disk is listed. The ineligible ones are shown disabled, each with the
reason it was refused attached to the row:

```
  nvme0n1   953.9 GB   Samsung SSD 990 PRO                  [ install here ]
  sda       465.8 GB   contains a GPT with 3 partitions        (disabled)
  sdb        14.3 GB   is the medium this session booted from  (disabled)
  sdc        62.5 MB   too small (needs at least 6.2 GB)       (disabled)
```

A list that silently omits the machine's only disk is indistinguishable from
a broken installer, and the person in front of it has no way to find out
which. The probing cost is identical either way; the reason string is the
entire difference between safe and safe-plus-diagnosable.

### What "empty" means

A disk qualifies when all of these hold:

- it is a whole disk, not a partition (no `partition` attribute in sysfs);
- its kind is real storage -- `loop`, `ram`, `zram`, `dm-*`, `md*` and
  optical devices are excluded by name before anything is read;
- it has no holders (`/sys/block/<dev>/holders` empty) and no child
  partition nodes;
- it is not the device this session booted from (below);
- nothing on it is mounted, and it is not a member of an assembled md or
  dm set;
- LBA 1 carries no valid GPT header, and the MBR at LBA 0 has no non-zero
  partition entry;
- the first and last 64 KiB carry no filesystem, RAID or LVM signature;
- it is at least the descriptor's `size_mib` plus GPT overhead. The floor
  is derived, never a constant: the descriptor is what decides how big an
  install has to be, and a hardcoded number goes stale the first time the
  package list grows.

The last two are the ones that need privileged reads, and they are the ones
that catch a disk somebody already wiped the table off but not the
filesystem underneath it.

### Finding the live medium

Two paths, because the live image has two shapes:

- **erofs + overlay** (`live-init`): the init already writes the boot disk
  node to `/run/live/disk`, having read the GPT to find its partitions.
  Read it.
- **ext4 writable root** (what `live-usb` composes today): there is no
  initramfs and no `/run/live/disk`. Resolve it instead by `stat`ing `/`,
  taking `st_dev`, and walking `/sys/dev/block/<major>:<minor>` up to its
  parent disk.

Refusing to offer *any* disk when neither answer is available is wrong --
it makes an unrelated failure look like an empty machine -- but proceeding
with the boot medium unknown is worse. The rule is: if the live device
cannot be determined, every removable disk is disabled with that as the
stated reason, and fixed disks remain offerable.

## The installed system is not the live system

The install composition is a sibling of `live-usb`, not the same file.
Every difference below is a defect if it is carried over:

| | live-usb | installed |
|---|---|---|
| `graphical_autologin` | `live-usb-user` | absent -- gdm asks |
| `live-desktop-defaults` | present (no screen lock) | absent |
| `rootwait` on the cmdline | required (USB) | absent (SATA/NVMe) |
| last `console=` | `tty0` | `tty0` |
| root partition PARTUUID | pinned in the descriptor | pinned in the descriptor |
| `[seed]` partition | provisioning input | identity input (below) |
| `size_mib` | sized to the stick | a floor; repart grows it |

`size_mib` deserves the note. It is not a target and does not need to match
the disk: as of the 2026-09-11 compose-disk change the ext4 shape ships
`/usr/lib/repart.d/50-root.conf` and mounts `/` with `x-systemd.growfs`, so
the root partition and its filesystem both expand to fill the medium on the
first boot. `sgdisk` writes the backup GPT header at the true end of the
device, so the tail is simply free space until then. The installer computes
no sizes.

## Identity comes from the seed, again

`GuestConfig` can bake a root password hash and nothing else; it has no way
to create a non-root account. Rather than add one, the installed system
carries a seed partition and `instance-setup` creates the account from
NoCloud `user-data`, exactly as the live stick does. The installer's job is
to write three fields into a seed document.

This is reuse rather than economy of effort. A second user-creation
mechanism would be the "almost the same" anti-pattern in its purest form,
and it would be the one that only ever runs on a real person's machine --
the worst possible place to keep a second implementation. The cost is a
16 MiB partition that stays on the installed disk and an `instance-setup`
run on every boot, which is what `generic-cloud` already does.

## Identity of the machine itself

The live descriptor pins `machine_id`, which is right for a stick that
should be the same machine on every boot and wrong for an install: every
disk this installer writes would come up claiming to be the same host.

So the installed system's `/etc/machine-id` is written **empty**. A
zero-byte `/etc/machine-id` is systemd's documented first-boot marker -- it
is what raises `ConditionFirstBoot=yes` -- and systemd generates and commits
a unique ID from it on the first boot. No new unit: the machinery already
ships and already runs. The installed cmdline drops
`systemd.firstboot=off` accordingly.

### This requires pinning boot-manager's entry token first

`machine_id` is not only an identity in these images. It is boot-manager's
**entry token**, which namespaces the BLS entries and the on-`$BOOT` kernel
directories, and the two uses are currently entangled in a way that makes
the blanking above silently wrong:

- At compose time, `guest.rs` writes `entry_token = <machine_id>` into a
  throwaway `boot-manager.offline.toml` in the work directory, because
  `--offline` refuses to fall back to a host machine-id that is not the
  image's.
- The `/etc/boot-manager.toml` that lands *in the image* carries
  `boot_root`, `timeout`, `extra` and the `[initrd]` section, and **no
  `entry_token`** -- so on the installed system boot-manager resolves the
  token from `/etc/machine-id` at runtime.

Today those agree only because the baked machine-id is the same value the
offline run used. Blank the machine-id and they diverge on the first kernel
upgrade: boot-manager resolves the token from the newly generated ID, writes
its entries under a different namespace, and the compose-time entry is
orphaned on the ESP. Nothing fails at install and nothing fails at first
boot; it surfaces as a stale boot menu one upgrade later.

The fix is one line in the staged config, not a change to boot-manager --
the field already exists and is already documented as "optional; else
`/etc/machine-id`". `compose-disk` writes `entry_token` into
`/etc/boot-manager.toml`, pinning the namespace independently of the
machine's identity. A token shared across every machine this installer
produces is harmless: it namespaces entries within one ESP, and these disks
have one OS each.

Ordering, therefore: pin the entry token, then blank the machine-id. Either
alone is a defect.

## Packages come from the network

**Decided: network only.** The install composition resolves against the
Sandcastle repos over HTTP. The medium carries no package payloads.

Consequences, stated because they are real and not hypothetical:

- **No route to the repos means no install.** This is the only pre-flight
  that can fail after the person has committed to a disk, so it is checked
  *before* the disk is touched: a repo reachability probe is part of
  eligibility, not part of the compose.
- **An install is not reproducible from the medium alone.** The installed
  system gets what the repo has today, not what the stick shipped. That is
  a feature -- nobody wants a fresh install that is three months stale --
  but it means the medium is not an archive, and a build from a given stick
  is not a fixed artifact.
- **The image stays small.** Baking a payload repo would roughly double it.

Should this need revisiting, the mechanism is already there: `pkg-fetch`
accepts `file://` URLs, so an on-medium repo is a second `[[repos]]` entry
and a directory, not new code.

## The seam: composing onto a block device

`compose-disk` never treats the image as a filesystem object after it
creates it. `create_raw` does `File::create` + `set_len`; everything after
that is `sgdisk <path>`, `mkfs.fat` and `mtools` at byte offsets, `mke2fs`,
`dd` and `boot-manager --offline`. Every one of those works identically on
`/dev/nvme0n1`. Three things change, and nothing else:

1. **`create_raw` is skipped.** The device exists and must not be created,
   removed or truncated.
2. **The total size is read from the device** (`BLKGETSIZE64`), not taken
   from `size_mib`.
3. **The finalize copy is skipped.** `to_raw` / `to_qcow2` exist to publish
   an intermediate at the operator's path; a device target has already been
   written in place.

Partition addressing stays offset-based even though the kernel exposes real
partition nodes after `sgdisk`. One code path is worth more than the
convenience, and the offsets are what the existing tests assert.

### Where the refusal lives

The "empty disk only" rule is enforced in **compose-disk**, not in the GUI.
A device target is refused unless it is a block device, a whole disk,
unmounted, holder-free and carrying no partition table -- and `--force` is
the one override, per [`install.md`](install.md).

The GUI performs the same checks so it can grey rows out and explain them,
but a GUI that is the *only* thing standing between a typo and somebody's
disk is one dialog away from eating it. The check belongs next to the write.

### Owning lanes

| Change | Lane |
|---|---|
| Device target, size probe, refusal rules | `compose-disk/` |
| `entry_token` in the staged `boot-manager.toml` | `compose-disk/` |
| `pkg compose --target <device>`, skip finalize | `pkg-cli/` |
| Probe, seed authoring, GUI | `live-install/` |
| Recipe, runtime deps, desktop entry | registry (designer) |

Cross-lane by construction; maintainer-approved as a unit.

## Scratch space

The materialized closure has to land somewhere writable before it is imaged,
and it is larger than the image is dense -- call it 2.5 GiB for the desktop
closure. On the live medium this is already solved: the live root grows onto
the whole stick on its first boot via the same repart mechanism described
above, so any stick meaningfully larger than the image has room. `/tmp` is
tmpfs and is not the answer; the staging tree goes under `/var/tmp`.

A stick sized exactly to the image is the case that fails, and it fails
before the target disk is touched. Check free space in eligibility.

## UEFI

Nothing special is required. `compose-disk` writes `BOOTX64.EFI` at the
removable-media fallback path, which is what makes a medium boot on a
machine that has never seen it -- and on a disk that is the machine's only
OS, the fallback path is reached with no NVRAM entry at all.

A named boot entry (`bootctl install`, writing an EFI variable) is
deliberately deferred. It needs the live session to have been UEFI-booted
with efivarfs writable, it is the step that can brick a firmware boot order,
and it buys nothing on a single-OS disk. Add it when there is a second OS to
coexist with, which is also when the "empty disks only" rule stops holding.

## Privilege

The GUI never runs as root. Two privileged operations, each its own
`pkexec` invocation:

- `live-install probe --json` -- the full eligibility scan, including the
  signature reads that need a raw device read.
- `pkg compose --target <device> ...` -- the install itself.

Splitting the probe out this way is not only about privilege: it is what
makes the whole eligibility rule set testable headlessly, against loop
devices, with no display and no GTK. A GUI cannot carry a coverage
requirement; a JSON-emitting subcommand can, and everything interesting
lives there.

Running the whole GUI under `pkexec` was considered and rejected. Beyond
being a root GTK client on a Wayland session, it makes the interesting logic
reachable only through a display.

## What the GUI is

Three screens, no wizard framework:

1. **Pick a disk.** The list above. Nothing else on the screen.
2. **Who are you.** Hostname, user name, password. Written to the seed.
3. **Watch it happen.** `pkg compose -vvv` with its stderr streamed into a
   scrolling text view, and the exit status at the end.

The third is the maintainer's call for the first generation and it is the
right one. `pkg-cli` already has a verbosity contract
([`pkg-cli/VERBOSITY.md`](../../pkg-cli/VERBOSITY.md)): `-vvv` is a
per-item waterfall on stderr, deliberately unbounded, while `--json` keeps
stdout clean. Inventing a progress protocol before an installer has ever run
once would be designing a percentage against a guess, and a scrolling log is
the one progress indicator that cannot be wrong about what it is doing.

GTK4 and libadwaita are in the live closure already, and the Rust bindings
(`rust-gtk4`, `rust-libadwaita`) are built in Common, so the GUI adds
essentially nothing to the image.

## Not in the first generation

Each of these is a decision, not an oversight:

- **A disk that is not empty.** No partition editing, no shrinking a
  Windows volume, no dual boot. This is the single largest source of
  installer complexity and data loss in every other distribution.
- **An offline install.** Decided above.
- **The erofs + overlay immutable root.** Blocked: nothing packages
  `live-init`, so `compose-disk` refuses that shape by name. `filesystem_root`
  stays a descriptor field the installer passes through, so it lights up the
  day that lands.
- **LUKS.** Wanted, and it changes the partition layout rather than the
  installer, so it belongs in `compose-disk` first.
- **A named UEFI boot entry.** Above.
- **BIOS / legacy boot.** The medium is UEFI-only already.
- **RAID and LVM targets.**
- **Localization beyond passing timezone and keymap through to the seed.**

## Decided

- **The install `composition.toml` ships in the installer package**, not in
  the composition registry. The medium is then self-contained about *what*
  it installs while still fetching the payloads, and there is no descriptor
  to retrieve before the disk is touched. The cost, accepted: the descriptor
  is reviewed as part of a recipe rather than alongside `live-usb` and
  `generic-cloud`.
- **`/etc/machine-id` is generated on first boot**, per the section above.
- **Eligibility does not consult NVRAM boot order.** Only the device this
  session booted from is refused. A machine whose firmware would rather boot
  something else is a boot-menu problem, and the boot menu can address it.
