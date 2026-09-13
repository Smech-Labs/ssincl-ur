# Installer

The live medium installs the distribution onto a disk. This doc specifies
what that means, and it is short on purpose: nearly all of it is machinery
that already exists for composing a disk image, pointed at a device node
instead of a file.

[`bootable-images.md`](bootable-images.md) listed "no installer" as a
standing gap. This doc closes it.

## The framing: a composition with one variable and one choice

The installer is not a partitioner, not a package picker, and not a system
configuration tool. It is a **composition runner**. What an installed system
is comes from a `composition.toml` that ships inside the installer package;
the person running it supplies exactly:

- the target device,
- a hostname,
- a user name and password.

- and which of a small closed list of **profiles** to install.

Everything else -- the package list, the partition layout, the bootloader,
the kernel cmdline -- is fixed by the descriptor and reviewed the way every
other composition is. This is what keeps the component small enough to be
worth having, and it is the property to defend when the first feature
request arrives: a knob that is not one of those four belongs in the
descriptor, not in the GUI.

The profile is the interesting one, and it is a choice *among descriptors*
rather than a knob inside one -- which is what keeps the rule above intact.

## Software selection

Sets-based, and a closed list. The installer never shows a package name and
has no package picker.

### Profiles are whole descriptors, not a field

The installer package ships one complete `composition.toml` per profile and
a `profiles.toml` that indexes them:

```toml
[[profile]]
id          = "desktop"
name        = "Desktop"
description = "The GNOME desktop this medium is running."
composition = "desktop.toml"
default     = true

[[profile]]
id          = "server"
name        = "Server"
description = "No desktop. Console, network, and the package manager."
composition = "server.toml"
```

Each `composition.toml` is an ordinary descriptor naming ordinary sets --
`+sys`, `+gnome`, `+firmware-pc` -- and is reviewed exactly like `live-usb`
and `generic-cloud` are. Nothing about the composition schema changes, and
neither `images.md` nor `pkg-cli`'s reader learns a new table. A new profile
is a new file in the installer's recipe.

The alternative -- a `[[profile]]` table inside one descriptor, with the
package list varying by branch -- was rejected for that reason. It puts a
conditional into a format whose whole value is being flatly declarative, and
it makes every other consumer of `composition.toml` learn about a case only
the installer has.

The cost, accepted: the base package list is repeated across profiles rather
than shared. Descriptors are declarative and reviewed, an include mechanism
would be the schema change this design just avoided, and in practice a
desktop profile and a server profile differ in most of their body anyway.

### Why sets and not a package list

Sets are already the project's unit of "a coherent thing to install", they
are already maintainer-owned files, and they are already what a composition
names. A package picker produces closures nobody has ever resolved, let
alone booted, and it is the single feature that turns a small installer into
a large one. A profile is a thing somebody built and booted on purpose.

### What ships in the first generation

Two profiles: the desktop the medium is running, and no desktop at all.

Plasma is deliberately not among them despite `sets/plasma.toml` existing.
The medium boots GNOME, so a Plasma choice installs a desktop the person in
front of it has not seen, cannot try first, and whose packages are not in
the medium's own closure. Offer it when there is a Plasma live medium to
try it from. Adding it then is a file in a recipe, not a code change, which
is the point of the shape above.

### Selection comes first, and pays for the pre-flight

The profile is chosen before the disk, because the closure is what sets the
size floor and the floor is what decides which disks are eligible.

Resolving it is also the network pre-flight the network-only decision
requires. `pkg compose --dry-run --json` resolves the closure and returns
before touching anything (`cmd/compose.rs:214`), so one call answers both
questions: whether the repos are reachable at all, and how large the install
is going to be. The floor is measured from the closure rather than declared
as a constant, which is what keeps it honest as the package list grows.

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

### Except devices that are not disks at all

The rule above is about **disks** -- something a person could reasonably
expect to install onto. Loopback, ramdisk, zram, device-mapper, RAID and
optical devices are omitted from the listing entirely, not shown disabled.

This is not an exception to the rule so much as the rule applied honestly. A
live image carries around ten loop devices; listing them pushes the one disk
that matters off the screen, which is precisely the harm that
listing-with-reasons exists to prevent. No reason string makes a loopback
useful to the person choosing a disk.

The distinction that has to hold is **kind versus state**. A device is
dropped only for what it *is*; a real disk refused for its *state* --
mounted, held, already partitioned, too small, unreadable, or the live
medium itself -- is always listed, with its reason. The filter therefore
keys on the verdict being `ExcludedKind`, never on the device name: a
name-based filter would look correct against a loop device and quietly start
hiding real disks the day one is named unexpectedly.

`live-install probe --all` restores the full listing, for testing and for
working out why a device is missing.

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
- it is at least the chosen profile's resolved closure plus GPT overhead.
  The floor is measured, never a constant: it comes from the dry run
  described under Software selection, so it tracks the package list instead
  of going stale behind it.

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
  *before* the disk is touched -- by the profile dry run, which cannot
  succeed without reaching every repo in the chain.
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
| Probe, seed authoring, GUI, polkit action | `live-install` (own repo) |
| Recipe, runtime deps, desktop entry | registry (designer) |

Cross-lane by construction; maintainer-approved as a unit. `live-install` is
not a workspace crate -- see [`source-layout.md`](source-layout.md) -- so its
row is a separate repository rather than a lane on `main`.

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
`pkexec` invocation, and **both re-enter the installer binary**:

- `live-install probe --json` -- the full eligibility scan, including the
  signature reads that need a raw device read.
- `live-install compose --composition <file> --target <device>` -- takes the
  two arguments and `exec`s exactly one fixed `pkg compose -vvv`.

### The privileged call is never `pkg`

The second one is the one worth arguing about, because `pkexec pkg compose
--target ...` is the obvious spelling and it is wrong.

`pkexec` resolves its action by **program path**: an action annotated
`org.freedesktop.policykit.exec.path=/usr/bin/pkg` is a grant over `pkg`,
not over this invocation of it. With `allow_active=yes` it would let every
active local user run the package manager as root with any arguments it
accepts -- a standing passwordless root grant, issued by the installer, over
a binary belonging to another package. Naming the installer instead keeps
the grant to what the installer will do with it.

The same resolution rule means one action covers the **whole** binary, since
pkexec cannot tell subcommands apart. So `live-install gui` refuses to run
as root rather than relying on nobody trying it -- which is also the final
answer to running the whole GUI under `pkexec`, considered and rejected:
beyond being a root GTK client on a Wayland session, it makes the
interesting logic reachable only through a display.

### Why `allow_active=yes`, and what keeps it safe

Without an action of its own, `pkexec` falls back to
`org.freedesktop.policykit.exec`, which is `auth_admin`: a password prompt.
There is no password to type. The live account is created by
`instance-setup` from the seed with no credential at all, deliberately,
because a password baked into an image every stick shares is not a
credential. The fallback is not the more secure option here; it is an
installer that cannot run, behind a dialog nobody can dismiss -- the same
trap `live-desktop-defaults` avoids by disabling the screen lock for that
same account.

What makes the grant acceptable is containment, and it is worth stating as
an obligation rather than an observation:

- the policy ships **only** in the `live-install` package;
- that package belongs to the **live composition only**, and must appear in
  no installed-system profile;
- on that medium the account already holds `ALL=(ALL) NOPASSWD:ALL`, and the
  security boundary is physical possession of the stick, since anyone who
  can boot their own medium on a machine already owns it.

So it adds no authority that is not already there. On an installed system
the same grant would be a real escalation, and there the package and its
policy are simply absent. Nothing enforces that yet -- it is a property of
composition descriptors that do not exist.

`allow_inactive` is `no`: a session that is not the one at the machine has
no business repartitioning its disks.

Splitting the probe out is not only about privilege: it is what makes the
whole eligibility rule set testable headlessly, against loop devices, with
no display and no GTK. A GUI cannot carry a coverage requirement; a
JSON-emitting subcommand can, and everything interesting lives there.

## What the GUI is

Four screens, no wizard framework:

1. **What to install.** The profiles from `profiles.toml`, one row each,
   default preselected. Choosing one runs the dry run, which is both the
   network pre-flight and the size floor the next screen needs.
2. **Pick a disk.** The list above. Nothing else on the screen.
3. **Who are you.** Hostname, user name, password. Written to the seed.
4. **Watch it happen.** `pkg compose -vvv` with its stderr streamed into a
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
- **A package picker.** Profiles only, per Software selection.
- **A Plasma profile.** Same section: not until there is a Plasma medium to
  try it from.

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
