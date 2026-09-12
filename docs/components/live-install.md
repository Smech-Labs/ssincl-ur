# live-install

**Layer:** Composition (live medium)
**Sizing:** S (~2 weeks)
**Status:** Not started (specified 2026-09-11)

## Purpose

The installer on the live medium. A GTK4/libadwaita window that lists the
disks it is willing to install onto, collects a hostname and an account, and
drives `pkg compose --target <device>` to put the distribution on the chosen
disk. Named beside `live-init`, which is the other thing that exists only
because a live medium does.

Design, and the reasoning behind every rule below, is in
[`design/installer.md`](../design/installer.md).

## Position in architecture

- **Depends on:** `pkg-cli` (`pkg compose --target`), `compose-disk` (the
  device target and its refusal rules), `instance-setup` (creates the
  account from the seed this crate writes), `polkit` (the two privileged
  calls).
- **Depended on by:** nothing. It is a leaf, and should stay one.
- **Runtime deps carried by the package, not by the composition:**
  `gptfdisk/bin`, `dosfstools/bin`, `mtools/bin`, `e2fsprogs/bin`,
  `pkg/bin`, `polkit/bin`. `compose-disk` shells out to all of the first
  four, and a medium that ships the installer must ship the tools it
  reaches for. Declaring them here is what keeps the live composition from
  having to know the composer's shell-out list.

## Public API surface (planned)

```rust
/// Whole-disk enumeration and the eligibility verdict, one entry per disk
/// present. Ineligible disks are returned, not filtered: the reason is the
/// point.
pub fn probe(floor_bytes: u64) -> Result<Vec<Disk>, Error>;

pub struct Disk {
    pub node: PathBuf,          // /dev/nvme0n1
    pub model: String,
    pub bytes: u64,
    pub removable: bool,
    pub verdict: Verdict,
}

pub enum Verdict {
    Eligible,
    NotWholeDisk,
    ExcludedKind(&'static str),  // loop, ram, zram, dm, md, optical
    Held,                        // holders or child partitions present
    LiveMedium,
    Mounted,
    HasPartitionTable(u32),      // n entries
    HasSignature(&'static str),  // ext4, LVM2_member, ...
    TooSmall { need: u64 },
}

/// The device this session booted from: /run/live/disk when live-init put
/// it there, else the disk backing `/` via st_dev and /sys/dev/block.
/// `None` means undetermined, which disables every removable disk.
pub fn live_device() -> Option<PathBuf>;

/// The NoCloud user-data the installed system provisions itself from.
pub fn seed_user_data(hostname: &str, user: &str, password: &str) -> String;
```

The binary carries `live-install probe --json`, which is the whole of the
above behind `pkexec`, and is what the GUI calls rather than doing
privileged reads itself.

## Key invariants

- **Empty disks only, and the refusal is not this crate's alone.**
  `compose-disk` re-checks every eligibility rule at the device target and
  refuses independently, with `--force` the one override. This crate's copy
  exists to grey a row out and say why, not to be the thing standing between
  a mistake and somebody's disk.
- **Every disk present is reported.** A disk missing from the list is
  indistinguishable from a broken installer. Ineligible rows carry their
  `Verdict` and the UI renders it.
- **The size floor is derived from the install descriptor**, never a
  constant.
- **Repo reachability is part of eligibility.** A network-only install that
  discovers it has no route after the disk is partitioned is the one failure
  mode with no recovery. It is checked before the target is touched.
- **No privileged work in the UI process.** Two `pkexec` calls, `probe` and
  `compose`, and nothing else.
- **The GUI collects three fields.** Target, hostname, account. A fourth
  belongs in the install descriptor.
- **User-visible strings carry no vendor stamp.** The desktop entry is
  `Name=Install to Disk`.

## Test requirements

- **Eligibility against loop devices (CI gate):** one case per `Verdict`,
  built with `losetup` over crafted images -- a fresh GPT, a bare MBR, a
  whole-disk ext4 with no table, a disk under 5 MiB, a held device. Skips
  cleanly without `losetup`, matching `compose-slice`'s treatment of a
  missing `mkfs.erofs`.
- **`live_device` both ways:** a `/run/live/disk` fixture, and the
  `st_dev` walk against a real mount.
- **Seed round trip:** the emitted `user-data` parsed back by the same
  reader `instance-setup` uses, asserting the account name reaches it.
- **A real install, in qemu:** an empty virtual disk attached to a booted
  live image, install, detach the medium, boot the result to a login prompt.
  This is the only test that proves the component and it is the acceptance
  gate.
- The GUI carries no coverage requirement; everything that could fail lives
  behind `probe` and `seed_user_data`, which do.

## Acceptance criteria for MVP

- [ ] `live-install probe --json` classifies every disk on a real machine
      correctly, including the one it booted from.
- [ ] An empty disk in qemu receives an install and boots unattended to gdm.
- [ ] The installed system asks for a password (no autologin) and the seeded
      account logs in.
- [ ] A non-empty disk cannot be selected in the GUI *and* is refused by
      `compose-disk` when named directly.
- [ ] No route to the repos is reported before the disk is touched.
- [ ] Coverage >=90% on everything outside the UI module.

## References

- [`design/installer.md`](../design/installer.md) -- the design.
- [`design/bootable-images.md`](../design/bootable-images.md) -- what a
  `type = "disk"` composition has to get right.
- [`design/install.md`](../design/install.md) -- the `--force` doctrine the
  device refusal follows.
- [`components/compose-disk.md`](compose-disk.md) -- the composer this
  drives.
