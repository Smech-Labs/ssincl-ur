# pkg-gc

**Layer:** Install
**Sizing:** M (~3 weeks)
**Status:** MVP (~90%); consumed by pkg-install

## Purpose

GC-style remove safety. Refuses to remove a package whose libraries are still referenced by:

1. Installed binaries (DT_NEEDED in shipped ELFs).
2. Currently running processes (`/proc/*/maps`).
3. Loaded kernel modules (`/proc/modules`).

The same scan answers `needs-restart` after upgrade.

## Position in architecture

- **Depends on:** pkg-state, pkg-format, elf-read.
- **Depended on by:** pkg-install.

## Public API surface

This block is the whole public surface; the ELF and `/proc` readers are private.

```rust
/// Filesystem and /proc sources the scan reads. The caller names both;
/// tests inject fake roots.
pub struct Scanner {
    pub rootfs: PathBuf,
    pub proc_dir: PathBuf,
}

impl Scanner {
    pub fn new(rootfs: impl Into<PathBuf>, proc_dir: impl Into<PathBuf>) -> Self;
    pub fn check_removable(&self, state: &State, candidate: &PackageId)
        -> Result<(), RemoveBlocker>;
    /// Checks every candidate as if all of `candidates` are removed
    /// together: a DT_NEEDED reference from a package that is itself
    /// being removed is not a blocker. Returns the subset that stays
    /// blocked, each mapped to EVERY reason found (never empty): one per
    /// loaded module, per needed soname, per mapped path, plus any failed
    /// scan. `check_removable` returns the first. Empty map means all
    /// candidates are removable.
    pub fn check_removable_set(&self, state: &State, candidates: &BTreeSet<PackageId>)
        -> BTreeMap<PackageId, Vec<RemoveBlocker>>;
    /// The same, for a transaction that goes on supplying some of what
    /// the candidates provide (an upgrade's new side): a soname
    /// `survives` vouches for raises no InstalledBinaryNeeds, and when
    /// no candidate has a soname left to lose, the DT_NEEDED walk over
    /// every retained ELF is not made. pkg-install passes its post-state.
    pub fn check_removable_set_keeping(&self, state: &State,
        candidates: &BTreeSet<PackageId>, survives: &dyn Fn(&PackageId, &str) -> bool)
        -> BTreeMap<PackageId, Vec<RemoveBlocker>>;
    pub fn needs_restart(&self, transaction: &Transaction<'_>)
        -> Result<Vec<NeedsRestart>, RestartScanUnavailable>;
}

/// The live-process scan could not run: which processes still map replaced
/// files is unknown, not none. Never encoded as a fake process.
pub struct RestartScanUnavailable { pub what: String }

pub enum RemoveBlocker {
    InstalledBinaryNeeds { binary: PathBuf, soname: String },
    RunningProcessHolds { pid: i32, mapped_path: PathBuf },
    /// `path` is the `.ko` the loaded module came from. pkg-gc reports the
    /// fact; only a caller that knows the transaction shape can tell a
    /// module whose file is being *replaced* (upgrade in place, the path
    /// survives in the post-state) from one whose file is going away
    /// (a kernel version bump moves the whole modules tree).
    KernelModuleHolds { module: String, path: PathBuf },
    /// A required safety scan could not be performed for a reason other
    /// than the path being absent -- an unreadable /proc, a malformed
    /// ELF among the retained binaries. Fail closed: refuse the removal
    /// rather than read an unverifiable live state as "nothing holds
    /// this".
    ScanUnavailable { what: String },
}

pub struct NeedsRestart {
    pub pid: i32,
    pub command: String,
    pub stale_mappings: Vec<PathBuf>,
}
```

## Key invariants

- ELF parsing reads DT_NEEDED only; doesn't execute or modify binaries.
- `/proc/*/maps` parsing is read-only. A pid that exits mid-scan (NotFound, ESRCH) is skipped; any other read error (EACCES, EIO, ...) fails the whole scan, because the unreadable process may be the holder. Unprivileged, other users' maps are unreadable, so a non-root scan always reports itself unavailable.
- "No guarantees" caveat applies: dlopen, plugin paths, and language-module systems escape the linker graph. Document this in user-facing output.
- **The scan fails closed.** Anything that stops the scan from answering --
  an unreadable `/proc`, an ELF that will not parse -- becomes
  `ScanUnavailable`, never an implicit "nothing holds this". A caller that
  wants to proceed anyway must say so explicitly (`pkg remove --force`).
- Every reason is reported. A caller may forgive some kinds (pkg-install
  forgives a module whose `.ko` survives an upgrade, a soname the post-state
  still provides, a process on an upgrade's old side); forgiving one must
  not hide another, so nothing short-circuits. Concrete reasons sort ahead
  of a `ScanUnavailable`, so the first one is the actionable one, but the
  failed scan is still there if every concrete reason is forgiven.

## Test requirements

- **Unit:** ELF parsing of various library types; `/proc` parsing across kernel versions.
- **VM integration:** real `/proc`, real running processes, real removal scenarios.
- **Edge cases:** vanishing pid mid-scan; libraries unlinked but still mapped.

## Acceptance criteria for MVP

- [x] Refuses to remove packages whose sonames are still DT_NEEDED.
- [x] Detects running processes mapping a soon-to-be-removed library.
- [x] `needs-restart` correctly identifies processes holding old library versions after upgrade.
- [ ] Coverage >=90%; VM integration tests in CI. (Unit coverage is met;
      the real-`/proc` VM leg belongs to `ur-test`, outside this repo.)
