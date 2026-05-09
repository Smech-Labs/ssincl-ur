# pkg-gc

**Layer:** Install
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

GC-style remove safety. Refuses to remove a package whose libraries are still referenced by:

1. Installed binaries (DT_NEEDED in shipped ELFs).
2. Currently running processes (`/proc/*/maps`).
3. Loaded kernel modules (`lsmod`).

The same scan answers `needs-restart` after upgrade.

## Position in architecture

- **Depends on:** pkg-state.
- **Depended on by:** pkg-install, pkg-cli.

## Public API surface (planned)

```rust
pub fn check_removable(state: &State, candidate: &PackageId) -> Result<(), RemoveBlocker>;

pub enum RemoveBlocker {
    InstalledBinaryNeeds { binary: PathBuf, soname: String },
    RunningProcessHolds { pid: i32, mapped_path: PathBuf },
    KernelModuleHolds { module: String },
}

pub fn needs_restart(state: &State, transaction: &Transaction) -> Vec<NeedsRestart>;

pub struct NeedsRestart {
    pub pid: i32,
    pub command: String,
    pub stale_mappings: Vec<PathBuf>,
}
```

## Key invariants

- ELF parsing reads DT_NEEDED only; doesn't execute or modify binaries.
- `/proc/*/maps` parsing is read-only and resilient to disappearing pids during scan.
- "No guarantees" caveat applies: dlopen, plugin paths, and language-module systems escape the linker graph. Document this in user-facing output.

## Test requirements

- **Unit:** ELF parsing of various library types; `/proc` parsing across kernel versions.
- **VM integration:** real `/proc`, real running processes, real removal scenarios.
- **Edge cases:** vanishing pid mid-scan; libraries unlinked but still mapped.

## Acceptance criteria for MVP

- [ ] Refuses to remove packages whose sonames are still DT_NEEDED.
- [ ] Detects running processes mapping a soon-to-be-removed library.
- [ ] `needs-restart` correctly identifies processes holding old library versions after upgrade.
- [ ] Coverage >=90%; VM integration tests in CI.
