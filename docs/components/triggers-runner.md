# triggers-runner

**Layer:** Triggers
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Executes triggers from `triggers-core`. Two modes:

- **Online:** runs against a live filesystem after a package transaction (used by FHS install).
- **Prebake:** runs against a staged tree in a sandbox during composition (used by slice / OCI / disk-image composers).

## Position in architecture

- **Depends on:** triggers-core, pkg-sandbox.
- **Depended on by:** pkg-install, compose-slice, compose-oci, compose-disk.

## Public API surface (planned)

```rust
pub struct Runner {
    pub mode: RunMode,
    pub root: PathBuf,                  // / for online, staging dir for prebake
}

pub enum RunMode { Online, Prebake }

pub fn open(mode: RunMode, root: &Path) -> Runner;

impl Runner {
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult>;
}

pub struct TriggerResult {
    pub rule_name: String,
    pub status: ExecStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
}
```

## Key invariants

- Each trigger runs in its own sandbox. No shared state between triggers.
- Online mode failures are warnings; transaction has already committed.
- Prebake mode failures are errors that fail the composition.
- Output captured for logs; never logged in plaintext if it might contain secrets (none expected, but defensive).

## Test requirements

- **Real-kernel integration:** every default trigger runs successfully on a Fedora VM with appropriate fixtures.
- **Prebake mode:** triggers running against a staged chroot produce correct cache files.
- **Failure modes:** missing tool, permission denied, timeout -- each surfaces correctly.

## Acceptance criteria for MVP

- [ ] All default triggers run correctly in online mode.
- [ ] All default triggers run correctly in prebake mode against a staged tree.
- [ ] Failures surface clearly with rule name and stderr.
- [ ] Coverage >=90%; integration tests in CI.
