# compose-core

**Layer:** Composition
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Defines the `Composer` trait and the shared composition pipeline. All four backends (`compose-fhs`, `compose-slice`, `compose-oci`, `compose-disk`) implement against this surface.

## Position in architecture

- **Depends on:** pkg-format, pkg-payload, pkg-resolve, triggers-runner.
- **Depended on by:** compose-fhs, compose-slice, compose-oci, compose-disk.

## Public API surface (planned)

```rust
pub trait Composer {
    fn write_files(&mut self, closure: &Closure) -> Result<(), Error>;
    fn apply_drops(&mut self, closure: &Closure) -> Result<(), Error>;  // sysusers/tmpfiles/preset/factory
    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error>;
    fn finalize(self) -> Result<CompositionOutput, Error>;
}

pub enum TriggerMode { Online, Prebake }

pub fn compose<C: Composer>(composer: C, closure: Closure) -> Result<CompositionOutput, Error>;
```

The `compose()` function runs the shared pipeline:

```
fetch + verify each .pkg-meta signature
pull .pkg-data by hash, verify per-file hashes
materializer.write_files()
materializer.apply_drops()
materializer.run_triggers()
materializer.finalize()
```

## Key invariants

- All four backends produce a deterministic output given the same closure.
- Verification before any state mutation: no partial composition leaks.
- `apply_drops` handles sysusers.d, tmpfiles.d, systemd-preset, factory in a backend-defined way.
- Online vs prebaked trigger timing is the backend's responsibility, but `compose-core` tells it which.

## Test requirements

- **Unit:** the trait surface; pipeline orchestration.
- **Integration:** each backend produces correct output for a small fixture closure.
- **Determinism:** same closure -> same output bytes (per backend).

## Acceptance criteria for MVP

- [ ] All four composition backends implement the trait correctly.
- [ ] Pipeline catches verification failures before mutation.
- [ ] Coverage >=90%.
