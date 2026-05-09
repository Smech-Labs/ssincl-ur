# test-repro

**Layer:** Test infrastructure
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Reproducibility CI gate. Given a build, rebuild it N times in fresh sandboxes and byte-compare outputs. Drift fails the build.

## Position in architecture

- **Depends on:** pkg-build, pkg-sandbox.
- **Depended on by:** PR CI, signing farm (verify before sign).

## Public API surface (planned)

```rust
pub fn verify_repro(plan: &BuildPlan, n_rebuilds: u32) -> Result<ReproReport, Error>;

pub struct ReproReport {
    pub deterministic: bool,
    pub mismatches: Vec<Mismatch>,        // pairs of (file, hash_a, hash_b)
}
```

## Key invariants

- N >= 3 by default (catches more nondeterminism than just two builds).
- Each rebuild runs in a fresh sandbox with different scratch dirs (catches path-dependent nondeterminism).
- Different build hosts in CI (catches kernel-version-dependent issues).

## Test requirements

- **Self-tests:** known-reproducible package passes; known-nondeterministic example fails.

## Acceptance criteria for MVP

- [ ] N-rebuild verification works.
- [ ] Mismatches reported with per-file hash differences.
- [ ] CI gate integration enforced for every PR touching `pkg-build` or any package definition.
