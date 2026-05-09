# test-coverage

**Layer:** Test infrastructure
**Sizing:** S (~1 week)
**Status:** Not started

## Purpose

Coverage measurement. `cargo-llvm-cov` or `tarpaulin` -- TBD; both work. CI enforcement per crate; trend tracking over time.

## Position in architecture

- **Depends on:** tarpaulin / cargo-llvm-cov (external tool).
- **Depended on by:** CI quality gate.

## Configuration

```
test-coverage/
+-- config.toml                    # per-crate thresholds
+-- ci/
    +-- badge.svg                  # coverage badge
```

Per-crate threshold defaults:

- Crypto / parsing crates: >=95%
- State / install / build / composition: >=90%
- CLI / glue: >=85%
- Frontend (manifest-diff-ui, submission-ui): separate threshold (frontend tooling)

## Key invariants

- Coverage is a *signal*, not a quality measure. Pair with `test-mutation` to make it meaningful.
- Per-crate thresholds are enforced; a PR that drops coverage below threshold fails CI.
- Trend tracking shows whether coverage improves or regresses over time.

## Acceptance criteria for MVP

- [ ] Per-crate coverage measured.
- [ ] CI enforces per-crate thresholds.
- [ ] Coverage trend visible.
