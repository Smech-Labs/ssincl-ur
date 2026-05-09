# test-mutation

**Layer:** Test infrastructure
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

`cargo-mutants` integration. Catches the "covered but logic-deletable" failure mode -- code that has test coverage by line, but no test would notice if the logic were subtly wrong. Pairs with `test-coverage` to make coverage meaningful.

## Position in architecture

- **Depends on:** cargo-mutants (external tool).
- **Depended on by:** CI quality gate.

## Layout

```
test-mutation/
+-- config.toml                    # workspace-wide cargo-mutants config
+-- ci/
    +-- schedule.toml              # which crates run mutation testing how often
```

## Key invariants

- Mutation testing is expensive; runs on a schedule (e.g., nightly), not every PR.
- Per-crate kill rate target >=80%. Drops below trigger a follow-up.
- Mutants that survive get reviewed; sometimes the answer is "add a test," sometimes "this code is dead."

## Acceptance criteria for MVP

- [ ] cargo-mutants runs against the workspace.
- [ ] Per-crate kill rates tracked in CI.
- [ ] >=80% kill rate enforced for crypto and parsing crates (the load-bearing ones).
