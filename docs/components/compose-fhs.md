# compose-fhs

**Layer:** Composition
**Sizing:** S (~80% reuses pkg-install)
**Status:** Not started

## Purpose

The FHS-install backend. Materializes a closure of packages onto a live filesystem (`/`). Reuses most of `pkg-install` -- this crate is the thin Composer-trait wrapper that exposes that flow under the unified composition API.

## Position in architecture

- **Depends on:** compose-core, pkg-install, triggers-runner.
- **Depended on by:** pkg-cli (when invoked in install mode).

## Public API surface (planned)

```rust
pub struct FhsComposer { /* state, install engine */ }

pub fn open(state_root: &Path) -> Result<FhsComposer, Error>;

impl Composer for FhsComposer { /* delegates to pkg-install */ }
```

## Key invariants

- Online trigger mode: triggers run on the live system after the transaction commits.
- Atomicity is per-package metadata DB rename; file-level install is best-effort with backup.
- Failed triggers are warnings, not errors -- the install transaction has already committed.

## Test requirements

- **Integration (VM):** install a closure on a Fedora VM, verify files in `/usr`, verify state in `/var/lib/pkg/installed/`, verify trigger commands ran.

## Acceptance criteria for MVP

- [ ] Composer interface delegates correctly to `pkg-install`.
- [ ] VM integration test passes.
- [ ] Coverage >=85% (most logic lives in pkg-install; this is glue).
