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
pub struct FhsComposer<'r, 's> { /* state_root, target_root, repo, store */ }

// System install: target_root = "/"
pub fn open<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<FhsComposer<'r, 's>, Error>;

// Buildroot or any other target: parameterized target_root.
pub fn open_at<'r, 's>(
    state_root: &Path,
    target_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<FhsComposer<'r, 's>, Error>;

impl<'r, 's> Composer for FhsComposer<'r, 's> { /* delegates to pkg-install */ }
```

`open(state_root, repo, store)` is equivalent to `open_at(state_root, Path::new("/"), repo, store)`.

`repo` and `store` mirror `pkg_install::open`'s parameters because the FHS backend delegates the install pipeline (plan, fetch, extract, commit, triggers) to `pkg_install::Engine`. Threading the same seam keeps this crate "the thin Composer-trait wrapper" the purpose section calls for, rather than duplicating pkg-install's orchestration.

## Key invariants

- Online trigger mode: triggers run on the live system after the transaction commits.
- Atomicity is per-package metadata DB rename; file-level install is best-effort with backup.
- Failed triggers are warnings, not errors -- the install transaction has already committed.

## Test requirements

- **Integration (real guest):** installing a closure on a running system, with its files, state and triggers checked, is covered by `ur-test` driving `pkg install` inside a booted image. Not an in-repo test.

## Acceptance criteria for MVP

- [ ] Composer interface delegates correctly to `pkg-install`.
- [ ] Real-guest install verified by `ur-test`.
- [ ] Coverage >=85% (most logic lives in pkg-install; this is glue).
