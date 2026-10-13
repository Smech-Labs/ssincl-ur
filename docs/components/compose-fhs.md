# compose-fhs

**Layer:** Composition
**Status:** MVP (~100%); `api_stable = false`. See [`STATUS.toml`](../../compose-fhs/STATUS.toml).

## Purpose

The FHS-install backend. Materializes a closure of packages onto a filesystem tree: the live system (`/`) or a staged tree such as a buildroot or a composed rootfs. Reuses `pkg-install` for all of the work -- this crate is the thin Composer-trait wrapper that exposes that flow under the unified composition API.

## Position in architecture

- **Depends on:** compose-core (the `Composer` trait, `Closure`, `CompositionOutput`), pkg-install (`Engine`, `Plan`, `ApplyOptions`, `PayloadStore`), pkg-resolve (`RepoIndex`), thiserror.
- **Depended on by:** pkg-cli -- `pkg compose` materializes a rootfs through `open_at`, and `pkg build` composes its sysroot the same way. compose-disk uses it only as a dev-dependency, in its live-VM tests. Online `pkg install` does not go through this crate; pkg-cli drives `pkg-install` directly there, so `open` (target `/`) has no production caller today.

## Public API surface

```rust
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

pub const DEFAULT_MODE: TriggerMode = TriggerMode::Online;

pub struct FhsComposer<'r, 's> { /* state_root, target_root, repo, store, buffered closure */ }

impl<'r, 's> FhsComposer<'r, 's> {
    // System install: target_root = "/"
    pub fn open(state_root: &Path, repo: &'r RepoIndex, store: &'s dyn PayloadStore)
        -> Result<Self, Error>;
    // Buildroot or any other target.
    pub fn open_at(state_root: &Path, target_root: &Path,
                   repo: &'r RepoIndex, store: &'s dyn PayloadStore)
        -> Result<Self, Error>;
    pub fn state_root(&self) -> &Path;
    pub fn target_root(&self) -> &Path;
    pub fn is_online(&self) -> bool;      // target_root == "/"
}

impl<'r, 's> Composer for FhsComposer<'r, 's> { /* delegates to pkg-install */ }

pub enum Error {
    WriteFilesSkipped,                    // finalize without write_files
    PkgInstall(pkg_install::Error),
}
```

`open(state_root, repo, store)` is equivalent to `open_at(state_root, Path::new("/"), repo, store)`. Neither constructor touches the filesystem; they cannot fail today but return `Result` so the surface can grow checks. `repo()` and `store()` accessors also exist as `#[doc(hidden)]` test seams.

`repo` and `store` mirror `pkg_install::Engine`'s parameters because the FHS backend delegates the install pipeline (plan, fetch, extract, commit, triggers) to it. Threading the same seam keeps this crate the thin wrapper the purpose section calls for, rather than duplicating pkg-install's orchestration.

pkg-install's apply is one atomic transaction and does not split into compose-core's four phases, so `write_files` only buffers the closure, `apply_drops` is a no-op (drops ship as ordinary payload files), `run_triggers` returns an empty `TriggerResults`, and `finalize` runs the whole transaction. Per-rule trigger results land on `CompositionOutput.triggers` from `finalize`; `CompositionOutput.artifact` is `target_root`. Errors reach the pipeline boxed as `compose_core::Error::Backend`.

## Key invariants

- Triggers run only when `target_root == "/"`. `finalize` passes `ApplyOptions { skip_triggers: !is_online() }`; a staged tree gets no trigger dispatch at all, and online installs run them on the live system after the transaction commits.
- Online installs plan through `Engine::plan_from_closure`, which runs pkg-install's GC blocker scan (running processes, loaded modules). Staged trees use the no-GC `Plan::from_closure`.
- Only an online install scans the host's `/proc`. A staged tree hands the engine `<target_root>/.compose-fhs-no-proc-scan-sentinel`, a path that is never created, so host processes cannot leak into needs-restart or blocker results for the artifact.
- Durability: online installs sync the staged tree before the promote and the root after it (`SyncPolicy::Barrier`); a staged tree is not observed until `finalize` returns, so it syncs only after promotion (`SyncPolicy::Once`).
- A staged tree is byte-identical to any other materialization of the same closure modulo path prefix -- the property hermetic builds rely on.
- Atomicity and trigger-failure semantics are pkg-install's: trigger failures come back as advisory results on the transaction, not errors.

## Test requirements

- **Unit / integration (in repo):** constructor and online/offline selection (`tests/scaffold.rs`); pipeline wiring including `finalize` before `write_files` (`tests/wiring.rs`); buildroot materialization -- no triggers in a staged tree, path-prefix invariance, multi-package install, upgrade with orphan removal (`tests/buildroot.rs`); proc-dir sentinel choice (unit tests in `src/lib.rs`); a compile-time pin of the public surface (`tests/public_surface.rs`).
- **Integration (real guest):** installing a closure on a running system, with its files, state and triggers checked, is covered by `ur-test` driving `pkg install` inside a booted image. Not an in-repo test. Note that `pkg install` reaches `pkg-install` directly, not through this crate.

## Acceptance criteria for MVP

- [x] Composer interface delegates correctly to `pkg-install`.
- [x] `open_at` materializes correctly into a non-`/` target; buildroot reproducibility (path-prefix invariance) test passes.
- [ ] Real-guest install verified by `ur-test`. (Out of repo; not verified here, and that path does not exercise this crate.)
- [x] Coverage >=85% (most logic lives in pkg-install; this is glue). Measured 89.9% region / 93.6% line.
