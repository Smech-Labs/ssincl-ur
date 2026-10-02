# test-repro

**Layer:** Test infrastructure
**Status:** MVP (~95%); `api_stable = false`. See [`STATUS.toml`](../../test-repro/STATUS.toml).

## Purpose

Reproducibility CI gate. Given a build plan, rebuild it N times, each in a fresh sandbox with its own staging directory, and byte-compare outputs. Drift makes the report non-deterministic.

## Position in architecture

- **Depends on:** `pkg-build` (`BuildPlan`, `run`, `BuildOutput::files_hash`, `entry_digest_bytes`; sandboxing via pkg-build's use of `pkg-sandbox`), `pkg-format` (`FileEntry`). Externals: `sha2`, `tempfile`, `thiserror`.
- **Depended on by:** nothing yet. PR CI and the signing farm (verify before sign) are the intended consumers; neither calls it today. The build farm's own reproducibility gate is separate: the dispatcher builds twice and compares with `autobuilder_core::repro_delta` (`dispatcher/src/worker_pipeline.rs`, `assert_reproducible`), not through this crate.

## Public API surface

```rust
pub const DEFAULT_N_REBUILDS: u32 = 3;
pub const MIN_N_REBUILDS: u32 = 3;

pub fn verify_repro(plan: &BuildPlan, n_rebuilds: u32) -> Result<ReproReport, Error>;

pub struct ReproReport {
    pub deterministic: bool,
    pub mismatches: Vec<Mismatch>,   // empty when deterministic; sorted by path
    pub kept_trees: Vec<PathBuf>,    // every rebuild's scratch dir when not deterministic; empty otherwise
}

pub struct Mismatch {
    pub path: PathBuf,
    pub hash_a: [u8; 32],            // SHA-256 of pkg_build::entry_digest_bytes(entry)
    pub hash_b: [u8; 32],
}

pub enum Error {
    InsufficientRebuilds { min: u32, got: u32 },
    Scratch { rebuild_index: u32, source: std::io::Error },
    BuildFailed { rebuild_index: u32, source: pkg_build::Error, kept_trees: Vec<PathBuf> },
}
```

`hash_a` / `hash_b` cover the whole per-entry encoding (path, type, mode, size, content sha256, symlink target), not file content alone. A path missing from a rebuild appears as `[0u8; 32]`. Not implemented: verbose delta output (line diff or hexdump of the drifting bytes); the report carries only digest pairs.

## Key invariants

- N >= 3: `verify_repro` returns `Error::InsufficientRebuilds` for smaller N before doing any work. `DEFAULT_N_REBUILDS == MIN_N_REBUILDS == 3`.
- Each rebuild gets its own `tempfile` directory (`test-repro-*`) with a fresh `staging/` subdir, so staging-path-dependent nondeterminism is caught. All scratch dirs stay alive until the verdict. A deterministic result deletes them; a non-deterministic result or a `BuildFailed` keeps every scratch dir created so far (including the failing rebuild's) on disk and reports their paths in `kept_trees`, so the trees can be diffed. Removing kept trees is the caller's job. A `Scratch` error keeps nothing.
- The same `plan.source_tree` is used for every rebuild; only staging varies. A build that mutates its source tree needs a fresh source copy per rebuild, which is the caller's job.
- Fast path: if every rebuild's `BuildOutput::files_hash` agrees, the report is deterministic with no per-file walk. Otherwise one `Mismatch` per disagreeing path, carrying the first two differing digests.
- Per-entry digests use pkg-build's exported encoder, so they stay consistent with the aggregate `files_hash` by construction (one encoding, owned by pkg-build).
- Build errors carry the index of the failing rebuild.
- Not enforced here: running rebuilds on different build hosts. All N rebuilds run on the calling host; cross-host coverage is a CI deployment concern.

## Test requirements

- **Self-tests:** known-reproducible package passes; known-nondeterministic example fails. Both exist in `tests/repro.rs` as real-kernel tests that skip when unprivileged userns is unavailable. A CI host must set `CI_REQUIRE_USERNS` so a host without unprivileged userns fails these tests instead of skipping them (no CI config exists yet).

## Acceptance criteria for MVP

- [x] N-rebuild verification works (`tests/repro.rs`: reproducible plan passes, random-content plan fails, build failure surfaces `rebuild_index`).
- [x] Mismatches reported with per-file hash differences, sorted by path, with a zero sentinel for absent paths.
- [ ] CI gate integration enforced for every PR touching `pkg-build` or any package definition. Deferred: no PR CI exists to wire into.
