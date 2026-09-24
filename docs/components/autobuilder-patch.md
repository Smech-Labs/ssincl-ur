# autobuilder-patch

**Layer:** Autobuilder
**Status:** MVP (~100%); `api_stable = false`. See [`STATUS.toml`](../../autobuilder-patch/STATUS.toml).

## Purpose

Patch staging. Patches declare a stage (`pre-probe` / `build` / `post-build`); applied in series order within stage. Default stage is `build`, default strip is `-p1`.

## Position in architecture

- **Depends on:** no workspace crates. Externals: `serde`, `toml`, `thiserror`. Shells out to `patch(1)` found on `PATH`.
- **Depended on by:** autobuilder-core (projects recipe.toml `[[patch]]` into `PatchSeries` via `patch_series_for_apply`, calls `apply_stage` once per stage in the pipeline, wraps `Error` as `Error::Patches`); dispatcher (uses `PatchSeries` in tests only).

## Public API surface

```rust
pub struct PatchSeries {
    #[serde(default, rename = "patch")]
    pub patches: Vec<PatchEntry>,
}

pub struct PatchEntry {
    pub file: PathBuf,
    pub stage: PatchStage,                // serde default: Build
    pub strip: u32,                       // -p<N>, serde default: 1
}

#[derive(Default)]                        // Default = Build; serde kebab-case
pub enum PatchStage { PreProbe, Build, PostBuild }

pub enum Error {
    Read { path, source },                // series file unreadable
    Parse { path, source },               // bad TOML / unknown stage
    Spawn(io::Error),                     // could not run `patch`
    PatchFailed { file, code, stderr },   // patch(1) exited non-zero; stderr+stdout
    RollbackIncomplete { original, rollback_failures },
}

pub fn parse_series(series_file: &Path) -> Result<PatchSeries, Error>;
pub fn apply_stage(series: &PatchSeries, stage: PatchStage, source_tree: &Path) -> Result<(), Error>;
```

Series file wire form (same shape as recipe.toml `[[patch]]`):

```toml
[[patch]]
file = "0001-foo.patch"
stage = "pre-probe"   # optional
strip = 0             # optional
```

`parse_series` resolves relative `file` paths against the series file's parent directory; absolute paths are left alone. It has no production caller today -- the canonical declaration is recipe.toml `[[patch]]`, parsed by autobuilder-core.

## Key invariants

- Patches in a stage are applied in series order, deterministically. Each is run as `patch -p<N> --directory <tree> --input <file> --batch --no-backup-if-mismatch --reject-file=-`, so no `.orig` / `.rej` files land in the tree.
- Patch failure is a hard error. Patches already applied in this call are reverse-applied (`--reverse`) in reverse order before the error returns, so a failed `apply_stage` leaves the tree as it was on entry. If any reverse-apply also fails, the error is `RollbackIncomplete` and the tree is inconsistent. Rollback is per call: earlier stages are not undone.
- Series file format is TOML, machine-emittable, and round-trips through `toml::to_string` + `parse_series`. An empty file parses to no patches. Unknown keys are not rejected here, so a legacy `[[patches]]` table parses as an empty series; the loud rejection lives in autobuilder-core's recipe parser.

## Test requirements

- **Unit:** each stage; patch failure surfaces correctly; series ordering preserved.
- **Integration:** real-world patch sets from a few packages.

## Acceptance criteria for MVP

- [x] Three-stage application works (`tests/apply.rs`, `tests/real_world.rs`).
- [x] Patch failures surface clearly with file/line (`PatchFailed` carries the file and patch(1)'s hunk diagnostics; rollback and spawn failures covered in `tests/rollback_incomplete.rs`, `tests/spawn_error.rs`).
- [x] Coverage >=95% (measured 100% line and region).
