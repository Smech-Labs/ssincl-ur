# autobuilder-patch

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Patch staging via series file. Patches declare a stage (`pre-probe` / `build` / `post-build`); applied in series order within stage. Default stage is `build`.

## Position in architecture

- **Depends on:** nothing (operates on file paths).
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
pub struct PatchSeries {
    pub patches: Vec<PatchEntry>,
}

pub struct PatchEntry {
    pub file: PathBuf,
    pub stage: PatchStage,
    pub strip: u32,                       // -p<N>
}

pub enum PatchStage { PreProbe, Build, PostBuild }

pub fn parse_series(series_file: &Path) -> Result<PatchSeries, Error>;
pub fn apply_stage(series: &PatchSeries, stage: PatchStage, source_tree: &Path) -> Result<(), Error>;
```

## Key invariants

- Patches in a stage applied in series order, deterministically.
- Patch failure is a hard error; partial application doesn't leak.
- Series file format is TOML, machine-emittable.

## Test requirements

- **Unit:** each stage; patch failure surfaces correctly; series ordering preserved.
- **Integration:** real-world patch sets from a few packages.

## Acceptance criteria for MVP

- [ ] Three-stage application works.
- [ ] Patch failures surface clearly with file/line.
- [ ] Coverage >=95%.
