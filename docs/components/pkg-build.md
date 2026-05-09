# pkg-build

**Layer:** Build
**Sizing:** M (~5 weeks)
**Status:** Not started

## Purpose

Build phase runner. Executes configure -> build -> check -> install in sequence, each phase sandboxed independently, against a declared build plan. Captures staging output and emits per-file metadata for manifest generation.

## Position in architecture

- **Depends on:** pkg-sandbox, pkg-format, pkg-payload (for emitting `.pkg-data`), pkg-lua (for phase override scripts).
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
pub struct BuildPlan {
    pub source_tree: PathBuf,
    pub phases: Vec<Phase>,
    pub env: Vec<(String, String)>,
    pub net: NetMode,
}

pub enum Phase {
    Configure(Command),
    Build(Command),
    Check(Command),
    Install(Command),
    Lua(LuaScript),                  // escape hatch
}

pub fn run(plan: BuildPlan, staging: &Path) -> Result<BuildOutput, Error>;

pub struct BuildOutput {
    pub staging: PathBuf,
    pub files: Vec<FileEntry>,        // for manifest emission
    pub log: Vec<u8>,
    pub env_hash: Sha256,             // record of build environment
}
```

## Key invariants

- Each phase runs in a fresh sandbox.
- Network access defaults to none. Configure phase may request loopback (some autoconf macros need it). Build/check should never need network -- packages requiring it are flagged.
- `SOURCE_DATE_EPOCH` set; LANG=C.UTF-8; reproducibility-friendly env.
- Staging directory is empty before first phase, populated by install phase.
- Install phase output is hashed; `BuildOutput.files` enumerates with content hashes.

## Test requirements

- **Unit:** phase parsing, plan validation, env handling.
- **Integration:** build a small test package end-to-end; verify staging contents.
- **Reproducibility (CI gate):** rebuild N times, byte-compare. Drift blocks merge.
- **Sandbox failure modes:** configure phase missing prereqs, build phase compile error, check phase test failure, install phase permission error -- each surfaces correctly.

## Acceptance criteria for MVP

- [ ] Builds simple autotools, cmake, meson, cargo packages reproducibly.
- [ ] Reproducibility CI gate enforced.
- [ ] Phase Lua escape hatch works for >=2 hand-crafted edge cases.
- [ ] Coverage >=90%; reproducibility tests in CI.
