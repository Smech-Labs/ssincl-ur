# pkg-build

**Layer:** Build
**Sizing:** M (~5 weeks)
**Status:** Not started

## Purpose

Build phase runner. Executes configure -> build -> install in sequence, each phase sandboxed independently, against a declared build plan. Captures staging output and emits per-file metadata for manifest generation. A package's own test suite runs through the separate, non-fatal `run_check` entry point (the autobuilder calls it post reproducibility-gate; see [`../design/package-testing.md`](../design/package-testing.md)) -- never folded into the fatal phase loop.

## Position in architecture

- **Depends on:** pkg-sandbox, pkg-format, pkg-payload (for emitting `.pkg-data`), pkg-lua (for phase override scripts).
- **Hermetic-mode also depends on:** pkg-resolve (closure computation) and compose-fhs (closure materialization). See [`../design/buildroot.md`](../design/buildroot.md) for the layering.
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
#[non_exhaustive]
pub struct BuildPlan {
    pub source_tree: PathBuf,
    pub phases: Vec<Phase>,
    pub env: Vec<(String, String)>,
    pub net: NetMode,
    pub buildroot: Option<PathBuf>,    // if Some, sandbox pivot_roots into this dir
}

pub enum Phase {
    Configure(Command),
    Build(Command),
    Check(Command),
    Install(Command),
    Lua(LuaScript),                  // escape hatch
}

pub fn run(plan: BuildPlan, staging: &Path) -> Result<BuildOutput, Error>;

// Non-fatal test-suite run against an already-built tree. A non-zero
// suite yields CheckRun { success: false, .. }, never an Error -- the
// only Err is a sandbox-launch failure. Inherits the Check sandbox
// posture (net denied, operator uid, no staging write).
pub fn run_check(plan: &CheckPlan, timeout: Option<Duration>) -> Result<CheckRun, Error>;

pub struct CheckRun {
    pub success: bool,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,             // hit the wall-clock cap (hung suite)
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

// Higher-level hermetic helper: resolves the closure, materializes it via
// compose-fhs into a tmpdir, fills in plan.buildroot, runs, tears down.
// Available once compose-fhs MVP lands.
pub fn build_hermetic(
    recipe: &Recipe,
    repo_snapshot: &RepoSnapshot,
    staging: &Path,
) -> Result<BuildOutput, Error>;

pub struct BuildOutput {
    pub staging: PathBuf,
    pub files: Vec<FileEntry>,        // for manifest emission
    pub log: Vec<u8>,
    pub env_hash: Sha256,             // record of build environment
    pub buildroot_hash: Option<Sha256>,  // hash of the materialized buildroot tree; None when buildroot is None
}
```

## Buildroot modes

`pkg-build` supports three modes of buildroot provisioning, in increasing order of hermeticity:

1. **Host sysroot (non-hermetic; early-testing only).** `plan.buildroot = None`. The build runs against the host's `/`, with landlock allowlisting toolchain paths (`/usr/bin`, `/usr/lib`, etc.). Useful while compose-fhs is incomplete or for debugging; not acceptable for canonical artifacts.
2. **Caller-supplied buildroot.** `plan.buildroot = Some(path)`. The caller has already materialized a buildroot (e.g., a stage0 sysroot from `bootstrap-assets`, or a fixture handed in by an integration test). `pkg-build` pivots the sandbox into it.
3. **Hermetic (full lifecycle).** Caller uses `build_hermetic(recipe, repo_snapshot, staging)`. `pkg-build` invokes `pkg-resolve` to compute the closure, `compose-fhs` to materialize it into a tmpdir, then runs the phases with the sandbox pivoted into that tmpdir, then tears down. This is the production path for autobuilder-driven builds.

The MVP target is mode 1 + mode 2. Mode 3 is the **hermetic milestone**, gated on `compose-fhs` and `pkg-resolve` reaching MVP.

## Key invariants

- Each phase runs in a fresh sandbox.
- Network access defaults to none. Configure phase may request loopback (some autoconf macros need it). Build/check should never need network -- packages requiring it are flagged.
- `SOURCE_DATE_EPOCH` set; LANG=C.UTF-8; reproducibility-friendly env.
- Staging directory is empty before first phase, populated by install phase.
- Install phase output is hashed; `BuildOutput.files` enumerates with content hashes.
- When `plan.buildroot = Some(_)`: the staging directory lives **outside** the buildroot (so it survives the buildroot tear-down) but is mounted into the pivoted view as the install destination. The mapping is fixed and documented (e.g., host `staging` -> sandbox `/.staging`).
- When `plan.buildroot = Some(_)`: `BuildOutput.buildroot_hash` is set to the SHA-256 of the materialized buildroot tree (path-prefix-normalized), so reproducibility-as-CI-gate can pin the input alongside the output.

## Test requirements

- **Unit:** phase parsing, plan validation, env handling.
- **Integration:** build a small test package end-to-end; verify staging contents.
- **Buildroot integration:** with `plan.buildroot = Some(stage0_path)`, the build sees only the buildroot's `/usr`, not the host's. Verified by symlinking a sentinel file into the host `/usr/bin` and confirming it is unreachable from inside the sandbox.
- **Reproducibility (CI gate):** rebuild N times, byte-compare. Drift blocks merge. Once hermetic mode is online: the gate covers both `BuildOutput.buildroot_hash` and the staging tree.
- **Sandbox failure modes:** configure phase missing prereqs, build phase compile error, install phase permission error -- each surfaces as a fatal `Error::PhaseFailed`.
- **Non-fatal check:** `run_check` returns `CheckRun` for both a passing and a deliberately-failing suite (never `PhaseFailed`); a missing/hung suite is recorded, not raised.

## Acceptance criteria for MVP

- [ ] Builds simple autotools, cmake, meson, cargo packages reproducibly (modes 1 and 2 above).
- [ ] Reproducibility CI gate enforced.
- [ ] Phase Lua escape hatch works for >=2 hand-crafted edge cases.
- [ ] Coverage >=90%; reproducibility tests in CI.

## Acceptance criteria for hermetic milestone (post-MVP)

- [ ] `build_hermetic` runs end-to-end against a `bootstrap-assets` stage0 closure.
- [ ] `BuildOutput.buildroot_hash` is deterministic across N rebuilds.
- [ ] No landlock allowlist entries reference host paths.
