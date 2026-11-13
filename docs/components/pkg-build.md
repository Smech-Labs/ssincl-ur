# pkg-build

**Layer:** Build
**Sizing:** M (~5 weeks)
**Status:** MVP (~99%); `api_stable = true`. Consumed by autobuilder-core.

## Purpose

Build phase runner. Executes configure -> build -> install in sequence, each phase sandboxed independently, against a declared build plan. Captures staging output and emits per-file metadata for manifest generation. A package's own test suite runs through the separate, non-fatal `run_check` entry point (the autobuilder calls it post reproducibility-gate; see [`../design/package-testing.md`](../design/package-testing.md)) -- never folded into the fatal phase loop.

## Position in architecture

- **Depends on:** pkg-sandbox, pkg-format, pkg-lua (for phase override scripts), pkg-strip (debuginfo split during install).
- **Hermetic mode** is assembled outside this crate: the buildroot closure is resolved and materialized by pkg-sysroot (pkg-resolve + pkg-payload) and handed to pkg-build as a sysroot path. See [`../design/buildroot.md`](../design/buildroot.md) for the layering.
- **Depended on by:** autobuilder-core.

## Public API surface

```rust
pub struct BuildPlan {
    /// The unpacked source tree as the build phases see it. When
    /// `work_dir` is set this is the *in-sandbox* path (typically
    /// `/build`), identical across hosts and repro-gate attempts;
    /// otherwise it is the host path the caller picked.
    pub source_tree: PathBuf,
    pub phases: Vec<Phase>,
    pub env: Vec<(String, String)>,
    pub net: NetMode,
    pub sysroot: Option<PathBuf>,
    /// Host directory pkg-sandbox pivots into the sandbox at `/build`.
    /// When set, pkg-build uses post-pivot paths for DESTDIR,
    /// working_dir and the landlock grant, so every string the build
    /// embeds in a delivered file is host-invariant. The staging path
    /// handed to `run` stays host-side.
    pub work_dir: Option<PathBuf>,
}

pub enum Phase {
    Configure(Command),
    Build(Command),
    Check(Command),
    Install(Command),
    Lua(LuaScript),                  // escape hatch
}

pub fn run(plan: BuildPlan, staging: &Path) -> Result<BuildOutput, Error>;

pub fn run_with_timeout(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
) -> Result<BuildOutput, Error>;

pub fn run_with_timeout_hostname(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
) -> Result<BuildOutput, Error>;

pub fn run_with_strip(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
) -> Result<BuildOutput, Error>;

/// The full surface every other entry point delegates to.
///
/// `fs_root` is the landlock RW grant root, independent of
/// `plan.source_tree` (which stays the probe's own build-root view --
/// e.g. narrowed to a `[build] subdir` member). `None` falls back to
/// `plan.source_tree`. It exists because a `[build] subdir` recipe's
/// build system can legitimately write into a sibling directory
/// outside its own subdir.
///
/// `strip_exempt` is asked about each ELF install path the strip pass
/// finds; `true` leaves that file untouched, like the built-in
/// rustlib/firmware exemptions. The caller owns the matching (recipe
/// `[build] strip_exclude` globs) and any "matched nothing" check.
pub fn run_with_strip_cb(
    plan: BuildPlan,
    staging: &Path,
    phase_timeout: Option<Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
    seccomp: SeccompDenyAction,
    debugsrc: Option<DebugsrcRequest>,
    on_phase: Option<&dyn Fn(&str, PhaseBoundary)>,
    fs_root: Option<&Path>,
    strip_exempt: Option<&dyn Fn(&str) -> bool>,
) -> Result<BuildOutput, Error>;

/// `Start` fires just before a configure/build/install phase launches,
/// `End` just after it exits zero. A failing phase fires `Start` and
/// never `End`. Lua phases are not reported.
pub enum PhaseBoundary { Start, End }

pub enum StripPolicy { Off, Separate, SeparateRequired }
pub struct DebugsrcRequest { pub name: String, pub version: String, pub required: bool }

// Non-fatal test-suite run against an already-built tree. A non-zero
// suite yields CheckRun { success: false, .. }, never an Error -- the
// only Err is a sandbox-launch failure. Inherits the Check sandbox
// posture (net denied, build uid, no staging write).
pub fn run_check(plan: &CheckPlan, timeout: Option<Duration>) -> Result<CheckRun, Error>;

pub struct CheckPlan {
    pub source_tree: PathBuf,
    pub command: Command,
    pub env: Vec<(String, String)>,
    /// Tightened to `NetMode::None` for the check run regardless,
    /// exactly as a `Phase::Check` would be.
    pub net: NetMode,
    pub sysroot: Option<PathBuf>,
    pub work_dir: Option<PathBuf>,
    pub hostname: Option<String>,
}

pub struct CheckRun {
    pub success: bool,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,             // hit the wall-clock cap (hung suite)
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub struct BuildOutput {
    pub staging: PathBuf,
    pub files: Vec<FileEntry>,        // for manifest emission
    /// Combined stdout+stderr across all phases, separated by banners.
    pub log: Vec<u8>,
    pub env_hash: EnvHash,            // record of build environment
}

// Canonical-environment helpers -- what the repro gate pins.
pub fn canonical_base_env() -> Vec<(String, String)>;
pub fn canonical_build_hostname() -> String;
pub fn canonical_source_date_epoch() -> String;
pub fn env_hash(env: &[(String, String)]) -> EnvHash;
pub fn is_reserved_env_key(key: &str) -> bool;

pub fn entry_digest_bytes(/* see staging.rs */) -> Vec<u8>;

// Re-exported from pkg-sandbox so callers need not depend on it directly.
pub use pkg_sandbox::{Command, NetMode, SeccompDenyAction};
```

`BuildPlan` is exhaustive -- it is not `#[non_exhaustive]`, so adding a
field is a breaking change for every caller that constructs one. It
carries `sysroot` + `work_dir`, not the single `buildroot` field earlier
drafts of this doc described.

There is no `build_hermetic`. Hermetic provisioning is driven by the
caller filling in `sysroot`/`work_dir`; see "Buildroot modes" below.

## Buildroot modes

`pkg-build` supports three modes of buildroot provisioning, in increasing order of hermeticity:

1. **Host sysroot (non-hermetic; early-testing only).** `plan.sysroot = None`. The build runs against the host's `/`, with landlock allowlisting toolchain paths (`/usr/bin`, `/usr/lib`, etc.). Useful for debugging; not acceptable for canonical artifacts.
2. **Caller-supplied sysroot.** `plan.sysroot = Some(path)`. The caller has already materialized a buildroot (e.g. a stage0 sysroot from `bootstrap-assets`, or a fixture handed in by an integration test). `pkg-build` pivots the sandbox into it.
3. **Hermetic (full lifecycle).** The caller -- autobuilder-core, not pkg-build -- resolves the closure, materializes it, and hands the result in as `sysroot` + `work_dir`. This is the production path for autobuilder-driven builds.

Mode 3 deliberately does not live behind a `build_hermetic` entry point in
this crate. Closure resolution and materialization belong to pkg-resolve and
compose-fhs; folding them in here would make pkg-build depend on both and
invert the layering. pkg-build's job ends at "run these phases against this
sysroot".

## Key invariants

- Each phase runs in a fresh sandbox.
- Network access defaults to none. Configure phase may request loopback (some autoconf macros need it). Build and install should never need network -- packages requiring it are flagged.
- Check runs with `NetMode::Loopback` unconditionally: a private netns with `lo` up and nothing beyond it. It runs after the reproducibility gate, against artifacts already built, compared and published, so nothing the suite observes can reach the output -- which is what makes lo free to grant there and not in the phases that feed the artifact. Suites that stand up a shim daemon on 127.0.0.1 and talk to themselves (rsync's daemon tests, perl's `dist/IO` socket tests) need it; without it they get `ENETUNREACH` and either fail en masse or wedge the run. The netns is per sandbox, so lo reaches neither the host nor a concurrent build.
- `SOURCE_DATE_EPOCH` set; LANG=C.UTF-8; reproducibility-friendly env.
- Configure, build, check and strip run as the fixed `BUILD_UID`:`BUILD_GID` (1000:1000, `build-operator`), mapped onto whatever real uid launched the build. Install runs as namespace-root over the subordinate range, as before. The inside id never follows the caller, so a build that embeds `id -u` or a `getpwuid` lookup comes out the same for the dispatcher (uid 989), `pkg build` and a `pkg provenance rebuild` by any user.
- Every command phase sees `uname -r` = `CANONICAL_KERNEL_RELEASE` (`7.0.0-build`) and `uname -v` = `CANONICAL_KERNEL_VERSION`, whichever kernel the builder booted (`SandboxSpec::kernel`). Changing either constant changes the bytes of every package that captures them. `run_check` is the exception: it sees the host kernel, because the fixed kernel holds the seccomp chain's one notify listener (a suite that installs its own gets `EBUSY`) and nothing the check produces reaches an artifact.
- `build_users(sysroot)` is the one way a builder gives its sysroot account tables: `/etc/{passwd,group}` from the floor's own `sysusers.d` (the host `systemd-sysusers --root`, under `unshare --map-root-user`), plus a `build-operator` row for `BUILD_UID`. The dispatcher, `pkg build` and `pkg provenance rebuild` all call it, so the tables a replay sees are the ones the build saw.
- Staging directory is empty before first phase, populated by install phase.
- Install phase output is hashed; `BuildOutput.files` enumerates with content hashes.
- When `plan.sysroot = Some(_)`: the staging directory lives **outside** the sysroot (so it survives tear-down) but is mounted into the pivoted view as the install destination.
- When `plan.work_dir = Some(_)`: every in-sandbox path the build can observe -- `source_tree`, DESTDIR, working_dir, the landlock grant -- is post-pivot and therefore host-invariant. This is what makes the repro gate meaningful: two hosts with different checkout paths embed the same strings in delivered files.
- `BuildOutput` carries `env_hash`, not a buildroot hash. The buildroot's contribution to reproducibility is pinned by the caller (the closure it materialized), not re-hashed here.

## Test requirements

- **Unit:** phase parsing, plan validation, env handling.
- **Integration:** build a small test package end-to-end; verify staging contents.
- **Sysroot integration:** with `plan.sysroot = Some(stage0_path)`, the build sees only the sysroot's `/usr`, not the host's. Verified by symlinking a sentinel file into the host `/usr/bin` and confirming it is unreachable from inside the sandbox.
- **Reproducibility (CI gate):** rebuild N times, byte-compare. Drift blocks merge.
- **Sandbox failure modes:** configure phase missing prereqs, build phase compile error, install phase permission error -- each surfaces as a fatal `Error::PhaseFailed`.
- **Non-fatal check:** `run_check` returns `CheckRun` for both a passing and a deliberately-failing suite (never `PhaseFailed`); a missing/hung suite is recorded, not raised.

## Acceptance criteria for MVP

- [x] Builds simple autotools, cmake, meson, cargo packages reproducibly (modes 1 and 2 above).
- [x] Reproducibility CI gate enforced.
- [x] Phase Lua escape hatch works for >=2 hand-crafted edge cases.
- [x] Coverage >=90%; reproducibility tests in CI.

## Acceptance criteria for the hermetic milestone

- [x] Builds run end-to-end against a materialized stage0 sysroot.
- [x] `work_dir` makes every in-sandbox path host-invariant.
- [ ] No landlock allowlist entries reference host paths.
