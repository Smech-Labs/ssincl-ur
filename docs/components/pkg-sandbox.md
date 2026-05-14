# pkg-sandbox

**Layer:** Build
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Hermetic sandbox enforced by userns + landlock + seccomp. Used by `pkg-build` for build phases and by `triggers-runner` for trigger execution. No external bubblewrap dependency; pure Rust over kernel features.

## Position in architecture

- **Depends on:** nothing (foundation).
- **Depended on by:** pkg-build, triggers-runner, autobuilder-core.

## Public API surface (planned)

```rust
#[non_exhaustive]
pub struct SandboxSpec {
    pub fs_allow: Vec<FsRule>,           // path + read/write; resolved post-pivot when root_dir is Some
    pub syscall_allow: SyscallProfile,   // declared allowlist
    pub net: NetMode,                    // None | Loopback | Full
    pub uid_map: UidMap,                 // typically userns "fake root"
    pub working_dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    pub root_dir: Option<PathBuf>,       // if Some, pivot_root into this dir before landlock applies
}

pub fn run<F: FnOnce() -> i32>(spec: SandboxSpec, child: F) -> Result<ExitStatus, Error>;
pub fn spawn_command(spec: SandboxSpec, cmd: Command) -> Result<ExitStatus, Error>;
```

## Key invariants

- Default-deny: nothing the spec doesn't allow is reachable.
- Network is denied by default; build phases must explicitly request loopback or full network (and reproducibility CI flags packages that do).
- Failure to set up sandbox is a hard error, not a warning. No "soft fallback" to running unsandboxed.
- Sandbox setup uses Linux features only -- no shelling out to bwrap, firejail, etc.
- When `root_dir` is set: pivot_root happens inside the userns *before* landlock applies, in the exact order documented in [`../design/buildroot.md`](../design/buildroot.md). `FsRule` paths are interpreted relative to the pivoted root; spec construction validates path resolution at that view.
- The `pivot_root`, `mount`, and `umount2` syscalls used during setup happen between the userns clone and the seccomp install. They are not part of `SyscallProfile::Build`.

## Test requirements

- **Real-kernel escape tests:** every disallowed FS path, every disallowed syscall, every network call must be empirically blocked. Cannot be mocked.
- **userns:** verify uid mapping behavior across distros (Fedora, Ubuntu, Alpine kernels).
- **Performance:** sandbox setup overhead < 50ms per launch (without `root_dir`); < 100ms with `root_dir` (pivot + bind-mount overhead).
- **Pivot integrity:** with `root_dir = Some(dir)`, host paths outside `dir` must not be reachable post-pivot. Verified by: (a) attempting to open absolute host paths and confirming ENOENT; (b) attempting to escape via `..` traversal from a binding-mounted subdir; (c) confirming `/.oldroot` is gone after setup.
- **Landlock + pivot interaction:** `FsRule` paths supplied in host form when `root_dir` is set must be rejected at spec construction (no silent rebinding).

## Acceptance criteria for MVP

- [ ] Sandbox spec covers landlock + seccomp + userns + (optional) netns.
- [ ] All escape attempts in the test suite blocked.
- [ ] Coverage >=90% (real-kernel tests count).
- [ ] CI runs against multiple kernel versions (5.13+ for landlock, 6.x for landlock v3 features).

## References

- rust-landlock: https://crates.io/crates/landlock
- seccompiler: https://crates.io/crates/seccompiler
- nix (for setns/clone/userns): https://crates.io/crates/nix
