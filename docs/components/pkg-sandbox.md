# pkg-sandbox

**Layer:** Build
**Sizing:** M (~4 weeks)
**Status:** Implementing -- `api_stable = true`, ~98% (see [`STATUS.toml`](../../pkg-sandbox/STATUS.toml))

## Purpose

Hermetic sandbox enforced by userns + landlock + seccomp. Used by `pkg-build` for build phases and by `triggers-runner` for trigger execution. No external bubblewrap dependency; pure Rust over kernel features.

## Position in architecture

- **Depends on:** nothing (foundation).
- **Depended on by:** pkg-build, triggers-runner, autobuilder-core.

## Public API surface

`SandboxSpec` is a plain struct with public fields (not `#[non_exhaustive]`); callers construct it with a struct literal or via `SandboxSpec::deny_all(working_dir)`. The surface is `api_stable = true`: additive evolution (new fields with a `None`/empty default, new `SyscallProfile`/`NetMode` reach) is allowed; renames or signature changes require a deliberate api-rev commit and a coordinated downstream update.

```rust
pub struct SandboxSpec {
    pub fs_allow: Vec<FsRule>,           // landlock PathBeneath rules, applied in the child's final view
    pub syscall_allow: SyscallProfile,   // Minimal | Build | Custom(Vec<String>)
    pub seccomp_deny_action: SeccompDenyAction, // Fatal (default) | SoftGap | Errno -- what a blocked syscall does
    pub net: NetMode,                    // None | Loopback | Full
    pub uid_map: UidMap,                 // userns uid/gid ranges (single- or multi-range)
    pub working_dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    pub hostname: Option<String>,        // Some => unshare UTS + sethostname (reproducible uname)
    pub sysroot: Option<PathBuf>,        // Some => bind <sysroot>/usr,/etc over the child's /usr,/etc
    pub work_dir: Option<PathBuf>,       // Some => pivot_root into a fresh tmpfs, host dir surfaced at /build
}

impl SandboxSpec {
    pub fn deny_all(working_dir: impl Into<PathBuf>) -> SandboxSpec; // allows nothing beyond the baseline
    pub fn validate(&self) -> Result<(), Error>;
}

// Launch (buffered): collect stdout/stderr into the returned Output.
pub fn spawn_command(spec: SandboxSpec, cmd: Command) -> Result<Output, Error>;

// Launch (streaming): pipe stdout/stderr into caller-owned Write sinks as bytes arrive.
pub fn spawn_command_streaming<W1: Write + Send + 'static, W2: Write + Send + 'static>(
    spec: SandboxSpec,
    cmd: Command,
    stdout_sink: W1,
    stderr_sink: W2,
) -> Result<ExitStatus, Error>;

pub struct Command { /* program + args + builder methods */ }
pub struct ExitStatus { /* code: Option<i32>, signal: Option<i32>, ... */ }
pub struct Output    { pub status: ExitStatus, pub stdout: Vec<u8>, pub stderr: Vec<u8> }
```

The buffered `spawn_command` is a thin wrapper over the streaming path (it hands the drainer an in-memory sink). Under the default `SeccompDenyAction::Fatal` a disallowed syscall terminates the child with `SIGSYS`, surfaced as `ExitStatus.signal`.

### `SeccompDenyAction`

The seccomp filter is two layers: a **deny** layer (known-dangerous syscalls) and a **gap** layer (anything not on the allowlist). `SeccompDenyAction` selects what a blocked syscall does, trading the loud coredump for quiet `-ENOSYS`:

- `Fatal` (default): deny -> `KILL_PROCESS`, gap -> `TRAP`. Both deliver a fatal `SIGSYS` the kernel turns into a coredump. Loudest; a `KILL` core reads as "forbidden op", a `TRAP` core (tagged `si_errno == 0xFA11`) as "allowlist gap".
- `SoftGap`: deny -> `KILL_PROCESS` (dangerous syscalls still die loudly and dump), gap -> `ERRNO(ENOSYS)`. Silences the unclassified-tail coredumps -- e.g. `make check` binaries poking un-allowlisted syscalls -- while a genuinely-forbidden op still stops the child.
- `Errno`: deny + gap -> `ERRNO(ENOSYS)`. No seccomp coredumps at all; every blocked syscall just returns `-ENOSYS`.

Tradeoff: the errno variants are non-fatal, so a `Build` phase that hits a gap syscall no longer dies loudly -- a silent misbuild (the libgcrypt-without-mlock class) becomes possible where a coredump would have flagged it. `SoftGap` confines that risk to the unclassified tail; the dangerous deny set stays fatal. Callers dial this from `pkg-build` (which threads a per-run value from `dispatch.toml`'s `seccomp_deny_action` and a recipe's `[build] seccomp`). `SeccompDenyAction` implements `FromStr`/`Display` and, under the crate's opt-in `serde` feature, `Serialize`/`Deserialize` with `rename_all = "lowercase"`.

## Filesystem model: `sysroot` and `work_dir`

There is no single `root_dir`. Two independent, optional knobs shape the child's filesystem; both default to `None` (the legacy "host root visible, landlock-restricted" behaviour):

- **`sysroot: Some(path)`** -- the launcher unshares a fresh mount namespace, makes `/` private (so mount events do not leak to the host), and bind-mounts `<sysroot>/usr` -> `/usr` (always, if present) and `<sysroot>/etc` -> `/etc` (if present). Everything else (`/proc`, `/dev`, `/tmp`) stays as the host kernel surfaces it. On usrmerged hosts (`/bin`, `/sbin`, `/lib`, `/lib64` are symlinks into `/usr`), those paths follow the symlink into the bound `/usr` transparently. This is the hermetic-toolchain overlay: stage1+ builds point it at an assembled sysroot; host-toolchain builds leave it `None`.

- **`work_dir: Some(host_dir)`** -- the launcher (inside the unprivileged userns, where it holds `CAP_SYS_ADMIN` only within its own namespace) builds a fresh root and `pivot_root`s into it so the build runs at a fixed, host-invariant `/build` path -- byte-identical across hosts and across the repro gate's two attempts, which retires the class of recipe patches that scrub embedded build paths. The setup order is:

  1. tmpfs-mount a scratch directory as the future root;
  2. `mkdir` `/usr` `/etc` `/proc` `/dev` `/tmp` `/build` `/oldroot` inside it;
  3. bind-mount host `/usr` `/etc` `/dev` onto the new-root targets (or the `sysroot` equivalents when `sysroot` is also `Some`);
  4. mount a fresh `proc` at `/proc` and a fresh `tmpfs` at `/tmp`;
  5. bind-mount `host_dir` onto the new-root `/build`;
  6. `pivot_root` into the new root and detach the former root from `/oldroot`.

  No host-side setup is required: the scratch mountpoint is created by the parent (`mkdtemp` under `/tmp`) before fork, and the userns child cannot modify the host filesystem beyond that.

`hostname: Some(name)` is the third reproducibility knob: the launcher unshares a UTS namespace, `sethostname`s to `name`, and clears the NIS domainname so `uname(2)`/`gethostname(2)` return a host-invariant value (build callers set a per-package canonical name so anything embedding the build host stays reproducible).

## Key invariants

- **Default-deny is structural.** Every collection in `SandboxSpec` is empty by default; `default()`/`deny_all()` describe a sandbox that can read nothing, write nothing, make no syscalls beyond the seccomp baseline, and reach no network.
- **Network is denied by default;** build phases must explicitly request `Loopback` or `Full` (reproducibility CI flags packages that build with `Full`). Under `None` the child unshares a netns with `lo` left down (all destinations `ENETUNREACH`); `Loopback` brings `lo` up.
- **Failure to set up the sandbox is a hard error, not a warning.** No "soft fallback" to running unsandboxed -- e.g. a landlock `RulesetStatus::NotEnforced` surfaces as a typed `Unsupported` error rather than a silent unsandboxed run.
- **Linux features only** -- no shelling out to bwrap, firejail, etc.
- **`FsRule` paths are landlock `PathBeneath` rules applied in the child's *final* filesystem view,** after `setup_namespaces` (sysroot binds + optional `work_dir` pivot) and before seccomp. The order in `pre_exec` is `setup_namespaces -> landlock -> seccomp`. `validate()` enforces only that each path is absolute, NUL-free, and unique (and that the access bits are non-empty); it does **not** rebase host-form paths into the pivot view or reject them. The caller is responsible for supplying `fs_allow` paths that are valid in the post-setup view (e.g. `/build`, `/usr`), since landlock resolves them against that view.
- **The `pivot_root`, `mount`, `umount2`, and `sethostname` syscalls used during setup run between the userns clone and the seccomp install.** They are not part of `SyscallProfile::Build`; the Build profile governs only the post-`execve` build command.
- **uid/gid maps:** single-range maps are written from the child itself into `/proc/self/uid_map`. Multi-range maps -- needed whenever a recipe wants to chown to a system uid like `mail` -- require the setuid `newuidmap`/`newgidmap` helpers (shadow-utils). pkg-sandbox detects multi-range and: (a) verifies `/usr/bin/newuidmap` and `/usr/bin/newgidmap` exist (else `Error::NewuidmapUnavailable`); (b) runs a parent-coordinated handshake -- a helper thread reads the child's PID from a sync pipe, invokes the helpers, and writes a one-byte proceed signal back; the child blocks on that signal inside `pre_exec` between unshare and the rest of its setup. The host must also have `/etc/subuid`/`/etc/subgid` entries authorizing the ranges; helper failures surface as `Error::NewuidmapFailed`/`Error::NewgidmapFailed` with captured stderr. Single-range callers skip all of this and keep the fast in-child path.

## Test requirements

- **Real-kernel escape tests:** every disallowed FS path, every disallowed syscall, every network call must be empirically blocked. Cannot be mocked. (Implemented in `tests/escape.rs` plus the `sandbox-syscall-probe` helper.)
- **userns:** verify uid mapping behaviour, including the single-range in-child path and the multi-range `newuidmap`/`newgidmap` handshake (gated on `/etc/subuid` configuration).
- **Performance:** sandbox setup overhead < 50ms median per launch without `work_dir`; the pivot + bind-mount path adds bind/mount overhead.
- **Pivot integrity:** with `work_dir = Some(dir)`, the build runs at `/build`, host paths outside the bound set are not reachable, and the former root is detached (no `/oldroot` after setup). Verified by attempting to open host paths and confirming they are gone, and by confirming `/build` maps to `host_dir`.
- **Landlock view:** `FsRule` paths take effect in the post-setup view (a rule for `/build` covers the bound build dir; a rule for a host path not present in the pivoted view does not resolve). `validate()` rejects relative, NUL-bearing, and duplicate paths at spec-build time.

## Acceptance criteria for MVP

- [x] Sandbox spec covers landlock + seccomp + userns + (optional) netns.
- [x] All escape attempts in the test suite blocked.
- [x] Coverage >=90% (real-kernel tests count).
- [ ] CI runs against multiple kernel versions (5.13+ for landlock, 6.x for landlock v3 features). Local dev validates on Fedora 43 / kernel 6.19; multi-kernel CI is pending.

## References

- rust-landlock: https://crates.io/crates/landlock
- seccompiler: https://crates.io/crates/seccompiler
- nix (for setns/clone/userns): https://crates.io/crates/nix
- [`../design/buildroot.md`](../design/buildroot.md) -- how `pkg-build` uses `sysroot`/`work_dir` for hermetic buildroots.
