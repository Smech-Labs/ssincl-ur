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
    pub kernel: Option<KernelIdentity>,  // Some => uname(2) reports this release + version, not the host's
    pub sysroot: Option<PathBuf>,        // Some => bind <sysroot>/usr,/etc over the child's /usr,/etc
    pub sysroot_binds: Option<Vec<String>>, // override the ["usr", "etc"] sysroot bind set; no-pivot only
    pub work_dir: Option<PathBuf>,       // Some => pivot_root into a fresh tmpfs, host dir surfaced at /build
    pub scratch_base: Option<PathBuf>,   // host dir for the pivot scratch mountpoint; None => env::temp_dir()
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

The buffered `spawn_command` is a thin wrapper over the streaming path (it hands the drainer an in-memory sink). Under the default `SeccompDenyAction::Fatal` a disallowed syscall terminates the child with `SIGSYS`, surfaced as `ExitStatus.signal`. A timeout returns `Ok` with `ExitStatus.timed_out` and the output captured so far.

### Errors

`Error` is a plain enum (not `#[non_exhaustive]`). Spec defects are caught by `validate()` before any fork: path errors name the `SandboxSpec` field (`RelativePath { field, path }`, `NulInPath { field, path }`), and the spec is refused where the kernel would refuse it later (`InvalidHostname` for an empty, NUL-bearing or over-64-byte name; `InvalidIdRange` for a count of 0 or a range that wraps u32; `SysrootBindsWithPivot`). Launch failures are typed by where they happened:

- `LandlockUnsupported` -- the parent's landlock ABI probe found no landlock or an ABI below v3, checked before the fork.
- `UsernsSetup` -- `unshare(CLONE_NEWUSER)` failed (userns disabled or restricted on the host).
- `SandboxSetup { step, path, source }` -- another `pre_exec` step failed. The child reports the step over a pipe, since std forwards only the errno; `path` names the `fs_allow` entry when a landlock rule could not be added (e.g. the path is absent in the post-setup view). The parent's own pipe and socketpair failures (`EMFILE`, `ENFILE`) are `SandboxSetup` too, with step `launcher pipes`.
- `Spawn` -- setup succeeded and `execve` itself failed (a missing or non-executable program).
- `NewuidmapUnavailable` / `NewuidmapFailed` / `NewgidmapFailed` -- the multi-range helpers (below).

### `SeccompDenyAction`

The seccomp filter is two layers: a **deny** layer (known-dangerous syscalls) and a **gap** layer (anything not on the allowlist). `SeccompDenyAction` selects what a blocked syscall does, trading the loud coredump for quiet `-ENOSYS`:

- `Fatal` (default): deny -> `KILL_PROCESS`, gap -> `TRAP`. Both deliver a fatal `SIGSYS` the kernel turns into a coredump. Loudest; a `KILL` core reads as "forbidden op", a `TRAP` core (tagged `si_errno == 0xFA11`) as "allowlist gap".
- `SoftGap`: deny -> `KILL_PROCESS` (dangerous syscalls still die loudly and dump), gap -> `ERRNO(ENOSYS)`. Silences the unclassified-tail coredumps -- e.g. `make check` binaries poking un-allowlisted syscalls -- while a genuinely-forbidden op still stops the child.
- `Errno`: deny + gap -> `ERRNO(ENOSYS)`. No seccomp coredumps at all; every blocked syscall just returns `-ENOSYS`.

Tradeoff: the errno variants are non-fatal, so a `Build` phase that hits a gap syscall no longer dies loudly -- a silent misbuild (the libgcrypt-without-mlock class) becomes possible where a coredump would have flagged it. `SoftGap` confines that risk to the unclassified tail; the dangerous deny set stays fatal. Callers dial this from `pkg-build` (which threads a per-run value from `dispatch.toml`'s `seccomp_deny_action` and a recipe's `[build] seccomp`). `SeccompDenyAction` implements `FromStr`/`Display` and, under the crate's opt-in `serde` feature, `Serialize`/`Deserialize` with `rename_all = "lowercase"`.

## Filesystem model: `sysroot` and `work_dir`

There is no single `root_dir`. Two independent, optional knobs shape the child's filesystem; both default to `None` (the legacy "host root visible, landlock-restricted" behaviour):

- **`sysroot: Some(path)`** -- the launcher unshares a fresh mount namespace, makes `/` private (so mount events do not leak to the host), and bind-mounts `<sysroot>/usr` -> `/usr` and `<sysroot>/etc` -> `/etc`, each if present. `sysroot_binds` replaces that set with other single path components (trigger execution adds `var` and `run`); a bind whose target is an ancestor of the sysroot path is applied last so it cannot hide the later sources. `/dev` stays as the host surfaces it; `/proc` is always a fresh procfs for the sandbox's PID namespace, and `/run` and `/tmp` are covered as described under the network invariant below. On usrmerged hosts (`/bin`, `/sbin`, `/lib`, `/lib64` are symlinks into `/usr`), those paths follow the symlink into the bound `/usr` transparently. This is the hermetic-toolchain overlay: stage1+ builds point it at an assembled sysroot; host-toolchain builds leave it `None`.

- **`work_dir: Some(host_dir)`** -- the launcher (inside the unprivileged userns, where it holds `CAP_SYS_ADMIN` only within its own namespace) builds a fresh root and `pivot_root`s into it so the build runs at a fixed, host-invariant `/build` path -- byte-identical across hosts and across the repro gate's two attempts, which retires the class of recipe patches that scrub embedded build paths. The setup order is:

  1. tmpfs-mount a scratch directory as the future root;
  2. `mkdir` `/usr` `/etc` `/proc` `/dev` `/tmp` `/build` `/oldroot` inside it;
  3. bind-mount host `/usr` and `/etc` onto the new-root targets (or the `sysroot` equivalents when `sysroot` is also `Some`; a sysroot without `etc/` leaves `/etc` empty);
  4. build a minimal `/dev`: a tmpfs holding `null`, `zero`, `full`, `random`, `urandom` and `tty` bound one by one from the host, a `newinstance` devpts with `ptmx`, a private `/dev/shm`, and the `fd`/`stdin`/`stdout`/`stderr` links. No other host node (`kvm`, `fuse`, render or block devices) is visible, whatever landlock grants on `/dev`;
  5. mount a fresh `proc` at `/proc` and a fresh `tmpfs` at `/tmp`;
  6. bind-mount `host_dir` onto the new-root `/build`;
  7. `pivot_root` into the new root and detach the former root from `/oldroot`.

  The scratch mountpoint is `mkdtemp`'d by the parent before fork under `scratch_base`, or `std::env::temp_dir()` when that is `None`. It holds nothing (a tmpfs lands on it) but costs an inode, and a `/tmp` tmpfs with a fixed inode cap is exhausted by a busy build floor, so continuous callers point `scratch_base` at a real filesystem. The userns child cannot modify the host filesystem beyond that directory. `sysroot_binds` cannot be combined with `work_dir` (`validate()` refuses it): the pivot binds only `usr` and `etc`.

`hostname: Some(name)` is the third reproducibility knob: the launcher unshares a UTS namespace, `sethostname`s to `name`, and clears the NIS domainname so `uname(2)`/`gethostname(2)` return a host-invariant value (build callers set a per-package canonical name so anything embedding the build host stays reproducible).

`kernel: Some(KernelIdentity { release, version })` is the fourth. A UTS namespace covers the nodename and domainname only, so without it `uname -r` and `uname -v` report the host kernel. PID 1 installs a one-syscall seccomp layer (before the deny and gap layers, which do not allow `seccomp(2)`) that turns `uname` into a user notification, and passes the listener to the supervisor over a socketpair, keeping no copy. The supervisor answers each call by writing its own `struct utsname`, with the two fields replaced, into the caller through `/proc/<pid>/mem`, re-checking the notification after the open so a reused pid is never written. When an enclosing sandbox already holds the chain's one listener (`EBUSY`), the inner layer is skipped and the outer supervisor answers. The same limit holds for the payload: under `kernel: Some`, anything in the sandbox that asks for its own listener (`SECCOMP_FILTER_FLAG_NEW_LISTENER`, as libseccomp's notify tests and container runtimes do) gets `EBUSY`. `/proc/version` and `/proc/sys/kernel/{osrelease,version}` still show the host: a memfd cannot be a bind source, and nothing a build runs is known to read them in place of `uname(2)`. `pkg-build` sets `CANONICAL_KERNEL_RELEASE` / `CANONICAL_KERNEL_VERSION` on every phase but the post-build `run_check`.

## Key invariants

- **Default-deny is structural.** `deny_all()` describes a sandbox that can read nothing, write nothing, make no syscalls beyond the Minimal profile, and reach no network. Its uid map is empty and must be filled in before `validate()` accepts it.
- **Network is denied by default;** build phases must explicitly request `Loopback` or `Full` (reproducibility CI flags packages that build with `Full`). Under `None` the child unshares a netns with `lo` left down (all destinations `ENETUNREACH`); `Loopback` brings `lo` up. `socket()` and `connect()` stay allowed in every profile: the netns scopes `AF_INET` and abstract `AF_UNIX` sockets, but pathname sockets resolve through the filesystem and landlock ABI v3 does not mediate `connect(2)`. A pivoted sandbox sees none of the host's; a no-pivot `None`/`Loopback` sandbox gets an empty tmpfs over `/run` (and `/var/run` where it is a real directory) unless a sysroot bind of `run` or `var` replaces it, and a fresh `/tmp` into which only the `fs_allow` grants at or under `/tmp` are bound back (a grant of `/tmp` itself, or a sysroot bind of `tmp`, keeps the host's). It still reaches a socket elsewhere in the host tree that it can name. `Full` keeps the host `/run` and `/tmp`.
- **Every sandbox has its own user, IPC, PID and mount namespace,** plus a network namespace under `None`/`Loopback` and a UTS namespace when `hostname` is set. The IPC namespace keeps the host's SysV objects out of reach: the sandbox uid maps back to the caller's and would pass their owner checks.
- **The payload is PID 1 of its PID namespace,** under a thin supervisor that mirrors its exit status. Killing PID 1 tears down the whole namespace, so a `setsid`-detached descendant cannot outlive the run. The launcher holds a pidfd for PID 1 and kills it by that on timeout, since PID 1 can leave the supervisor's process group and clear its parent-death signal.
- **The payload keeps only the build capabilities:** `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_KILL`, `CAP_SETGID`, `CAP_SETUID`, `CAP_SETFCAP`. The bounding set is cut to these after setup and the inheritable set cleared, so a uid-0 `execve` gets exactly this set. `CAP_SYS_ADMIN`, `CAP_NET_ADMIN` and `CAP_NET_RAW` are gone, which closes rtnetlink writes, net/sched and raw sockets against the sandbox's netns.
- **The payload starts with fds 0, 1 and 2 only.** As the last step before seccomp the child marks every fd above 2 close-on-exec, so an fd the embedding process left without `O_CLOEXEC` never reaches the payload: landlock does not check an fd that is already open, and the pivot does not hide one.
- **The sandbox has no controlling terminal.** The child starts a new session, so `/dev/tty` gives `ENXIO` even when the launcher runs in a terminal, and seccomp refuses `ioctl` `TIOCSTI` and `TIOCLINUX` with `EPERM`: a build cannot type into, or drive, a terminal outside it.
- **Namespace creation is refused after setup:** `unshare` and `setns` are on the seccomp deny layer, `clone(2)` with any `CLONE_NEW*` flag returns `EPERM`, and `clone3` returns `ENOSYS` (its flags sit behind a pointer BPF cannot follow), which makes glibc fall back to `clone(2)`.
- **Failure to set up the sandbox is a hard error, not a warning.** No "soft fallback" to running unsandboxed: a kernel below landlock ABI v3 gets `LandlockUnsupported`, and any failing setup step a typed error (see Errors).
- **Linux features only** -- no shelling out to bwrap, firejail, etc.
- **`FsRule` paths are landlock `PathBeneath` rules applied in the child's *final* filesystem view,** after the namespaces and mounts (sysroot binds or the `work_dir` pivot) and before seccomp. The order in `pre_exec` is: new session, user namespace and uid/gid maps, UTS, network, IPC, PID namespace, mounts, `lo` up, working directory, landlock, capability drop, uname listener (when `kernel` is set), every fd above 2 marked close-on-exec, seccomp. `FsAccess.read` maps to landlock `EXECUTE | READ_FILE | READ_DIR`, so a read grant also lets the build run what it compiled into its tree; `write` maps to every other ABI v3 right. `validate()` enforces only that each path is absolute, NUL-free, and unique (and that the access bits are non-empty); it does **not** rebase host-form paths into the pivot view or reject them. The caller is responsible for supplying `fs_allow` paths that are valid in the post-setup view (e.g. `/build`, `/usr`), since landlock resolves them against that view.
- **The `pivot_root`, `mount`, `umount2`, and `sethostname` syscalls used during setup run between the userns unshare and the seccomp install.** They are not part of `SyscallProfile::Build`; the Build profile governs only the post-`execve` build command.
- **uid/gid maps:** single-range maps are written from the child itself into `/proc/self/uid_map`. Multi-range maps -- needed whenever a recipe wants to chown to a system uid like `mail` -- require the setuid `newuidmap`/`newgidmap` helpers (shadow-utils). pkg-sandbox detects multi-range and: (a) verifies `/usr/bin/newuidmap` and `/usr/bin/newgidmap` exist (else `Error::NewuidmapUnavailable`); (b) runs a parent-coordinated handshake -- a helper thread reads the child's PID from a sync pipe, invokes the helpers, and writes a one-byte proceed signal back; the child blocks on that signal inside `pre_exec` between unshare and the rest of its setup. The host must also have `/etc/subuid`/`/etc/subgid` entries authorizing the ranges; helper failures surface as `Error::NewuidmapFailed`/`Error::NewgidmapFailed` with captured stderr, and a helper that does not finish within 10 s is killed and reported the same way. Multi-range spawns are serialized from pipe creation to helper join: a child parked in the handshake holds every fd open at its fork, including another spawn's proceed pipe, and two parked at once can deadlock when one helper refuses. Single-range callers skip all of this and keep the fast in-child path.

## Test requirements

- **Real-kernel escape tests:** every disallowed FS path, every disallowed syscall, every network call must be empirically blocked. Cannot be mocked. (Implemented in `tests/escape.rs` plus the `sandbox-syscall-probe` helper.)
- **userns:** verify uid mapping behaviour, including the single-range in-child path and the multi-range `newuidmap`/`newgidmap` handshake (gated on `/etc/subuid` configuration).
- **Performance:** sandbox setup overhead < 50ms median per launch without `work_dir`; the pivot + bind-mount path adds bind/mount overhead.
- **Pivot integrity:** with `work_dir = Some(dir)`, the build runs at `/build`, host paths outside the bound set are not reachable, and the former root is detached (no `/oldroot` after setup). Verified by attempting to open host paths and confirming they are gone, and by confirming `/build` maps to `host_dir`.
- **Landlock view:** `FsRule` paths take effect in the post-setup view (a rule for `/build` covers the bound build dir; a rule for a host path not present in the pivoted view does not resolve). `validate()` rejects relative, NUL-bearing, and duplicate paths at spec-build time.

## Acceptance criteria for MVP

- [x] Sandbox spec covers landlock + seccomp + userns + (optional) netns.
- [x] All escape attempts in the test suite blocked.
- [x] Coverage >=90% (real-kernel tests count). Measured 93.2% lines on 2026-09-29. Code between fork and exec is counted through a profile dump in coverage builds (see [`../design/testing.md`](../design/testing.md)); the escape-suite probe binaries are test fixtures under `tests/probes/`.
- [ ] CI runs against multiple kernel versions (5.13+ for landlock, 6.x for landlock v3 features). Local dev validates on Fedora 43 / kernel 6.19; multi-kernel CI is pending.

## References

- Landlock uapi (`include/uapi/linux/landlock.h`); the crate issues the `landlock_*` syscalls directly with its own ABI v3 constants.
- seccompiler: https://crates.io/crates/seccompiler
- [`../design/buildroot.md`](../design/buildroot.md) -- how `pkg-build` uses `sysroot`/`work_dir` for hermetic buildroots.
