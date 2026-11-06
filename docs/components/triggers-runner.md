# triggers-runner

**Layer:** Triggers
**Status:** Implementing (~98%); `api_stable = true`. See [`STATUS.toml`](../../triggers-runner/STATUS.toml).

## Purpose

Executes triggers from `triggers-core`. Two modes:

- **Online:** runs against a live filesystem after a package transaction (used by FHS install).
- **Prebake:** runs against a staged tree in a sandbox during composition (used by the offline composers through `compose-core`).

## Position in architecture

- **Depends on:** triggers-core (rules, `TriggerRule::matches_path`), pkg-sandbox (`spawn_command` for confined runs), libc.
- **Depended on by:** pkg-install (Online, against its rootfs), pkg-cli (`pkg triggers run` and result reporting), compose-core (`run_prebake_triggers`, Prebake; shared by the slice / OCI / disk backends).

## Public API surface

```rust
pub struct Runner { pub mode: RunMode, pub root: PathBuf, /* private */ }  // / for online, staging dir for prebake

pub enum RunMode { Online, Prebake }

pub fn open(mode: RunMode, root: &Path) -> Runner;

/// The mtime a staged root's trigger read paths are pinned to (see invariants).
/// Public because an image that re-dates its tree must use the same value, or
/// every fc-cache cache prebake wrote is stale in the image.
pub const STAGED_EPOCH_SECS: u64 = 1;

impl Runner {
    pub fn with_source_date_epoch(self, secs: u64) -> Runner;  // Prebake only; see invariants
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult>;
    pub fn run_with_changes(
        &mut self,
        affected: &[&TriggerRule],
        changed: &[PathBuf],
    ) -> Vec<TriggerResult>;
}

pub struct TriggerResult {
    pub rule_name: String,
    pub argv: Vec<String>,     // what actually ran, including derived args
    pub status: ExecStatus,
    pub stdout: Vec<u8>,       // the last 1 MiB of each stream
    pub stderr: Vec<u8>,
    pub duration: Duration,
}

pub enum ExecStatus {
    Success,
    NonZero(i32),
    Signaled(i32),
    TimedOut,
    Skipped(String),        // nothing ran: tool not installed, online-only rule in a confined run, no matches
    Error(ExecError),
}
impl ExecStatus { pub fn is_failure(&self) -> bool; }

pub enum ExecError {       // Display + std::error::Error
    Spawn(String),
    NoExitInfo,
    PathEscape(String),        // path outside the bound view
    SysrootIncomplete(String), // root cannot be presented as /
}
```

Consumers count `is_failure()`, which is false for `Success` and `Skipped`; there is deliberately no `is_success()`, whose negation would miscount `Skipped` as a failure.

## Key invariants

- No shared state between triggers.
- Prebake runs each trigger in its own sandbox; Online runs it directly on the live system (fixed env `PATH=/usr/sbin:/usr/bin`, `HOME=/`, `LC_ALL=C`; stdin `/dev/null`; captured output; per-rule timeout; on expiry the trigger's own process group is killed, so helpers it forked stop too). The rationale for the split is in `docs/design/triggers.md`. The online exemption is keyed on the runner being rooted at `/`: an Online runner pointed at an alternate root is treated as a staged tree and stays sandboxed.
- A confined run presents the tree at `root` as `/` (bind-mounting its `usr`, `etc`, `var` and `run`), so rule paths are canonical FHS paths and are never rewritten. `run` is bound so a staged tree reads as never-booted rather than showing the host's `/run/systemd`. Declared paths must fall under one of those subtrees -- the rest of the child's `/` is the host's -- else `PathEscape`. Absent `etc`, `var` or `run` are created empty; a tree with no `usr/`, or with any of the four a symlink or not a directory, is refused (`SysrootIncomplete`) rather than run against the host. Rule paths are resolved inside the stage, an absolute link target anchored at the stage root, and one that resolves outside the bound subtrees is a `PathEscape`.
- Output is kept as the last 1 MiB of each stream, in both modes: a trigger stuck in a verbose loop must not grow `pkg` (root, after commit) without bound, and every consumer shows a tail. The pipes keep draining past the cap, so the trigger never blocks on a full pipe.
- Confined runs use seccomp profile `Build` (deny is fatal), no network, current uid mapped to 0, empty env -- except that a Prebake runner given `with_source_date_epoch(secs)` passes exactly `SOURCE_DATE_EPOCH=secs`, so a tool that dates its output from the clock (sysusers' `/etc/shadow` last-change day) is reproducible. The value is the caller's; Online never passes it, sandboxed or not, since a live install is dated by the live clock. Absent read paths are dropped from the grant; write grants land on the containing directory, created if absent.
- Online-only rules (`systemctl-daemon-reload`, `systemctl-daemon-reexec`, `systemd-tmpfiles`, `boot-manager-update`, `sshd-try-restart`) are reported `Skipped`, not run, whenever the run is confined: in Prebake, and Online at a root other than `/`, where there is no live manager to talk to.
- A rule whose command is not installed is `Skipped`, not a failure.
- Every rule handed in yields at least one `TriggerResult`, including ones that do not run.
- Against a staged root (not `/`), each affected rule's declared read paths are mtime-pinned to `STAGED_EPOCH_SECS` (1) before dispatch, so tools that record input mtimes (fc-cache) produce reproducible output. Never done against `/`.
- Failure policy is the consumer's, not the runner's: online failures are warnings (the transaction has already committed); prebake failures should fail the composition.
- Output is captured into `TriggerResult`; the runner itself logs nothing.

## Parameter substitution

Several rules in the default ruleset carry only the invariant prefix in their static command and need a per-match argument resolved at dispatch:

- `depmod`: one fire per kernel version whose module tree changed, naming that version. Alone among these it falls back to the static command when nothing can be derived, because bare `depmod -a` means "the running kernel" online.
- `systemd-sysusers` / `systemd-tmpfiles`: one fire naming every `.conf` the transaction installed into the corresponding `/usr/lib` directory. Config *names*, not paths -- both tools look them up along their own search path.
- `gtk-update-icon-cache`: one fire per unique theme directory beneath `/usr/share/icons` (dedup by first path segment under the icons root) that carries an `index.theme`. The index is what makes a directory a theme; `gtk-update-icon-cache` exits 1 without it. It consults the tree, so `derive` takes the runner's `root` -- the staged root in prebake, `/` online.
- `mkfontdir`: one fire per directory directly under `/usr/share/fonts/X11` the transaction touched, naming that directory. `encodings/` is skipped (the `encodings` package ships its own index, built with different flags), and so is a directory no longer present in the tree, which consults `root` the way `gtk-update-icon-cache` does.
- `semodule`: one fire per matched `.pp` module file; the matched file is appended to the static `-i` prefix.
- `install-info`: one fire per matched `.info` file; the matched file plus the canonical `/usr/share/info/dir` are appended.
- `systemctl-preset`: one fire naming every unit file the transaction installed. `systemctl preset` takes a list, so this is one call, not one per unit.
- `sshd-try-restart`: no argument, but derived all the same: one fire when any watched sshd binary is present after the transaction, none (`Skipped`) on a removal-only one.
- `dconf-update`: one fire naming `/usr/lib/dconf/db`, the directory the rule watches. `dconf update` takes that directory as its one optional argument and defaults to `/etc/dconf/db`, so without it the rule recompiled a directory it does not watch -- and failed outright on an image that has no `/etc/dconf/db`. One pass recompiles every `<name>.d` under the directory, so a second fire would redo the first one's work.

`run_with_changes(affected, changed)` is the entry point that performs this substitution: for each affected rule it filters `changed` against the rule's watches and consults the resolver. Parameterized rules with no matches do not execute; they yield one `Skipped("no matching paths to act on")` result. Every other rule fires exactly once. Each fire produces its own `TriggerResult`; the `rule_name` is suffixed with the canonical disambiguating path (e.g. `gtk-update-icon-cache(/usr/share/icons/hicolor)`) so a caller seeing multiple results for the same logical rule can tell which fire corresponds to which match.

`run(affected)` is shorthand for `run_with_changes(affected, &[])`: parameterized rules receive no matched paths and are therefore skipped. Callers driving the default ruleset end-to-end should use `run_with_changes`.

## Test requirements

- **Real-kernel integration:** every default trigger runs successfully on a VM with appropriate fixtures (external: ur-test).
- **Prebake mode:** triggers running against a staged chroot produce correct cache files.
- **Failure modes:** missing tool, permission denied, timeout -- each surfaces correctly.

## Acceptance criteria for MVP

- [ ] All default triggers run correctly in online mode. (Dispatch path verified with a real `ldconfig -p`; the full ruleset end to end waits on ur-test VM runs.)
- [ ] All default triggers run correctly in prebake mode against a staged tree. (Real `ldconfig` verified writing the staged `/etc/ld.so.cache` and leaving the host's untouched; a dynamically-linked tool runs confined where the build host's `/lib64` is a link into `usr/`, as on every urlinux host, since the link then resolves into the staged `/usr`; where `/lib64` is a real directory its loader lies outside the bound `usr`/`etc`/`var`/`run` view and the exec fails with `EACCES`.)
- [x] Failures surface clearly with rule name, argv and stderr.
- [x] Coverage >=90% (97.9% lines, 97.7% regions, measured 2026-09-24); unit and real-kernel integration tests in `triggers-runner/tests/`.
