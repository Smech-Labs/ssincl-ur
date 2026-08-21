# triggers-runner

**Layer:** Triggers
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Executes triggers from `triggers-core`. Two modes:

- **Online:** runs against a live filesystem after a package transaction (used by FHS install).
- **Prebake:** runs against a staged tree in a sandbox during composition (used by slice / OCI / disk-image composers).

## Position in architecture

- **Depends on:** triggers-core, pkg-sandbox.
- **Depended on by:** pkg-install, compose-slice, compose-oci, compose-disk.

## Public API surface (planned)

```rust
pub struct Runner {
    pub mode: RunMode,
    pub root: PathBuf,                  // / for online, staging dir for prebake
}

pub enum RunMode { Online, Prebake }

pub fn open(mode: RunMode, root: &Path) -> Runner;

impl Runner {
    pub fn run(&mut self, affected: &[&TriggerRule]) -> Vec<TriggerResult>;
    pub fn run_with_changes(
        &mut self,
        affected: &[&TriggerRule],
        changed: &[PathBuf],
    ) -> Vec<TriggerResult>;
}

pub struct TriggerResult {
    pub rule_name: String,
    pub status: ExecStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
}

pub enum ExecStatus {
    Success,
    NonZero(i32),
    Signaled(i32),
    TimedOut,
    Skipped(String),        // rule does not apply here (command not installed)
    Error(ExecError),
}

pub enum ExecError {
    Spawn(String),
    NoExitInfo,
    PathEscape(String),        // path outside the bound view
    SysrootIncomplete(String), // root cannot be presented as /
}
```

## Key invariants

- No shared state between triggers.
- Prebake runs each trigger in its own sandbox; Online runs it directly on the live system. The rationale for the split is in `docs/design/triggers.md`. The online exemption is keyed on the runner being rooted at `/`: an Online runner pointed at an alternate root is treated as a staged tree and stays sandboxed.
- A confined run presents the tree at `root` as `/` (bind-mounting its `usr`, `etc` and `var`), so rule paths are canonical FHS paths and are never rewritten. Declared paths must fall under one of those three subtrees -- the rest of the child's `/` is the host's. A tree with no `usr/` to bind is refused rather than run against the host.
- A rule whose command is not installed is `Skipped`, not a failure.
- Online mode failures are warnings; transaction has already committed.
- Prebake mode failures are errors that fail the composition.
- Output captured for logs; never logged in plaintext if it might contain secrets (none expected, but defensive).

## Parameter substitution

Several rules in the default ruleset carry only the invariant prefix in their static command and need a per-match argument resolved at dispatch:

- `depmod`: one fire per kernel version whose module tree changed, naming that version. Alone among these it falls back to the static command when nothing can be derived, because bare `depmod -a` means "the running kernel" online.
- `systemd-sysusers` / `systemd-tmpfiles`: one fire naming every `.conf` the transaction installed into the corresponding `/usr/lib` directory. Config *names*, not paths -- both tools look them up along their own search path.
- `gtk-update-icon-cache`: one fire per unique theme directory beneath `/usr/share/icons` (dedup by first path segment under the icons root) that carries an `index.theme`. The index is what makes a directory a theme; `gtk-update-icon-cache` exits 1 without it. This is the one derivation that consults the tree, so `derive` takes the runner's `root` -- the staged root in prebake, `/` online.
- `semodule`: one fire per matched `.pp` module file; the matched file is appended to the static `-i` prefix.
- `install-info`: one fire per matched `.info` file; the matched file plus the canonical `/usr/share/info/dir` are appended.
- `systemctl-preset`: one fire naming every unit file the transaction installed. `systemctl preset` takes a list, so this is one call, not one per unit.
- `dconf-update`: one fire naming `/usr/lib/dconf/db`, the directory the rule watches. `dconf update` takes that directory as its one optional argument and defaults to `/etc/dconf/db`, so without it the rule recompiled a directory it does not watch -- and failed outright on an image that has no `/etc/dconf/db`. One pass recompiles every `<name>.d` under the directory, so a second fire would redo the first one's work.

`run_with_changes(affected, changed)` is the entry point that performs this substitution: for each affected rule it filters `changed` against the rule's watches and consults the resolver. Parameterized rules with no matches fire zero times; non-parameterized rules fire exactly once. Each fire produces its own `TriggerResult`; the `rule_name` is suffixed with the canonical disambiguating path (e.g. `gtk-update-icon-cache(/usr/share/icons/hicolor)`) so a caller seeing multiple results for the same logical rule can tell which fire corresponds to which match.

`run(affected)` is shorthand for `run_with_changes(affected, &[])`: parameterized rules receive no matched paths and therefore fire zero times. Callers driving the default ruleset end-to-end should use `run_with_changes`.

## Test requirements

- **Real-kernel integration:** every default trigger runs successfully on a Fedora VM with appropriate fixtures.
- **Prebake mode:** triggers running against a staged chroot produce correct cache files.
- **Failure modes:** missing tool, permission denied, timeout -- each surfaces correctly.

## Acceptance criteria for MVP

- [ ] All default triggers run correctly in online mode.
- [ ] All default triggers run correctly in prebake mode against a staged tree.
- [ ] Failures surface clearly with rule name and stderr.
- [ ] Coverage >=90%; integration tests in CI.
