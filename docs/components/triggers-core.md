# triggers-core

**Layer:** Triggers
**Status:** MVP (~100%); `api_stable = true`. See [`STATUS.toml`](../../triggers-core/STATUS.toml).

## Purpose

The trigger ruleset: fixed set of `(watch-glob, command)` pairs that run after package transactions. Replaces RPM scriptlets that did "regenerate this cache when X changes." Default ruleset ships with the OS, compiled into this crate; new triggers via RFC. The crate is pure data plus a small glob matcher -- execution lives in `triggers-runner`.

## Position in architecture

- **Depends on:** nothing (no dependencies at all; std only, `#![forbid(unsafe_code)]`).
- **Depended on by:**
  - `triggers-runner` -- builds and runs `TriggerRule`s in a sandbox.
  - `autobuilder-core` -- `ghost_paths()` to keep trigger-owned files out of manifests.
  - `compose-core` -- `default_ruleset` + `affected_rules` to prebake triggers into a composed tree.
  - `pkg-install`, `pkg-cli` -- select the rules a transaction fires.

## Public API surface

```rust
pub struct TriggerRule {
    pub name: String,
    pub watch: Vec<PathPattern>,
    pub command: Command,
    pub timeout: Duration,               // 60s for every default rule
    pub sandbox: SandboxSpec,
    pub priority: Priority,
}
impl TriggerRule { pub fn matches_path(&self, path: &Path) -> bool; }  // any watch matches

#[derive(Default, Ord)]
pub enum Priority { First, #[default] Normal }

pub struct PathPattern { /* private */ }
impl PathPattern {
    pub fn new(pattern: impl Into<String>) -> PathPattern;
    pub fn as_str(&self) -> &str;
    pub fn matches(&self, path: &Path) -> bool;   // non-UTF-8 path -> false
}

pub struct Command { pub program: String, pub args: Vec<String> }
impl Command { pub fn new(program: impl Into<String>, args: Vec<String>) -> Command; }

#[derive(Default)]
pub struct SandboxSpec { pub read_paths: Vec<String>, pub write_paths: Vec<String> }

pub fn default_ruleset() -> Vec<TriggerRule>;
pub fn affected_rules<'a>(rules: &'a [TriggerRule], changed_paths: &[PathBuf]) -> Vec<&'a TriggerRule>;
pub fn ghost_paths() -> &'static [&'static str];

pub mod glob { pub fn matches(pattern: &str, text: &str) -> bool; }
```

`affected_rules` returns each rule at most once (if any watch matches any
changed path), ordered by `priority` and in ruleset order within a priority
(stable sort). The only `First` rule is `systemctl-daemon-reexec`; see
[`design/triggers.md`](../design/triggers.md). Collapsing a rule to one run
per transaction, and any per-match arguments (unit names for
`systemctl-preset`, the directory for `dconf update`), are the runner's job.

`glob::matches` is anchored and supports only `*` (does not cross `/`) and
`**` (crosses `/`); no `?`, character classes or braces.

`ghost_paths` returns absolute paths that triggers generate as single files
(`/etc/ld.so.cache`, `/etc/ld.so.cache~`,
`/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache`, `/usr/share/info/dir`).
Packagers consume this list to strip those entries from manifests so the
trigger -- not the package -- owns the file. Each entry must correspond to a
`SandboxSpec::write_paths` entry on some rule in `default_ruleset`; a test
enforces the link.

Not implemented: a syscall allowlist on `SandboxSpec` (filesystem read/write
sets only), loading or parsing an external ruleset, and ruleset signing.

## Default ruleset

23 rules. See [`design/triggers.md`](../design/triggers.md) for the full table and rationale.

- `/usr/lib/systemd/systemd` -> `systemctl daemon-reexec` (priority `First`)
- `/usr/lib*/lib*.so*` -> `ldconfig`
- `/usr/lib/modules/**` -> `depmod -a`
- `/usr/lib/kernels/**` -> `systemctl start boot-manager-update.service`
- `/usr/lib/sysusers.d/**` -> `systemd-sysusers`
- `/usr/lib/tmpfiles.d/**` -> `systemd-tmpfiles --create`
- `/usr/lib/udev/hwdb.d/**` -> `systemd-hwdb update --usr`
- `/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/**` -> `gdk-pixbuf-query-loaders --update-cache`
- `/usr/share/icons/**` -> `gtk-update-icon-cache`
- `/usr/share/applications/**` -> `update-desktop-database`
- `/usr/share/mime/**` -> `update-mime-database /usr/share/mime`
- `/usr/share/glib-2.0/schemas/**` -> `glib-compile-schemas /usr/share/glib-2.0/schemas`
- `/usr/share/man/**` -> `mandb -q`
- `/usr/share/fonts/**` -> `fc-cache -f`
- `/usr/share/fonts/X11/**` -> `mkfontdir` (runner appends each changed font directory)
- `/usr/share/ca-certs/**` -> `ca-trust generate`
- `/usr/lib/dconf/db/**` -> `dconf update` (runner appends `/usr/lib/dconf/db`)
- `/usr/share/selinux/packages/*.pp` -> `semodule -i`
- `/usr/lib/systemd/system/**` -> `systemctl daemon-reload`
- `/usr/lib/systemd/system/**` -> `systemctl preset --preset-mode=enable-only` (runner appends unit names)
- `/usr/lib/ssh/sshd-session`, `/usr/lib/ssh/sshd-auth`, `/usr/bin/sshd` -> `systemctl try-restart sshd.service`
- `/usr/share/info/**` -> `install-info`
- `/var/lib/texmf/**` -> `texhash`

Each rule has a timeout and a sandbox spec (filesystem read/write allowlist).

## Key invariants

- Ruleset is data, not code. New triggers added via review of a new entry, not via writing imperative logic. (Today the data is a Rust table in `default.rs`, not an external file.)
- Each rule is independently auditable: unique names, absolute program paths, at least one watch, non-zero timeout -- all pinned by tests.
- `gdk-pixbuf-query-loaders` watches `loaders/`, not its own `loaders.cache`, so a fire cannot re-trigger itself (test-pinned). This is not a general rule: several cache regenerators write inside the tree they watch, and the runner fires each rule once per transaction.
- Every `ghost_paths` entry is a `write_paths` entry of some default rule.
- Not enforced: signing of the ruleset by the TUF root. The ruleset ships inside the signed binaries that embed it; there is no separately signed ruleset to verify.

## Test requirements

- **Unit:** glob matching; `PathPattern` / `TriggerRule::matches_path`.
- **Integration:** changed-path simulations producing correct rule selection and priority ordering; per-rule pins on the default ruleset; ghost-path ownership.

## Acceptance criteria for MVP

- [x] Default ruleset matches the documented table (count and per-rule pins in `tests/default_ruleset.rs`).
- [x] `affected_rules` correctly maps changed paths to triggers, deduplicated and priority-ordered (`tests/affected.rs`).
- [ ] Ruleset is signed and verified at load time. Not implemented; see Key invariants.
- [x] Coverage >=95% (100% lines/regions/functions, `cargo llvm-cov -p triggers-core`, 2026-09-24).
