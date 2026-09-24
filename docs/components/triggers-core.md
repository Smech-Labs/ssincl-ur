# triggers-core

**Layer:** Triggers
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

The trigger ruleset: fixed set of `(watch-glob, command)` pairs that run after package transactions. Replaces RPM scriptlets that did "regenerate this cache when X changes." Default ruleset ships with the OS; new triggers via RFC.

## Position in architecture

- **Depends on:** nothing (data + small types).
- **Depended on by:** triggers-runner, autobuilder-core (to know what to prebake), compose-* (to invoke).

## Public API surface (planned)

```rust
pub struct TriggerRule {
    pub name: String,
    pub watch: Vec<PathPattern>,         // glob or prefix
    pub command: Command,
    pub timeout: Duration,
    pub sandbox: SandboxSpec,
    pub priority: Priority,              // First runs before every Normal rule
}

pub enum Priority { First, Normal }      // Normal is the default

pub fn default_ruleset() -> Vec<TriggerRule>;

pub fn affected_rules(rules: &[TriggerRule], changed_paths: &[PathBuf]) -> Vec<&TriggerRule>;

`affected_rules` returns rules ordered by `priority`, and in ruleset order
within a priority. The only `First` rule is `systemctl daemon-reexec`; see
[`design/triggers.md`](../design/triggers.md).

pub fn ghost_paths() -> &'static [&'static str];
```

`ghost_paths` returns absolute paths that triggers generate as single files
(e.g. `/usr/share/info/dir`, `/etc/ld.so.cache`). Packagers consume this list
to strip those entries from manifests so the trigger -- not the package --
owns the file. Each entry must correspond to a `SandboxSpec::write_paths`
entry on some rule in `default_ruleset`; a test enforces the link.

## Default ruleset (initial)

See [`design/triggers.md`](../design/triggers.md) for the full table. Highlights:

- `/usr/lib*/lib*.so*` -> `ldconfig`
- `/usr/lib/modules/*` -> `depmod -a`
- `/usr/share/icons/**` -> `gtk-update-icon-cache`
- `/usr/share/applications/**` -> `update-desktop-database`
- `/usr/share/mime/**` -> `update-mime-database`
- `/usr/share/glib-2.0/schemas/**` -> `glib-compile-schemas`
- `/usr/share/man/**` -> `mandb -q`
- `/usr/share/fonts/**` -> `fc-cache -f`
- `/usr/share/ca-certs/**` -> `ca-trust generate`
- `/usr/lib/dconf/db/**` -> `dconf update /usr/lib/dconf/db`
- `/usr/share/selinux/packages/*.pp` -> `semodule -i`
- `/usr/lib/systemd/system/**` -> `systemctl daemon-reload`
- `/usr/lib/systemd/systemd` -> `systemctl daemon-reexec` (runs first)

Each trigger has a sandbox spec (filesystem allowlist, syscall allowlist, timeout).

## Key invariants

- Ruleset is data, not code. New triggers added via review of a new entry, not via writing imperative logic.
- Each rule is independently auditable.
- The ruleset version is signed by the TUF root and clients verify before applying.

## Test requirements

- **Unit:** glob matching for `affected_rules`; ruleset parsing.
- **Integration:** changed-path simulations producing correct rule selection.

## Acceptance criteria for MVP

- [ ] Default ruleset matches the documented table.
- [ ] `affected_rules` correctly maps changed paths to triggers.
- [ ] Ruleset is signed and verified at load time.
- [ ] Coverage >=95%.
