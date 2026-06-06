# deploy-env

**Layer:** Foundational utility
**Sizing:** XS (~1 day)
**Status:** MVP

## Purpose

One shared answer to "where is the data tree?" for CLI binaries.

The systemd units already derive every path they touch from a
single variable: each unit carries an in-repo default
(`Environment=URLINUX_DATA_ROOT=%h/git/urlinux/data`) and reads
`EnvironmentFile=-%h/.config/urlinux/deploy.env`, which
`make install-units` writes from the Makefile's `DATA_ROOT`. CLI
binaries, by contrast, each required an explicit `<data-dir>`
positional on every invocation.

deploy-env closes that gap: a binary that links it can have its
`<data-dir>` argument omitted, resolving the same way the units
do.

## Resolution contract

Precedence, first hit wins:

1. **Explicit argument.** A `<data-dir>` positional (or
   `--config` for dispatcher) always wins. Scratch and test trees
   keep working unchanged.
2. **`URLINUX_DATA_ROOT` process environment variable.** An empty
   value counts as unset (shell `URLINUX_DATA_ROOT= cmd` opts
   out).
3. **`~/.config/urlinux/deploy.env`.** `$HOME`-anchored; an
   absent file is a clean miss.

Nothing resolves -> hard error naming all three options. Never a
silent default.

Each consumer appends its own subtree suffix to the resolved
root, mirroring what the units pass on `ExecStart`:

| Binary | Resolved data dir |
|---|---|
| `designer`, `designer-mcp`, `designer-api` | `<root>/designer` |
| `license-mcp`, `license-api` | `<root>/license` |
| `upstream-resolver-mcp`, `upstream-resolver-api` | `<root>` |
| `dispatch-web` | `<root>` |
| `dispatch` (`--config` default) | `<root>/config/dispatch.toml` |

## File format

The parser covers exactly the EnvironmentFile subset
`make install-units` writes: `KEY=VALUE` lines, blank lines,
`#`/`;` comments, optional matching surrounding quotes. No line
continuations, no escapes. A non-conforming line is a hard error,
never silently skipped -- a typo in deploy.env must not degrade
into a confusing "missing <data-dir>" downstream.

## Public API surface

```rust
pub const DATA_ROOT_VAR: &str;        // "URLINUX_DATA_ROOT"
pub const DEPLOY_ENV_SUBPATH: &str;   // ".config/urlinux/deploy.env"

pub enum Source { Explicit, EnvVar, DeployEnv(PathBuf) }
pub struct Resolved { pub path: PathBuf, pub source: Source }

pub fn read_env_file(path: &Path)
    -> Result<BTreeMap<String, String>, Error>;
pub fn deploy_env_path() -> Option<PathBuf>;
pub fn data_root() -> Result<Option<Resolved>, Error>;

/// The one call sites use. `suffix` is the per-binary subtree
/// ("" for the root itself).
pub fn resolve_data_dir(explicit: Option<PathBuf>, suffix: &str)
    -> Result<Resolved, Error>;
```

`Resolved` carries provenance so binaries can log where an
implied data dir came from (one stderr line; explicit arguments
stay quiet).

## Position in architecture

Tier 0 utility per
[`../design/foundations.md`](../design/foundations.md): zero
external dependencies (std only; `tempfile` dev-only), no
internal dependencies, one concern. It knows how to *find* the
root; what lives under it belongs to repo-layout and the
consumers.

## Out of scope

- Layout knowledge under the root (repo-layout's job).
- Writing deploy.env (the Makefile's `install-units` target owns
  that, atomically).
- Generic config loading. The file carries deployment-wide
  variables, not per-component settings; component config stays
  in each component's own TOML.

## Acceptance

- [x] Parse subset matrix tested (comments, quotes, trim,
      override, malformed-line rejection with line number).
- [x] Precedence chain tested via injected env/file (no
      `std::env::set_var` in tests -- unsafe in edition 2024 and
      racy under the parallel test runner).
- [x] Fail-loud contract: malformed file is an error, not a
      fall-through; unresolved error message names the
      positional, the variable, and the file.
- [x] All nine consumer binaries resolve through this crate.
