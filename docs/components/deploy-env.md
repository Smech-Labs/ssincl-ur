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

1. **Explicit argument.** A `<data-root>` positional (or
   `--config` for dispatcher) always wins. Scratch and test trees
   keep working unchanged.
2. **`URLINUX_DATA_ROOT` process environment variable.** An empty
   value counts as unset (shell `URLINUX_DATA_ROOT= cmd` opts
   out).
3. **`~/.config/urlinux/deploy.env`.** `$HOME`-anchored; an
   absent file is a clean miss.

Nothing resolves -> hard error naming all three options. Never a
silent default.

The argument is the data **root**, not a component subdir. Each
consumer appends its *own* subtree suffix to whatever resolved --
explicit, env, or deploy.env alike -- so the operator passes one
thing (`/data`, or nothing) and never has to remember a per-binary
`/designer`, `/license`, `/cve`. Explicit and implied agree by
construction:

| Binary | Resolved data dir |
|---|---|
| `designer`, `designer-mcp`, `designer-api` | `<root>/designer` |
| `license-mcp`, `license-api` | `<root>/license` |
| `cve-mcp`, `cve-api`, `cve-watcher` | `<root>/cve` |
| `upstream-resolver-mcp`, `upstream-resolver-api` | `<root>` |
| `upstream-watcher` (state) | `<root>/state/upstream-watcher` |
| `dispatch-web` | `<root>` |
| `dispatch` (`--config` default) | `<root>/config/dispatch.toml` |

`resolve_component(explicit_root, suffix)` is the call that
enforces this. Because the argument is the root, passing the
already-suffixed component dir (`designer ... /data/designer`
where `/data` was meant) is a hard error -- it would otherwise
nest as `/data/designer/designer`. The guard fires when the
argument's final segment equals the component name and names the
intended root in the message.

## Canonical deployment layout

Resolving the root is half the answer; the other half is agreeing
on what lives under it. Before, every binary hand-joined its own
`state/<bin>.sock`, `keys/`, component subtree -- and they drifted
(sockets landed in three different places, DB filenames diverged).
The `Layout` type makes the deployment layout one source of truth:
a binary and the systemd unit that launches it derive the same
paths by construction.

| Accessor | Path | Used for |
|---|---|---|
| `root()` | `<root>` | the resolved data root |
| `component(name)` | `<root>/<name>` | a component subtree (`designer`, `license`, `cve`) |
| `config()` | `<root>/config` | deployment-wide config dir |
| `config_file(f)` | `<root>/config/<f>` | `dispatch.toml`, `cve-watcher.toml`, ... |
| `state()` | `<root>/state` | runtime state (sockets, watcher state) |
| `socket(name)` | `<root>/state/<name>.sock` | a daemon's Unix socket |
| `keys()` | `<root>/keys` | RBAC verify / signing keys |
| `key_file(f)` | `<root>/keys/<f>` | `auth-dev.pub.hex`, ... |
| `repo()` | `<root>/repo` | canonical repo root (layout within = repo-layout) |
| `recipes()` | `<root>/recipes` | recipe registries |
| `catalog()` | `<root>/catalog` | catalog dir |
| `logs()` | `<root>/logs` | logs dir |

The socket convention is the lever that slims the units: a unit
that used to pass `--socket ${URLINUX_DATA_ROOT}/state/<bin>.sock`
now passes nothing, because `socket("<bin>")` computes exactly that
path. The flag survives only as an override for scratch and test
trees.

deploy-env owns the *deployment* layout (component subtrees,
sockets, keys, config). The canonical *repo* layout -- the
sha-sharded `data/<sha[:2]>/<sha[2:4]>/<sha>` blobs and the
`pkgs/.../pkg-meta` tree under `repo()` -- stays with `repo-layout`.
Two crates, two questions: deploy-env answers "where is the root
and what deployment dirs hang off it"; repo-layout answers "how is
the repo content addressed inside `repo()`".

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

/// The call sites use. The argument is the data ROOT; `suffix` is
/// the per-binary subtree ("" for the root itself), applied to the
/// explicit arg and the resolved root alike. Hard-errors
/// (ComponentRootConfusion) on an already-suffixed argument.
pub fn resolve_component(explicit_root: Option<PathBuf>, suffix: &str)
    -> Result<Resolved, Error>;

/// Lower-level: applies `suffix` only when resolving from env/
/// deploy.env; an explicit argument is taken verbatim. Prefer
/// resolve_component for a <data-root> positional.
pub fn resolve_data_dir(explicit: Option<PathBuf>, suffix: &str)
    -> Result<Resolved, Error>;

/// The canonical deployment layout under a resolved root.
pub struct Layout { /* root: PathBuf */ }
impl Layout {
    pub fn new(root: impl Into<PathBuf>) -> Self;
    pub fn root(&self) -> &Path;
    pub fn component(&self, name: &str) -> PathBuf;  // <root>/<name>
    pub fn config(&self) -> PathBuf;                 // <root>/config
    pub fn config_file(&self, file: &str) -> PathBuf;
    pub fn state(&self) -> PathBuf;                  // <root>/state
    pub fn socket(&self, name: &str) -> PathBuf;     // <root>/state/<name>.sock
    pub fn keys(&self) -> PathBuf;                   // <root>/keys
    pub fn key_file(&self, file: &str) -> PathBuf;
    pub fn repo(&self) -> PathBuf;                   // <root>/repo
    pub fn recipes(&self) -> PathBuf;                // <root>/recipes
    pub fn catalog(&self) -> PathBuf;                // <root>/catalog
    pub fn logs(&self) -> PathBuf;                   // <root>/logs
}

impl Resolved { pub fn layout(&self) -> Layout; }   // view a root as a Layout

/// Resolve the root (no suffix) and return its Layout + provenance.
pub fn resolve_layout(explicit_root: Option<PathBuf>)
    -> Result<(Layout, Source), Error>;
```

`Resolved` carries provenance so binaries can log where an
implied data dir came from (one stderr line; explicit arguments
stay quiet).

## Position in architecture

Tier 0 utility per
[`../design/foundations.md`](../design/foundations.md): zero
external dependencies (std only; `tempfile` dev-only), no
internal dependencies, one concern. It knows how to *find* the
root and name the deployment dirs that hang off it; how the repo
*content* is addressed inside `repo()` belongs to repo-layout.

## Out of scope

- The canonical *repo* content layout under `repo()` -- sha-sharded
  blobs and the `pkgs/.../pkg-meta` tree (repo-layout's job).
  `Layout` names `repo()` itself; repo-layout addresses inside it.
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
