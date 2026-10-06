# deploy-env

**Layer:** Foundational utility
**Sizing:** XS
**Status:** MVP

## Purpose

One shared answer to "where does everything live?" for every binary in
the producer stack.

There is no configurable data root. Every path is a compiled-in
constant, and `Layout` is the only thing that joins them, so binaries
and systemd units agree by construction rather than by each
hand-joining a string. The contract this crate implements is
[`../design/deployment-layout.md`](../design/deployment-layout.md).

## What it replaced

The crate used to resolve a `UR_DATA_ROOT` from a precedence chain
(explicit `<data-root>` argument, then the process environment, then
`~/.config/urlinux/deploy.env` written by `make install-units`). Every
binary took a positional `<data-root>`, and the units spliced the
variable into `ExecStart=`.

That made the whole stack relocatable, which sounded like a feature and
was in fact the single obstacle to shipping it as a package: a
distribution puts binaries in `/usr/bin`, config in `/etc`, state in
`/var`, and runs its daemons as a service account. The variable, the
`deploy.env` file, its `EnvironmentFile` parser, and every positional
`<data-root>` are gone.

## The constants

```rust
pub const SYSCONFDIR: &str = "/etc/dispatcher";        // operator-owned
pub const STATEDIR:   &str = "/var/lib/dispatcher";    // durable
pub const CACHEDIR:   &str = "/var/cache/dispatcher";  // regenerable
pub const LOGDIR:     &str = "/var/log/dispatcher";    // per-job build logs
pub const RUNTIMEDIR: &str = "/run/dispatcher";        // sockets
pub const RUNDIR:     &str = "/run";                   // parent of client_socket dirs
pub const PKG_TRUSTDIR: &str = "/etc/pkg";             // pkg client trust anchors

pub fn perf_log(line: &str);  // appends `<unix-ms> <line>` to $UR_PERF_LOG if set
```

`PERF_LOG_VAR` (`UR_PERF_LOG`) is private; `perf_log` is best-effort and
swallows every error.

## `Layout`

Pure path arithmetic: no I/O, no environment, no validation, std-only.

```rust
Layout::system()            // the installed system -- what every daemon uses
Layout::under(prefix)       // re-root the whole tree; test harnesses only
Layout::from_root_arg(opt)  // None -> system(), Some(p) -> under(p)
prefix()                    // the test prefix; None on the real system

sysconf()  config_file(f)  pkg_trust_root(repo)
statedir()  topology()  state()  keys()  key_file(f)  component(n)
repos()  recipes()  compositions()  images()  catalog()  bootstrap()
cache()  sources()  work(job)  scratch_repos()  upstream_cache()
logs()  socket(n)  client_socket(n)
```

`repos()` is the parent of every repo, not one repo: a repo sits at
`<root>/<name>` or, in a stream, `<root>/<stream>/<name>`, so the
topology's `root` is the authoritative path. `pkg_trust_root(repo)` is
`/etc/pkg/<lowercased repo>.root.json` and does not validate `repo`.
`scratch_repos()` is under the cache, outside `repos()`, so the published
tree mirrors verbatim.

These encode boundaries that matter, not just naming:

- **`topology()`** is `/var/lib/dispatcher/topology.toml`, not a file
  under `/etc`. The layout API rewrites the topology at runtime, so it
  must live where the daemon may write; `/etc/dispatcher/dispatch.toml`
  stays operator-owned and read-only to the daemon. See
  [`../design/topology-store.md`](../design/topology-store.md).
- **`socket(n)`** is under `/run`, not the state dir. `RuntimeDirectory=`
  creates and tears it down per start, so a stale socket cannot outlive
  the process that bound it. **`client_socket(n)`** is
  `/run/<n>/<n>.sock` instead: a socket that grants a client group is
  bound by systemd with `SocketGroup=` in its own directory, so
  `/run/dispatcher` stays 0750 and untraversable.
- **`cache()`** and the paths under it are regenerable by definition:
  `rm -rf /var/cache/dispatcher` must cost only rebuild time. Anything
  that fails that test belongs under `statedir()`.

## The `--root` escape hatch

`Layout::under` exists for two callers, neither of them an operator:

- `make install DESTDIR=...` stages a payload for packaging. That is
  pure file placement and needs no runtime support at all.
- The integration suites spawn real binaries and must not touch the
  host's `/etc` or `/var`.

Each binary therefore carries exactly one hidden `--root` argument.
It is absent from every usage string, from every unit file, and from
operator-facing documentation, and nothing in a deployed system passes
it. `uds_http::cli::ServeFlags` is the shared parser for the `*-api`
binaries; `designer` takes it as a leading global; the rest parse it in
their own loops.

## Non-goals

- Resolving anything from the environment. `UR_PERF_LOG` is the one
  environment variable this crate still reads, and it selects an
  optional timing sink, not a path the stack depends on.
- Validating that a path exists. Callers that need a directory create it
  or fail with their own message.
- The canonical *repo* layout -- the sha-sharded `data/` blobs and
  `pkgs/` tree belong to `repo-layout`, not here.
