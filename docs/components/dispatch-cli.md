# dispatch-cli

**Layer:** Autobuilder (operator client)
**Status:** Implementing, `api_stable = false`. See [`STATUS.toml`](../../dispatch-cli/STATUS.toml).

## Purpose

A thin command-line client over the dispatcher's HTTP API: submit and
cancel builds, run convergence and bootstrap rounds, inspect runs, jobs,
logs and events, and read or change the topology layout. Every verb is
one request (or one SSE stream) against the daemon's Unix socket; the
CLI holds no state and makes no decisions the daemon does not make. The
API itself is specified in [`autobuilder-api`](autobuilder-api.md) and
the layout verbs in
[`docs/design/topology-layout-api.md`](../design/topology-layout-api.md).

## Position in architecture

- **Depends on:** `autobuilder-api` (wire types: `JobSubmitRequest`,
  `BuildMode`, `ApiError`, `API_VERSION`), `uds-http` (transport and SSE),
  `deploy-env` (default socket paths), `version-stamp`; `libc`,
  `serde_json`, `thiserror`.
- **Depended on by:** nothing; it is a leaf binary.

## Commands

`dispatch-cli --help` prints every verb and option; that text in
`help()` is the reference. In outline:

| Group | Verbs |
|---|---|
| Builds | `submit`, `rebuild`, `converge`, `round`, `closed-check`, `cancel` |
| Inspection | `runs`, `jobs`, `job`, `log`, `events`, `registries`, `layout [show\|export\|audit]`, `version` |
| Layout changes | `layout add-repo`, `set-repo`, `add-registry`, `set-registry`, `set-primary`, `rm-repo`, `rm-registry`, `reload-trust` |

- `submit --registry R --recipe N` queues one recipe; `submit
  --recipe-path PATH --stage-repo S` is a scratch build (the path is made
  absolute before it is sent). `--registry` without `--recipe` is a usage
  error. `rebuild` is the same request under the operator-workflow name.
- `converge`, `round` and `closed-check` resolve whole registry closures
  and run with a 300 s read timeout; every other buffered call uses the
  `uds-http` default.
- `cancel JOB_ID` is `DELETE /api/v1/jobs/{id}`, which cancels the run
  the job belongs to. `runs` is derived from the job list.
- `log` and `events` stream SSE. Without `--follow` a 2 s idle timeout
  ends the stream (the events endpoint always live-tails); with it the
  timeout is a year. A non-2xx stream open is re-fetched buffered to
  recover the daemon's `ApiError`.
- `log` prints each line with every control character but tab
  (C0, DEL, C1) escaped as `\x{NN}`, so build output cannot move the
  cursor, retitle the window or write the clipboard; `--raw` prints the
  bytes as the build wrote them.

## Connection and auth

- **Socket:** `--socket PATH`, else `$DISPATCH_SOCKET`, else the
  group-reachable `dispatch-client` socket (`Layout::client_socket`) when
  it exists, else the daemon's own `api` socket.
- **Token:** `--token-file PATH`, else `--token TOKEN` (warns: the token
  is visible in `ps`), else `$DISPATCH_TOKEN`. No token is an error;
  every request carries `Authorization: Bearer`.

## Key invariants

- **Argv is classified once.** A `--flag` takes the next token as its
  value unless it is boolean (`--follow`, `--help`) or the next token is
  itself a `--flag`; `--flag=value` also works. A valued flag with no
  value is a usage error. `help`, `-h` or `--help` anywhere (never as a
  flag's value) prints help and runs nothing.
- **Names are encoded.** Job ids, repo and registry names and filter
  values are percent-encoded into request paths and queries.
- **No silent truncation.** A buffered request fails on read timeout or
  unclean EOF; only the SSE path treats a timeout as end of stream.
- **Exit codes:** 0 success, 2 usage error, 1 anything else. A non-2xx
  prints `daemon: <status> <code> -- <message>` from the `ApiError` body,
  or the raw body when it is not one.
- **SIGPIPE is reset to default,** so `dispatch-cli ... | head` exits
  quietly instead of panicking.

## Testing

Unit tests and a proptest over the argv walk in `src/main.rs`; a
fake-daemon harness over `uds_http::serve_unix` drives each verb through
a real temporary socket and asserts method, path and body;
`tests/smoke.rs` runs the binary (usage errors, help, closed stdout
pipe).
