# AGENTS.md -- autobuilder-api

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The wire protocol of the dispatch daemon's HTTP+SSE API, shared by the
daemon (`dispatcher`) and every client (dispatch-cli, dispatch-tui,
dispatch-web, designer; the cve, license, malware and upstream-resolver
review APIs use its token claims): request and response types, event types,
route paths, error codes, and the token claims (`Role`, `Scope`,
`TokenClaims`, `TOKEN_AUDIENCE`). Types and constants only -- no HTTP
server or client, no signing, no business logic. `openapi.yaml` in
this directory is the hand-kept wire spec. The contract is
[`docs/components/autobuilder-api.md`](../docs/components/autobuilder-api.md)
and [`docs/design/autobuilder-pipeline.md`](../docs/design/autobuilder-pipeline.md);
roles are [`docs/design/rbac.md`](../docs/design/rbac.md). The spec is
the contract: change it first.

## Build and test

```
cargo test -p autobuilder-api
```

No setup and no network. `tests/openapi_contract.rs` checks
`openapi.yaml` against the Rust types: `info.version` equals
`API_VERSION`, every `$ref` resolves, the schema names equal the set of
wire types, and each schema's shape (object fields, enum variants)
matches what serde produces. A new or changed wire type therefore needs
its `openapi.yaml` schema and its entry in `rust_shapes()` in the same
change. `tests/proptest.rs` round-trips the job, run and event types through
JSON.

## Invariants

- **Wire stability.** Once a shape ships, removing or renaming a field
  or variant is an `API_VERSION` major bump. Adding an optional field
  (`#[serde(default)]`) is not.
- **Token claim names are frozen.** Tokens are minted offline and live
  long; a token minted before a change must still parse. `name` and
  `email` show how to add an optional claim.
- **`Role` is the role set, and every service matches on it.** A new
  role, or a new meaning for one, is an rbac.md change first; the
  lattice that says which role covers which lives in
  [`dispatch-token`](../dispatch-token/AGENTS.md)'s `role_satisfies`.
  Signer and Tester are machine roles; never let a human role satisfy
  them by accident.
- **No workspace path dependencies.** Only serde and serde_json. The
  daemon converts its domain types to these at the API boundary; a
  type here never wraps a pkg-format or autobuilder-deps type.
- **No logic.** Helpers stay as small as `Scope::matches_registry` or
  `TokenClaims::identity`; anything that decides policy belongs in the
  crate that enforces it.

## Where things are

- `src/auth.rs` -- `Role`, `Scope`, `TokenClaims`, `TOKEN_AUDIENCE`
- `src/types.rs` -- request, response and report types
- `src/events.rs` -- `JobEvent`, `LogEvent` (SSE)
- `src/paths.rs` -- `API_V1` and the route path builders
- `src/errors.rs` -- `ApiError` and the `ERR_*` codes
- `src/lib.rs` -- re-exports and `API_VERSION`
- `openapi.yaml` -- the wire spec the contract test reads

To use the live system rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
