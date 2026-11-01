# AGENTS.md -- license-mcp

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

Per-file license detection and the curated corpus behind it: SPDX-tag
short-circuit, askalono's builtin store, a curated header-pattern store,
and a human-gated curation loop for the residue. Three binaries:
`license-api` (RBAC-gated HTTP over `/run/license-api/license-api.sock`,
the only process that opens `journal.sqlite`; also `seed-reference`),
`license-mcp` (the MCP server, a client of `license-api` with a bearer
token), and `license-opinion` (an operator-side timer that files
advisory model opinions). The contract is
[`docs/components/license-mcp.md`](../docs/components/license-mcp.md);
the designer side of the gate is "License scan gate" in
[`docs/components/designer.md`](../docs/components/designer.md). The
spec is the contract: change it first.

## Build and test

```
cargo test -p license-mcp
```

This also builds and runs three examples marked `test = true` in
`Cargo.toml`. `tests/license_api.rs` binds a real socket under a short
`/tmp` tempdir (a unix socket path is capped near 108 bytes);
`tests/seed_reference.rs` serves a fixture tarball from a local TCP
listener; `tests/license_opinion.rs` drives `license-opinion` against
stub sockets and a fake model script, as one test function so a
concurrent fork cannot hit ETXTBSY on the script. Keep it that way.

## Invariants

- **Roles.** Viewer reads. Submitter files only an advisory opinion
  (`POST /unknowns/{id}/opinion`). Curator books and suppresses:
  resolve, exclude, pattern promote/retire, excluded retire, blacklist
  and translation edits. Operator runs the `scan/*` session routes --
  designer's daemon is the caller -- and Curator does not satisfy
  Operator. The corpus is global: role only, no registry scope.
- **Actor is the token `sub`.** A `decided_by` in a body is ignored.
- **Scan every file; trust SPDX tags verbatim; no regex patterns.**
- **Send-style ingestion.** The server never opens a caller-supplied
  path; bytes arrive in the request, capped per file.
- **Deterministic.** The same corpus and bytes give a byte-identical
  report. Retire, never delete, so old reports replay.
- **Pattern lifecycle is human-gated**: candidate -> proposed ->
  curated, the last step behind the hit-count gate.
- **Servers never call a model.** Only `license-opinion` does, via
  [`opinion-llm`](../docs/components/opinion-llm.md), tool-less, on a
  Submitter token; replies are untrusted and checked field by field in
  `src/opinion.rs`. Nothing books from an opinion.
- **SPDX reference pin.** `reference::SPDX_TARBALL_URL` and
  `SPDX_TARBALL_SHA256` move together, by hand.
- **Migrations.** Numbered `migrations/NNNN_name.sql`, embedded in
  `src/journal.rs`; bump `SCHEMA_VERSION` with each new file, never
  edit an applied one. Each migration and its ledger row commit in one
  transaction; a journal newer than the binary is refused.
- **Tool surface.** Schemas in `src/mcp.rs` (with `PROTOCOL_VERSION`),
  routes in `src/mcp_client.rs`, where `scan` is a custom chunked
  session; the test there walks every advertised tool.

## Where things are

- `src/http.rs` -- `license-api` routes and roles (`handle_request`)
- `src/scan.rs`, `src/spdx_tag.rs`, `src/store_match.rs`,
  `src/notice.rs`, `src/gnu_notice.rs` -- the detection ladder
- `src/aggregate.rs` -- per-package SPDX aggregation policy
- `src/journal.rs`, `migrations/` -- corpus journal and schema
- `src/reference.rs` -- SPDX reference texts and the pinned seed
- `src/mcp.rs`, `src/mcp_client.rs` -- MCP tool list and routing
- `src/opinion.rs`, `src/bin/license-opinion.rs` -- advisory opinions
- `contrib/systemd/` -- `license-api` socket/service, opinion user timer

To use the live server rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
