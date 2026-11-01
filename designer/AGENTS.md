# AGENTS.md -- designer

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The recipe-crafting loop. Three binaries: `designer` (the CLI and
`designer run`, the loop that plans closures, dispatches scratch builds
to the dispatcher, runs the license and malware pre-build scans, and
files proposals or blocks), `designer-api` (RBAC-gated HTTP over
`/run/designer-api/designer-api.sock`; dispatch-web proxies
`/designer/v1/*`), and `designer-mcp` (the MCP server, a client of
`designer-api` with a bearer token; it never opens the journal). The
journal and candidates live under `/var/lib/dispatcher/designer` on a
deployed host. The contract is
[`docs/components/designer.md`](../docs/components/designer.md), with
[`rbac.md`](../docs/design/rbac.md),
[`block-resolution.md`](../docs/design/block-resolution.md) and
[`staged-promotion.md`](../docs/design/staged-promotion.md). The spec is
the contract: change it first.

## Build and test

```
cargo test -p designer
```

Unit tests in `src/promote.rs` and `src/reconcile.rs` run `git` against
tempdir registries, so `git` must be on `PATH`. Binary tests under
`tests/` run the binaries under `--root <tempdir>` (the hidden test
re-root). A test must never reach a live service or read a real token;
`tests/cli_fmt.rs` shows how to keep it out.
`proptest-regressions/` is committed; keep new regression seeds.

## Invariants

- **Roles** (`guarded` in `src/http.rs`, which also checks the token's
  registry scope). Viewer reads, lints, formats and runs `journal_query`.
  Submitter writes and builds only inside closures it created
  (`may_write`, `in_closure`, the target/block/proposal gates): create,
  candidate save/submit, redo, retries, block retry, withdrawing its own
  proposal. Curator decides: proposal approve/reject, test verdicts,
  block or target abandon, forced closure abandon, stage mode, flush,
  revert, license-scan resolve. A refusal is a 403 naming the owner.
- **Only a human approve promotes.** `promote::promote_proposal` is the
  one promote path, reached from `proposal_decide` approve. The startup
  reconcile, the runner and the watchers never promote.
- **One core, two front doors.** Decisions live once in
  `src/decision.rs` and the journal; the HTTP and MCP paths are thin
  adapters, and the dispatch-web forms do what an agent can (manual
  parity). Never fork the logic per surface.
- **Actor is the token `sub`**, never a body field.
- **The submitter cannot touch a scan verdict.** Designer fetches and
  verifies sources itself and scans them in memory; a recipe's
  `[license_scan]` block routes the call to a human rather than being
  honored, and there is no recipe knob for the malware scan.
- **No git outside `registry-git`**: no checkout, reset or push.
  Designer never writes Rust source or the canonical recipe tree except
  through promotion; flush is all-or-nothing with rollback.
- **No model calls.** Agents come in through MCP.
- **Journal**: append-mostly; designer is its sole writer. Migrations
  are numbered `migrations/NNNN_name.sql`, listed in `src/journal.rs`
  with `SCHEMA_VERSION` bumped; never edit an applied one.
- **Tool surface.** One table in `src/mcp/tools.rs` (handler plus
  route); schemas in `src/mcp/schema.rs`, `PROTOCOL_VERSION` in
  `src/mcp/mod.rs`. Tests there and in `src/mcp_client.rs` pin the list
  and walk every advertised tool.

## Where things are

- `src/bin/{designer,designer-api,designer-mcp}.rs`, `src/cli.rs`
- `src/runner.rs` -- the design loop; `src/dispatcher.rs` its client
- `src/http.rs` -- designer-api routes, roles, ownership gates
- `src/decision.rs`, `src/promote.rs`, `src/commit_msg.rs` -- approval
  verbs, promotion and its commit
- `src/journal.rs`, `migrations/` -- the journal
- `src/reconcile.rs`, `src/reap.rs`, `src/wake.rs` -- startup sync,
  disk reclaim, the SIGUSR1 wake
- `src/source_scan.rs`, `src/license_scan.rs`, `src/malware_scan.rs`,
  `src/cve_gate.rs` -- the ingest gates
- `src/recipe_fmt.rs`, `src/recipe_lint.rs`, `src/recipe_gen.rs`
- `src/mcp/`, `src/mcp_client.rs` -- MCP tools and routing

## The agent kit is product

`contrib/agents/` (`AGENTS.md`, `opencode.json`, `skills/`) is the
runtime kit for agents that use the live servers. `make install` puts
it in `/usr/share/dispatcher/agents/`. Edit it with the same care as
code: every tool name, role, path and command in it must match the
code it describes, so a change to a tool, role or path here is checked
against the kit. To use the live servers rather than edit them,
read [`contrib/agents/AGENTS.md`](contrib/agents/AGENTS.md).
