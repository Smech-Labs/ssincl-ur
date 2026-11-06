# AGENTS.md -- upstream-watcher

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The upstream release watcher. One binary, `upstream-watcher`: `watch`
is the service (reconcile every registry recipe into the watch DB, then
poll each watched row on its own interval and hand a bumped
`recipe.toml` to the designer through `designer-mcp`'s
`candidate_submit`, or a Rust root's release to `rust_plan`); `bump` is
the one-shot path cve-watcher drives with `--to-version`; `poll` and
`submit` are single-upstream debug runs; `reconcile`, `list`, `check`,
`assign`, `disable`, `export-curation` and `import-curation` work the
DB. It reads registry recipe trees and upstream feeds, and writes only
its SQLite DB (`upstreams.db`) and staged working copies under its
state root. The contract is
[`docs/components/upstream-watcher.md`](../docs/components/upstream-watcher.md),
with [`rust-packaging.md`](../docs/design/rust-packaging.md) for Rust
roots and [`recipes.md`](../docs/design/recipes.md) for the recipe it
rewrites. The spec is the contract: change it first.

## Build and test

```
cargo test -p upstream-watcher
```

Offline, no setup. Backends are tested through the `Fetcher` and
`ByteSource` seams; `tests/recorded.rs` replays one real response set
per backend from `tests/data/recorded/`; `tests/transport.rs` runs the
real `UreqFetcher` against a loopback server; `tests/handoff.rs` spawns
a shell script playing designer-mcp. Network tests are `#[ignore]`:
`tests/live.rs` (`-- --ignored`; `record_backend_fixtures` re-records
the fixtures, review the diff) and `tests/backtest.rs`
(`UW_BACKTEST_RELEASES`, `UW_BACKTEST_REGISTRY`, `UW_BACKTEST_HEAD`).
`--state-root` defaults to the live DB: always pass a tempdir.

## Invariants

- **Never writes a recipe tree.** The bump is candidate content for
  the designer, which promotes it behind a human. No forge plumbing.
- **Curation goes through dispatch-web**, not the DB. Live state is
  under `/var/lib/dispatcher`, out of reach; any guide that edits
  `/data/state/upstream-watcher` is obsolete. The Curator routes,
  scoped to the row's registry, are `POST
  /local/upstreams/{name}/disable`, `.../assign`, `.../track` and
  `.../regenerate`; `.../track/check` is a tokenless dry run.
  Durable curation is what `export-curation` emits: manual backends,
  tracks, pack/unpack, `rust_member`, disable + reason.
- **The DB schema is shared.** dispatch-web reads and writes
  `upstreams` with raw SQL and no crate dependency. A schema change
  appends `migrations/NNNN_*.sql` to `MIGRATIONS` in `src/db.rs` and
  bumps `SCHEMA_VERSION`; existing entries are frozen; never rename or
  drop a column dispatch-web uses.
- **Watch by default.** `reconcile` gives every registry recipe a row;
  a source-less one is `unwatchable`, never dropped. `--reinfer` moves
  only auto rows; curated and disabled rows stay put.
- **`rust-*` is never polled or bumped.** The row is rust-managed, and
  `src/watch.rs` short-circuits the bump path too. A rust root (probe
  `rustcrate`) plans into `rust_plan_closure`'s own
  `rustplan-<root>-<version>-<registry>`, never a `*-bumps` closure;
  a release with no `Cargo.lock` is skipped, never synthesized.
- **Idempotent and restart-safe.** `last_seen` advances only after a
  successful handoff, never on `OffTrack`; designer same-NVR dedup is
  the second layer. No in-memory cache affects correctness.
- **Tracks are Lua predicates** (`version_line::Track`) over `v`.
  `pkgversion` takes a string literal; an unresolved name is a track
  error, never a silent `false`.
- **Backends** are a `SourceKind` variant in `src/config.rs`, their own
  module, an arm in `poll_source` and the history match in
  `src/watch.rs`, a backend string in `src/reconcile.rs`, and a
  recorded fixture plus a `tests/common` case. GitLab and RSS stay
  `NotImplemented` until a recipe needs one.
- **Failures are isolated.** A failing row backs off (capped by
  `MAX_BACKOFF_DOUBLINGS`); a handoff past `HANDOFF_DEADLINE` is killed.

## Where things are

- `src/main.rs` -- the CLI (`USAGE` is the flag reference)
- `src/watch.rs` -- `submit_once`, `Scheduler`, history, rust plans
- `src/db.rs`, `migrations/` -- the watch DB and its schema
- `src/reconcile.rs`, `src/generate.rs` -- backfill, inference, entries
- `src/curation.rs` -- export/import of the curated subset
- `src/bump.rs`, `src/version.rs` -- recipe rewrite, url, tag shapes
- `src/{github,anitya,index,cratesio,metacpan}.rs` -- the backends
- `src/handoff.rs` -- `DesignerHandoff`, `McpHandoff`, staging
- `src/artifact.rs`, `src/fetcher.rs` -- download + hash, HTTP, token
- `contrib/systemd/` -- the service unit and preset

To use the live system rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
