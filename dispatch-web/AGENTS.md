# AGENTS.md -- dispatch-web

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The browser-facing surface of the build system. One binary,
`dispatch-web` (`serve`, `check-config`, `version`), on a TCP listener
(loopback `127.0.0.1:8081` unless `[web]` in `dispatch.toml` widens it).
It serves the embedded SPA, answers the `/local/*` reads straight from
the data tree, and proxies over unix sockets: `/api/v1/*` (and its SSE)
to the dispatcher, `/designer/v1/*`, `/license/v1/*`, `/cve/v1/*` and
`/malware/v1/*` to designer-api, license-api, cve-api and malware-api.
The contract is
[`docs/components/dispatch-web.md`](../docs/components/dispatch-web.md),
with [`rbac.md`](../docs/design/rbac.md),
[`deployment-layout.md`](../docs/design/deployment-layout.md) and, for
the recipe editor, [`submission-ui.md`](../docs/components/submission-ui.md).
The spec is the contract: change it first.

## Build and test

```
cargo test -p dispatch-web
```

`static/{index.html,bundle.js,style.css,editor.js}` and
`contrib/recipe-schema.json` are baked in with `include_bytes!`
(`src/assets.rs`), so an edit shows only after a rebuild. `bundle.js` is
hand-written plain JS; after editing it run
`node --check dispatch-web/static/bundle.js`. `tests/bundle_lint.rs`
holds its invariants and runs `tests/js/smoke.mjs` (every route against
`tests/js/fixtures/`); both node steps skip where node is missing.
`editor/` is the CodeMirror source of `static/editor.js`, rebuilt with
`make editor`; `make schema` regenerates the schema (the drift test is
`recipe_schema_asset_matches_source`); `make check` is the bundle lint.
`perf-sweep.sh` times every endpoint of a running instance. Tests need
no network: stub UDS servers and `127.0.0.1:0` in tempdirs. Never run
`serve` against the live data tree or its sockets.

## Invariants

- **Tokens.** `/api/v1/*` and the review-diff routes
  (`/designer/v1/{attempts,proposals}/{id}/diff`) inject the Viewer
  token only when the request has no `Authorization`; the other
  `*-api` proxies inject nothing and forward the caller's own token, so
  the upstream service decides. SPA writes use `apiPost`, `apiPatch`,
  `apiDelete`, never a bare `fetch`: a test in `src/assets.rs` holds it.
- **Upstream curation is the one data write.** The `POST
  /local/upstreams/{name}/{disable,assign,track,regenerate}` routes pass
  `curate_guard`: Curator scoped to the row's registry, 503 without
  `--auth-verify-key-file`. `track/check` writes nothing and needs no
  token. Every other `/local/*` route is a read: SQLite opens with
  `SQLITE_OPEN_READ_ONLY` except in `open_rw` in `src/upstreams.rs`;
  the only other write is `append_timing`'s capped search log.
- **Host guard.** `host_guard.rs` answers 421 to a `Host` naming another
  machine, against DNS rebinding; IP literals and `allowed_hosts` pass.
- **Confined paths.** A request value used as a path component goes
  through `repo_layout::is_safe_path_component` first. The recipe
  inspectors take a whole path and pass `RecipeRoots::confine` instead
  (candidates, registry recipes, scratch; symlinks resolved).
- **Bounded responses.** `/local/search` caps `limit` at `MAX_LIMIT`
  (500); `/local/recipe-files` inlines at most `MAX_RECIPE_FILE_BYTES`
  (256 KiB) a file, `MAX_RECIPE_FILES` and `MAX_RECIPE_TOTAL_BYTES` a
  tree. `*-api` request bodies over `MAX_REQUEST_BODY` (16 MiB) are
  413, slower than `REQUEST_BODY_DEADLINE` 408.
- **SSE streams, never buffers**, end to end.
- **No business logic of its own.** Wire types and parsers come from
  their crates; the supply-chain graph reads the `resolve-index`,
  never a `pkg-meta` walk.
- **No model calls.**

## Where things are

- `src/main.rs` -- CLI, flags, wiring the `Local*` states
- `src/server.rs` -- `router`, `/local/*` handlers, `curate_guard`,
  security headers
- `src/proxy.rs` -- `handler`, `bounded_handler`, token injection
- `src/host_guard.rs`, `src/config.rs`, `src/data_dir.rs`,
  `src/mint.rs` -- Host allowlist, config, layout paths, Viewer token
- `src/assets.rs`, `src/reference.rs` -- embedded SPA, docs library
- `src/upstreams.rs` -- watcher view and the curation writes
- `src/recipe_nvr.rs` -- recipe inspectors and `RecipeRoots`
- `src/{catalog,designer,packages,repos,scratch,stages,blessed}.rs`,
  `src/{federation,trust,images,search,sets,paths,package_tests}.rs`,
  `src/{supply_chain,sonames,diskfree,topology}.rs` -- the other reads
- `static/`, `editor/`, `tests/js/` -- the SPA, editor, node smoke
- `contrib/systemd/` -- the unit and preset

To use the live system rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
