# Shared foundations -- duplication ownership map

Structural answer to the cross-crate duplication catalogued in the
2026-05-29 antipattern scan (re-assessed 2026-06-06). Defines which
crate owns each shared primitive, the layering rules that keep the
ownership stable, and what is deliberately NOT extracted.

Authoritative: when code and this map disagree, this map wins.
Update this doc first if a divergence is needed.

**Executed 2026-06-06.** All three new crates landed, every owner
promotion shipped, and every consumer migration in the map below
completed the same day (~25 commits, full workspace green). The
"Deliberately not extracted" list is the live remainder.

**Later additions.** The map is not closed: a primitive that meets
the rule-5 threshold after the sweep gets a section here when it
lands. `deploy-env` (2026-06-06) and `version-stamp` (2026-07-30)
arrived this way -- neither was in the original scan, because in
both cases the duplication was one private copy plus every other
crate silently going without.

## The problem

The scan found the same foundational primitives reimplemented in 3
to 12 places each: path safety predicates, content-addressed shard
paths, atomic durable writes, JSON-RPC stdio transport, UDS HTTP
framing, ELF header dispatch, seed-hex key loading, SPDX
aggregation, timestamps. Re-assessment showed the families GROW:
new surface (upstream-resolver, new dispatch-web endpoints) minted
fresh copies because no shared home existed. Hardening fixes landed
in-lane per crate, so every copy now carries its own mirror of the
same rule -- correct today, free to drift tomorrow.

## Layering rules

1. **Tier 0 foundation crates have no internal dependencies and
   minimal external ones.** `repo-layout` stays at zero external
   dependencies permanently; that invariant is what lets every
   crate in the workspace depend on it without supply-chain or
   build-graph cost.
2. **One concern per foundation crate.** A transport crate does not
   gain policy; a path crate does not gain crypto. "Two reasons to
   change" means "split".
3. **Each shared external dependency has exactly one owning crate**
   where a foundation crate exists for it (`object` -> `elf-read`,
   `httparse` -> `uds-http`); otherwise it is pinned in
   `[workspace.dependencies]` and inherited.
4. **Consumers delete their copies on migration.** A migration that
   leaves the old implementation behind "for safety" has not
   happened.
5. **Extraction threshold:** a primitive moves to a shared home
   when it has >= 2 real consumers today, security relevance, or a
   demonstrated drift bug. Below that, duplication is accepted and
   listed in "Deliberately not extracted".

## Ownership map

### repo-layout (extended; stays zero-dep)

The path-safety and atomic-IO authority. Owns:

- `data_path` / `data_target_key` -- hardened: validate the sha is
  64-char lowercase hex, fail closed (no panicking slice on
  caller-supplied strings). Inline shard math elsewhere
  (autobuilder-core fetch cache, pkg-sysroot assemble, dispatcher
  worker_pipeline) is deleted in favor of these.
- `pkgs_path` / `pkgs_target_key` / `parse_pkgs_target_key` /
  `encode_subpkg_path` / `decode_subpkg_path` -- already owned here.
- **`is_safe_path_component(&str) -> bool`** (new) -- the single
  path-component traversal predicate: rejects empty, `/`, `\`,
  `.`, `..`, and leading-dot components. dispatch-web's four
  private validators (`is_safe_subpkg`, `is_safe_job_id`,
  `is_safe_repo_name`, `is_safe_pkg_component`), repo-server's
  name/version/arch checks, and pkg-install/pkg-state local mirrors
  collapse onto it. Crates may keep thin domain-named wrappers, but
  the rule lives here once.
- **`is_valid_sha256_hex(&str) -> bool`** (new) -- shared by
  data_path validation, repo-server, pkg-fetch-blob.
- `atomic_write` / `tmp_path` -- already owned here. Remaining
  hand-rolled tmp+fsync+rename writers (pkg-state journal,
  upstream-watcher state, pkg-fetch, pkg-fetch-blob `.blob-tmp`,
  dispatcher symlink staging) migrate. pkg-fetch-blob's fixed
  `.blob-tmp` sibling (concurrent-collision bug) is fixed by the
  migration itself (atomic_write uses a pid-suffixed tmp).

### mcp-stdio (new, Tier 0)

JSON-RPC 2.0 line-delimited stdio transport and envelope. Owns
`serve` / `serve_stdio`, success/error response builders, the
standard error-code constants (-32700/-32600/-32601/-32602), and the
client half (`Client`, `SpawnedClient`).
External deps: serde, serde_json only. No tool semantics, no
schema knowledge -- consumers register method handlers.

Consumers: designer (designer-mcp), license-mcp, upstream-resolver.

### uds-http (new, Tier 0)

HTTP/1.1 over Unix domain sockets, synchronous, both directions:

- **Client:** request write, status/header parse, Content-Length
  and chunked body decode, SSE data-field framing. Replaces
  designer/src/transport.rs, dispatch-cli/src/http.rs (+ sse.rs).
- **Server harness:** the N-worker accept loop, one request per
  connection, with panic-isolation per request (the designer
  serve_unix pattern). Parses request heads with `httparse` and
  frames bodies itself. Replaces the copies in designer-api,
  license-api, upstream-resolver. Owns the `httparse` dependency.

Deliberate non-consumer: dispatch-web's async proxy stays on
hyper/tokio -- it is a real HTTP stack already, and a sync crate
must not grow an async variant for one consumer (rule 2).

### elf-read (new, Tier 0)

ELF magic check, EI_CLASS dispatch, FileHeader32/64<Endianness>
preamble -- reading only the bytes needed, never slurping a file to
test 4 bytes. pkg-gc (DT_NEEDED/DT_SONAME), pkg-strip (build-id),
autobuilder-core (autodep scan) build on the shared preamble. Owns
the workspace `object` pin.

### deploy-env (new 2026-06-06, Tier 0)

The compiled-in FHS layout of the producer stack: `/etc/dispatcher`,
`/var/lib/dispatcher`, `/var/cache/dispatcher`, `/var/log/dispatcher`,
`/run/dispatcher`. Owns the constants and the `Layout` that joins
them, so every binary and every systemd unit agrees by construction.
Zero external dependencies, std only, pure path arithmetic.

It resolved a `UR_DATA_ROOT` from the environment until
2026-08-29. That relocatable root was the one obstacle to shipping
the stack as a package; the variable, `~/.config/urlinux/deploy.env`,
its EnvironmentFile parser, and every positional `<data-root>` are
gone. See [`deployment-layout.md`](deployment-layout.md).

Consumers: dispatcher, designer (3 binaries), dispatch-web,
license-mcp, cve-mcp, malware-mcp, upstream-resolver (2 binaries),
upstream-watcher, cve-watcher, bump-watcher, autobuilder-core,
uds-http.

### version-stamp (new 2026-07-30, Tier 0)

The build's own version -- the git tag, resolved once at build time
and read everywhere as `version_stamp::VERSION`. Owns the
`export-subst` placeholder file (`src/version.txt`), the
`.gitattributes` rule that makes `git archive` substitute it, and
the resolution order: substituted tarball content, then
`git describe`, then the `CARGO_PKG_VERSION` placeholder. Also owns
`stamp("component")` for `<component>/<version>` User-Agent and MCP
server-info strings. Zero dependencies, build-dependencies
included.

This is a rule-5 case with an unusual shape: only pkg-cli had a
copy, and it was correct. Every *other* binary had silently gone
without, reporting the workspace placeholder `0.0.0` -- so a
running dispatcher could not say which tag it was built from. The
threshold was met by the twenty crates with no copy at all, not by
drift between two.

No policy beyond the resolution order (rule 2): what a binary
*does* with its version -- print it, send it in a User-Agent, put
it in server-info -- stays with the binary. `uds-http`'s
`api_main` keeps taking the version as a parameter rather than
reaching for this crate, so the transport stays version-agnostic.

Consumers: pkg-cli (its local `build.rs` + `src/version.txt` are
deleted per rule 4), dispatcher, dispatch-web, dispatch-cli,
designer, license-mcp, cve-mcp, cve-watcher, repo-search,
upstream-resolver, upstream-watcher, bump-watcher.

### Existing owners -- API promotions (no topology change)

| Owner | Promotion | Copies deleted |
|---|---|---|
| pkg-sign | zeroizing `signing_key_from_seed_hex` (seed bytes zeroized after key construction) | dispatcher publisher_fs + worker_pipeline |
| pkg-format | `render_entry` made pub (`format_mode` too, private again since no caller outside `contents` used it); contents view handles multi-segment subpkgs | dispatch-web server.rs renderer mirror |
| pkg-tuf | single `validate_snapshot` (three-role envelope) | pkg-tar read.rs + write.rs copies |
| autobuilder-license | `aggregate_spdx` owned here; output format is the bare form (`A AND B`, no parens -- it is already a valid SPDX expression) | license-mcp aggregate copy adapts |
| pkg-build | per-entry canonical digest encoding made pub | test-repro entry_digest re-derivation (KAT stays as a drift guard) |
| autobuilder-core::recipe | already canonical | dispatcher api.rs `parse_recipe_minimal`/`with_deps` |

### Intra-crate collapses (no shared home needed)

`now_rfc3339` decomposes entirely into per-crate fixes: dispatcher's
four copies collapse to one module; license-mcp's two to one;
designer's journal stops opening an in-memory SQLite connection per
timestamp. No shared time crate -- the helper is three lines on the
`time` crate and the three crates do not share a dependency layer
that would make extraction cheaper than the copies.

### Workspace dependency pinning

External deps declared per-crate today move to
`[workspace.dependencies]` and are inherited: `ureq` (5 copies),
`rusqlite` (3), `ulid` (3), `tempfile`, `toml_edit`, `object`
(until elf-read owns it).
Version policy decisions happen once, in one file.

## Deliberately not extracted (and why)

- **DAG primitives** (toposort, reachability, cycle extraction):
  each consumer's variant is small and tuned; no drift bug
  observed. Revisit if autobuilder-rebuild's cascade ordering and
  pkg-resolve's closure walk converge naturally.
- **userns / read-only-teardown fs helpers**: pkg-sandbox is the
  only real userns implementation today; the named future
  consumers (pkg-build, triggers-runner, autobuilder-core) do not
  exist yet. Extract when the second real consumer lands.
- **ureq agent construction / error mapping** in pkg-fetch vs
  pkg-fetch-blob: different trust models (upstream internet vs
  TUF-pinned repo); sharing the agent would couple them for ~20
  lines.
- **bare `sha256_hex`**: three lines over the `sha2` crate; below
  the threshold. The *validation* predicates around it are owned
  by repo-layout instead.
- **designer's recipe version/release read** (review.rs): pulling
  autobuilder-core into designer for a two-field read inverts the
  dependency weight rule. Lives with a comment naming
  autobuilder-core::recipe as canonical; migrate if designer ever
  needs more recipe shape than two fields.

## Migration sequencing

Per the parallel-agent workflow in the workspace notes:

1. Each new crate is scaffolded fully (sources, tests, STATUS.toml)
   and verified buildable standalone, then added to workspace
   `members` in an isolated one-line commit.
2. Consumer migrations are one commit per consumer crate, in that
   crate's lane, deleting the local copy in the same commit.
3. Breaking signature changes in repo-layout (data_path ->
   fallible) land with all in-workspace callers fixed in the same
   commit so `main` stays green.
4. The workspace-pinning sweep is a single commit touching only
   `Cargo.toml` files.
