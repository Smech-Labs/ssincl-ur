# repo-search

**Layer:** Ops infrastructure
**Sizing:** M (~3 weeks)
**Status:** MVP (~90%); wired into the dispatcher and dispatch-web, backfilled on the live index

## Purpose

Full-text search across the heterogeneous corpora an Ur Project instance
accumulates: installed file paths inside built packages, the
capabilities those packages provide and require (sonames and the
other capability namespaces), upstream source URLs, and recipe
content (build flags, configure args, patch names and bodies,
overrides).

A single FTS5 index, faceted by document `kind`, answers all of:

- "which package installs `/usr/bin/foo`?" (file path search)
- "who provides `libdw.so.1`?" / "who requires `libcrypt.so.1`?"
  (capability reverse lookup -- the ABI-cascade impact query)
- "which recipes pass `-DCMAKE_BUILD_TYPE=Release`?" (recipe flag)
- "who pulls sources from `github.com/llvm`?" (source URL)

The component is a library crate plus a thin CLI. It owns the schema,
the feeders, the incremental-refresh logic, and the query API. It is
the single contract: consumers either call `search()` or open the
index read-only. No consumer touches the schema directly.

Kept separate from `pkg-resolve` and `repo-layout` because:

- `pkg-resolve` answers "given a Requires set, what packages satisfy
  it?" -- a resolution over a known input set.
- `repo-search` answers "find any document matching this text across
  every package and recipe on disk" -- an open-ended index query over
  the whole instance, spanning two substrates (published artifacts
  and recipe inputs) that `pkg-resolve` never reads together.

## Position in architecture

- **Depends on:** pkg-format (parse pkg-meta `[[files]]` and
  `[deps.*]`), repo-layout (the path-component predicate that keeps a
  `[[patch]] file` inside `patches/`), rusqlite (FTS5).
- **Depended on by:** dispatcher (the single index writer), dispatch-web
  (read-only reader, `/local/search` + UI), the `repo-search` CLI.
- **Substrates indexed:**
  - *Published artifacts* -- `<repo root>/pkgs/.../pkg-meta`, one root
    per `[[stage_repos]]` entry in the dispatcher's topology
    (`<data-dir>/repos/<name>` or `<data-dir>/repos/<stream>/<name>`).
    Stable, content-addressed, written by the dispatcher at publish.
    Source of `file`, `provides`, `requires`, `package` documents.
  - *Recipe inputs* -- `<registry local_path>/rolling/<name>/`
    (`recipe.toml` + `patches/<file>`). Dev-side, gitignored, per-clone,
    churns outside the publish path. Source of `recipe_name`,
    `source_url`, `recipe_flag`, `patch` documents.

Both walks index regular files only: a symlink is never followed, and a
read is capped (64 MiB for a pkg-meta or `recipe.toml`, 16 MiB for a
patch body). A refused pkg-meta or `recipe.toml` counts as malformed
(see "Incremental refresh"); a refused patch keeps its name document.

The recipe feeder is **schema-agnostic for `recipe_flag`**. Three
sections get bespoke faceting -- `[[source]].url` -> `source_url`,
`[[patch]]` -> `patch` (name + body, the body read from
`<recipe>/patches/<file>` as autobuilder-core resolves it; a `file`
that could leave `patches/` gets its name document only),
`[probe_args]` -> `recipe_flag`
namespaced by the probe it feeds. EVERY other section is walked
generically: each string leaf becomes a `recipe_flag` document
namespaced by its top-level section, text `<dotted.key>=<value>` so both
the key and the value tokenize. So `[build]`, `[env]` (incl. the
`erase`/`prepend`/`append` ops form), `[check]`, `[package]`,
`[classify]`, `[deps]`, `[build_deps]`, the `[recipe]` header, and any
FUTURE recipe.toml section are searchable with no feeder change.
Non-string scalars (bools, ints) are not searchable text and are
skipped. The feeder indexes recipe text; it does not model the recipe
schema, so the index never silently lags a new recipe field.

## Writer model

The dispatcher is the standing writer. It owns a sqlite state store and
a converge pass that fires on every build completion as well as on its
timer, so it hosts the index driver (`dispatcher/src/search_index.rs`):

- On startup and on every converge pass: `reconcile()` walks each
  stage repo root from the topology for pkg-meta files -- backfills new
  ones, re-indexes changed ones, prunes removed ones -- and
  `sweep_recipes()` does the same for each registry's recipe tree. Both
  are hash-gated, so a pass with nothing changed is a cheap walk.
- `index_target()` re-indexes one pkg-meta and is exported for a
  future per-publish hook. Nothing calls it in production: publishing
  runs in a worker subprocess, and the converge pass that follows every
  build already covers it.

`repo-search reindex` is the one sanctioned second writer: on demand,
serialized against the dispatcher by a 30s `busy_timeout`, and taking
its repo names and roots from the same `topology.toml` so both writers
label every row identically. Each source is replaced (or pruned) in one
transaction, so neither writer ever exposes a half-replaced source.

dispatch-web, `repo-search query` and `repo-search stats` open
`search.sqlite` read-only (the exact pattern dispatch-web already uses
for the designer `journal.sqlite`). The index is opened in WAL mode so
readers never block the writer.

The indexing logic lives in this crate, not in the dispatcher, so it
can be re-hosted by a standalone unit later if search freshness ever
needs decoupling from dispatcher liveness -- without a rewrite.

## Storage

`<data-dir>/state/search.sqlite`. A derived cache:

- Regenerable from the substrates at any time (`reconcile()` or
  `reindex --full`).
- Excluded from reproducibility gates and from `make export` -- it is
  scaffolding, not curated product, the same class as the
  packages-view size cache.
- Per-machine, and NOT transferable between hosts. `source_key` is an
  absolute filesystem path, so an index carried to a host whose roots
  differ is doubly broken: every watermark misses (the keys re-key, so
  the whole substrate looks new and is re-indexed from scratch), and
  the old host's rows are stranded forever -- prune is scoped to the
  current roots (by path component), so keys under the old roots match
  no `belongs` predicate and can never be reclaimed. Delete it and let
  it rebuild.

## Schema

```sql
CREATE VIRTUAL TABLE documents USING fts5(
  kind UNINDEXED,        -- file|provides|requires|source_url|recipe_flag|patch|package|recipe_name
  repo UNINDEXED,
  package,               -- searchable: package-name queries
  subpkg UNINDEXED,
  version UNINDEXED,
  release UNINDEXED,
  arch UNINDEXED,
  namespace UNINDEXED,   -- soname|package|interp|pkgconfig|cmake (capability kinds)
  text,                  -- the searchable atom: path / cap-name / url / flag / patch body
  source_key UNINDEXED,  -- back-link to the source row + detail page
  tokenize = "unicode61 separators './-'"
);

CREATE TABLE indexed_sources(
  source_key   TEXT PRIMARY KEY,  -- target key (pkg-meta) or recipe path
  content_hash TEXT NOT NULL,     -- sha256 of the source (recipe: + patch bodies)
  indexed_at   INTEGER NOT NULL
);

-- Which document rowids each source owns. Schema v2; see "Incremental
-- refresh" for why deletes cannot go through documents.source_key.
CREATE TABLE doc_rowids(
  doc_rowid  INTEGER PRIMARY KEY,
  source_key TEXT NOT NULL
);
CREATE INDEX doc_rowids_source_key ON doc_rowids(source_key);
```

Schema version is `SCHEMA_VERSION` in `schema.rs`, applied from
`migrations/NNNN_*.sql` and recorded in `schema_version`. Current: **2**
(v1 initial; v2 adds `doc_rowids`, backfilling it with one full scan of
`documents` when an existing index is opened). A writer opening an index
newer than its `SCHEMA_VERSION` refuses it (`SchemaTooNew`).

`package` and `text` are the searchable columns; `kind`, `repo`, and
`namespace` are stored filters applied as ordinary SQL predicates
alongside the FTS `MATCH`. The `separators './-'` tokenizer config is
the one quality-critical knob: it splits `/usr/lib64/libdw.so.1` into
`usr`, `lib64`, `libdw`, `so`, `1`, so both substring and prefix
(`libdw*`) queries hit file paths. It is a hard part of the contract;
changing it after launch invalidates the index.

## Incremental refresh

`indexed_sources.content_hash` is the watermark. Per source file:

- hash unchanged -> skip.
- hash changed or absent -> delete every `documents` row the source
  owns, re-insert from the freshly parsed source, upsert the watermark.
- source file gone -> delete its rows and watermark. Prune is scoped
  to the root being walked, compared by path component, so
  reconciling `Buildroot-5.1` never touches `Buildroot-5.10`.
- source will not parse (or is refused by the read rules above) ->
  delete its rows and watermark that exact content, counted in
  `SweepStats.malformed`. It is logged once, then skipped until the
  file changes; one bad file never aborts the pass.

Each replace or prune runs in one transaction: a crash mid-replace
leaves the old rows and old watermark, and the next pass retries.

The recipe watermark covers `recipe.toml` plus the body of every
referenced patch, so a patch-only edit is re-indexed.

**Deletes go through `doc_rowids`, never through
`documents.source_key`.** `documents` is FTS5, whose UNINDEXED columns
carry no b-tree, so `DELETE FROM documents WHERE source_key = ?` is a
full scan of the entire index -- making a pass that touches N sources
O(N * table). That is fine at a few hundred rows and fatal at millions:
on a 8.2M-row / 2.3GB index one such delete measured ~1.1s warm and
~14s cold, and a pass re-indexing 30k sources could not finish before
the next one began. Deleting by rowid is a point lookup FTS5 does
support; the same delete measured 2ms. The writer therefore records
each inserted rowid in `doc_rowids` and deletes through it. The
invariant is exact: every `documents` row has exactly one `doc_rowids`
row carrying its own `source_key`, and no `doc_rowids` row outlives the
document it names.

Cold backfill is one parse of every pkg-meta plus the recipe tree.
Order of magnitude on a real build host: ~73k pkg-meta sources, ~25
sources/sec against a disk-backed WAL, so roughly 50 minutes one-time.
The rate is flat -- per-source cost no longer depends on how big the
index has already grown -- which is the property the `doc_rowids`
design exists to buy. Steady state is a hash-gated reconcile and
recipe sweep per converge pass, re-indexing only what changed.

## Public API surface

```rust
pub enum Kind {
    File,
    Provides,
    Requires,
    SourceUrl,
    RecipeFlag,
    Patch,
    /// The package name itself, so name queries land.
    Package,
    /// A recipe's name, so a recipe is findable before it is published
    /// (pkg-meta only emits `Package` for packages that were built).
    RecipeName,
}

impl Kind {
    /// Every kind, in display order.
    pub const ALL: [Kind; 8];
}

pub struct Query {
    pub text: String,
    pub kinds: Vec<Kind>,     // empty == all kinds
    pub repo: Option<String>, // None == all repos
    pub limit: usize,
    /// Rows to skip before the first hit -- the paging cursor. Applied
    /// by `search` only; `count_by_kind` ignores it, since a facet count
    /// is over the whole match set.
    pub offset: usize,
}

pub struct Hit {
    pub kind: Kind,
    pub repo: String,
    pub package: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub namespace: Option<String>, // set for capability kinds
    pub text: String,              // the matched atom
    pub source_key: String,        // back-link for the consumer
    pub score: f32,                // FTS5 rank, higher == better
}

/// Read-only query. Opens nothing; caller passes an open connection.
/// A row whose stored kind this binary does not know (written by a
/// newer writer) is skipped, not mislabelled.
pub fn search(db: &Connection, q: &Query) -> Result<Vec<Hit>, Error>;

/// Facet totals for a query, over the whole match set (ignores
/// `Query.offset` and `Query.limit`).
pub fn count_by_kind(db: &Connection, q: &Query) -> Result<Vec<(Kind, u64)>, Error>;

/// Whole-index counters for a status header.
pub fn stats(db: &Connection) -> Result<Stats, Error>;

/// Cheap freshness read -- (indexed source count, newest write time).
/// Unlike `stats`, never scans the FTS5 table.
pub fn index_freshness(db: &Connection) -> Result<(u64, Option<i64>), Error>;

pub struct Stats {
    pub per_kind: Vec<(Kind, u64)>,   // kind order stable
    pub distinct_packages: u64,
    pub total_documents: u64,
    pub sources: u64,
    pub newest_indexed_at: Option<i64>,
}

// -- writer side (dispatcher-hosted; also `repo-search reindex`) --

/// Re-index a single published target's pkg-meta. For a per-publish
/// hook; unused in production today. There is no separate `target_key`
/// argument -- the source key is derived from the path.
pub fn index_target(db: &Connection, repo: &str, pkg_meta_path: &Path)
    -> Result<(), Error>;

/// Hash-gated sweep of one recipe tree. Called on every converge pass.
pub fn sweep_recipes(db: &Connection, recipes_root: &Path)
    -> Result<SweepStats, Error>;
/// Same, ignoring the hash gate -- re-reads every recipe.
pub fn sweep_recipes_forced(db: &Connection, recipes_root: &Path)
    -> Result<SweepStats, Error>;

/// Walk one repo root for pkg-meta; backfill, prune, re-index changed.
/// Called on dispatcher startup and every converge pass. The repo name
/// is explicit: one index holds several repos, and the name comes from
/// the topology, so it cannot be inferred from `repo_root` alone.
pub fn reconcile(db: &Connection, repo: &str, repo_root: &Path)
    -> Result<SweepStats, Error>;
/// Same, ignoring the hash gate.
pub fn reconcile_forced(db: &Connection, repo: &str, repo_root: &Path)
    -> Result<SweepStats, Error>;

pub struct SweepStats {
    pub indexed: u64,
    pub skipped: u64,
    pub pruned: u64,
    /// Sources whose pkg-meta or recipe.toml would not parse, or that
    /// the read rules refused. Watermarked so the warning is logged once
    /// rather than every tick -- which also means the source stays
    /// absent from the index until the file changes.
    pub malformed: u64,
}
```

Reverse-dep impact ("who requires `libcrypt.so.1`") is
`Query { kinds: vec![Kind::Requires], text: "libcrypt.so.1".into(), .. }`.

## CLI (`repo-search`)

- `query <text> [--kind file] [--repo Sandcastle-Base] [--limit N]`
  -- ad-hoc search, no dispatch-web required. Read-only.
- `reindex [--full] [--topology PATH]` -- watermark-gated reconcile +
  recipe sweep by default. `--full` forces re-indexing of every source
  past the watermark: the rebuild button after a *feeder-code* change,
  which leaves source content hashes unchanged so the gated path would
  skip every recipe. `replace_source` rewrites each watermark to the
  current hash as it goes, so a gated writer (the dispatcher) racing a
  `--full` still sees matching hashes and skips -- no clobber.
  Repos and recipe trees come from the dispatcher's `topology.toml`
  (`[[stage_repos]]` name/root, each registry's `local_path/recipes`):
  `--topology PATH`, or `<data-root>/topology.toml` when no root flag is
  given. That keeps every row's `repo` label identical to the
  dispatcher's; a CLI that named repos differently would relabel rows
  the dispatcher's gated pass then skips on a matching hash, so the
  wrong label would never heal. Path flags
  (`--repo-root`/`--recipes-root`) bypass the topology and scope a run
  to hand-picked trees: each repo under `--repo-root` (default
  `<data-root>/repos`) is named after its directory, and one nested a
  level down after `<stream>-<name>`, the topology's own convention;
  `scratch/` is skipped. The summary reports indexed, skipped, pruned
  and malformed counts for each substrate.
- `stats` -- row counts per kind, distinct packages, index age.
  Read-only.

Paths for every subcommand: a `<data-root>` positional, or `--db`,
`--repo-root`, `--recipes-root`. An unknown option or a surplus
argument is an error; `--` ends options (`query -- --disable-ldap`).
Follows the workspace CLI convention: report acted-on counts, exit
non-zero with a hint on the empty/zero case.

## dispatch-web surface

`GET /local/search?q=&kind=&repo=&limit=` -> JSON grouped by kind,
each hit carrying its `source_key` so the UI links straight to the
existing package or recipe detail view. Opens `search.sqlite`
read-only. One global search box, faceted Files / Capabilities /
Recipes / Sources. The header surfaces index age so staleness is
visible.

## Key invariants

- **One standing writer.** The dispatcher writes `search.sqlite`;
  `repo-search reindex` is the only other writer, on demand, labelling
  repos from the same topology. Readers are strictly read-only. No
  further writer is introduced without moving the writer role
  wholesale.
- **Derived, never authoritative.** The index is a cache of the
  on-disk substrates. Truth is the pkg-meta and recipe files; a
  disagreement is always an index-staleness bug, fixed by reconcile,
  never by trusting the index.
- **Incremental and idempotent.** Re-indexing an unchanged source is
  a no-op (hash short-circuit). Re-indexing a changed source fully
  replaces its rows -- no orphan documents from a prior version.
- **Two substrates, one index.** File/capability/package documents
  come from published artifacts; url/flag/patch documents come from
  the recipe tree. A query spans both transparently via `kind`.
- **Deletes are rowid lookups.** No write path may match
  `documents` on an UNINDEXED column; `doc_rowids` is the only
  supported way to find a source's rows. Any new writer keeps that
  map in lockstep or the index silently accumulates orphans.
- **Tokenizer is contract.** The path tokenizer config is fixed at
  launch; altering it requires a full rebuild and is a schema-version
  bump.
- **Read path opens nothing privileged.** dispatch-web and the CLI
  need only read access to one sqlite file; no socket, no token.

## Test requirements

- **Unit:**
  - pkg-meta -> documents: a manifest with N `[[files]]`, populated
    `[deps.requires.soname]` / `[deps.provides.soname]`, and other
    namespaces (pkgconfig, interp) yields exactly the expected rows
    per kind.
  - recipe.toml -> documents: `url`, `[[patch]]`, `cmake = [...]`,
    configure args each map to the right kind; patch body indexed.
  - watermark: unchanged hash skips; changed hash replaces rows;
    missing source prunes.
  - `search`: kind filter, repo filter, prefix query, path-separator
    tokenization (a `/`-bearing path is found by an interior segment).
- **Integration:**
  - Fixture repo with a handful of packages and recipes; full
    `reconcile()` then assert `stats` counts and a battery of queries
    (file path, who-provides, who-requires, recipe flag, source URL).
  - Publish-delta: index one new target, assert only its rows
    change; prune a target, assert its rows vanish.
  - Recipe-edit: change a recipe, `sweep_recipes()`, assert old flag
    rows gone and new ones present.
- **Property:** (the two below are deferred past MVP;
  `tests/index.rs`'s `reconcile_is_idempotent` covers the second with a
  hand-written fixture rather than a generator. What exists: a proptest
  in `tests/units.rs` that no query text reaches FTS5 as a syntax
  error, through `search` or `count_by_kind`.)
  - For a randomly generated set of pkg-meta + recipes: every emitted
    document round-trips back to its source (no phantom rows), and
    every `[[files]]`/capability/flag in a source appears as exactly
    one document (no drops, no duplicates).
  - reconcile is convergent: running it twice in a row leaves the
    index byte-identical (second run is all skips).

## Acceptance criteria for MVP

- [x] `reconcile()` backfills a fixture repo and produces the
      expected per-kind row counts.
- [x] `search` answers file-path, who-provides, and who-requires
      queries against the fixture.
- [x] `index_target()` publish-delta re-indexes one target in
      isolation; prune removes rows.
- [x] `sweep_recipes()` indexes url/flag/patch documents and is
      hash-gated (no-op second sweep).
- [x] dispatch-web `/local/search` returns grouped, linkable hits.
- [x] CLI `query` / `reindex` / `stats` functional, count-reporting,
      fail-loud on empty.
- [x] Coverage >=90%.
- [x] reconcile is idempotent (second run = all skips).

Open past MVP: the property tests above, and durable visibility for
`SweepStats.malformed` in the dispatcher. `repo-search reindex` reports
it, but the dispatcher's per-pass summary line prints only indexed and
pruned, so there a source that fails to parse drops out of the index
with only a one-time log line to say so.

## Build order

Cross-component feature; sequenced to keep the workspace green for
parallel agents (see the workspace `CLAUDE.md` carve-out for adding a
crate to `members`).

1. Scaffold `repo-search` fully standalone -- schema, both feeders,
   query API, CLI, tests. Verified buildable in isolation.
2. One isolated commit adding the crate to workspace `members`.
3. Wire the dispatcher writer (startup + converge-pass refresh).
   Dispatcher lane; maintainer-gated.
4. Wire dispatch-web `/local/search` + UI. dispatch-web lane.
5. Docs, `STATUS.toml`, dependency-graph and glossary entries.

## Out of scope

- **Symbol-level search.** Matching is over file paths, capability
  names, flags, urls, and patch text -- not ELF symbol tables or
  source ASTs. ELF symbol questions belong to `elf-read` /
  `autobuilder-abi-symbols`.
- **Relevance tuning beyond FTS5 rank.** The MVP uses FTS5's built-in
  bm25 ranking. A dedicated relevance engine (tantivy) is not
  adopted; revisit only if path/flag/url/capability matching proves
  to need it.
- **Cross-instance / federated search.** The index covers one host's
  substrates. No aggregation across machines.
- **Write access for other callers.** designer, dispatch-web, and the
  CLI's `query`/`stats` never write the index; `reindex` is the one
  on-demand exception. A future standalone indexer unit would replace
  the dispatcher as writer, not join it.
- **Indexing build logs or job history.** Those live in the
  dispatcher state store and have their own views; this index is
  packages-and-recipes, not runs.
- **Denormalizing the corpora into targets.json.** Considered and
  rejected: it solves only the capability corpus and cannot carry the
  182k-row file index or recipe text. The dedicated index supersedes
  it.
