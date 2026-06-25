-- repo-search index schema. A derived cache; regenerable from the on-disk
-- substrates (published pkg-meta + the recipe tree). See
-- docs/components/repo-search.md.

CREATE TABLE IF NOT EXISTS indexed_sources (
  source_key   TEXT PRIMARY KEY,
  content_hash TEXT NOT NULL,
  indexed_at   INTEGER NOT NULL
);

-- The single faceted index. `package` and `text` are the searchable columns;
-- everything else is stored UNINDEXED and used as an ordinary SQL predicate
-- alongside the FTS MATCH. The `separators './-'` tokenizer config is the one
-- quality-critical knob: it splits /usr/lib64/libdw.so.1 into usr, lib64,
-- libdw, so, 1, so interior-segment and prefix (libdw*) queries hit paths. It
-- is contract; changing it after launch is a schema-version bump.
CREATE VIRTUAL TABLE IF NOT EXISTS documents USING fts5(
  kind UNINDEXED,
  repo UNINDEXED,
  package,
  subpkg UNINDEXED,
  version UNINDEXED,
  release UNINDEXED,
  arch UNINDEXED,
  namespace UNINDEXED,
  text,
  source_key UNINDEXED,
  tokenize = "unicode61 separators './-'"
);
