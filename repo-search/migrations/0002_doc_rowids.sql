-- Side index from source_key to the document rowids it owns.
--
-- `documents` is an FTS5 virtual table, so its UNINDEXED columns carry no
-- b-tree: `DELETE FROM documents WHERE source_key = ?` is a full scan of the
-- whole index. Re-indexing N sources was therefore O(N * table), which on a
-- multi-million-row index is hours of pure CPU. Deleting by rowid is a point
-- lookup FTS5 does support, so the writer keeps this map and deletes through
-- it instead.
--
-- Backfill is one full scan, paid once at migration time.

CREATE TABLE IF NOT EXISTS doc_rowids (
  doc_rowid  INTEGER PRIMARY KEY,
  source_key TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS doc_rowids_source_key ON doc_rowids(source_key);

INSERT OR REPLACE INTO doc_rowids (doc_rowid, source_key)
  SELECT rowid, source_key FROM documents;
