-- Retention axis, orthogonal to closures.state. Stamped by
-- `closure_reap` once a terminal closure's on-disk iteration
-- artifacts (per-attempt candidate dirs and build logs) have been
-- reclaimed. NULL means never reaped: either artifacts are still
-- present or the closure never produced any. Journal rows are kept
-- across a reap, so this is a marker, not a tombstone.
ALTER TABLE closures ADD COLUMN reaped_at TEXT;
