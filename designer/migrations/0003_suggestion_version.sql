-- 0003 -- carry an optional version on seed_suggestions so
--         upstream-watcher can seed "package X has a new release Y".
--
-- Most suggestion sources don't carry a version (operator typing a
-- name, ClosureExpand from a manifest's name-only deps.requires, etc.)
-- so the column is nullable. The UpstreamBump source kind, when it
-- lands, always carries a version; the journal trusts the caller.
--
-- No index on (name, version): the natural-key dedup query path is
-- "is there an open suggestion with this name?" not "with this name
-- AND version?" -- two pending suggestions for foo at different
-- versions are operator-resolvable, not a journal bug.

ALTER TABLE seed_suggestions ADD COLUMN version TEXT;
