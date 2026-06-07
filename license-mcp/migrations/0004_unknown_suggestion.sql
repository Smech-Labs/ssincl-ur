-- 0004 -- unknowns gains the low-confidence suggestion.
--
-- A low-confidence askalono match always carried `suggested_spdx`
-- in the live scan response, but persistence dropped it -- so the
-- review surface (designer's needs_review queue -> scan detail)
-- had a snippet and no hint. Persist the suggestion so a human
-- (or the curation agent) sees "probably MIT, confirm" instead of
-- re-deriving it from the snippet. NULL for true residue.

ALTER TABLE unknowns ADD COLUMN suggested_spdx TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
