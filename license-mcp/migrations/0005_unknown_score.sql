-- 0005 -- unknowns gains the suggestion's confidence score.
--
-- 0004 persisted WHICH license a low-confidence match suggested;
-- the review surface also wants HOW confident the matcher was
-- (a 0.85 near-miss reads very differently from a 0.62 hunch).
-- NULL for true residue, same as suggested_spdx.

ALTER TABLE unknowns ADD COLUMN suggested_score REAL;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
