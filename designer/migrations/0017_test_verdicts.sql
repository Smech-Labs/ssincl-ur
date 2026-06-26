-- 0017 -- test_verdicts.
--
-- Curator disposition of a package-test regression surfaced on the
-- designer target review line (the "Testing" dimension). A regression
-- is advisory: it never gates promotion (docs/design/package-testing.md
-- "Failure semantics"); this records the human verdict for audit and to
-- clear the yellow state in the web view.
--
-- Append-only, like proposals and cve_verdicts: the newest row per
-- target_id is the current verdict. version/release scope the verdict to
-- the candidate build it dispositioned -- a later rebuild at a new N-V-R
-- re-surfaces the regression rather than inheriting a stale waive.
-- registry is the closure's resolved promotion registry (NULL = instance
-- default), denormalized here for audit.

CREATE TABLE IF NOT EXISTS test_verdicts (
    id           TEXT PRIMARY KEY,
    target_id    TEXT NOT NULL REFERENCES targets(id),
    recipe_name  TEXT NOT NULL,
    version      TEXT NOT NULL,
    release      INTEGER NOT NULL,
    registry     TEXT,
    status       TEXT NOT NULL,          -- 'Waived' | 'Rejected'
    rationale    TEXT NOT NULL,
    decided_by   TEXT NOT NULL,
    decided_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_test_verdicts_target ON test_verdicts(target_id, id);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (17, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
