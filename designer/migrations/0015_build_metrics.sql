-- 0015 -- build_metrics.
--
-- Mirror of the per-build package-check result the dispatcher records,
-- pulled back over the API when designer finalizes an attempt. Keyed by
-- N-V-R + closure so the cross-closure test-result diff (closure_test_diff)
-- can tell whether a recipe change moved a package's pass/fail/skip
-- counts. Local-only advisory data -- never part of an artifact, never a
-- gate. See docs/design/package-testing.md.
--
-- Identity is N-V-R-only per the rebuild policy: a re-build of the same
-- N-V-R in the same closure REPLACEs the row (newest recorded_at wins),
-- so the table holds one current result per (closure, package, arch).

CREATE TABLE IF NOT EXISTS build_metrics (
    id            TEXT PRIMARY KEY,
    closure_id    TEXT NOT NULL REFERENCES closures(id),
    recipe_name   TEXT NOT NULL,
    version       TEXT NOT NULL,
    release       INTEGER NOT NULL,
    arch          TEXT NOT NULL,
    check_passed  INTEGER NOT NULL DEFAULT 0,
    check_failed  INTEGER NOT NULL DEFAULT 0,
    check_skipped INTEGER NOT NULL DEFAULT 0,
    check_errored INTEGER NOT NULL DEFAULT 0,
    check_xfailed INTEGER NOT NULL DEFAULT 0,
    check_status  TEXT NOT NULL,
    check_extra   TEXT,
    recorded_at   TEXT NOT NULL,
    UNIQUE(closure_id, recipe_name, version, release, arch)
);

CREATE INDEX IF NOT EXISTS idx_build_metrics_closure
    ON build_metrics(closure_id);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (15, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
