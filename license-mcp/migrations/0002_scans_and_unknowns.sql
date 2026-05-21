-- 0002_scans_and_unknowns -- persist scan invocations and the
-- unknowns they produce.
--
-- Each MCP `scan` call writes one row into `scans` (timings +
-- counts) plus one row per file that fell through every
-- detection tier into `unknowns` (with the snippet the agent
-- will use to decide the SPDX). resolve_unknown later writes
-- back into `unknowns.resolved_*` and inserts a Candidate row
-- in `patterns`.
--
-- The persistence makes unknown ids survive a server restart
-- (slice 5a returned synthetic in-memory ulids that vanished
-- when the process exited).

CREATE TABLE IF NOT EXISTS scans (
    id               TEXT PRIMARY KEY,
    started_at       TEXT NOT NULL,
    finished_at      TEXT NOT NULL,
    submission_count INTEGER NOT NULL,
    -- Sum of: spdx_tag + spdx_tag_conflict + askalono_builtin
    -- + askalono_custom. The four sources that resolved
    -- something. low_confidence + no_match don't count.
    matched_count    INTEGER NOT NULL,
    unknown_count    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS unknowns (
    id                     TEXT PRIMARY KEY,
    scan_id                TEXT NOT NULL,
    label                  TEXT NOT NULL,
    -- First ~500 UTF-8 bytes of the file, truncated cleanly at
    -- a codepoint boundary. Empty when the file's leading
    -- bytes were not valid UTF-8.
    snippet                TEXT NOT NULL,
    created_at             TEXT NOT NULL,
    -- Populated by resolve_unknown when the agent picks an
    -- SPDX expression and the server materializes a pattern
    -- from this snippet.
    resolved_by_pattern_id TEXT,
    resolved_at            TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (resolved_by_pattern_id) REFERENCES patterns(id)
);

CREATE INDEX IF NOT EXISTS idx_unknowns_scan_id ON unknowns(scan_id);
-- Partial index for the common "show me everything I still
-- need to resolve" query. SQLite supports partial indexes
-- from 3.8.0; bundled rusqlite is well past that.
CREATE INDEX IF NOT EXISTS idx_unknowns_unresolved
    ON unknowns(created_at) WHERE resolved_at IS NULL;
