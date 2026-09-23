-- 0010_opinions -- an advisory LLM reading of a review item.
--
-- A low-confidence or unidentified snippet waits for a human. An
-- opinion is a second reader's answer filed beside it -- the SPDX it
-- thinks the snippet grants (NULL: "this is not a license grant"),
-- how sure it is, and why -- so the reviewer starts from a reasoned
-- proposal instead of from nothing.
--
-- Advisory only. Nothing books, resolves, or aggregates from this
-- table; the human gate is unchanged. Keyed on the snippet text, not
-- the unknown row, so the same header in the next release of a
-- package (a new scan, new rows) shows the opinion already filed.
-- Append-only: a re-reading adds a row and the newest one is shown.
CREATE TABLE opinions (
    id          TEXT PRIMARY KEY,   -- ULID
    snippet     TEXT NOT NULL,      -- the evidence the opinion reads
    unknown_id  TEXT NOT NULL,      -- the row it was filed against (provenance)
    spdx        TEXT,               -- canonical SPDX, or NULL for "no license"
    confidence  REAL NOT NULL,      -- 0.0 .. 1.0, the reader's own
    rationale   TEXT NOT NULL,
    model       TEXT NOT NULL,      -- which reader
    decided_by  TEXT NOT NULL,      -- verified token sub that filed it
    created_at  TEXT NOT NULL
);

CREATE INDEX idx_opinions_snippet ON opinions(snippet);
