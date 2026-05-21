-- 0001_initial -- the license-mcp corpus journal schema.
--
-- Tables, in dependency order (FK references point left):
--   schema_version    migration ledger; required first
--   patterns          the curated header-snippet corpus (tier 3)
--   pattern_events    append-only audit log of status transitions
--
-- ULIDs are stored as TEXT (canonical 26-char Crockford-base32),
-- matching designer's convention so a future tool sweeping both
-- journals doesn't see two different id encodings.
--
-- Timestamps are TEXT in RFC3339 UTC milliseconds for portability,
-- emitted by `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`. Same format
-- designer uses.
--
-- See docs/components/license-mcp.md for invariants and the
-- pattern lifecycle (candidate -> proposed -> curated -> retired).

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patterns (
    id              TEXT PRIMARY KEY,
    -- The header text askalono fuzzy-matches against. Stored
    -- verbatim as the agent submitted it; canonicalization is
    -- askalono's job at match time.
    snippet_text    TEXT NOT NULL,
    -- SPDX expression the snippet represents. Validated by
    -- spdx::Expression::parse_mode(LAX) before insertion -- the
    -- table itself does not enforce SPDX-validity (sqlite has
    -- no SPDX type), the Rust layer does.
    spdx            TEXT NOT NULL,
    -- Lifecycle: 'candidate' | 'proposed' | 'curated' | 'retired'.
    -- Enforced by Rust enum mapping; not a CHECK constraint so
    -- future statuses can be added in a migration without ALTER
    -- TABLE acrobatics on sqlite.
    status          TEXT NOT NULL,
    -- The agent / operator who first proposed this pattern.
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    -- Last person to act (promote / retire). Null on rows that
    -- have not been touched since creation.
    decided_by      TEXT,
    decided_at      TEXT,
    -- Number of successful matches against this pattern over its
    -- lifetime. Used by the lifecycle policy: candidate ->
    -- proposed needs one human confirm; proposed -> curated
    -- needs a second confirm after hit_count >= 5.
    hit_count       INTEGER NOT NULL DEFAULT 0,
    -- Populated only when status = 'retired'.
    retired_at      TEXT,
    retire_reason   TEXT
);

CREATE INDEX IF NOT EXISTS idx_patterns_status ON patterns(status);

CREATE TABLE IF NOT EXISTS pattern_events (
    id          TEXT PRIMARY KEY,
    pattern_id  TEXT NOT NULL,
    -- 'created' | 'promoted' | 'retired'. Like the status enum,
    -- enforced in Rust rather than via CHECK.
    event       TEXT NOT NULL,
    -- Null on the 'created' event; populated for promotions and
    -- retirements so a reader can reconstruct the history.
    from_status TEXT,
    to_status   TEXT NOT NULL,
    decided_by  TEXT NOT NULL,
    decided_at  TEXT NOT NULL,
    -- Free-form. Required ("retire_reason") for retirement events
    -- by the Rust API; optional for everything else.
    note        TEXT,
    FOREIGN KEY (pattern_id) REFERENCES patterns(id)
);

CREATE INDEX IF NOT EXISTS idx_pattern_events_pattern_id
    ON pattern_events(pattern_id);
