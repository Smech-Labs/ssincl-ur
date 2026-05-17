-- 0001_initial -- the design journal schema.
--
-- Tables, in topological order (FK references point left):
--   closures            long-lived goals
--   targets             one recipe within one closure
--   knowledge_rules     rule library (candidate + curated)
--   attempts            every scratch build, including failures
--   proposals           "this attempt won, please promote"
--   blocks              "designer is stuck, needs human input"
--   rule_applications   one row per rule firing on an attempt
--
-- ULIDs are stored as TEXT (canonical 26-char Crockford-base32).
-- Timestamps are TEXT in RFC3339 UTC for portability + readability.
--
-- See docs/components/designer.md for invariants and lifecycle.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS closures (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    spec_path   TEXT NOT NULL,
    state       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_rules (
    id                    TEXT PRIMARY KEY,
    slug                  TEXT NOT NULL UNIQUE,
    state                 TEXT NOT NULL,
    description           TEXT NOT NULL,
    condition             TEXT NOT NULL,
    mutation              TEXT NOT NULL,
    successes             INTEGER NOT NULL DEFAULT 0,
    failures              INTEGER NOT NULL DEFAULT 0,
    derived_from_block_id TEXT,
    created_at            TEXT NOT NULL,
    promoted_at           TEXT,
    promoted_by           TEXT
);

CREATE TABLE IF NOT EXISTS blocks (
    id              TEXT PRIMARY KEY,
    target_id       TEXT,
    closure_id      TEXT REFERENCES closures(id),
    kind            TEXT NOT NULL,
    summary         TEXT NOT NULL,
    detail          TEXT NOT NULL,
    attempts_ladder TEXT NOT NULL,
    state           TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    resolved_at     TEXT,
    resolved_by     TEXT,
    resolution      TEXT
);

CREATE TABLE IF NOT EXISTS targets (
    id            TEXT PRIMARY KEY,
    closure_id    TEXT NOT NULL REFERENCES closures(id),
    name          TEXT NOT NULL,
    upstream      TEXT NOT NULL,
    topo_rank     INTEGER NOT NULL,
    state         TEXT NOT NULL,
    attempts_used INTEGER NOT NULL DEFAULT 0,
    blocked_on    TEXT REFERENCES blocks(id),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(closure_id, name)
);

CREATE TABLE IF NOT EXISTS attempts (
    id            TEXT PRIMARY KEY,
    target_id     TEXT NOT NULL REFERENCES targets(id),
    parent_id     TEXT REFERENCES attempts(id),
    recipe_path   TEXT NOT NULL,
    mutation      TEXT NOT NULL,
    rule_id       TEXT REFERENCES knowledge_rules(id),
    run_id        TEXT,
    started_at    TEXT,
    finished_at   TEXT,
    verdict       TEXT,
    error_excerpt TEXT,
    log_path      TEXT,
    budget_class  TEXT,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
    id                  TEXT PRIMARY KEY,
    target_id           TEXT NOT NULL REFERENCES targets(id),
    winning_attempt_id  TEXT NOT NULL REFERENCES attempts(id),
    rationale           TEXT NOT NULL,
    state               TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    decided_at          TEXT,
    decided_by          TEXT,
    decision_note       TEXT
);

CREATE TABLE IF NOT EXISTS rule_applications (
    id          TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL REFERENCES knowledge_rules(id),
    attempt_id  TEXT NOT NULL REFERENCES attempts(id),
    outcome     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_targets_blocked
    ON targets(state) WHERE state='blocked';
CREATE INDEX IF NOT EXISTS idx_targets_building
    ON targets(state) WHERE state='building';
CREATE INDEX IF NOT EXISTS idx_attempts_target_time
    ON attempts(target_id, created_at);
CREATE INDEX IF NOT EXISTS idx_proposals_pending
    ON proposals(state) WHERE state='pending';
CREATE INDEX IF NOT EXISTS idx_blocks_open
    ON blocks(state) WHERE state='open';
CREATE INDEX IF NOT EXISTS idx_rules_candidate
    ON knowledge_rules(state) WHERE state='candidate';

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
