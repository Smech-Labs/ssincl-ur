-- upstream-watcher watch registry + monitoring state.
--
-- One SQLite file (data/upstream-watcher/upstreams.db) is the single
-- source of truth: which recipes are watched, with which backend, plus
-- the idempotency-critical last_seen and the per-poll monitoring trail.
-- Watch-by-default -- a row exists for every registry recipe; coverage
-- is opt-out (state = 'disabled' | 'unwatchable'), never opt-in.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS upstreams (
    -- Recipe name. Keys the designer target and must equal the recipe
    -- dir's terminal directory name.
    name           TEXT PRIMARY KEY NOT NULL,

    -- watched | unwatchable | disabled. 'watched' polls; the other two
    -- are the opt-out states surfaced for a curator decision.
    state          TEXT NOT NULL,

    -- github | anitya | index | none ('none' for unwatchable rows).
    backend        TEXT NOT NULL,
    -- Backend addressing: github "owner/repo"; anitya package; index url.
    backend_param  TEXT,
    -- Secondary backend detail: anitya distro (default Fedora); index
    -- version_regex; else null.
    backend_extra  TEXT,

    -- Version-track template, e.g. "{int}.{even}"; null = follow latest.
    track          TEXT,
    -- Designer closure override; null = the service default.
    closure        TEXT,
    -- Per-row poll cadence override, seconds; null = the service default.
    poll_interval  INTEGER,
    -- Upstream API base override; null = the backend default.
    api_base       TEXT,

    -- auto (backfill-inferred) | manual (operator-assigned). Only manual
    -- rows and disable decisions are carried by `make export`.
    source         TEXT NOT NULL DEFAULT 'auto',
    -- Curator note on a disabled/unwatchable row (why it is not watched).
    disable_reason TEXT,

    -- Absolute path to the watched recipe dir (read-only input).
    recipe_dir     TEXT NOT NULL,
    added_at       TEXT NOT NULL,

    -- Idempotency-critical last-seen upstream version (was the per-
    -- upstream <name>.toml state file). Advanced only after a handoff.
    last_seen      TEXT,

    -- Monitoring trail (was status/<name>.toml): the last poll's result.
    last_poll            INTEGER,
    outcome              TEXT,
    detail               TEXT,
    flagged              INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,

    -- Recipe-behind-upstream tracking: the newer version the recipe has
    -- not adopted, when the lag began (unix secs), and the designer
    -- target awaiting review. Null when caught up.
    available      TEXT,
    behind_since   INTEGER,
    target         TEXT
);

CREATE INDEX IF NOT EXISTS upstreams_state ON upstreams (state);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
