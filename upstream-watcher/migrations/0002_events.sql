-- Per-upstream poll-history timeline. The `upstreams` row holds only the
-- latest poll (overwritten each tick); this append-only table records the
-- state changes over time so the dispatch-web per-recipe view can show a
-- timeline. One row per observed change (consecutive identical outcomes
-- are deduped at write time), newest by id.

CREATE TABLE IF NOT EXISTS upstream_events (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    at      INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS upstream_events_name ON upstream_events (name, id);
