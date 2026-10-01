-- When cve-watcher last asked for a bump of a promoted (source, version),
-- whether or not the request succeeded. The dedup window reads it, so a
-- failing request is retried once per window rather than every cycle.
CREATE TABLE IF NOT EXISTS cve_bump_requests (
    source_name     TEXT NOT NULL,
    version         TEXT NOT NULL,
    last_request_at TEXT NOT NULL,
    PRIMARY KEY (source_name, version)
);
