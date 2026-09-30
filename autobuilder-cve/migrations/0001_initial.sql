-- 0001_initial -- the Ur Project CVE journal schema.
--
-- One SQLite file (data/cve/journal.sqlite) owned by this crate
-- (autobuilder-cve, Tier 0). Two halves share the file:
--
--   * OSV index tables (osv_vuln, cve_epss, cve_kev, osv_refresh_log).
--     WRITTEN by cve-watcher, READ-ONLY for autobuilder-cve at scan
--     time. The schema is declared here because autobuilder-cve is the
--     Tier-0 schema owner; cve-watcher depends on this crate for it.
--
--   * Verdict tables (cve_groups, cve_verdicts, cve_exposures).
--     cve_groups + cve_verdicts written by autobuilder-cve (scan) and
--     cve-mcp (decide); cve_exposures written by cve-watcher.
--
-- Conventions mirror designer + license-mcp: ULIDs stored as TEXT
-- (26-char Crockford base32), timestamps TEXT in RFC3339 UTC ms emitted
-- by strftime('%Y-%m-%dT%H:%M:%fZ','now'), numbered migrations with the
-- highest applied version recorded in schema_version. Status / severity
-- enums are enforced in Rust, not via CHECK, so new variants land in a
-- migration without ALTER-TABLE acrobatics on sqlite.

-- Connection PRAGMAs (foreign_keys, WAL, synchronous) are set per
-- connection by open_or_init; migrations run inside a transaction.

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

-- ---------------------------------------------------------------------
-- OSV index (written by cve-watcher; read-only for autobuilder-cve)
-- ---------------------------------------------------------------------

-- No composite PK: one OSV record can carry several DISJOINT version
-- ranges for the same (osv_id, pkg_name, ecosystem), and each range is its
-- own row. A PK on those columns would collide and silently drop ranges
-- (a false negative, which the matching strategy forbids). cve-watcher
-- refreshes idempotently by deleting an ecosystem's rows and re-inserting,
-- so per-row uniqueness is unnecessary; the implicit rowid + pkg index
-- suffice. (Divergence from the spec docs, which show a composite PK.)
CREATE TABLE IF NOT EXISTS osv_vuln (
    osv_id       TEXT NOT NULL,          -- OSV record id (may alias a CVE)
    cve_aliases  TEXT,                   -- comma-separated CVE-YYYY-NNNN
    pkg_name     TEXT NOT NULL,          -- affected[].package.name
    ecosystem    TEXT NOT NULL,          -- affected[].package.ecosystem (base)
    introduced   TEXT,                   -- range start; NULL/"0" = from origin
    fixed        TEXT,                   -- range end; NULL = open (still vuln)
    severity     TEXT,                   -- highest CVSS vector string (v4 > v3 > v2)
    cvss_score   REAL,                   -- numeric score from that vector (0.0-10.0)
    summary      TEXT,                   -- OSV record summary
    "references" TEXT,                   -- JSON array of {type, url}
    refreshed_at TEXT NOT NULL           -- ISO-8601 of last index refresh
);
CREATE INDEX IF NOT EXISTS osv_vuln_pkg ON osv_vuln(pkg_name);

-- FIRST EPSS daily CSV. Probability the CVE is exploited in the next 30 days.
CREATE TABLE IF NOT EXISTS cve_epss (
    cve_id          TEXT PRIMARY KEY,
    epss_score      REAL NOT NULL,       -- 0.0-1.0
    epss_percentile REAL NOT NULL,       -- 0.0-1.0 percentile vs all CVEs
    fetched_at      TEXT NOT NULL
);

-- CISA Known Exploited Vulnerabilities catalog. Presence = exploited now.
CREATE TABLE IF NOT EXISTS cve_kev (
    cve_id            TEXT PRIMARY KEY,
    vendor_project    TEXT,
    product           TEXT,
    date_added        TEXT,
    short_description TEXT,
    fetched_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS osv_refresh_log (
    id              TEXT PRIMARY KEY,
    source          TEXT NOT NULL,       -- ecosystem name, "epss", or "kev"
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    records_in      INTEGER,
    records_added   INTEGER,
    records_removed INTEGER,
    error           TEXT
);

-- ---------------------------------------------------------------------
-- Verdict journal (written by autobuilder-cve + cve-mcp)
-- ---------------------------------------------------------------------

-- One row per (source_name, version). A row with status 'Clean' is the
-- scanned-but-no-hits sentinel: it lets promotion_gate distinguish a
-- clean scan (pass) from a never-scanned package (NoScan -> block).
CREATE TABLE IF NOT EXISTS cve_groups (
    id            TEXT PRIMARY KEY,      -- ULID
    source_name   TEXT NOT NULL,
    version       TEXT NOT NULL,
    purl          TEXT NOT NULL,
    cve_ids       TEXT NOT NULL,         -- JSON array of CVE-YYYY-NNNN
    osv_ids       TEXT NOT NULL,         -- JSON array of OSV record ids
    fixed_version TEXT,                  -- earliest fixed across matching records
    max_severity  TEXT NOT NULL,         -- Severity variant (Unknown..Critical)
    max_cvss      REAL NOT NULL,         -- numeric score from highest CVSS present
    max_epss      REAL NOT NULL DEFAULT 0,   -- highest EPSS across CVEs in group
    kev_count     INTEGER NOT NULL DEFAULT 0, -- count of CVEs in CISA KEV
    summary       TEXT NOT NULL,
    status        TEXT NOT NULL,         -- CveStatus variant
    scanned_at    TEXT NOT NULL,
    UNIQUE (source_name, version)
);
CREATE INDEX IF NOT EXISTS idx_cve_groups_status ON cve_groups(status);

-- Surrogate ULID PK (not the doc's composite (group_id, decided_at)):
-- two corrections in the same millisecond are a real collision, and the
-- ULID is also the natural insertion-order sort key.
CREATE TABLE IF NOT EXISTS cve_verdicts (
    id         TEXT PRIMARY KEY,         -- ULID
    group_id   TEXT NOT NULL REFERENCES cve_groups(id),
    status     TEXT NOT NULL,
    rationale  TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    decided_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cve_verdicts_group ON cve_verdicts(group_id, id);

-- Post-promotion exposures: promoted packages that gained a CVE after
-- they were already built. Written by cve-watcher's exposure detection.
CREATE TABLE IF NOT EXISTS cve_exposures (
    id                  TEXT PRIMARY KEY,  -- ULID
    source_name         TEXT NOT NULL,
    version             TEXT NOT NULL,
    purl                TEXT NOT NULL,
    osv_id              TEXT NOT NULL,
    cve_aliases         TEXT NOT NULL,
    severity            TEXT NOT NULL,
    cvss_vector         TEXT,
    cvss_score          REAL,
    epss_score          REAL,
    epss_percentile     REAL,
    kev                 INTEGER NOT NULL DEFAULT 0,
    fixed_version       TEXT,
    "references"        TEXT,
    detected_at         TEXT NOT NULL,
    rebuild_proposed_at TEXT,
    UNIQUE (source_name, version, osv_id)
);
CREATE INDEX IF NOT EXISTS idx_cve_exposures_src ON cve_exposures(source_name, version);
