-- docs/design/vulnerability-data.md "Evidence and confidence tiers": the
-- CVE ids a build's recipe patches name, per (package, version). The
-- latest build of the version replaces the set.

CREATE TABLE cve_local_patches (
    source_name TEXT NOT NULL,
    version     TEXT NOT NULL,
    vuln_id     TEXT NOT NULL,
    patch       TEXT NOT NULL,
    release     TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (source_name, version, vuln_id)
);
