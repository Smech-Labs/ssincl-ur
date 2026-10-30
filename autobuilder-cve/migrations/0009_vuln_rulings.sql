-- docs/design/vulnerability-data.md "Evidence and confidence tiers": a
-- curator's ruling that a vulnerability does not affect any version of a
-- package. The matcher drops a ruled vulnerability whatever the sources say.

CREATE TABLE cve_vuln_rulings (
    source_name TEXT NOT NULL,
    vuln_id     TEXT NOT NULL,
    rationale   TEXT NOT NULL,
    set_by      TEXT NOT NULL,
    set_at      TEXT NOT NULL,
    PRIMARY KEY (source_name, vuln_id)
);
