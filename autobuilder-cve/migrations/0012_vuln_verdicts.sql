-- docs/components/autobuilder-cve.md "CVE group lifecycle": a verdict
-- belongs to one vulnerability of one group, append-only; the newest row
-- per (group_id, vuln_id) is its verdict, none when that row is Revoked.

CREATE TABLE cve_vuln_verdicts (
    id          TEXT PRIMARY KEY,
    group_id    TEXT NOT NULL REFERENCES cve_groups(id),
    vuln_id     TEXT NOT NULL,
    status      TEXT NOT NULL,
    rationale   TEXT NOT NULL,
    decided_by  TEXT NOT NULL,
    decided_at  TEXT NOT NULL
);
CREATE INDEX idx_cve_vuln_verdicts_group ON cve_vuln_verdicts(group_id, vuln_id);

-- The latest group verdict of each decided group, carried to each of its
-- blocking vulnerabilities. A group in review gets none: which
-- vulnerabilities its old verdicts covered was not recorded.
INSERT INTO cve_vuln_verdicts (id, group_id, vuln_id, status, rationale, decided_by, decided_at)
SELECT v.id || '-' || j.value, g.id, j.value, v.status, v.rationale, v.decided_by, v.decided_at
FROM cve_groups g
JOIN cve_verdicts v
  ON v.rowid = (SELECT MAX(rowid) FROM cve_verdicts WHERE group_id = g.id)
JOIN json_each(COALESCE(g.vuln_ids, g.cve_ids)) j
WHERE g.status IN ('AcceptedRisk', 'Waived', 'Rejected') AND v.status = g.status;
