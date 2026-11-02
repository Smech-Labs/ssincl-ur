-- docs/design/vulnerability-data.md "Evidence and confidence tiers": a
-- ruling may hold from a floor version up; NULL is every version.

ALTER TABLE cve_vuln_rulings ADD COLUMN from_version TEXT;
