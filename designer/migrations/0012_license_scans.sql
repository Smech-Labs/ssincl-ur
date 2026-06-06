-- 0012 -- license_scans: completed license-mcp scans, recorded
--         per (recipe name, source sha-set).
--
-- license-mcp went operational (first full drive: libbsd,
-- 2026-06-06), so "the sources were scanned" becomes enforceable.
-- Promotion refuses any candidate whose [[source]] sha-set has no
-- matching row here -- see promote.rs and
-- docs/components/designer.md "promotion ceremony".
--
-- Keyed by recipe name + sha-set rather than target id on purpose:
-- targets are per-closure, so a target-keyed record would force a
-- fresh attach on every re-proposal of the same unchanged recipe.
-- This key survives re-proposals across closures and goes stale
-- exactly when the sources actually change (version bump -> new
-- sha -> no matching row -> re-scan required).
--
-- source_sha256s is the sorted, comma-joined sha256 of every
-- [[source]] entry; "" for recipes with no fetched sources
-- (in-tree baselines like filesystem still need an attach, over
-- their empty set).
--
-- scan_id points into license-mcp's own journal
-- (data/license/journal.sqlite scans.id) for audit; designer
-- never opens that database. unknown_unresolved is advisory --
-- completion is the gate, not zero unknowns (the tier-3 0.9
-- threshold is still being calibrated).

CREATE TABLE license_scans (
    id                 TEXT PRIMARY KEY,
    recipe_name        TEXT NOT NULL,
    source_sha256s     TEXT NOT NULL,
    scan_id            TEXT NOT NULL,
    aggregate          TEXT NOT NULL,
    unknown_unresolved INTEGER NOT NULL,
    attached_by        TEXT NOT NULL,
    attached_at        TEXT NOT NULL,
    note               TEXT,
    UNIQUE(recipe_name, source_sha256s)
);

CREATE INDEX idx_license_scans_recipe ON license_scans(recipe_name);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (12, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
