-- 0013 -- license_scans grows a status lifecycle.
--
-- The scan record's author flips from the submitting agent
-- (designer-mcp `license_attach`, now retired) to designer's own
-- daemon: at first dispatch of a recipe whose (name, sha-set) has
-- no row, the runner fetches the sources itself, streams them
-- through license-mcp, and records the verdict. The agent that
-- crafted the recipe never holds the pen -- it can only query
-- status. See docs/components/designer.md "license scan gate".
--
-- status:
--   'attached'     -- legacy agent-attached rows (pre-0013),
--                     grandfathered as valid at promotion.
--   'auto'         -- daemon scan, unambiguous verdict.
--   'needs_review' -- daemon scan, ambiguous (NOASSERTION
--                     aggregate, low-confidence hits, or a
--                     [license_scan] policy block in the recipe).
--                     Builds proceed; promotion refuses until a
--                     curator resolves the aggregate.
--   'resolved'     -- a curator decided the final aggregate via
--                     the RBAC'd designer-api route; resolved_by
--                     is the verified token sub.
--
-- review_reason says WHY a needs_review row needs review
-- (one of: 'noassertion', 'low_confidence', 'recipe_policy');
-- NULL for the other statuses.

ALTER TABLE license_scans ADD COLUMN status TEXT NOT NULL DEFAULT 'attached';
ALTER TABLE license_scans ADD COLUMN review_reason TEXT;
ALTER TABLE license_scans ADD COLUMN resolved_by TEXT;
ALTER TABLE license_scans ADD COLUMN resolved_at TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (13, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
