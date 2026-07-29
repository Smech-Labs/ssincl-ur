-- 0022 -- targets.plan_id.
--
-- The set a `rust_plan` run filed. Model R's unit of change is the whole
-- lock closure: every crate in it is compiled against the exact metadata
-- hashes of the others, so landing a subset publishes a set whose internal
-- rustlib requires no provider satisfies. Until now the only set designer
-- knew was "every accepted target in this closure", which is neither the
-- plan (a closure can hold several, plus cascade seeds and operator adds)
-- nor checked for completeness.
--
-- Stamped by rust_lock::submit_plan with the plan's classified-diff digest:
--   'rustplan:9f2c1a0b3d4e5f60'
-- The digest covers what was filed AND the registry versions it was filed
-- against, so two runs that would land different bytes get different ids.
--
-- NULL for every target that is not part of a planned set -- the ordinary
-- case, and every pre-existing row. Nothing reads NULL as a set, so the
-- flush behaviour of a non-plan target is unchanged.

ALTER TABLE targets
    ADD COLUMN plan_id TEXT;

CREATE INDEX IF NOT EXISTS idx_targets_plan ON targets (plan_id)
    WHERE plan_id IS NOT NULL;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (22, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
