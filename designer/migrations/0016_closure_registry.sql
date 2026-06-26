-- 0016 -- closures.registry.
--
-- Per-closure canonical registry. Until now every promotion in a
-- designer instance landed in the single `canonical_recipes_root`
-- from config; designer could target only one registry even though
-- the dispatcher already speaks several. This column records which
-- registry a closure's promotions land in; it is resolved against the
-- `[[registry]]` map in config at promote / landing / reconcile time.
-- NULL means "use the instance default registry" -- so every
-- pre-existing row keeps its current behaviour with no backfill, and
-- single-registry deployments never have to set it.

ALTER TABLE closures
    ADD COLUMN registry TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (16, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
