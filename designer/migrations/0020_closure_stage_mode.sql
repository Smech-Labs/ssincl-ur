-- 0020 -- closures.stage_mode.
--
-- Operator-driven staged promotion. When set, accepting a proposal in
-- this closure runs every promotion gate and advances the target to
-- `accepted`, but writes nothing to the canonical recipe tree; the
-- operator flushes the accumulated batch explicitly. This generalises
-- the `accepted`-but-not-flushed gap the ABI cascade already opens
-- from "the cascade decides" to "the operator decides". No new target
-- or proposal state is introduced -- a staged target is `accepted`,
-- exactly as a cascade-held one is.
--
-- 0 means "promote on accept", the pre-existing behaviour, so every
-- existing row keeps working with no backfill. See
-- docs/design/staged-promotion.md.

ALTER TABLE closures
    ADD COLUMN stage_mode INTEGER NOT NULL DEFAULT 0;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (20, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
