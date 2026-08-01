-- 0008_unknown_group_key -- group evidence by the notice inside it.
--
-- 0006 deduped unknowns by byte-identical snippet, which barely
-- collapses real trees: the snippet is a header block up to 8 KiB and
-- most of its variation is file-specific description sitting above the
-- notice, not the notice itself. Measured over the 251033 unresolved
-- rows in the live journal, byte-identical dedup leaves 123442 distinct
-- review items.
--
-- group_key is autobuilder_license::grant_key of the snippet: the span
-- between the first and last line carrying grant language, with comment
-- scaffolding peeled, attribution lines dropped, and whitespace and
-- typography folded. Files sharing a notice share a key however
-- different the prose above it. Same corpus: 7435 distinct keys, and
-- 393 of them cover 90% of the 292853 files that grant anything.
--
-- Empty string means the snippet grants nothing (rpm spec fixtures,
-- changelogs, headerless sources -- 44477 rows). Those keep grouping by
-- byte-identical snippet, exactly as before, because there is no notice
-- to key on. Empty is deliberately NOT one big group.
--
-- Rows written before this migration default to '' and are backfilled
-- out of band -- see the backfill_group_keys example. The column is
-- only a grouping key for the review queue: no detection verdict, no
-- pattern text, and no aggregate SPDX depends on it, so a stale or
-- missing value costs review efficiency and nothing else.
ALTER TABLE unknowns ADD COLUMN group_key TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_unknowns_group_key
    ON unknowns(group_key) WHERE resolved_at IS NULL;
