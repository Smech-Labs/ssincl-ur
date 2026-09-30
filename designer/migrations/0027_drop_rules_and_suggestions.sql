-- 0027 -- drop the knowledge-rule, seed-suggestion and curation-rule
--         machinery.
--
-- Recipe agents replaced it: the live journal held zero curated rules,
-- zero curation rules, and suggestions that were only ever auto-rejected
-- when their closure went terminal. See docs/components/designer.md.
--
-- Order matters with foreign_keys on: dropping a parent table runs an
-- implicit DELETE that a referencing child row would refuse, so every
-- reference into knowledge_rules goes first. The index on
-- seed_suggestions goes with its table.

DROP TABLE IF EXISTS seed_suggestions;
DROP TABLE IF EXISTS curation_rules;
DROP TABLE IF EXISTS rule_applications;
ALTER TABLE attempts DROP COLUMN rule_id;
DROP TABLE IF EXISTS knowledge_rules;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (27, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
