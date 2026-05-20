-- 0009 -- classification rules.
--
-- Designer's knowledge_rules table grows a second 'kind' axis. The
-- existing rows -- pattern-driven recipe mutations that fire
-- autonomously in the runner loop -- become kind='mutation' (the
-- default for back-compat). A new kind='classification' marks rules
-- that, when matched against a failed attempt's log, emit a
-- seed_suggestion instead of mutating the recipe. The suggestion
-- then flows through the existing review / promote / rebuild loop.
--
-- Full design: docs/design/classification-rules.md.
--
-- The seed_suggestions table grows a back-pointer so accept / reject
-- on a derived suggestion can increment the right rule's
-- successes / failures counters. NULL means the suggestion was
-- emitted by a path other than a classification rule (manifest scan,
-- closure expand, operator).

ALTER TABLE knowledge_rules
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'mutation';

CREATE INDEX idx_knowledge_rules_kind_state
    ON knowledge_rules(kind, state);

ALTER TABLE seed_suggestions
    ADD COLUMN derived_from_rule_id TEXT
        REFERENCES knowledge_rules(id);
