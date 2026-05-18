-- 0006 -- per-rule budget class.
--
-- Until now the runner used explore_budget.default for every
-- target regardless of how the failure was being treated. Per
-- the design doc, knowledge rules carry a budget class that
-- bounds how many attempts a target gets while a rule is firing
-- on it -- 3 for known_pattern, 6 for known_pattern_2x, 10 for
-- expensive_build, 20 for default. A rule whose class is
-- 'known_pattern' is short-circuited if the same target has
-- already burned three attempts in that class without success.
--
-- The default is 'default' for back-compat: existing rules get
-- the old behavior automatically; new rules opt into a tighter
-- bound by setting the column explicitly.

ALTER TABLE knowledge_rules
    ADD COLUMN budget_class TEXT NOT NULL DEFAULT 'default';
