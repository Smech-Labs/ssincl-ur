-- 0005 -- retirement metadata for knowledge_rules.
--
-- The initial schema gave knowledge_rules a promoted_at/by pair
-- so the journal could trace which curator approved a rule. The
-- retire-rule MCP tool needs a symmetric set of columns so a
-- retired rule keeps audit text (who retired it, when, and why).
-- Without this, retiring a rule would silently flip state and
-- lose the operator's reasoning.

ALTER TABLE knowledge_rules ADD COLUMN retired_at TEXT;
ALTER TABLE knowledge_rules ADD COLUMN retired_by TEXT;
ALTER TABLE knowledge_rules ADD COLUMN retire_reason TEXT;
