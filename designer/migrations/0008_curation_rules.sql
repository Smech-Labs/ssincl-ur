-- 0008 -- curation_rules: operator-authored deny-rules for
--         seed_suggestions auto-rejection.
--
-- See docs/components/designer.md "Seed suggestions and curation"
-- for the full lifecycle. Short version: when a curation rule is
-- active, designer evaluates every new seed_suggestions insert
-- against the rule set. A deny-match causes the suggestion to
-- land directly as state='rejected', with decided_by encoding
-- the matching rule's slug ("auto-curation:<slug>") and
-- decision_note carrying the rule's reason.
--
-- A new rule also applies retroactively: insert_curation_rule
-- runs the rule over all currently-pending suggestions in the
-- same transaction and rejects matches identically. Retirement
-- (state='retired') stops future applications but does not
-- un-reject prior matches; the operator can override any
-- specific row via suggestion_accept(force=true).
--
-- Match semantics (no regex by design):
--   match_type = 'exact'     -- candidate name == pattern
--   match_type = 'prefix'    -- candidate name starts_with(pattern)
--   match_type = 'substring' -- candidate name contains(pattern)
--
-- kind is reserved for future extensibility; only 'deny' is
-- accepted in v0.

CREATE TABLE curation_rules (
    id           TEXT PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL,
    match_type   TEXT NOT NULL,
    pattern      TEXT NOT NULL,
    reason       TEXT NOT NULL,
    state        TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    retired_at   TEXT,
    retired_by   TEXT,
    retired_note TEXT
);

CREATE INDEX idx_curation_rules_active
    ON curation_rules(state) WHERE state='active';
