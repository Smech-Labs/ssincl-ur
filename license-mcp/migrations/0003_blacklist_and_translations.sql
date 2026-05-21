-- 0003_blacklist_and_translations -- curated tables for
-- catching vague SPDX from the agent + canonicalizing loose
-- license strings, ported in shape from clearlinux autospec's
-- license_blacklist + license_translations.
--
-- Both tables are operator-curated. Entries are added /
-- retired via MCP tools, not by editing the migration. The
-- (planned) follow-on slice 7b seeds the default corpus from
-- ~/clr/projects/autospec/autospec/{license_blacklist,
-- license_translations} via the seed_* helpers in the journal.
--
-- "Retire" rather than "delete" so the audit log
-- (decided_by / decided_at / retire_reason) survives -- same
-- shape as patterns. A retired entry no longer enforces /
-- translates, but the row stays for replay determinism on
-- past resolve_unknown calls.

CREATE TABLE IF NOT EXISTS blacklist (
    -- The forbidden token, matched verbatim against the
    -- post-translation SPDX submission. Lowercase tokens
    -- match lowercase submissions; the resolve_unknown layer
    -- compares post-trim, case-sensitive.
    token         TEXT PRIMARY KEY,
    decided_by    TEXT NOT NULL,
    decided_at    TEXT NOT NULL,
    retired_at    TEXT,
    retire_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_blacklist_active
    ON blacklist(token) WHERE retired_at IS NULL;

CREATE TABLE IF NOT EXISTS translations (
    -- The loose string the agent / source typed (e.g.
    -- "Apache 2.0", "ASL-2.0", "GPLv3").
    from_string   TEXT PRIMARY KEY,
    -- The canonical SPDX expression that replaces it
    -- (e.g. "Apache-2.0").
    to_string     TEXT NOT NULL,
    decided_by    TEXT NOT NULL,
    decided_at    TEXT NOT NULL,
    retired_at    TEXT,
    retire_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_translations_active
    ON translations(from_string) WHERE retired_at IS NULL;
