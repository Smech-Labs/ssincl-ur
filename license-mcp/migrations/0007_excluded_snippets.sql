-- 0007_excluded_snippets -- the curator disposition for "this
-- file carries NO license."
--
-- The per-file review queue's only other exit is resolve_unknown,
-- which books an SPDX pattern. But some snippets that trip the
-- grant-language gate are not license grants at all -- a file that
-- says "see the COPYING file for terms", a boilerplate reference,
-- a notice with no actual permission grant. A curator must be able
-- to say "no license here" WITHOUT inventing an SPDX value, and
-- have that exact snippet never resurface.
--
-- This is content-addressed suppression keyed on the snippet text
-- itself (UNIQUE), so it survives rescans: the scan ladder checks
-- the active set before emitting any unknown and classifies a hit
-- as Excluded -- no unknown row, and no contribution to the
-- aggregate SPDX (the snippet is not a license, so the package
-- expression never sees a NONE / NOASSERTION for it).
--
-- "Retire" rather than "delete" so a mistaken exclusion is
-- reversible and the audit trail (decided_by / decided_at /
-- retire_reason) survives, same shape as blacklist + patterns.
-- The `id` is a stable ULID handle for the retire route; the
-- snippet text is the suppression key.

CREATE TABLE IF NOT EXISTS excluded_snippets (
    id            TEXT PRIMARY KEY,
    -- The exact evidence snippet, as captured on the unknown row.
    -- UNIQUE so re-excluding the same text is idempotent (it
    -- un-retires rather than duplicating).
    snippet_text  TEXT NOT NULL UNIQUE,
    -- A representative file path the snippet was seen at, for the
    -- review UI / audit. Not part of the match key.
    label_sample  TEXT,
    decided_by    TEXT NOT NULL,
    decided_at    TEXT NOT NULL,
    retired_at    TEXT,
    retire_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_excluded_snippets_active
    ON excluded_snippets(snippet_text) WHERE retired_at IS NULL;
