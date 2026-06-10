-- 0014 -- targets.origin.
--
-- A target's promotion proposal carried a hardcoded rationale that
-- claimed every single-attempt pass was an "operator-provided
-- recipe", even when an upstream-watcher version bump (or designer's
-- own dep-expansion) created it. The submitter was only inferable
-- from the free-form `upstream` note, never recorded as fact.
--
-- This column records who/what put the target into the closure, set
-- once at insert time and refreshed on a re-open (a watcher bump of a
-- promoted target re-attributes it). The rationale builder reads it
-- so the review surface stops guessing. Existing rows default to
-- 'operator' -- the safe assumption for anything seeded before this.

ALTER TABLE targets
    ADD COLUMN origin TEXT NOT NULL DEFAULT 'operator';

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (14, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
