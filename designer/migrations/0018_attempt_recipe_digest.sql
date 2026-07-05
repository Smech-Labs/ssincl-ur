-- 0018 -- attempts.recipe_digest.
--
-- `proposals.winning_attempt_id` is the evidence that a recipe built,
-- passed, and reproduced. But the attempt row only pointed at a
-- mutable candidate directory (`recipe_path`); nothing bound the
-- verdict to the *bytes* that earned it. The web target editor writes
-- edits onto that directory in place, so a second edit after a passing
-- build could swap the content while the proposal kept vouching for the
-- old one -- letting an operator promote never-built bytes.
--
-- Record a content digest of the candidate directory at the moment a
-- Pass verdict is stamped. Promotion recomputes it over the current
-- candidate and refuses when it drifts from what actually built. NULL
-- for pre-migration attempts and for non-Pass verdicts (nothing to
-- promote); the promote gate skips a NULL digest rather than blocking
-- in-flight proposals, and every fresh build fills it in.

ALTER TABLE attempts
    ADD COLUMN recipe_digest TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (18, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
