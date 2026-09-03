-- 0024 -- promotions: the intent row behind every canonical write.
--
-- A promotion into a git-backed registry spans two stores that no
-- transaction covers together: the repository, where the commit lands,
-- and this journal, where the target advances to `promoted`. A crash
-- between them leaves a commit whose targets are still `accepted`, and
-- nothing on restart can tell that from a coincidence.
--
-- The trailer alone cannot settle it. A commit message is text anyone
-- with write access can produce, so "this commit says Proposal: X"
-- would make a hand-written trailer a promotion authority -- exactly
-- the ambiguity the startup reconcile refuses to resolve when a
-- candidate's N-V-R happens to match canonical's.
--
-- So the proof is two-sided. `accept_or_flush` -- the only path a human
-- decision reaches -- writes a row here BEFORE the commit, carrying the
-- head the repository was at. After the commit, one transaction
-- advances every member and stamps the sha. Recovery then asks a
-- bounded question: among the commits between `head_before` and HEAD,
-- is there one whose `Proposal:` trailer names this row? A commit with
-- a forged trailer and no row does nothing, and a row with no commit is
-- aborted with the target left `accepted` and retryable.
--
-- Keyed by target rather than by proposal: "which commit promoted zlib"
-- is the query every surface asks, a batch groups by `commit_sha`, and
-- it joins to `targets` for free. A staged flush of 44 members writes
-- 44 rows sharing one sha.
--
-- Registries that do not commit (`[git] mode = "off"`, or a directory
-- that is not a repository) write no row: there is no second store to
-- reconcile against, and the pre-existing behaviour is unchanged.

CREATE TABLE IF NOT EXISTS promotions (
    target_id   TEXT PRIMARY KEY REFERENCES targets (id),
    proposal_id TEXT NOT NULL,
    registry    TEXT NOT NULL,
    -- Repository HEAD when the promotion started. Recovery reads only
    -- the commits after it, so the scan is bounded by what this
    -- promotion could possibly have written.
    head_before TEXT NOT NULL,
    -- NULL until the commit exists.
    commit_sha  TEXT,
    -- committing | committed | aborted
    state       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_promotions_sha ON promotions (commit_sha)
    WHERE commit_sha IS NOT NULL;

-- The recovery sweep's whole working set, and the guard that stops a
-- second flush from entering a registry mid-commit.
CREATE INDEX IF NOT EXISTS idx_promotions_open ON promotions (registry)
    WHERE state = 'committing';

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (24, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
