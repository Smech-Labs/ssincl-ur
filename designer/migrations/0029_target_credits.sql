-- 0029 -- target_credits: who wrote a candidate the operator filed.
--
-- A recipe that arrives as an outside pull request is filed through
-- designer like any other, so the promotion commit would name only the
-- approver. The credit makes the contributor the commit author and links
-- the pull request; see docs/design/registry-git.md "Identity". Its own
-- table, because almost no target has one. A re-file replaces the row.

CREATE TABLE IF NOT EXISTS target_credits (
    target_id         TEXT PRIMARY KEY REFERENCES targets (id),
    contributor_name  TEXT,
    contributor_email TEXT,
    pull_request      TEXT,
    updated_at        TEXT NOT NULL,
    CHECK ((contributor_name IS NULL) = (contributor_email IS NULL))
);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (29, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
