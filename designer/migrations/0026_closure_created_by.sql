-- 0026 -- closures.created_by: the token sub whose request created it.
--
-- A submitter token may write only into closures it created; see
-- docs/design/rbac.md "Closure ownership". designer-api stamps this for
-- every role on every path that creates a closure. NULL on rows predating
-- this migration and on closures made outside designer-api (the CLI, the
-- runner, the watchers' bump closures): those belong to no one, so only a
-- curator or admin may write into them.

ALTER TABLE closures ADD COLUMN created_by TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (26, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
