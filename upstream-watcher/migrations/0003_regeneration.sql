-- Candidate regeneration support.
-- See docs/design/upstream-watcher-regeneration.md.
--
-- base_recipe_hash: hash of the canonical recipe body (everything the
-- bump does NOT rewrite -- build_deps, patches, probe_args, build,
-- classify) at the last successful candidate generation. A later
-- canonical edit moves this, marking the in-flight bump candidate stale
-- so the watcher regenerates it. Null when no candidate is in flight.
--
-- regenerate_requested: a curator's manual "re-emit this upstream's
-- candidate" flag, set by dispatch-web, cleared by the watcher after it
-- honors the request on its next poll.

ALTER TABLE upstreams ADD COLUMN base_recipe_hash TEXT;
ALTER TABLE upstreams ADD COLUMN regenerate_requested INTEGER NOT NULL DEFAULT 0;
