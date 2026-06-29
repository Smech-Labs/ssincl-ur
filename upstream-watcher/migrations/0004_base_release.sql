-- The release the in-flight bump candidate was stamped with.
-- See docs/design/upstream-watcher-regeneration.md.
--
-- A regenerate re-submits the same version with release + 1, because the
-- designer dedups purely on (name, version, release) and its build
-- convergence skips an already-built N-V-R -- so a fresh body at the
-- same release would be a no-op. Tracking the stamped release lets the
-- watcher bump past it. Null when no candidate is in flight.

ALTER TABLE upstreams ADD COLUMN base_release INTEGER;
