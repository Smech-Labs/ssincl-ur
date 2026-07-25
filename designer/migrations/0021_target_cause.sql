-- 0021 -- targets.cause.
--
-- 0014 recorded WHO filed a target. It did not record WHY, so the
-- proposal rationale could name a submitter but never the fact that
-- justified the work: which CVE, which dropped soname, which consumer
-- needed the dep. Producers had that data and dropped it on the floor
-- (cve-watcher's CVE ids reached designer only inside a free-form
-- `upstream` note; the ABI cascade's dropped capability was recorded
-- nowhere).
--
-- This column carries the origin-specific vector fragment, set with
-- `origin` as one fact and overwritten together with it on a re-file:
--   'CVE-2026-0001,CVE-2026-0134 [KEV]'
--   'soname:libhogweed.so.6 -> libhogweed.so.8 from nettle'
--   'of gnutls'
-- NULL where the origin needs no qualifier (a routine upstream bump is
-- fully described by its version vector) and for every pre-existing
-- row -- the data to reconstruct those was never recorded.

ALTER TABLE targets
    ADD COLUMN cause TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (21, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
