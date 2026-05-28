-- 0010 -- attempts.job_id.
--
-- Designer attempts have always carried the dispatcher run_id; that
-- identifies the orchestrated build but not the specific worker job
-- that produced pkg-meta on disk. The scratch repo publishes by
-- job-id (`<scratch_root>/<job_id>/pkgs/...`), so reviewing the
-- artifacts that led to a promotion proposal required a dispatcher
-- round-trip (list jobs for run, pick the first) every time.
--
-- This migration records the job_id at attempt finalization so
-- dispatch-web (and any other downstream reader) can walk straight
-- from `proposals.winning_attempt_id` -> `attempts.job_id` ->
-- `<scratch_root>/<job_id>/pkgs/...` without re-resolving anything.

ALTER TABLE attempts
    ADD COLUMN job_id TEXT;

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (10, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
