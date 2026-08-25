-- Last *successful* upstream check, distinct from `last_poll`.
--
-- `last_poll` is stamped on every tick including a hard error, so a row
-- whose backend has been answering 404 since June still reads "polled
-- 20 minutes ago". `last_success` only advances when the backend
-- answered and an upstream version was determined -- it is the honest
-- "when did we last actually learn anything about this upstream"
-- signal, and a watched row with no success inside 30 days is a hard
-- error in the curation view.
--
-- Backfill: prefer the live row when its last outcome was a success;
-- otherwise reach into the (deduped) event trail for the newest
-- non-error entry. A row with neither has genuinely never succeeded and
-- stays NULL, which reads as the hard error it is.

ALTER TABLE upstreams ADD COLUMN last_success INTEGER;

UPDATE upstreams
   SET last_success = last_poll
 WHERE last_poll IS NOT NULL
   AND outcome IS NOT NULL
   AND outcome NOT IN ('error', 'rust-managed');

UPDATE upstreams
   SET last_success = (
       SELECT MAX(e.at) FROM upstream_events e
        WHERE e.name = upstreams.name
          AND e.outcome NOT IN ('error', 'rust-managed'))
 WHERE last_success IS NULL;
