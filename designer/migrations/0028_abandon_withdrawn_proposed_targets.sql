-- 0028 -- backfill: abandon targets a withdrawn proposal left in `proposed`.
--
-- Withdrawing a proposal used to leave its target in `proposed` with nothing
-- pending: no review surface can act on it, and its closure never reads done.
-- 419 were abandoned by hand on 2026-10-27. The withdrawal now abandons the
-- target itself (Journal::decide_proposal); this is the one-time wave for the
-- rows already on disk.
--
-- Only the state moves. The withdrawal already dropped the build from the
-- closure store and cascaded to its dependents, since the target was still
-- `proposed` then (decision::drop_option_for_target). A terminal closure's
-- targets are left as they are: nothing reads them, and a promoted closure
-- reads `abandoned` too.

UPDATE targets
   SET state = 'abandoned',
       updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
 WHERE state = 'proposed'
   AND NOT EXISTS (
       SELECT 1 FROM proposals p
        WHERE p.target_id = targets.id AND p.state = 'pending'
   )
   AND closure_id IN (
       SELECT id FROM closures WHERE state IN ('active', 'paused')
   );
