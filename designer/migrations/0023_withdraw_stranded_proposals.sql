-- 0023 -- backfill: withdraw proposals stranded by a terminal closure or an
-- abandoned target.
--
-- Neither `transition_closure` (closure -> abandoned/completed) nor
-- `abandon_target` used to touch the target's pending promotion proposal, so
-- every abandon since the journal began left one behind. Nothing can decide
-- them: no review surface lists a terminal closure's work, and reaping the
-- closure deletes the candidate dir the winning attempt's recipe_path names,
-- so the promotion gate refuses them on `attempt.recipe_path` anyway.
--
-- They are not merely untidy. Every pending proposal is swept by the
-- proposal-gates preview that /designer and every target page await, and each
-- one costs a full gate check. On the live journal, 2026-08-13: 234 stranded
-- against 19 live, and the preview took 25-40s.
--
-- Both leaks are fixed at the source in the same commit as this migration;
-- this is the one-time wave for the rows already on disk.
--
-- Withdrawn, not rejected: no human judged these candidates, the work around
-- them went away. `decided_by` matches what the forward paths now write so a
-- later reader sees one vocabulary; the note is what distinguishes a
-- backfilled row from one reaped live.

UPDATE proposals
   SET state = 'withdrawn',
       decided_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
       decided_by = 'system:closure-terminal',
       decision_note = 'backfill 0023: parent closure was already terminal'
 WHERE state = 'pending'
   AND target_id IN (
       SELECT t.id FROM targets t
         JOIN closures c ON c.id = t.closure_id
        WHERE c.state IN ('abandoned', 'completed')
   );

UPDATE proposals
   SET state = 'withdrawn',
       decided_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
       decided_by = 'system:target-abandoned',
       decision_note = 'backfill 0023: target was already abandoned'
 WHERE state = 'pending'
   AND target_id IN (
       SELECT id FROM targets WHERE state = 'abandoned'
   );

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (23, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
