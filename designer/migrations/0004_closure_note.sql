-- 0004 -- audit text on closures.
--
-- closure_abandon(name, reason) needs somewhere to record the
-- operator's reason. Open blocks were considered but rejected:
-- they're tracking work pending human input, not historical
-- audit. A nullable note column is the minimum-viable place to
-- park free-form text; closure_pause / closure_resume may also
-- write it for symmetry but neither today requires it.

ALTER TABLE closures ADD COLUMN note TEXT;
