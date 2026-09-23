-- 0025 -- license_scans.license_hint: what the scanned recipe declared.
--
-- A needs_review verdict of NOASSERTION gave the reviewer nothing to
-- start from, even though the recipe that was scanned carries its own
-- `license_hint`. The hint is recorded beside the verdict, from the
-- same recipe.toml the scan read, so the review surface can offer it.
-- Advisory only: no gate reads it. NULL on rows recorded before this
-- migration, and on rows carried in from an export bundle.

ALTER TABLE license_scans ADD COLUMN license_hint TEXT;
