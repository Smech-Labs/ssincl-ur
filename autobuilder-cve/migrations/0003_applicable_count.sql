-- Branch-aware applicability: how many of a group's CVEs are live
-- (Applicable or HigherBranchOnly) rather than already fixed on our
-- release branch. Recomputed each scan; 0 for a FixedOnBranch group.
ALTER TABLE cve_groups ADD COLUMN applicable_count INTEGER NOT NULL DEFAULT 0;

-- Backfill existing rows to their full CVE count -- conservative: every
-- CVE reads as live until the next scan re-tiers it. Never hides a live
-- CVE in the review UI during the pre-rescan window. New scans overwrite
-- with the real branch-aware count.
UPDATE cve_groups SET applicable_count = json_array_length(cve_ids);

