-- Branch-aware applicability: how many of a group's CVEs are live
-- (Applicable or HigherBranchOnly) rather than already fixed on our
-- release branch. Recomputed each scan; 0 for a FixedOnBranch group.
-- Existing rows default to their full CVE count via a follow-up scan;
-- until re-scanned they read 0, which the UI renders as "not yet
-- re-tiered" (the status column still governs the gate).
ALTER TABLE cve_groups ADD COLUMN applicable_count INTEGER NOT NULL DEFAULT 0;
