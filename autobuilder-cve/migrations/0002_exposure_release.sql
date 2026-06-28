-- Carry the package release (the R in N-V-R) on post-promotion exposures so
-- the review surface can link an exposure to its concrete promoted package.
-- Nullable: rows written before this migration predate release capture, and
-- "release" is a SQLite keyword so it is quoted everywhere it appears.
ALTER TABLE cve_exposures ADD COLUMN "release" INTEGER;
