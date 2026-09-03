-- Which workspace member of a Rust root's release tarball to plan. The
-- lock is one per workspace, so pointing designer's rust_plan at a member
-- is how you choose WHICH member it plans; a virtual workspace root has
-- no root package and cannot be planned at all. Null means derive it from
-- the recipe name (the member whose package name matches, `-`/`_`-folded)
-- and fall back to the tarball's cargo root when that is unambiguous.
ALTER TABLE upstreams ADD COLUMN rust_member TEXT;
