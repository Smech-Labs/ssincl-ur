-- Interior Rust crate libraries are root-derived, not reputation-bumped.
-- A `rust-*` recipe is a rust_plan output whose version comes from a
-- consumer root's Cargo.lock, never a crates.io "latest" (see
-- docs/design/rust-packaging.md). Reclassify already-inserted interior
-- rows to `rustmanaged` so they stop being polled. New inserts land as
-- rustmanaged directly (reconcile classifier); this one-time UPDATE
-- catches the backlog, since reconcile never rewrites an existing row.
-- The `state='watched'` guard preserves any operator-disabled row.
UPDATE upstreams SET state='rustmanaged' WHERE name LIKE 'rust-%' AND state='watched';
