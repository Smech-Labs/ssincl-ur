-- Marks a Rust root application (builds with the rustcrate probe but is
-- not a `rust-*` interior crate). On a new root release the watcher
-- regenerates the root's whole crate closure from its Cargo.lock via
-- rust_plan, rather than filing a version-bump candidate. Populated at
-- reconcile from the recipe's `[probes] preferred`; default 0.
ALTER TABLE upstreams ADD COLUMN rust_root INTEGER NOT NULL DEFAULT 0;
