-- 0007 -- closure_id on seed_suggestions.
--
-- Until now suggestions only knew their closure transitively
-- via source_attempt_id -> attempts.target_id -> targets.closure_id.
-- That's fine for the manifest-scan path (it always has an
-- attempt) but breaks for load-time auto-seeding of recipe
-- build_deps: those are emitted at `load-closure` / `add-seed`
-- time, before any attempt exists.
--
-- Adding closure_id directly to the row lets every emission
-- path carry the closure intent forward, and lets
-- suggestion_accept's auto-seed step locate the target
-- closure without an attempt detour.

ALTER TABLE seed_suggestions ADD COLUMN closure_id TEXT
    REFERENCES closures(id);

CREATE INDEX idx_suggestions_closure
    ON seed_suggestions(closure_id) WHERE closure_id IS NOT NULL;
