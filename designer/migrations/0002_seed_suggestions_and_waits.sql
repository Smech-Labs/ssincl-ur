-- 0002 -- seed suggestions table + wait-graph link on blocks +
--         a per-target recipe_path column for ad-hoc add-seed flows.
--
-- The seed_suggestions table records package names designer (or an
-- operator) thinks might be future seeds, with provenance and a
-- pending/accepted/rejected lifecycle. See docs/components/designer.md
-- "Seed suggestions" section.
--
-- The blocks.waiting_for_target_id column models the wait-graph: a
-- block of kind 'waiting_on_target' carries the target id of the
-- dependency it's waiting on. When that dependency reaches state
-- 'proposed' (has had a successful attempt), the journal
-- automatically resolves all blocks waiting on it -- their parent
-- targets transition back to 'building' and the design loop picks
-- them up.
--
-- The targets.recipe_path column carries the per-target recipe
-- directory for ad-hoc seeds added via `designer add-seed`. For
-- TOML-loaded closures the loader populates this from the seed's
-- recipe_path field too, so the runner has one source of truth
-- and doesn't need to re-parse the closure.toml on every iteration.

ALTER TABLE targets ADD COLUMN recipe_path TEXT;

CREATE TABLE seed_suggestions (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    detail            TEXT NOT NULL,
    source_kind       TEXT NOT NULL,
    source_attempt_id TEXT REFERENCES attempts(id),
    confidence        TEXT NOT NULL,
    state             TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    decided_at        TEXT,
    decided_by        TEXT,
    decision_note     TEXT
);

ALTER TABLE blocks ADD COLUMN waiting_for_target_id TEXT
    REFERENCES targets(id);

CREATE INDEX idx_suggestions_pending
    ON seed_suggestions(state) WHERE state='pending';

CREATE INDEX idx_blocks_waiting_for
    ON blocks(waiting_for_target_id) WHERE waiting_for_target_id IS NOT NULL;
