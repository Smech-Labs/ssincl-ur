-- 0009_unknown_retriage -- clear queue rows a deterministic tier can
--                          already answer.
--
-- Nothing re-runs detection over stored evidence when the ladder gains
-- a tier, so a row queued before that tier existed stays queued forever
-- even though a rescan would never produce it. Measured on the live
-- journal: detect_gnu_notice answers 57323 unresolved rows, and 57292
-- of them (99.95%) were created before tier 1.5 landed 2026-06-07.
--
-- These are not awaiting judgment. The parser has the answer; the row
-- is queue residue. Re-triage books that answer and takes the row out
-- of the queue.
--
-- resolved_by_tier records WHICH deterministic tier answered
-- ("spdx_tag" / "gnu_notice"), and resolved_spdx what it answered.
-- Both NULL for rows resolved the normal way, through a curator and a
-- pattern -- those keep using resolved_by_pattern_id, which stays NULL
-- here. The two paths are therefore distinguishable forever, and the
-- whole operation reverses with a single UPDATE on resolved_by_tier IS
-- NOT NULL.
--
-- No pattern is minted, no corpus row changes, and no curator decision
-- is recorded or implied. This is deliberately NOT the mass-resolve
-- question (may one human decision clear its siblings?) -- that stays
-- open. This only replays tiers that need no human at all.
--
-- Only exact parsers are eligible: the SPDX-tag short-circuit and the
-- GNU notice grammar. The askalono tiers are excluded on purpose --
-- they are similarity-scored against a corpus that changes over time,
-- so replaying them is a different and riskier operation than replaying
-- a grammar.
ALTER TABLE unknowns ADD COLUMN resolved_by_tier TEXT;
ALTER TABLE unknowns ADD COLUMN resolved_spdx TEXT;

CREATE INDEX idx_unknowns_resolved_by_tier
    ON unknowns(resolved_by_tier) WHERE resolved_by_tier IS NOT NULL;
