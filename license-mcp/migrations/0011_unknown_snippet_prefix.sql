-- 0011_unknown_snippet_prefix -- index the exclude-path lookup.
--
-- The "No license" disposition clears every queued row carrying the
-- excluded snippet. With no index on `snippet` that UPDATE walked the
-- whole unresolved queue (~250k rows of up-to-8-KiB text) under the
-- journal lock, so each click got slower as the queue grew.
--
-- Indexing the full text would duplicate the queue's snippets; a
-- 256-byte prefix narrows the candidates to a handful and the query
-- still compares the whole snippet, so the matched set is unchanged.
-- The expression must stay byte-identical to the one in
-- clear_unknowns_with_snippet or the planner will not use it.

CREATE INDEX idx_unknowns_snippet_prefix
    ON unknowns(substr(snippet, 1, 256)) WHERE resolved_at IS NULL;
