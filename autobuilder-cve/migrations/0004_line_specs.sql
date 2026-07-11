-- Per-source CVE line (branch) projection: a Lua snippet over the `v`
-- table returning the release line a version belongs to (see
-- version-line::line_key). Absent row => the default major.minor
-- projection. Kept in the journal (not the recipe) -- curation, like a
-- verdict, not recipe content. Keyed by source_name (a package's
-- versioning scheme is the same across versions).
CREATE TABLE cve_line_specs (
    source_name TEXT PRIMARY KEY,
    line_src    TEXT NOT NULL,   -- Lua: `return v.major` (single-track), etc.
    set_by      TEXT NOT NULL,
    set_at      TEXT NOT NULL
);
