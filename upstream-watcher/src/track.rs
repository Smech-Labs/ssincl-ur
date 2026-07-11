//! Version-track predicate. Now owned by the shared `version-line` crate
//! (the Lua `v`-table substrate is shared with autobuilder-cve's CVE line
//! projection); re-exported here so `crate::track::Track` / `crate::Track`
//! keep resolving.

pub use version_line::Track;
