//! The Lua substrate for per-recipe upstream logic (track predicates,
//! version pack/unpack transforms). Now owned by the shared `version-line`
//! crate -- the same `v`-table substrate autobuilder-cve uses for its CVE
//! line projection. Re-exported so `crate::lua::*` keeps resolving.

pub use version_line::{eval_transform, validate};
