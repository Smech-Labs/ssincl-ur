//! Version-blind algebra for `+name` sets; see docs/design/package-sets.md.

#![forbid(unsafe_code)]

mod error;
mod model;
mod parse;
mod resolve;

pub use error::Error;
pub use model::{Member, parse_member, split_package_member};
pub use parse::{SetDef, SetEntry, SetsJson, parse_set_toml};
pub use resolve::{MAX_SET_DEPTH, MergedSets, collisions};

/// True if `spec` is a set reference (`+name`) rather than a package spec.
pub fn is_set_ref(spec: &str) -> bool {
    spec.strip_prefix('+').is_some_and(|rest| !rest.is_empty())
}

/// The bare set name of a `+name` reference, `None` for anything else.
pub fn set_ref_name(spec: &str) -> Option<&str> {
    spec.strip_prefix('+').filter(|rest| !rest.is_empty())
}
