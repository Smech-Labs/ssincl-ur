//! Package sets: the pure algebra behind `+name` selection sets.
//!
//! A **set** is a named, unversioned list of package members that expands to a
//! closure against whatever repo chain resolves it. This crate owns the
//! version-blind core -- parse a registry `sets/<name>.toml`, union same-named
//! sets across a chain, expand nested `+set` references (cycle-checked), and
//! flatten to a member list -- and nothing else. No I/O, no version or
//! N-V-R knowledge, no repo access. The publisher uses it to emit
//! `metadata/sets.json`; the client uses it to unmap `+name` before handing a
//! flat name list to the pins chain and pkg-resolve.
//!
//! Grammar: a set is referenced `+name` (leading sigil); the repository
//! suffix `@repo` is a different, trailing sigil and the two never overlap.
//! A member is a package name (`vim`) or a `name/subpkg` coordinate
//! (`vim/minimal`) -- never a version and never an `@repo`.
//! See docs/design/package-sets.md.

mod error;
mod model;
mod parse;
mod resolve;

pub use error::Error;
pub use model::{Member, parse_member, split_package_member};
pub use parse::{SetDef, SetEntry, SetsJson, parse_set_toml};
pub use resolve::{MergedSets, collisions};

/// True if `spec` is a set reference (`+name`) rather than a package spec.
/// The one place the CLI/resolver needs to branch on the sigil.
pub fn is_set_ref(spec: &str) -> bool {
    spec.strip_prefix('+').is_some_and(|rest| !rest.is_empty())
}

/// Strip the `+` sigil from a set reference, returning the bare set name.
/// `None` if `spec` is not a set reference.
pub fn set_ref_name(spec: &str) -> Option<&str> {
    spec.strip_prefix('+').filter(|rest| !rest.is_empty())
}
