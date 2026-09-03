//! Shared version primitives for the Ur Project.
//!
//! Two mature crates need to agree on what a "version line" is:
//! `autobuilder-cve` groups a CVE fix and our version onto the same release
//! branch, and `upstream-watcher` decides whether an observed upstream
//! version is on the series a recipe follows. This crate owns the pieces
//! that genuinely are one thing:
//!
//! - [`compare`] / [`in_range`] -- a single consistent total order for
//!   range matching (CVE bounds). The one comparator everyone shares.
//! - [`normalize`] / [`TagTemplate`] -- upstream tag -> dotted version.
//! - the Lua substrate ([`validate`], [`eval_predicate`], [`eval_transform`],
//!   [`eval_line`]) over a `v` table, plus [`Track`] (bump membership) and
//!   [`line_key`] (branch projection). Every snippet is a pure function of
//!   one version, so it can never destabilize the shared ordering.
//!
//! Deliberately NOT here: `upstream-watcher`'s pre-release-*unorderable*
//! `Version`/`latest_of` ordering, which is a different contract (it skips
//! rc/date tags when picking "latest") and stays local to that crate.
#![forbid(unsafe_code)]

mod compare;
mod line;
pub mod lua;
mod normalize;
mod track;

pub use compare::{compare, in_range};
pub use line::{DEFAULT_LINE, LineAtom, LineKey, line_key, same_line};
pub use lua::{eval_line, eval_predicate, eval_transform, validate};
pub use normalize::{TagTemplate, normalize};
pub use track::Track;
