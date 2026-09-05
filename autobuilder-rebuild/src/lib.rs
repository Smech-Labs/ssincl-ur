#![forbid(unsafe_code)]
//! ABI-rebuild propagation. Detect soname-level ABI breaks in
//! newly-built packages and enumerate the downstream rebuild jobs
//! that must follow.
//!
//! Pure metadata. The crate reads manifests + a reverse-dep index
//! and emits `RebuildJob` records. It never spawns a sandbox,
//! never reads tarballs, never invokes the build pipeline.
//!
//! Specified in `docs/components/autobuilder-rebuild.md` and
//! `docs/design/abi-rebuild.md`.

/// Declare a transparent `String` newtype with the standard surface:
/// the full derive set, `#[serde(transparent)]`, `as_str`, and
/// `From<String>` / `From<&str>`. Defined before the modules below so
/// they pick it up by textual scoping; no cross-crate dep needed.
macro_rules! str_newtype {
    ($( $(#[$meta:meta])* $name:ident ),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(
            Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash,
            serde::Serialize, serde::Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                $name(s)
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                $name(s.to_string())
            }
        }
    )+};
}

mod cap;
mod diff;
mod error;
mod filter;
mod index;
mod jobs;
mod propagate;
mod soname;
#[cfg(test)]
mod testutil;
mod types;

pub use cap::{AbiCap, classify_provides_caps, classify_requires_caps};
pub use diff::{AbiDiff, diff_abi, is_abi_break};
pub use error::Error;
pub use filter::{AbiSymbolsFilter, FilterCtx, NoopFilter};
pub use index::{AffectedConsumers, ReverseDepIndex, affected_consumers};
pub use jobs::{JobId, RebuildJob, rebuild_jobs};
pub use propagate::propagate;
pub use soname::{Soname, classify_provides, classify_requires};
pub use types::{PackageName, RecipeName};
