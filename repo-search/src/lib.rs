//! repo-search -- an FTS5 index over a host's packages and recipes.
//!
//! One faceted `documents` table answers file-path lookups, capability
//! reverse-lookups (who provides / who requires), recipe-flag and source-url
//! searches, and patch-text searches, across two substrates: published
//! pkg-meta artifacts and the dev-side recipe tree. The dispatcher writes it
//! ([`reconcile`], [`sweep_recipes`]), as can an on-demand `repo-search
//! reindex`; consumers call [`search`] over a read-only connection.
//!
//! The index is a derived cache: regenerable, per-machine, excluded from
//! reproducibility gates and `make export`. See
//! `docs/components/repo-search.md`.

#![forbid(unsafe_code)]

mod error;
mod index;
mod model;
mod pkgmeta;
mod query;
mod recipe;
mod schema;

pub use error::Error;
pub use index::{
    index_target, reconcile, reconcile_forced, sweep_recipes, sweep_recipes_forced,
};
pub use model::{Document, Hit, Kind, Query, SweepStats};
pub use query::{Stats, count_by_kind, fts_match, index_freshness, search, stats};
pub use schema::{SCHEMA_VERSION, open_in_memory, open_or_init, open_read_only};

// Feeders are exposed for direct use (and unit tests) without a database.
pub use pkgmeta::documents_from_manifest;
pub use recipe::documents_from_recipe;

pub const VERSION: &str = version_stamp::VERSION;
