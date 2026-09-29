//! The shared vocabulary: document kinds, the query, the hit, and the
//! intermediate `Document` the feeders emit and the writer inserts.

use std::str::FromStr;

use crate::error::Error;

/// The facet of a document. Stored UNINDEXED in the `kind` column and applied
/// as an ordinary SQL predicate alongside the FTS MATCH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// An installed file path, from a published pkg-meta `[[files]]`.
    File,
    /// A capability the package provides, from `[deps.provides]`.
    Provides,
    /// A capability the package requires, from `[deps.requires]`.
    Requires,
    /// A `[[source]]` url from a recipe.
    SourceUrl,
    /// A build/configure flag from a recipe's `[probe_args]` / `[build]`.
    RecipeFlag,
    /// A recipe patch -- its filename and its body.
    Patch,
    /// The package name itself, so name queries land.
    Package,
    /// A recipe's name, so a recipe is findable by name even before it is
    /// published (pkg-meta only emits `Package` for built packages).
    RecipeName,
}

impl Kind {
    /// Every kind, in display order.
    pub const ALL: [Kind; 8] = [
        Kind::File,
        Kind::Provides,
        Kind::Requires,
        Kind::SourceUrl,
        Kind::RecipeFlag,
        Kind::Patch,
        Kind::Package,
        Kind::RecipeName,
    ];

    pub fn as_str(self) -> &'static str {
        // A new variant goes in Kind::ALL too.
        match self {
            Kind::File => "file",
            Kind::Provides => "provides",
            Kind::Requires => "requires",
            Kind::SourceUrl => "source_url",
            Kind::RecipeFlag => "recipe_flag",
            Kind::Patch => "patch",
            Kind::Package => "package",
            Kind::RecipeName => "recipe_name",
        }
    }
}

impl FromStr for Kind {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Kind::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| Error::UnknownKind(s.to_string()))
    }
}

/// A read-only query over the index.
#[derive(Debug, Clone)]
pub struct Query {
    pub text: String,
    /// Empty == all kinds.
    pub kinds: Vec<Kind>,
    /// None == all repos.
    pub repo: Option<String>,
    pub limit: usize,
    /// Rows to skip before the first returned hit -- the paging cursor. 0 ==
    /// first page. Applied only by [`crate::search`]; [`crate::count_by_kind`]
    /// ignores it (a facet count is over the whole match set).
    pub offset: usize,
}

impl Query {
    /// A plain all-kinds query with a default limit, first page.
    pub fn new(text: impl Into<String>) -> Self {
        Query {
            text: text.into(),
            kinds: Vec::new(),
            repo: None,
            limit: 50,
            offset: 0,
        }
    }
}

/// One search result row.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub kind: Kind,
    pub repo: String,
    pub package: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// Set for capability/flag kinds; None for plain file/url/package.
    pub namespace: Option<String>,
    /// The matched atom: path / cap-name / url / flag / patch body.
    pub text: String,
    /// Back-link for the consumer to the source row + detail page.
    pub source_key: String,
    /// FTS5 bm25 score, higher == better.
    pub score: f32,
}

/// A row destined for the `documents` table. The feeders emit these; the
/// writer inserts them under a single `source_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub kind: Kind,
    pub repo: String,
    pub package: String,
    pub subpkg: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub namespace: Option<String>,
    pub text: String,
    pub source_key: String,
}

/// Counters returned by the sweep/reconcile entry points.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub indexed: u64,
    pub skipped: u64,
    pub pruned: u64,
    pub malformed: u64,
}
