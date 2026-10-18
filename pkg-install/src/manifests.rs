use std::borrow::Cow;

use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};

/// Where the engine gets a *complete* manifest for a package it acts on. A
/// caller may resolve against a head-only index (`pkg_format::parse_head`,
/// 113 MiB of TOML down to 5 MiB on Common), but the canonical hash, payload
/// verification and the state record all need the file list, so the engine
/// never reads one off the resolution index. An implementation that cannot
/// produce the whole manifest returns `None` (`Error::ManifestMissing`), never
/// a partial one; one for another payload is `Error::ManifestDigestMismatch`.
/// [`RepoIndex`] hands back what it holds, for a caller with a full index.
pub trait ManifestSource {
    /// The complete manifest for `selected`, or `None` if this source cannot
    /// produce one. Implementations must check that what they return really
    /// is that artifact -- `manifest.payload.sha256 == selected.digest`.
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>>;

    /// Every package a plan is about to ask [`full`](Self::full) for, once,
    /// before the first ask: a remote source pays a round trip per manifest
    /// otherwise. A hint only -- `full` answers the same without it.
    fn prefetch(&self, _wanted: &[&Selected]) {}
}

impl ManifestSource for RepoIndex {
    /// Exact match first, digest match second.
    ///
    /// What this returns is written into installed state, so which of two
    /// same-digest candidates answers is not cosmetic: a release bump that
    /// reproduced identical bytes leaves both in the index, and the wrong one
    /// records a label the resolver did not choose. `by_digest` stays the
    /// fallback for a hand-built `Selected` carrying a label no candidate has.
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        self.exact(selected)
            .or_else(|| self.by_digest(&selected.id, &selected.digest))
            .map(Cow::Borrowed)
    }
}
