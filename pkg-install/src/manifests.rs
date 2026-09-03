use std::borrow::Cow;

use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};

/// Where the engine gets a *complete* manifest for a package it is about to
/// act on.
///
/// A caller may resolve against an index built without file lists -- see
/// `pkg_format::parse_head`; on the live Common repo that is 113 MiB of TOML
/// down to about 5 MiB, and resolution reads none of the difference. But
/// everything past resolution does:
///
/// - `FetchSpec::meta_sha256` is the manifest's canonical-bytes hash, which
///   is its identity;
/// - `pkg_payload` verifies each extracted file against the file list;
/// - the file list is what goes into `pkg-state`, and is what `pkg verify`,
///   `pkg repair` and the removal unlink walk read back later.
///
/// So the engine never reads a file list off the resolution index. It asks
/// here, and an implementation that cannot produce the whole manifest must
/// return `None` rather than a partial one -- the engine turns that into
/// `Error::ManifestMissing`, which is the same loud failure as a package the
/// index does not carry at all.
///
/// [`RepoIndex`] implements this by handing back what it already holds, so a
/// caller that built a full index passes it as both and nothing changes.
pub trait ManifestSource {
    /// The complete manifest for `selected`, or `None` if this source cannot
    /// produce one. Implementations must check that what they return really
    /// is that artifact -- `manifest.payload.sha256 == selected.digest`.
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>>;
}

impl ManifestSource for RepoIndex {
    /// Exact match first, digest match second.
    ///
    /// The manifest this returns is the one written into installed state, so
    /// which of two same-digest candidates comes back is not cosmetic: a
    /// release bump that reproduced identical bytes leaves both in the index,
    /// and answering with the wrong one records a label the resolver did not
    /// choose. That is the shape that stranded `util-linux/data` at 2.42.2-13
    /// under a `=2.42.3` require. `by_digest` remains the fallback because a
    /// `Selected` may be hand-built (tests, a caller assembling a closure) and
    /// carry a label no candidate has, where the digest is still unambiguous.
    fn full(&self, selected: &Selected) -> Option<Cow<'_, Manifest>> {
        self.exact(selected)
            .or_else(|| self.by_digest(&selected.id, &selected.digest))
            .map(Cow::Borrowed)
    }
}
