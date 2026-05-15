/// A newly observed upstream version, returned by [`poll_once`].
///
/// Currently a thin record; the comparator and version-shape
/// handling (release candidates, date-stamped, hash-suffixed) lands
/// alongside the first polling backend.
///
/// [`poll_once`]: crate::poll_once
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVersion {
    /// Version string as observed upstream, untouched.
    pub raw: String,
    /// URL the new tarball / archive can be fetched from.
    pub artifact_url: String,
}
