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

/// Strip a tag-style leading `v` ("v1.2.3" -> "1.2.3") when a digit
/// follows; anything else passes through untouched. This is the only
/// normalization between an observed raw version and what lands in
/// recipe.toml.
pub(crate) fn normalize(raw: &str) -> &str {
    match raw.strip_prefix('v') {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
        _ => raw,
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn normalize_strips_tag_style_v_prefix() {
        assert_eq!(normalize("v1.2.3"), "1.2.3");
        assert_eq!(normalize("v20260607"), "20260607");
    }

    #[test]
    fn normalize_leaves_everything_else_alone() {
        assert_eq!(normalize("1.2.3"), "1.2.3");
        assert_eq!(normalize("v"), "v");
        assert_eq!(normalize("version-2"), "version-2");
        assert_eq!(normalize(""), "");
    }
}
