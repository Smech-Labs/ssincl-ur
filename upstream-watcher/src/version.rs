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

/// The shape of an upstream tag around its embedded version: a
/// literal prefix and a digit-group separator. Calibrated against
/// the 2026-06-07 corpus sweep (upstream-sweep-2026-06-07.md):
/// `v1.4.6`, `openssl-4.0.0`, `R_2_8_1`, `libnl3_12_0`, `20260529`
/// all parse; the version part is the maximal trailing run of
/// digit groups joined by a single consistent `.` or `_`.
pub(crate) struct TagTemplate {
    prefix: String,
    separator: char,
}

impl TagTemplate {
    /// Split `raw` into (template, dotted version). `None` when the
    /// tag does not end in a digit (no version part to find).
    pub(crate) fn parse(raw: &str) -> Option<(Self, String)> {
        let b = raw.as_bytes();
        if !b.last()?.is_ascii_digit() {
            return None;
        }
        let mut sep = None;
        let mut i = b.len();
        loop {
            while i > 0 && b[i - 1].is_ascii_digit() {
                i -= 1;
            }
            if i >= 2
                && matches!(b[i - 1], b'.' | b'_')
                && b[i - 2].is_ascii_digit()
                && sep.is_none_or(|s| s == b[i - 1])
            {
                sep = Some(b[i - 1]);
                i -= 1;
            } else {
                break;
            }
        }
        let template = Self {
            prefix: raw[..i].to_string(),
            separator: sep.unwrap_or(b'.') as char,
        };
        Some((template, raw[i..].replace('_', ".")))
    }

    /// Render a dotted version back into this tag shape:
    /// `libnl3_12_0`'s template renders "3.11.0" as "libnl3_11_0".
    pub(crate) fn render(&self, dotted: &str) -> String {
        let mut tag = self.prefix.clone();
        for c in dotted.chars() {
            tag.push(if c == '.' { self.separator } else { c });
        }
        tag
    }
}

/// Extract the dotted version from an upstream tag (`R_2_8_1` ->
/// "2.8.1", `openssl-4.0.0` -> "4.0.0", `v1.2.3` -> "1.2.3"); tags
/// with no trailing version part pass through untouched. This is the
/// only normalization between an observed raw version and what lands
/// in recipe.toml.
pub(crate) fn normalize(raw: &str) -> String {
    match TagTemplate::parse(raw) {
        Some((_, dotted)) => dotted,
        None => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{TagTemplate, normalize};

    #[test]
    fn normalize_strips_tag_style_v_prefix() {
        assert_eq!(normalize("v1.2.3"), "1.2.3");
        assert_eq!(normalize("v20260607"), "20260607");
    }

    #[test]
    fn normalize_handles_corpus_tag_shapes() {
        // From the 2026-06-07 corpus sweep.
        assert_eq!(normalize("openssl-4.0.0"), "4.0.0");
        assert_eq!(normalize("pcre2-10.47"), "10.47");
        assert_eq!(normalize("libpwquality-1.4.5"), "1.4.5");
        assert_eq!(normalize("R_2_8_1"), "2.8.1");
        assert_eq!(normalize("libnl3_12_0"), "3.12.0");
        assert_eq!(normalize("20260529"), "20260529");
    }

    #[test]
    fn normalize_leaves_versionless_tags_alone() {
        assert_eq!(normalize("1.2.3"), "1.2.3");
        assert_eq!(normalize("v"), "v");
        assert_eq!(normalize(""), "");
        assert_eq!(normalize("nodigits"), "nodigits");
    }

    #[test]
    fn render_reconstructs_tag_shapes() {
        let tag = |raw: &str, old: &str| TagTemplate::parse(raw).unwrap().0.render(old);
        assert_eq!(tag("v1.4.6", "1.4.5"), "v1.4.5");
        assert_eq!(tag("openssl-4.0.0", "3.5.6"), "openssl-3.5.6");
        assert_eq!(tag("R_2_8_1", "2.8.0"), "R_2_8_0");
        assert_eq!(tag("libnl3_12_0", "3.11.0"), "libnl3_11_0");
        assert_eq!(tag("pcre2-10.47", "10.45"), "pcre2-10.45");
        assert_eq!(tag("20260529", "20260511"), "20260511");
    }

    #[test]
    fn parse_rejects_tags_without_trailing_version() {
        assert!(TagTemplate::parse("v").is_none());
        assert!(TagTemplate::parse("").is_none());
        assert!(TagTemplate::parse("1.2.3rc").is_none());
    }
}
