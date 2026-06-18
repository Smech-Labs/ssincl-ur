use std::cmp::Ordering;

/// A newly observed upstream version, returned by [`poll_once`].
///
/// [`poll_once`]: crate::poll_once
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVersion {
    /// Version string as observed upstream, untouched.
    pub raw: String,
    /// URL the new tarball / archive can be fetched from.
    pub artifact_url: String,
}

/// A release series: the leading `(major, minor)` of a version.
/// `2.4.9` and `2.4.0` share series `2.4`; `2.5.0` is series `2.5`.
/// Ordered major-then-minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Series {
    pub major: u64,
    pub minor: u64,
}

impl std::fmt::Display for Series {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// An upstream version ordered by its numeric dot-segments.
///
/// The GitHub and Anitya backends hand us "the latest" directly, so
/// detection there has gotten by on string equality. A directory
/// index hands us the whole list (`isl-0.9`, `isl-0.10`, ...,
/// `isl-0.27`), where lexical order ranks `0.9` above `0.27` -- so
/// picking the newest needs a real numeric comparator.
///
/// The raw string is normalized (tag prefix and `_` separator
/// stripped, as everywhere else) and split into integer segments;
/// trailing-zero segments are dropped so `1.2` and `1.2.0` compare
/// (and hash) equal. A component that is not a pure integer (an
/// `rc`/`beta` suffix, a date hash) makes the whole version
/// unorderable -- [`parse`](Self::parse) returns `None`, which the
/// directory backend uses to ignore pre-releases.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Version {
    segments: Vec<u64>,
}

impl Version {
    pub(crate) fn parse(raw: &str) -> Option<Version> {
        // Strip a leading tag prefix (the run before the first
        // digit: `v`, `openssl-`, `R_`, ...), then require what
        // remains to be purely numeric segments separated by `.` or
        // `_`. This deliberately does NOT reuse `normalize`, whose
        // greedy trailing-digit extraction would read "0.28rc1" as
        // version "1"; for ordering, an embedded `rc`/`beta`/`-1`
        // must make the whole version unorderable (so pre-releases
        // are skipped, not mis-ranked).
        let first_digit = raw.find(|c: char| c.is_ascii_digit())?;
        let rest = &raw[first_digit..];
        if !rest
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '_')
        {
            return None;
        }
        let mut segments = rest
            .split(['.', '_'])
            .map(|s| s.parse::<u64>().ok())
            .collect::<Option<Vec<u64>>>()?;
        while segments.len() > 1 && *segments.last().unwrap() == 0 {
            segments.pop();
        }
        if segments.is_empty() {
            return None;
        }
        Some(Version { segments })
    }

    /// The `(major, minor)` series this version belongs to. A
    /// single-segment version (`5`) has minor 0.
    pub(crate) fn series(&self) -> Series {
        Series {
            major: self.segments[0],
            minor: self.segments.get(1).copied().unwrap_or(0),
        }
    }

    /// The highest version among `raws`, returned in its original
    /// string form. Unorderable entries are skipped; `None` when
    /// nothing parsed.
    pub(crate) fn latest_of<'a, I>(raws: I) -> Option<&'a str>
    where
        I: IntoIterator<Item = &'a str>,
    {
        raws.into_iter()
            .filter_map(|raw| Version::parse(raw).map(|v| (v, raw)))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, raw)| raw)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let n = self.segments.len().max(other.segments.len());
        for i in 0..n {
            let a = self.segments.get(i).copied().unwrap_or(0);
            let b = other.segments.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// True when `target` is not an upgrade over `current` (a downgrade or
/// the same version) -- the guard the `--to-version` bump path uses to
/// refuse moving a recipe backwards. Conservative: if either string is
/// unorderable (an rc/date tag), returns false and lets `bump::plan`'s
/// own equality check decide.
pub(crate) fn is_downgrade_or_same(target: &str, current: &str) -> bool {
    match (Version::parse(target), Version::parse(current)) {
        (Some(t), Some(c)) => t <= c,
        _ => false,
    }
}

/// True when `available` is strictly newer than the recipe's
/// `current` version -- the recipe lags the upstream release the
/// watcher already advanced `last_seen` to. Conservative: an
/// unorderable pair (rc / date tag) is reported "not behind", so a
/// pre-release never shows up as a pending upgrade.
pub(crate) fn is_behind(current: &str, available: &str) -> bool {
    match (Version::parse(current), Version::parse(available)) {
        (Some(c), Some(a)) => a > c,
        _ => false,
    }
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
    if let Some(p) = portable_suffix_start(raw) {
        let (head, tail) = raw.split_at(p);
        return format!("{}{}", normalize(head), tail);
    }
    match TagTemplate::parse(raw) {
        Some((_, dotted)) => dotted,
        None => raw.to_string(),
    }
}

/// OpenSSH-style portable suffix: a `p<digits>` tail glued onto a
/// dotted version (`10.3p1`). It is part of the version, not a tag
/// separator, so `normalize` keeps it verbatim and only normalizes
/// the dotted head; without this, `TagTemplate::parse` would treat
/// `p` as a non-separator and keep only the trailing `1`. Returns the
/// byte index where the `p` begins, or `None` when absent.
fn portable_suffix_start(raw: &str) -> Option<usize> {
    let b = raw.as_bytes();
    if !b.last()?.is_ascii_digit() {
        return None;
    }
    let mut i = b.len();
    while i > 0 && b[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i >= 2 && b[i - 1] == b'p' && b[i - 2].is_ascii_digit() {
        Some(i - 1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Series, TagTemplate, Version, is_behind, is_downgrade_or_same, normalize};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn downgrade_or_same_guards_to_version() {
        assert!(is_downgrade_or_same("3.5.6", "3.6.2"), "downgrade");
        assert!(is_downgrade_or_same("3.6.2", "3.6.2"), "same");
        assert!(is_downgrade_or_same("3.6", "3.6.0"), "trailing-zero equal");
        assert!(!is_downgrade_or_same("3.6.2", "3.5.6"), "upgrade");
        assert!(!is_downgrade_or_same("4.0.0", "3.9.9"), "major upgrade");
        // Unorderable target/current -> conservatively not-a-downgrade
        // (let plan's equality check decide).
        assert!(!is_downgrade_or_same("3.6.2rc1", "3.5.6"));
        assert!(!is_downgrade_or_same("3.6.2", "main"));
    }

    #[test]
    fn is_behind_detects_a_strictly_newer_available() {
        assert!(is_behind("1.2.2", "1.2.3"));
        assert!(is_behind("1.2.2", "v1.2.3"), "tag prefix normalized");
        assert!(is_behind("2.4.9", "2.5.20"));
        assert!(!is_behind("1.2.3", "1.2.3"), "caught up");
        assert!(!is_behind("1.2.3", "1.2.2"), "recipe ahead");
        assert!(!is_behind("1.2", "1.2.0"), "trailing-zero equal");
        assert!(!is_behind("1.2.2", "1.2.3rc1"), "unorderable -> not behind");
    }

    #[test]
    fn series_displays_major_dot_minor() {
        assert_eq!(Series { major: 2, minor: 4 }.to_string(), "2.4");
        assert_eq!(Series { major: 10, minor: 0 }.to_string(), "10.0");
    }

    #[test]
    fn all_zero_version_survives_the_trailing_zero_strip() {
        // The strip loop guards on `len > 1`; `> -> >=` would pop the
        // final 0 too and leave an empty (None) version.
        assert!(Version::parse("0").is_some());
        assert!(Version::parse("0.0").is_some());
        assert_eq!(v("0"), v("0.0"));
        assert!(v("0") < v("0.1"));
    }

    #[test]
    fn numeric_order_beats_lexical_order() {
        // The trap a directory index sets: "0.9" sorts after "0.27"
        // lexically but is the older release.
        assert!(v("0.9") < v("0.27"));
        assert!(v("0.10") > v("0.9"));
        assert!(v("1.100") > v("1.99"));
    }

    #[test]
    fn trailing_zeros_do_not_change_identity_or_order() {
        assert_eq!(v("1.2"), v("1.2.0"));
        assert_eq!(v("1.2.0.0"), v("1.2"));
        assert!(v("1.2") < v("1.2.1"));
        assert!(v("0.11") < v("0.11.1"));
    }

    #[test]
    fn normalizes_tag_shapes_before_comparing() {
        assert_eq!(v("v1.4.6"), v("1.4.6"));
        assert!(v("R_2_8_0") < v("R_2_8_1"));
        assert!(v("openssl-3.5.6") < v("openssl-4.0.0"));
    }

    #[test]
    fn non_numeric_components_are_unorderable() {
        // A clean dotted version parses; a hash/date-suffixed or
        // alpha-tailed one does not (so the backend skips it).
        assert!(Version::parse("1.2.3").is_some());
        assert!(Version::parse("1.2.x").is_none());
        assert!(Version::parse("nodigits").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn latest_of_the_isl_listing_picks_the_newest() {
        // The full isl-*.tar.* version set from the live index page,
        // deliberately out of order and including the lexical trap.
        let listing = [
            "0.07", "0.08", "0.09", "0.10", "0.11", "0.11.1", "0.11.2", "0.12", "0.12.1",
            "0.12.2", "0.13", "0.14", "0.14.1", "0.15", "0.16", "0.16.1", "0.17", "0.17.1",
            "0.18", "0.19", "0.20", "0.21", "0.22", "0.22.1", "0.23", "0.24", "0.25", "0.26",
            "0.27",
        ];
        assert_eq!(Version::latest_of(listing), Some("0.27"));
        // ...and it is the leading-zero "0.09" vs "0.10" ordering,
        // not string max, that drives it.
        assert_eq!(Version::latest_of(["0.9", "0.27", "0.10"]), Some("0.27"));
    }

    #[test]
    fn latest_of_skips_unorderable_and_handles_empty() {
        assert_eq!(
            Version::latest_of(["1.2", "garbage", "1.3-rc-x"]),
            Some("1.2")
        );
        assert_eq!(Version::latest_of([] as [&str; 0]), None);
        assert_eq!(Version::latest_of(["junk"]), None);
    }

    #[test]
    fn latest_of_returns_the_original_string_form() {
        // The winner comes back verbatim (tag prefix intact) so the
        // caller can feed it straight to bump planning.
        assert_eq!(Version::latest_of(["v1.2.0", "v1.10.0"]), Some("v1.10.0"));
    }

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
    fn normalize_preserves_openssh_portable_suffix() {
        // OpenSSH's `pN` portable patch is part of the version; without
        // it the bumper rewrote the url to openssh-1.tar.gz (404).
        assert_eq!(normalize("10.3p1"), "10.3p1");
        assert_eq!(normalize("9.9p2"), "9.9p2");
        assert_eq!(normalize("v10.3p1"), "10.3p1");
        assert_eq!(normalize("openssh-10.3p1"), "10.3p1");
        // A trailing `p<n>` not glued to a dotted version is not a
        // portable suffix and stays on the generic path.
        assert_eq!(normalize("nodigits"), "nodigits");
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
