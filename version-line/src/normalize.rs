//! Upstream tag -> dotted version normalization.
//!
//! Strips a literal tag prefix and a digit-group separator so the embedded
//! version can be compared, rendered back into the tag shape, or fed to the
//! Lua `v` table. Calibrated against the 2026-06-07 corpus sweep: `v1.4.6`,
//! `openssl-4.0.0`, `R_2_8_1`, `libnl3_12_0`, `20260529`, `10.3p1`.

/// The shape of an upstream tag around its embedded version: a literal
/// prefix and a digit-group separator.
pub struct TagTemplate {
    prefix: String,
    separator: char,
}

impl TagTemplate {
    /// Split `raw` into (template, dotted version). `None` when the tag
    /// does not end in a digit (no version part to find), or when that
    /// digit run is an `rc`/revision ordinal hanging off a version that
    /// is already there -- `1.11.0-rc1` must not read as version "1".
    pub fn parse(raw: &str) -> Option<(Self, String)> {
        let b = raw.as_bytes();
        if !b.last()?.is_ascii_digit() {
            return None;
        }
        let mut sep = None;
        let mut head = trim_digits(b);
        while let Some((&s, rest)) = head.split_last() {
            if !matches!(s, b'.' | b'_')
                || !rest.last().is_some_and(u8::is_ascii_digit)
                || sep.is_some_and(|p| p != s)
            {
                break;
            }
            sep = Some(s);
            head = trim_digits(rest);
        }
        let prefix = &raw[..head.len()];
        if cuts_into_a_version(prefix) {
            return None;
        }
        let template = Self {
            prefix: prefix.to_string(),
            separator: sep.unwrap_or(b'.') as char,
        };
        Some((template, raw[head.len()..].replace('_', ".")))
    }

    /// Render a dotted version back into this tag shape:
    /// `libnl3_12_0`'s template renders "3.11.0" as "libnl3_11_0".
    pub fn render(&self, dotted: &str) -> String {
        let mut tag = self.prefix.clone();
        for c in dotted.chars() {
            tag.push(if c == '.' { self.separator } else { c });
        }
        tag
    }
}

/// Extract the dotted version from an upstream tag (`R_2_8_1` -> "2.8.1",
/// `openssl-4.0.0` -> "4.0.0", `v1.2.3` -> "1.2.3"); tags with no trailing
/// version part pass through untouched.
pub fn normalize(raw: &str) -> String {
    if let Some(p) = portable_suffix_start(raw) {
        let (head, tail) = raw.split_at(p);
        return format!("{}{}", normalize(head), tail);
    }
    match TagTemplate::parse(raw) {
        Some((_, dotted)) => dotted,
        None => raw.to_string(),
    }
}

/// A tag prefix is a literal name plus a boundary (`v`, `openssl-`, `R_`,
/// `pcre2-`). A digit before a `.` or `_` means the backward walk cut into
/// a version instead, leaving its `rc`/`beta`/revision suffix in the prefix
/// -- so what it extracted is an ordinal, not the version.
fn cuts_into_a_version(prefix: &str) -> bool {
    prefix
        .as_bytes()
        .windows(2)
        .any(|w| w[0].is_ascii_digit() && matches!(w[1], b'.' | b'_'))
}

/// OpenSSH-style portable suffix: a `p<digits>` tail glued onto a dotted
/// version (`10.3p1`). It is part of the version, not a tag separator, so
/// `normalize` keeps it verbatim and only normalizes the dotted head.
/// Returns the byte index where the `p` begins, or `None` when absent.
fn portable_suffix_start(raw: &str) -> Option<usize> {
    let b = raw.as_bytes();
    if !b.last()?.is_ascii_digit() {
        return None;
    }
    let head = trim_digits(b);
    match head {
        [.., d, b'p'] if d.is_ascii_digit() => Some(head.len() - 1),
        _ => None,
    }
}

fn trim_digits(b: &[u8]) -> &[u8] {
    let n = b.iter().rev().take_while(|c| c.is_ascii_digit()).count();
    &b[..b.len() - n]
}

#[cfg(test)]
mod tests {
    use super::{TagTemplate, normalize};
    use proptest::prelude::*;

    #[test]
    fn normalize_strips_tag_style_v_prefix() {
        assert_eq!(normalize("v1.2.3"), "1.2.3");
        assert_eq!(normalize("v20260607"), "20260607");
    }

    #[test]
    fn normalize_handles_corpus_tag_shapes() {
        assert_eq!(normalize("openssl-4.0.0"), "4.0.0");
        assert_eq!(normalize("pcre2-10.47"), "10.47");
        assert_eq!(normalize("libpwquality-1.4.5"), "1.4.5");
        assert_eq!(normalize("R_2_8_1"), "2.8.1");
        assert_eq!(normalize("libnl3_12_0"), "3.12.0");
        assert_eq!(normalize("20260529"), "20260529");
    }

    #[test]
    fn normalize_refuses_to_read_a_suffix_ordinal_as_the_version() {
        // Every one of these used to normalize to its trailing digit run
        // alone, so a recipe bumped to "1" (or "3") and the downgrade
        // guard waved it through -- Version::parse reads the raw tag as
        // unorderable and judges nothing.
        for tag in [
            "0.28rc1",
            "1.11.0-rc1",
            "v0.9-1",
            "2.4.0beta2",
            "1.2.3-1",
            "SDL2-2.30.0-rc1",
            "release-1.4.5-alpha3",
        ] {
            assert_eq!(normalize(tag), tag, "{tag} was truncated");
            assert!(TagTemplate::parse(tag).is_none(), "{tag} parsed");
        }
    }

    #[test]
    fn normalize_still_reads_a_version_after_a_digit_bearing_name() {
        assert_eq!(normalize("pcre2-10.47"), "10.47");
        assert_eq!(normalize("icu4c-77_1"), "77.1");
        assert_eq!(normalize("SDL2-2.30.0"), "2.30.0");
        assert_eq!(normalize("libxml2-2.12.0"), "2.12.0");
    }

    #[test]
    fn normalize_preserves_openssh_portable_suffix() {
        assert_eq!(normalize("10.3p1"), "10.3p1");
        assert_eq!(normalize("9.9p2"), "9.9p2");
        assert_eq!(normalize("v10.3p1"), "10.3p1");
        assert_eq!(normalize("openssh-10.3p1"), "10.3p1");
        assert_eq!(normalize("xp1"), "1");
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

    proptest! {
        #[test]
        fn parse_then_render_round_trips(raw in "(\\PC|[0-9._v-]){0,16}") {
            if let Some((t, dotted)) = TagTemplate::parse(&raw) {
                prop_assert_eq!(t.render(&dotted), raw.clone());
            }
            let _ = normalize(&raw);
        }
    }
}
