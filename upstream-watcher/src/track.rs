//! Version-track constraint: a templatable filter that decides
//! whether an observed upstream version belongs to the series a
//! recipe follows.
//!
//! The motivating case is a stable/development split where the
//! highest version upstream is a development release: GnuPG ships
//! stable on even minors (2.4.x) and development on odd minors
//! (2.5.x -> 2.6), but release-monitoring.org reports 2.5.20 as the
//! latest. A recipe pinned to stable carries `track = "{int}.{even}"`
//! and the watcher skips the development bump instead of proposing
//! it.
//!
//! A template is dot-separated segments, each constraining one
//! leading component of the observed (dotted, tag-prefix-stripped)
//! version. Trailing components past the template are unconstrained.
//!
//!   - `{int}`  -- any non-negative integer
//!   - `{even}` -- any even integer
//!   - `{odd}`  -- any odd integer
//!   - a literal integer (e.g. `2`) -- must equal that component
//!
//! `{int}.{even}` accepts 2.4.9 and 10.0.1, rejects 2.5.20 and
//! 3.1; `2.{even}` additionally pins the major to 2.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(u64),
    AnyInt,
    Even,
    Odd,
}

/// A parsed version-track template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    segs: Vec<Seg>,
}

impl Track {
    /// Parse a template string. The `Err` is a human-readable reason
    /// (the caller wraps it with file context).
    pub fn parse(template: &str) -> Result<Self, String> {
        if template.is_empty() {
            return Err("track template is empty".into());
        }
        let segs = template
            .split('.')
            .map(Seg::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { segs })
    }

    /// A track that pins only the major component of `version`,
    /// derived from a recipe's current version. `3.5.6` yields a
    /// track that accepts `3.x.y` and rejects `4.0.0`, so an
    /// on-demand bump stays on the current major series instead of
    /// jumping to a new one (the openssl 3.x -> 4.x ABI overshoot
    /// that cascades a world rebuild). Returns `None` when `version`
    /// has no leading numeric component to pin.
    pub fn pin_major(version: &str) -> Option<Track> {
        let dotted = crate::version::normalize(version);
        let major = dotted.split('.').next()?.parse::<u64>().ok()?;
        Some(Track {
            segs: vec![Seg::Lit(major)],
        })
    }

    /// Does `raw` (a tag or version as observed upstream) fall on
    /// this track? The tag prefix and separator are normalized away
    /// first (`v2.4.9` -> `2.4.9`, `R_2_8_1` -> `2.8.1`), then each
    /// template segment is checked against the matching dotted
    /// component. A version with fewer numeric components than the
    /// template, or a non-numeric component where one is required,
    /// does not match.
    pub fn matches(&self, raw: &str) -> bool {
        let dotted = crate::version::normalize(raw);
        let mut components = dotted.split('.');
        for seg in &self.segs {
            let Some(part) = components.next() else {
                return false;
            };
            let Ok(n) = part.parse::<u64>() else {
                return false;
            };
            if !seg.accepts(n) {
                return false;
            }
        }
        true
    }
}

impl Seg {
    fn parse(part: &str) -> Result<Self, String> {
        match part {
            "{int}" => Ok(Seg::AnyInt),
            "{even}" => Ok(Seg::Even),
            "{odd}" => Ok(Seg::Odd),
            _ => part.parse::<u64>().map(Seg::Lit).map_err(|_| {
                format!(
                    "track segment {part:?} is not an integer or one of {{int}} {{even}} {{odd}}"
                )
            }),
        }
    }

    fn accepts(&self, n: u64) -> bool {
        match self {
            Seg::Lit(v) => n == *v,
            Seg::AnyInt => true,
            Seg::Even => n % 2 == 0,
            Seg::Odd => n % 2 == 1,
        }
    }
}

impl fmt::Display for Seg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Seg::Lit(v) => write!(f, "{v}"),
            Seg::AnyInt => f.write_str("{int}"),
            Seg::Even => f.write_str("{even}"),
            Seg::Odd => f.write_str("{odd}"),
        }
    }
}

impl fmt::Display for Track {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, seg) in self.segs.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{seg}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_minor_track_splits_gnupg_stable_from_dev() {
        let t = Track::parse("{int}.{even}").unwrap();
        assert!(t.matches("2.4.9"), "stable");
        assert!(!t.matches("2.5.20"), "development");
        // The major floats: a different stable line still matches.
        assert!(t.matches("10.0.1"));
        assert!(!t.matches("3.1"));
    }

    #[test]
    fn odd_minor_track() {
        let t = Track::parse("{int}.{odd}").unwrap();
        assert!(t.matches("2.5.20"));
        assert!(!t.matches("2.4.9"));
    }

    #[test]
    fn literal_segments_pin_a_specific_series() {
        let t = Track::parse("2.4").unwrap();
        assert!(t.matches("2.4.9"));
        assert!(t.matches("2.4"));
        assert!(!t.matches("2.5.0"));
        assert!(!t.matches("3.4.0"));
    }

    #[test]
    fn mixed_literal_and_placeholder() {
        let t = Track::parse("2.{even}").unwrap();
        assert!(t.matches("2.4.9"));
        assert!(t.matches("2.6.0"));
        assert!(!t.matches("2.5.0"));
        assert!(!t.matches("4.4.0"));
    }

    #[test]
    fn trailing_components_past_the_template_are_unconstrained() {
        let t = Track::parse("{int}").unwrap();
        assert!(t.matches("5"));
        assert!(t.matches("5.99.99-anything"));
    }

    #[test]
    fn tag_prefix_and_underscore_separator_are_normalized_first() {
        let t = Track::parse("{int}.{even}").unwrap();
        assert!(t.matches("v2.4.9"));
        assert!(t.matches("openssl-4.0.0"));
        assert!(t.matches("libnl3_12_0")); // 3.12.0 -> minor 12 even
        assert!(!t.matches("R_2_5_0")); // 2.5.0 -> minor 5 odd
    }

    #[test]
    fn version_shorter_than_template_does_not_match() {
        let t = Track::parse("{int}.{even}").unwrap();
        assert!(!t.matches("2"));
        assert!(!t.matches("v7"));
    }

    #[test]
    fn non_numeric_component_does_not_match() {
        let t = Track::parse("{int}.{int}").unwrap();
        // normalize leaves a versionless tail alone; "2.x" has a
        // non-numeric minor.
        assert!(!t.matches("2.x"));
    }

    #[test]
    fn pin_major_keeps_same_major_rejects_jump() {
        let t = Track::pin_major("3.5.6").unwrap();
        assert!(t.matches("3.6.2"), "in-major fix");
        assert!(t.matches("3.99.0"), "any 3.x minor");
        assert!(!t.matches("4.0.1"), "major jump blocked");
        assert!(!t.matches("2.9.9"), "older major blocked");
    }

    #[test]
    fn pin_major_normalizes_tag_prefix() {
        let t = Track::pin_major("openssl-3.5.6").unwrap();
        assert!(t.matches("openssl-3.6.0"));
        assert!(!t.matches("openssl-4.0.0"));
        // round-trips through Display as a bare major literal
        assert_eq!(t.to_string(), "3");
    }

    #[test]
    fn pin_major_none_without_leading_number() {
        assert!(Track::pin_major("").is_none());
        assert!(Track::pin_major("rolling").is_none());
    }

    #[test]
    fn empty_template_is_rejected() {
        assert!(Track::parse("").is_err());
    }

    #[test]
    fn unknown_placeholder_is_rejected() {
        let err = Track::parse("{int}.{prime}").unwrap_err();
        assert!(err.contains("{prime}"), "{err}");
    }

    #[test]
    fn negative_or_garbage_segment_is_rejected() {
        assert!(Track::parse("2.-1").is_err());
        assert!(Track::parse("2.").is_err());
    }

    #[test]
    fn display_roundtrips() {
        for s in ["{int}.{even}", "2.{odd}", "2.4.6", "{int}"] {
            assert_eq!(Track::parse(s).unwrap().to_string(), s);
        }
    }
}
