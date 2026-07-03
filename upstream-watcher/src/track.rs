//! Version-track constraint: a per-recipe Lua predicate that decides
//! whether an observed upstream version belongs to the series a recipe
//! follows.
//!
//! The predicate is a Lua snippet (see [`crate::lua`]) evaluated against
//! a `v` table built from the observed version: `v.major`, `v.minor`,
//! `v.patch`, the `v[1..n]` component array, and `v.raw`. It returns a
//! boolean -- true keeps the bump, false skips it as off-track.
//!
//! The common case pins a series:
//!
//!   - `return v.major == 21`        -- stay on LLVM 21
//!   - `return v.major == 7 and v.minor == 0`  -- stay on the 7.0 line
//!
//! and the escape-hatch case expresses real logic a template could not:
//!
//!   - `return v.minor % 2 == 0`     -- GnuPG stable-on-even-minor,
//!     where release-monitoring.org reports the odd-minor development
//!     release as latest and a stable recipe must skip it.
//!
//! There is deliberately no bespoke mini-language: the observed tag is
//! normalized (v-strip, `_`-to-`.`) before the `v` table is built, and
//! everything else is Lua.

use std::fmt;

/// A per-recipe version-track predicate: a validated Lua snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    src: String,
}

impl Track {
    /// Validate a predicate snippet (syntax-checked, not run). The
    /// `Err` is a human-readable reason (the caller wraps it with file
    /// context).
    pub fn parse(src: &str) -> Result<Self, String> {
        let src = src.trim();
        crate::lua::validate(src).map_err(|e| format!("track predicate {src:?}: {e}"))?;
        Ok(Self {
            src: src.to_string(),
        })
    }

    /// A track that pins only the major component of `version`,
    /// derived from a recipe's current version. `3.5.6` yields
    /// `return v.major == 3`, which accepts `3.x.y` and rejects
    /// `4.0.0`, so an on-demand bump stays on the current major series
    /// instead of jumping to a new one (the openssl 3.x -> 4.x ABI
    /// overshoot that cascades a world rebuild). Returns `None` when
    /// `version` has no leading numeric component to pin.
    pub fn pin_major(version: &str) -> Option<Track> {
        let dotted = crate::version::normalize(version);
        let major = dotted.split('.').next()?.parse::<u64>().ok()?;
        Some(Track {
            src: format!("return v.major == {major}"),
        })
    }

    /// Does `raw` (a tag or version as observed upstream) fall on this
    /// track? The tag prefix and separator are normalized away first
    /// (`v2.4.9` -> `2.4.9`, `R_2_8_1` -> `2.8.1`), the `v` table is
    /// built, and the predicate is evaluated. `Ok(true)`/`Ok(false)` is
    /// on/off track; `Err` is a predicate error (a snippet that raises,
    /// loops past the instruction cap, or returns no value), surfaced as
    /// a poll error rather than a silent skip.
    pub fn matches(&self, raw: &str) -> Result<bool, String> {
        crate::lua::eval_predicate(&self.src, raw)
    }
}

impl fmt::Display for Track {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.src)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_minor_predicate_splits_gnupg_stable_from_dev() {
        let t = Track::parse("return v.minor % 2 == 0").unwrap();
        assert!(t.matches("2.4.9").unwrap(), "stable");
        assert!(!t.matches("2.5.20").unwrap(), "development");
        // The major floats: a different stable line still matches.
        assert!(t.matches("10.0.1").unwrap());
        assert!(!t.matches("3.1").unwrap());
    }

    #[test]
    fn major_pin_predicate() {
        let t = Track::parse("return v.major == 21").unwrap();
        assert!(t.matches("21.1.8").unwrap());
        assert!(!t.matches("22.1.8").unwrap());
    }

    #[test]
    fn major_minor_pin_predicate() {
        let t = Track::parse("return v.major == 7 and v.minor == 0").unwrap();
        assert!(t.matches("7.0.14").unwrap());
        assert!(!t.matches("7.1.2").unwrap());
        assert!(!t.matches("8.0.0").unwrap());
    }

    #[test]
    fn tag_prefix_and_underscore_separator_are_normalized_first() {
        let t = Track::parse("return v.minor % 2 == 0").unwrap();
        assert!(t.matches("v2.4.9").unwrap());
        assert!(t.matches("openssl-4.0.0").unwrap());
        assert!(t.matches("libnl3_12_0").unwrap()); // 3.12.0 -> minor 12 even
        assert!(!t.matches("R_2_5_0").unwrap()); // 2.5.0 -> minor 5 odd
    }

    #[test]
    fn missing_component_is_nil_and_the_predicate_decides() {
        // A guarded predicate treats a too-short version as off-track
        // rather than erroring.
        let t = Track::parse("return v.minor ~= nil and v.minor % 2 == 0").unwrap();
        assert!(!t.matches("2").unwrap());
        assert!(t.matches("2.4").unwrap());
    }

    #[test]
    fn pin_major_keeps_same_major_rejects_jump() {
        let t = Track::pin_major("3.5.6").unwrap();
        assert!(t.matches("3.6.2").unwrap(), "in-major fix");
        assert!(t.matches("3.99.0").unwrap(), "any 3.x minor");
        assert!(!t.matches("4.0.1").unwrap(), "major jump blocked");
        assert!(!t.matches("2.9.9").unwrap(), "older major blocked");
    }

    #[test]
    fn pin_major_normalizes_tag_prefix_and_renders_as_lua() {
        let t = Track::pin_major("openssl-3.5.6").unwrap();
        assert!(t.matches("openssl-3.6.0").unwrap());
        assert!(!t.matches("openssl-4.0.0").unwrap());
        assert_eq!(t.to_string(), "return v.major == 3");
    }

    #[test]
    fn pin_major_none_without_leading_number() {
        assert!(Track::pin_major("").is_none());
        assert!(Track::pin_major("rolling").is_none());
    }

    #[test]
    fn empty_predicate_is_rejected() {
        assert!(Track::parse("").is_err());
    }

    #[test]
    fn syntax_error_predicate_is_rejected() {
        let err = Track::parse("return v.major ==").unwrap_err();
        assert!(err.contains("track predicate"), "{err}");
    }

    #[test]
    fn display_roundtrips() {
        for s in [
            "return v.minor % 2 == 0",
            "return v.major == 2",
            "return v.major == 2 and v.minor == 4",
        ] {
            assert_eq!(Track::parse(s).unwrap().to_string(), s);
        }
    }
}
