//! Version-track constraint: a per-recipe Lua predicate that decides
//! whether an observed upstream version belongs to the series a recipe
//! follows.
//!
//! The predicate is a Lua snippet (see [`crate::lua`]) evaluated against a
//! `v` table built from the observed version. It returns a boolean -- true
//! keeps the bump, false skips it as off-track.
//!
//!   - `return v.major == 21`                   -- stay on LLVM 21
//!   - `return v.major == 7 and v.minor == 0`   -- stay on the 7.0 line
//!   - `return v.minor % 2 == 0`                -- GnuPG stable-on-even-minor
//!   - `return v.major == pkgversion("llvm").major` -- follow published LLVM

use std::fmt;

/// A per-recipe version-track predicate: a validated Lua snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    src: String,
    refs: Vec<String>,
}

impl Track {
    /// Validate a predicate snippet (syntax-checked, not run). The `Err` is
    /// a human-readable reason (the caller wraps it with file context).
    pub fn parse(src: &str) -> Result<Self, String> {
        let src = src.trim();
        crate::lua::validate(src).map_err(|e| format!("track predicate {src:?}: {e}"))?;
        let refs = crate::lua::pkg_refs(src).map_err(|e| format!("track predicate {src:?}: {e}"))?;
        Ok(Self {
            src: src.to_string(),
            refs,
        })
    }

    /// A track that pins only the major component of `version`, derived
    /// from a recipe's current version. `3.5.6` yields `return v.major ==
    /// 3`, which accepts `3.x.y` and rejects `4.0.0`. Returns `None` when
    /// `version` has no leading numeric component to pin.
    pub fn pin_major(version: &str) -> Option<Track> {
        let dotted = crate::normalize(version);
        let major = dotted.split('.').next()?.parse::<u64>().ok()?;
        Some(Track {
            src: format!("return v.major == {major}"),
            refs: Vec::new(),
        })
    }

    /// Does `raw` (a tag or version as observed upstream) fall on this
    /// track? The tag prefix and separator are normalized away first, the
    /// `v` table is built, and the predicate is evaluated.
    pub fn matches(&self, raw: &str) -> Result<bool, String> {
        crate::lua::eval_predicate(&self.src, raw)
    }

    /// [`Track::matches`] with `pkgversion` bound to `published` (recipe
    /// name -> its published version, or why there is none).
    pub fn matches_with(&self, raw: &str, published: &dyn Fn(&str) -> Result<String, String>) -> Result<bool, String> {
        crate::lua::eval_predicate_with(&self.src, raw, published)
    }

    /// The recipes this predicate reads through `pkgversion`.
    pub fn references(&self) -> &[String] {
        &self.refs
    }

    /// The predicate source, for persistence.
    pub fn as_str(&self) -> &str {
        &self.src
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
        assert!(t.matches("libnl3_12_0").unwrap());
        assert!(!t.matches("R_2_5_0").unwrap());
    }

    #[test]
    fn pin_major_derives_from_current_version() {
        let t = Track::pin_major("3.5.6").unwrap();
        assert_eq!(t.as_str(), "return v.major == 3");
        assert!(t.matches("3.9.9").unwrap());
        assert!(!t.matches("4.0.0").unwrap());
        assert!(Track::pin_major("nodigits").is_none());
        assert_eq!(Track::pin_major("v3.1").unwrap().as_str(), "return v.major == 3");
        assert!(Track::pin_major("99999999999999999999.1").is_none());
    }

    #[test]
    fn a_track_follows_another_recipe_and_names_it() {
        let t = Track::parse("return v.major == pkgversion(\"llvm\").major").unwrap();
        assert_eq!(t.references(), ["llvm".to_string()]);
        let llvm = |n: &str| if n == "llvm" { Ok("21.1.8".to_string()) } else { Err("unknown".to_string()) };
        assert!(t.matches_with("21.1.9", &llvm).unwrap());
        assert!(!t.matches_with("23.1.2", &llvm).unwrap());
        assert!(t.matches("21.1.9").is_err(), "no published versions bound");
        assert!(Track::parse("return v.major == pkgversion(n).major").is_err());
        assert!(Track::pin_major("3.1").unwrap().references().is_empty());
    }

    #[test]
    fn parse_refuses_bad_snippets_and_display_is_the_source() {
        assert!(Track::parse("return v.major ==").is_err());
        assert!(Track::parse("  ").is_err());
        let t = Track::parse(" return v.major == 3 ").unwrap();
        assert_eq!(t.to_string(), t.as_str());
        assert_eq!(t.as_str(), "return v.major == 3");
    }
}
