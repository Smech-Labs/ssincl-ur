//! A repo's floor on the pkg that plans from it: `"min_pkg": "x.y.z"` in its
//! pins file. See docs/design/manifest-schema.md, "A floor on pkg".

use std::fmt;

/// `x.y.z`, compared numerically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PkgVersion(pub u64, pub u64, pub u64);

impl fmt::Display for PkgVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl PkgVersion {
    /// Exactly `x.y.z`: three decimal integers, no leading zeros, nothing
    /// else. What a producer writes as a floor.
    pub fn parse_floor(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let mut next = || {
            let p = parts.next()?;
            let canonical = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && (p == "0" || !p.starts_with('0'));
            canonical.then(|| p.parse().ok()).flatten()
        };
        let v = Self(next()?, next()?, next()?);
        parts.next().is_none().then_some(v)
    }

    /// The first three components of a release or build version: `1.0.6`,
    /// `1.0.6-12-g1a2b3c4` and a package version `1.0.6` all give 1.0.6.
    pub fn parse_leading(s: &str) -> Option<Self> {
        Self::parse_floor(s.split(['-', '+', '~']).next()?)
    }
}

/// This pkg's own version. One that does not parse counts as below every
/// floor.
pub fn running() -> PkgVersion {
    PkgVersion::parse_leading(version_stamp::VERSION).unwrap_or(PkgVersion(0, 0, 0))
}

/// `min_pkg` from a parsed pins file: `Ok(None)` when absent, `Err` saying
/// why when present but not `x.y.z`.
pub fn of_pin_file(doc: &serde_json::Value) -> Result<Option<PkgVersion>, String> {
    let Some(v) = doc.get("min_pkg") else {
        return Ok(None);
    };
    v.as_str()
        .and_then(PkgVersion::parse_floor)
        .map(Some)
        .ok_or_else(|| format!("min_pkg {v} in its pins file is not a version x.y.z"))
}

/// [`of_pin_file`] from bytes; bytes that are not JSON state no floor (the
/// pins parser refuses them on its own).
pub fn of_pin_bytes(bytes: &[u8]) -> Result<Option<PkgVersion>, String> {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(doc) => of_pin_file(&doc),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_floor_is_exactly_three_canonical_integers() {
        assert_eq!(PkgVersion::parse_floor("1.1.0"), Some(PkgVersion(1, 1, 0)));
        assert_eq!(PkgVersion::parse_floor("0.0.0"), Some(PkgVersion(0, 0, 0)));
        assert_eq!(PkgVersion::parse_floor("10.20.30"), Some(PkgVersion(10, 20, 30)));
        for bad in ["", "1", "1.1", "1.1.0.0", "1.1.0-1", "01.1.0", "1.01.0", "1.1.x", "1..0", " 1.1.0", "+1.1.0", "1.1.99999999999999999999"] {
            assert_eq!(PkgVersion::parse_floor(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_running_version_counts_by_its_first_three_components() {
        assert_eq!(PkgVersion::parse_leading("1.0.6"), Some(PkgVersion(1, 0, 6)));
        assert_eq!(PkgVersion::parse_leading("1.0.6-12-g1a2b3c4"), Some(PkgVersion(1, 0, 6)));
        assert_eq!(PkgVersion::parse_leading("1.0.6+dirty"), Some(PkgVersion(1, 0, 6)));
        assert_eq!(PkgVersion::parse_leading("g1a2b3c4"), None);
        assert!(PkgVersion(1, 0, 10) > PkgVersion(1, 0, 9), "numeric, not lexical");
        assert!(PkgVersion(1, 1, 0) > PkgVersion(1, 0, 99));
    }

    #[test]
    fn a_pins_file_without_min_pkg_states_no_floor_and_a_bad_one_is_refused() {
        assert_eq!(of_pin_bytes(br#"{"pins":{}}"#), Ok(None));
        assert_eq!(of_pin_bytes(b"junk"), Ok(None));
        assert_eq!(of_pin_bytes(br#"{"pins":{},"min_pkg":"1.1.0"}"#), Ok(Some(PkgVersion(1, 1, 0))));
        for bad in [r#""1.1""#, r#""1.1.0-1""#, "110", "null", r#"["1.1.0"]"#] {
            let doc = format!(r#"{{"pins":{{}},"min_pkg":{bad}}}"#);
            let err = of_pin_bytes(doc.as_bytes()).expect_err(bad);
            assert!(err.contains("not a version x.y.z"), "{err}");
        }
    }
}
