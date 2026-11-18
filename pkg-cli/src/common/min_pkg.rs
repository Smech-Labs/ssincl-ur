//! A repo's floor on the pkg that plans from it: `"min_pkg": "x.y.z"` in its
//! pins file. See docs/design/manifest-schema.md, "A floor on pkg".

/// `x.y.z`; the parser is shared with the producer that derives floors.
pub use pkg_format::floor::Version as PkgVersion;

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
