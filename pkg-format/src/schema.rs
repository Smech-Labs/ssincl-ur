//! Manifest schema versioning: the line-1 declaration, the range a build
//! reads, and the derivation that ties a schema to content. The contract is
//! `docs/design/manifest-schema.md`.

use crate::{Error, Manifest};

/// Newest schema this build reads and writes.
pub const SCHEMA: u32 = 1;

/// Oldest schema accepted from a repo. Installed records are read down to 1
/// whatever this says; see [`crate::parse_installed`].
pub const SCHEMA_MIN: u32 = 1;

const PREFIX: &[u8] = b"schema = ";

/// The lowest schema that can express what a manifest contains. This is the
/// feature table of `docs/design/manifest-schema.md`: a feature's first schema
/// goes here, keyed on the feature being *used*, never on it being known.
pub fn derive(_m: &Manifest) -> u32 {
    1
}

/// The schema a manifest's bytes declare, read off line 1 without parsing
/// anything else. No `schema = ` prefix at byte 0 means schema 1.
pub fn declared(bytes: &[u8]) -> Result<u32, Error> {
    let Some(rest) = bytes.strip_prefix(PREFIX) else {
        return Ok(1);
    };
    let bad = |why: &str| Error::InvalidSchemaLine(why.to_string());
    let end = rest
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| bad("line 1 has no newline"))?;
    let digits = &rest[..end];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(bad("the value must be a decimal integer"));
    }
    if digits[0] == b'0' {
        return Err(bad("the value must have no leading zero"));
    }
    let n: u32 = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("the value does not fit in 32 bits"))?;
    if n < 2 {
        return Err(bad("schema 1 is spelled by omitting the line"));
    }
    Ok(n)
}

/// The canonical line 1 for `schema`, or nothing for schema 1.
pub(crate) fn line(schema: u32) -> Option<String> {
    (schema >= 2).then(|| format!("schema = {schema}\n\n"))
}

/// What a reader accepts and how it derives. A seam, not a knob: the public
/// entry points use [`REPO`] or [`INSTALLED`]; tests use other bounds and a
/// stand-in derivation to exercise schemas nothing derives yet.
#[derive(Clone, Copy)]
pub(crate) struct Rules {
    pub min: u32,
    pub max: u32,
    pub derive: fn(&Manifest) -> u32,
}

pub(crate) const REPO: Rules = Rules { min: SCHEMA_MIN, max: SCHEMA, derive };

pub(crate) const INSTALLED: Rules = Rules { min: 1, max: SCHEMA, derive };

impl Rules {
    pub(crate) fn check_range(&self, found: u32) -> Result<(), Error> {
        if found > self.max {
            return Err(Error::SchemaTooNew { found, supported: self.max });
        }
        if found < self.min {
            return Err(Error::SchemaRetired { found, min: self.min });
        }
        Ok(())
    }

    pub(crate) fn check_declared(&self, declared: u32, m: &Manifest) -> Result<(), Error> {
        let derived = (self.derive)(m);
        if declared != derived {
            return Err(Error::SchemaMismatch { declared, derived });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(bytes: &[u8]) -> String {
        match declared(bytes) {
            Err(Error::InvalidSchemaLine(why)) => why,
            other => panic!("{:?}: want InvalidSchemaLine, got {other:?}", String::from_utf8_lossy(bytes)),
        }
    }

    #[test]
    fn no_line_is_schema_1() {
        assert_eq!(declared(b"[package]\nname = \"a\"\n").unwrap(), 1);
        assert_eq!(declared(b"").unwrap(), 1);
    }

    #[test]
    fn line_1_declares_the_schema() {
        assert_eq!(declared(b"schema = 2\n\n[package]\n").unwrap(), 2);
        assert_eq!(declared(b"schema = 4294967295\n").unwrap(), u32::MAX);
    }

    // Only byte 0 counts: anything else is schema 1 here, and the strict parse
    // then refuses the misplaced key.
    #[test]
    fn a_line_that_is_not_at_byte_0_is_not_a_declaration() {
        assert_eq!(declared(b" schema = 2\n").unwrap(), 1);
        assert_eq!(declared(b"# c\nschema = 2\n").unwrap(), 1);
        assert_eq!(declared(b"schema=2\n").unwrap(), 1);
    }

    #[test]
    fn a_malformed_line_1_is_refused() {
        assert!(invalid(b"schema = 1\n").contains("omitting"));
        assert!(invalid(b"schema = 0\n").contains("leading zero"));
        assert!(invalid(b"schema = 02\n").contains("leading zero"));
        assert!(invalid(b"schema = \n").contains("decimal"));
        assert!(invalid(b"schema = 2 \n").contains("decimal"));
        assert!(invalid(b"schema = -2\n").contains("decimal"));
        assert!(invalid(b"schema = \"2\"\n").contains("decimal"));
        assert!(invalid(b"schema = 2").contains("newline"));
        assert!(invalid(b"schema = 4294967296\n").contains("32 bits"));
    }

    #[test]
    fn line_omits_schema_1_and_spells_the_rest() {
        assert_eq!(line(1), None);
        assert_eq!(line(2).as_deref(), Some("schema = 2\n\n"));
        assert_eq!(line(17).as_deref(), Some("schema = 17\n\n"));
    }

    #[test]
    fn every_line_written_reads_back() {
        for n in [2, 3, 10, 99, u32::MAX] {
            assert_eq!(declared(line(n).unwrap().as_bytes()).unwrap(), n);
        }
    }

    #[test]
    fn range_is_inclusive_at_both_ends() {
        let r = Rules { min: 2, max: 4, derive };
        assert_eq!(r.check_range(1), Err(Error::SchemaRetired { found: 1, min: 2 }));
        assert_eq!(r.check_range(2), Ok(()));
        assert_eq!(r.check_range(4), Ok(()));
        assert_eq!(r.check_range(5), Err(Error::SchemaTooNew { found: 5, supported: 4 }));
    }

    #[test]
    fn the_shipped_rules_read_today_and_nothing_newer() {
        assert_eq!(REPO.check_range(1), Ok(()));
        assert_eq!(REPO.check_range(2), Err(Error::SchemaTooNew { found: 2, supported: SCHEMA }));
        assert_eq!(INSTALLED.min, 1, "installed records are read at every schema, forever");
        assert_eq!(INSTALLED.max, REPO.max);
    }

    #[test]
    fn declared_must_equal_derived_both_ways() {
        let m = crate::tests_support::minimal();
        let two = Rules { min: 1, max: 3, derive: |_| 2 };
        assert_eq!(two.check_declared(2, &m), Ok(()));
        assert_eq!(two.check_declared(1, &m), Err(Error::SchemaMismatch { declared: 1, derived: 2 }));
        assert_eq!(two.check_declared(3, &m), Err(Error::SchemaMismatch { declared: 3, derived: 2 }));
    }

    fn canonical(m: &Manifest) -> Vec<u8> {
        crate::canonical::canonical_bytes(m)
    }

    fn with_line(n: u32, body: &[u8]) -> Vec<u8> {
        [line(n).unwrap().as_bytes(), body].concat()
    }

    const TWO: Rules = Rules { min: 1, max: 2, derive: |_| 2 };

    #[test]
    fn a_schema_1_manifest_is_written_without_a_line() {
        let bytes = canonical(&crate::tests_support::minimal());
        assert!(bytes.starts_with(b"[package]\n"), "{}", String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn a_newer_schema_is_too_new_through_every_entry_point() {
        let mut future = with_line(2, &canonical(&crate::tests_support::minimal()));
        future.extend_from_slice(b"\n[capabilities]\nfile = \"cap_net_raw+ep\"\n");
        let want = || Err(Error::SchemaTooNew { found: 2, supported: SCHEMA });
        assert_eq!(crate::parse(&future), want());
        assert_eq!(crate::parse_installed(&future), want());
        assert_eq!(crate::parse_head(&future, &|_| true), want());
    }

    // A future format need not be TOML; line 1 is all that is read.
    #[test]
    fn a_newer_schema_is_recognised_whatever_follows_line_1() {
        let future = with_line(9, b"\x00\xff not toml, not utf-8");
        assert_eq!(crate::parse(&future), Err(Error::SchemaTooNew { found: 9, supported: SCHEMA }));
    }

    #[test]
    fn a_schema_2_manifest_round_trips_under_schema_2_rules() {
        let m = crate::tests_support::minimal();
        let bytes = crate::canonical::canonical_bytes_with(&m, TWO.derive);
        assert!(bytes.starts_with(b"schema = 2\n\n[package]\n"), "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(bytes, with_line(2, &canonical(&m)), "line 1 is the only difference");
        assert_eq!(crate::parse::parse(&bytes, TWO), Ok(m));
    }

    #[test]
    fn line_1_must_match_the_content() {
        let m = crate::tests_support::minimal();
        let bare = canonical(&m);
        assert_eq!(
            crate::parse::parse(&bare, TWO),
            Err(Error::SchemaMismatch { declared: 1, derived: 2 }),
            "content that needs schema 2 cannot omit the line"
        );
        let three = Rules { max: 3, ..TWO };
        assert_eq!(
            crate::parse::parse(&with_line(3, &bare), three),
            Err(Error::SchemaMismatch { declared: 3, derived: 2 }),
            "nor declare more than it needs"
        );
    }

    #[test]
    fn a_retired_schema_is_refused_from_a_repo() {
        let bytes = canonical(&crate::tests_support::minimal());
        let floor = Rules { min: 2, ..TWO };
        assert_eq!(crate::parse::parse(&bytes, floor), Err(Error::SchemaRetired { found: 1, min: 2 }));
    }

    #[test]
    fn a_declaration_off_line_1_is_refused_as_misplaced() {
        let bare = canonical(&crate::tests_support::minimal());
        for prefix in [&b" schema = 2\n"[..], b"# note\nschema = 2\n", b"\nschema = 2\n", b"schema=2\n"] {
            let got = crate::parse(&[prefix, &bare].concat());
            assert!(
                matches!(&got, Err(Error::InvalidSchemaLine(why)) if why.contains("first line")),
                "{:?}: {got:?}",
                String::from_utf8_lossy(prefix)
            );
        }
    }

    #[test]
    fn nothing_derives_above_1_yet() {
        assert_eq!(derive(&crate::tests_support::minimal()), 1);
    }
}
