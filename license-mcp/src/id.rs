//! ULID-backed newtype ids for journal rows: one per table
//! (`patterns`, `pattern_events`, `scans`, `unknowns`).
//!
//! Storing ULIDs as TEXT (canonical 26-char Crockford-base32)
//! matches designer's convention and keeps the journal
//! human-greppable.

use std::fmt;

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use ulid::Ulid;

macro_rules! ulid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Mint a fresh id.
            pub fn new() -> Self {
                Self(Ulid::new().to_string())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self(s.to_string())
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self(s)
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
                Ok(Self(s.to_string()))
            }
        }
    };
}

ulid_id!(
    /// Identifier for a row in the `patterns` table.
    PatternId
);
ulid_id!(
    /// Identifier for a row in the `pattern_events` table.
    PatternEventId
);
ulid_id!(
    /// Identifier for a row in the `scans` table.
    ScanId
);
ulid_id!(
    /// Identifier for a row in the `unknowns` table.
    UnknownId
);

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::types::{ToSqlOutput, ValueRef};

    // Each newtype is a thin TEXT wrapper; the round-trips below pin
    // as_str / Display / From / ToSql / FromSql so a stubbed body (empty
    // string, a fresh mint, or a swapped value variant) is observable.

    fn tosql_text(out: ToSqlOutput<'_>) -> Vec<u8> {
        match out {
            ToSqlOutput::Borrowed(ValueRef::Text(b)) => b.to_vec(),
            other => panic!("expected borrowed text, got {other:?}"),
        }
    }

    #[test]
    fn pattern_id_roundtrips() {
        let id = PatternId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(id.as_str(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(id.to_string(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(PatternId::from(String::from("zz")).as_str(), "zz");
        assert_eq!(tosql_text(id.to_sql().unwrap()), b"01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(
            PatternId::column_result(ValueRef::Text(b"abc")).unwrap().as_str(),
            "abc"
        );
        assert!(PatternId::column_result(ValueRef::Integer(7)).is_err());
        assert_eq!(PatternId::new().as_str().len(), 26);
    }

    #[test]
    fn pattern_event_id_roundtrips() {
        let id = PatternEventId::new();
        assert_eq!(id.as_str().len(), 26);
        assert_eq!(id.to_string(), id.as_str());
        assert_eq!(tosql_text(id.to_sql().unwrap()), id.as_str().as_bytes());
        assert_eq!(
            PatternEventId::column_result(ValueRef::Text(b"ev")).unwrap().as_str(),
            "ev"
        );
        assert!(PatternEventId::column_result(ValueRef::Integer(1)).is_err());
    }

    #[test]
    fn scan_id_roundtrips() {
        let id = ScanId::from("scan-1");
        assert_eq!(id.as_str(), "scan-1");
        assert_eq!(id.to_string(), "scan-1");
        assert_eq!(tosql_text(id.to_sql().unwrap()), b"scan-1");
        assert_eq!(ScanId::column_result(ValueRef::Text(b"s2")).unwrap().as_str(), "s2");
        assert!(ScanId::column_result(ValueRef::Integer(2)).is_err());
        assert_eq!(ScanId::new().as_str().len(), 26);
    }

    #[test]
    fn every_id_defaults_to_a_fresh_ulid_and_takes_an_owned_string() {
        assert_eq!(PatternId::default().as_str().len(), 26);
        assert_eq!(PatternEventId::default().as_str().len(), 26);
        assert_eq!(ScanId::default().as_str().len(), 26);
        assert_eq!(UnknownId::default().as_str().len(), 26);
        assert_ne!(ScanId::default(), ScanId::default());
        assert_eq!(PatternEventId::from(String::from("e")).as_str(), "e");
        assert_eq!(ScanId::from(String::from("s")).as_str(), "s");
        assert_eq!(UnknownId::from(String::from("u")).as_str(), "u");
    }

    #[test]
    fn unknown_id_roundtrips() {
        let id = UnknownId::from("unk-9");
        assert_eq!(id.as_str(), "unk-9");
        assert_eq!(id.to_string(), "unk-9");
        assert_eq!(tosql_text(id.to_sql().unwrap()), b"unk-9");
        assert_eq!(UnknownId::column_result(ValueRef::Text(b"u2")).unwrap().as_str(), "u2");
        assert!(UnknownId::column_result(ValueRef::Integer(3)).is_err());
        assert_eq!(UnknownId::new().as_str().len(), 26);
    }
}
