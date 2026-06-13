//! ULID-backed newtype ids for journal rows.
//!
//! Two ids today: [`PatternId`] for `patterns` rows and
//! [`PatternEventId`] for `pattern_events` rows. Future tables
//! (scans, unknowns) get their own newtypes here as they land.
//!
//! Storing ULIDs as TEXT (canonical 26-char Crockford-base32)
//! matches designer's convention and keeps the journal
//! human-greppable.

use std::fmt;

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use ulid::Ulid;

/// Identifier for a row in the `patterns` table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PatternId(String);

impl PatternId {
    /// Mint a fresh id.
    pub fn new() -> Self {
        Self(Ulid::new().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for PatternId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PatternId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for PatternId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for PatternId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl ToSql for PatternId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
    }
}

impl FromSql for PatternId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
        Ok(PatternId(s.to_string()))
    }
}

/// Identifier for a row in the `pattern_events` table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PatternEventId(String);

impl PatternEventId {
    pub fn new() -> Self {
        Self(Ulid::new().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for PatternEventId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PatternEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl ToSql for PatternEventId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
    }
}

impl FromSql for PatternEventId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
        Ok(PatternEventId(s.to_string()))
    }
}

/// Identifier for a row in the `scans` table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScanId(String);

impl ScanId {
    pub fn new() -> Self {
        Self(Ulid::new().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ScanId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ScanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ScanId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl ToSql for ScanId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
    }
}

impl FromSql for ScanId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
        Ok(ScanId(s.to_string()))
    }
}

/// Identifier for a row in the `unknowns` table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnknownId(String);

impl UnknownId {
    pub fn new() -> Self {
        Self(Ulid::new().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for UnknownId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for UnknownId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for UnknownId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl ToSql for UnknownId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
    }
}

impl FromSql for UnknownId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
        Ok(UnknownId(s.to_string()))
    }
}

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
