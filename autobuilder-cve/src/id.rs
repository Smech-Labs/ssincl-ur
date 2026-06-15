//! ULID-backed newtype id for `cve_groups` rows (also used as the
//! scan id, since a scan resolves to exactly one group/sentinel row).
//!
//! Stored as TEXT (canonical 26-char Crockford base32), matching
//! designer + license-mcp so a tool sweeping all three journals sees one
//! id encoding.

use std::fmt;

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

/// Identifier for a row in `cve_groups`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GroupId(String);

impl GroupId {
    /// Mint a fresh id.
    pub fn new() -> Self {
        Self(Ulid::new().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for GroupId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for GroupId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for GroupId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl ToSql for GroupId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
    }
}

impl FromSql for GroupId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str().map_err(|_| FromSqlError::InvalidType)?;
        Ok(GroupId(s.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_id_roundtrips() {
        let id = GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(id.as_str(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(id.to_string(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(GroupId::from(String::from("zz")).as_str(), "zz");
        match id.to_sql().unwrap() {
            ToSqlOutput::Borrowed(ValueRef::Text(b)) => {
                assert_eq!(b, b"01ARZ3NDEKTSV4RRFFQ69G5FAV");
            }
            other => panic!("expected borrowed text, got {other:?}"),
        }
        assert_eq!(
            GroupId::column_result(ValueRef::Text(b"abc")).unwrap().as_str(),
            "abc"
        );
        assert!(GroupId::column_result(ValueRef::Integer(7)).is_err());
        assert_eq!(GroupId::new().as_str().len(), 26);
        assert_ne!(GroupId::new(), GroupId::new());
    }

    #[test]
    fn group_id_serde_is_transparent() {
        let id = GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"");
        let back: GroupId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }
}
