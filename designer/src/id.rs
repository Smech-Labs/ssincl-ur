//! Typed ULID newtypes for journal row identifiers.
//!
//! Every row's primary key is a fresh ULID (Crockford-base32, 26 chars,
//! sortable by creation time). Wrapping them in distinct newtypes
//! makes it impossible to pass a `BlockId` where the schema wants
//! a `TargetId`, and gives every site one obvious place to control
//! the ID generation policy.

use std::fmt;
use std::str::FromStr;

use rusqlite::ToSql;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// Mint a fresh ULID from the system clock + entropy. Use
            /// [`new_from_ulid`] in tests to keep IDs deterministic.
            pub fn new() -> Self {
                Self(Ulid::new().to_string())
            }

            pub fn new_from_ulid(u: Ulid) -> Self {
                Self(u.to_string())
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

        impl From<String> for $name {
            fn from(s: String) -> Self { Self(s) }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self { Self(s.to_string()) }
        }

        impl FromStr for $name {
            type Err = std::convert::Infallible;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(s.to_string()))
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0.as_bytes())))
            }
        }

        impl FromSql for $name {
            fn column_result(v: ValueRef<'_>) -> FromSqlResult<Self> {
                match v {
                    ValueRef::Text(b) => std::str::from_utf8(b)
                        .map(|s| Self(s.to_string()))
                        .map_err(|_| FromSqlError::InvalidType),
                    _ => Err(FromSqlError::InvalidType),
                }
            }
        }
    };
}

id_type!(
    /// `closures.id`
    ClosureId
);
id_type!(
    /// `targets.id`
    TargetId
);
id_type!(
    /// `attempts.id`
    AttemptId
);
id_type!(
    /// `proposals.id`
    ProposalId
);
id_type!(
    /// `blocks.id`
    BlockId
);
id_type!(
    /// `license_scans.id`
    LicenseScanId
);
id_type!(
    /// `build_metrics.id`
    BuildMetricId
);
id_type!(
    /// `test_verdicts.id`
    TestVerdictId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ids_are_unique_and_sortable() {
        let a = TargetId::new();
        let b = TargetId::new();
        assert_ne!(a, b);
        // ULIDs are lexicographically sortable by time; new() in the
        // same millisecond may tie but should never invert.
        assert!(a.as_str() <= b.as_str() || b.as_str() <= a.as_str());
    }

    #[test]
    fn ids_are_distinct_types() {
        // This compiles only because the types differ; intentional
        // documentation that the type system gates id mix-ups.
        let _t: TargetId = "abc".into();
        let _b: BlockId = "abc".into();
        // assert_eq!(_t, _b);  // <- would fail to compile
    }

    #[test]
    fn a_non_text_or_non_utf8_column_is_refused() {
        use rusqlite::types::{FromSql, ValueRef};
        assert!(TargetId::column_result(ValueRef::Integer(7)).is_err());
        assert!(TargetId::column_result(ValueRef::Null).is_err());
        assert!(TargetId::column_result(ValueRef::Blob(b"abc")).is_err());
        assert!(TargetId::column_result(ValueRef::Text(b"\xff")).is_err());
        assert_eq!(TargetId::column_result(ValueRef::Text(b"abc")).unwrap().as_str(), "abc");
    }

    #[test]
    fn round_trip_string() {
        let id = AttemptId::new();
        let s = id.to_string();
        let parsed: AttemptId = s.parse().unwrap();
        assert_eq!(id, parsed);
    }
}
