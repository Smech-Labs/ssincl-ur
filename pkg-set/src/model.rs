use crate::error::Error;

/// A package name may contain `+` but never leads with one (docs/design/naming.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// `subpkg: None` selects the package's whole runtime content.
    Package { name: String, subpkg: Option<String> },
    Set(String),
}

/// Split at the FIRST `/` so a subpkg keeps its variant suffix, as the client's spec parser does.
pub fn split_package_member(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('/') {
        Some((name, subpkg)) => (name, Some(subpkg)),
        None => (raw, None),
    }
}

/// `set` names the listing set for error messages only.
pub fn parse_member(raw: &str, set: &str) -> Result<Member, Error> {
    if raw.is_empty() {
        return Err(Error::EmptyMember { set: set.to_string() });
    }
    match raw.strip_prefix('+') {
        Some(rest) => {
            if rest.is_empty() {
                return Err(Error::EmptyMember { set: set.to_string() });
            }
            if rest.contains('@') {
                return Err(Error::RepoQualifiedRef(rest.to_string()));
            }
            Ok(Member::Set(rest.to_string()))
        }
        None => {
            if raw.contains('@') {
                return Err(Error::RepoQualifiedMember {
                    set: set.to_string(),
                    member: raw.to_string(),
                });
            }
            if raw.contains('=') {
                return Err(Error::VersionedMember {
                    set: set.to_string(),
                    member: raw.to_string(),
                });
            }
            let (name, subpkg) = split_package_member(raw);
            if name.is_empty() || subpkg.is_some_and(str::is_empty) {
                return Err(Error::EmptyCoordinate {
                    set: set.to_string(),
                    member: raw.to_string(),
                });
            }
            Ok(Member::Package {
                name: name.to_string(),
                subpkg: subpkg.map(str::to_string),
            })
        }
    }
}
