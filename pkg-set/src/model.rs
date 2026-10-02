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
            if let Some(reason) = set_name_problem(rest) {
                return Err(Error::InvalidSetRef {
                    set: set.to_string(),
                    reference: rest.to_string(),
                    reason,
                });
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
            let checked = pkg_format::check_name("name", name)
                .and_then(|()| subpkg.map_or(Ok(()), pkg_format::check_subpkg));
            if let Err(e) = checked {
                return Err(Error::InvalidMember {
                    set: set.to_string(),
                    member: raw.to_string(),
                    reason: e.to_string(),
                });
            }
            Ok(Member::Package {
                name: name.to_string(),
                subpkg: subpkg.map(str::to_string),
            })
        }
    }
}

/// Set names follow the package-name rules (docs/design/package-sets.md).
pub(crate) fn check_set_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::EmptyName);
    }
    if name.starts_with('+') {
        return Err(Error::SigiledName(name.to_string()));
    }
    match set_name_problem(name) {
        Some(reason) => Err(Error::InvalidSetName { name: name.to_string(), reason }),
        None => Ok(()),
    }
}

fn set_name_problem(name: &str) -> Option<String> {
    if name.starts_with('+') {
        return Some("a set name never leads with '+'".into());
    }
    pkg_format::check_name("name", name).err().map(|e| e.to_string())
}
