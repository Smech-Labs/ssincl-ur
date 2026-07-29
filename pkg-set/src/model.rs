use crate::error::Error;

/// One member of a set as declared: either a package -- optionally narrowed to
/// one subpkg coordinate -- or a nested `+set` reference. Parsed from the raw
/// member string; the `+` sigil is the sole discriminator (a package name may
/// contain `+` but never leads with one -- see docs/design/naming.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// `vim` -> `{ name: "vim", subpkg: None }`, the package's whole runtime
    /// content; `vim/minimal` -> `{ name: "vim", subpkg: Some("minimal") }`,
    /// that subpkg alone. A variant suffix stays with the subpkg, so
    /// `coreutils/lang/af` narrows to `lang/af`.
    Package { name: String, subpkg: Option<String> },
    Set(String),
}

impl Member {
    /// The package name a member names, ignoring any subpkg narrowing. `None`
    /// for a nested set reference.
    pub fn package_name(&self) -> Option<&str> {
        match self {
            Member::Package { name, .. } => Some(name),
            Member::Set(_) => None,
        }
    }
}

/// Split a package member into its package name and optional subpkg
/// coordinate, without validating either. The split is at the FIRST `/`, so a
/// subpkg keeps its variant suffix (`coreutils/lang/af` -> `("coreutils",
/// Some("lang/af"))`) -- the same rule the client's spec parser uses.
///
/// For consumers that have already ruled out a `+set` reference (via
/// [`crate::set_ref_name`]) and only need "which package answers this member?"
pub fn split_package_member(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('/') {
        Some((name, subpkg)) => (name, Some(subpkg)),
        None => (raw, None),
    }
}

/// Classify one raw member string, in the context of the set that lists it
/// (named only for error messages). Version-blind: no N-V-R is ever parsed
/// here, and a member carrying a version or an `@repo` suffix is a grammar
/// error rather than a pin -- the chain answers both of those questions.
pub fn parse_member(raw: &str, set: &str) -> Result<Member, Error> {
    if raw.is_empty() {
        return Err(Error::EmptyMember { set: set.to_string() });
    }
    match raw.strip_prefix('+') {
        Some(rest) => {
            if rest.is_empty() {
                return Err(Error::EmptyMember { set: set.to_string() });
            }
            // A set reference is chain-wide; an @repo suffix would try to pin
            // it to one repo, which the grammar forbids.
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
