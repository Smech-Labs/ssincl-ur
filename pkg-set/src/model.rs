use crate::error::Error;

/// One member of a set as declared: either a package name or a nested
/// `+set` reference. Parsed from the raw member string; the `+` sigil is
/// the sole discriminator (a package name may contain `+` but never leads
/// with one -- see docs/design/naming.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    Package(String),
    Set(String),
}

/// Classify one raw member string, in the context of the set that lists it
/// (named only for error messages). Version-blind: no N-V-R is ever parsed
/// here.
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
        None => Ok(Member::Package(raw.to_string())),
    }
}
