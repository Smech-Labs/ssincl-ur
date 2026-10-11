use std::cmp::Ordering;

use crate::error::ResolutionError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionConstraint {
    Any,
    All(Vec<Atom>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atom {
    pub op: Op,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl VersionConstraint {
    pub fn parse(s: &str) -> Result<Self, ResolutionError> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return Ok(VersionConstraint::Any);
        }
        let atoms = trimmed
            .split(',')
            .map(|piece| Atom::parse(piece.trim()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ResolutionError::BadConstraint(s.to_string()))?;
        Ok(VersionConstraint::All(atoms))
    }

    pub fn matches(&self, version: &str) -> bool {
        match self {
            VersionConstraint::Any => true,
            VersionConstraint::All(atoms) => atoms.iter().all(|a| a.matches(version)),
        }
    }

    pub const fn any() -> Self {
        VersionConstraint::Any
    }

    pub fn exact(version: impl Into<String>) -> Self {
        VersionConstraint::All(vec![Atom { op: Op::Eq, version: version.into() }])
    }
}

impl std::fmt::Display for VersionConstraint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionConstraint::Any => write!(f, "*"),
            VersionConstraint::All(atoms) => {
                let parts: Vec<String> = atoms.iter().map(|a| a.to_string()).collect();
                write!(f, "{}", parts.join(", "))
            }
        }
    }
}

impl Atom {
    fn parse(s: &str) -> Option<Self> {
        // Two-character operators first: ">=" must not be read as ">".
        let (op, rest) = if let Some(rest) = s.strip_prefix(">=") {
            (Op::Ge, rest)
        } else if let Some(rest) = s.strip_prefix("<=") {
            (Op::Le, rest)
        } else if let Some(rest) = s.strip_prefix("==") {
            (Op::Eq, rest)
        } else if let Some(rest) = s.strip_prefix("!=") {
            (Op::Ne, rest)
        } else if let Some(rest) = s.strip_prefix('>') {
            (Op::Gt, rest)
        } else if let Some(rest) = s.strip_prefix('<') {
            (Op::Lt, rest)
        } else if let Some(rest) = s.strip_prefix('=') {
            (Op::Eq, rest)
        } else {
            (Op::Eq, s)
        };
        let version = rest.trim();
        // "> =1.0" must not become "greater than the version '=1.0'".
        let malformed = version.is_empty()
            || version.starts_with(['<', '>', '=', '!'])
            || version.chars().any(|c| c.is_whitespace() || c.is_control());
        (!malformed).then(|| Atom { op, version: version.to_string() })
    }

    pub fn matches(&self, version: &str) -> bool {
        let ord = vercmp(version, &self.version);
        match self.op {
            Op::Eq => ord == Ordering::Equal,
            Op::Ne => ord != Ordering::Equal,
            Op::Lt => ord == Ordering::Less,
            Op::Le => ord != Ordering::Greater,
            Op::Gt => ord == Ordering::Greater,
            Op::Ge => ord != Ordering::Less,
        }
    }
}

impl std::fmt::Display for Atom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let op = match self.op {
            Op::Eq => "=",
            Op::Ne => "!=",
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
        };
        write!(f, "{}{}", op, self.version)
    }
}

/// rpmvercmp-equivalent comparison. Handles numeric/alpha segmentation,
/// tilde as pre-release (lower than nothing), and caret as post-release
/// continuation (higher than nothing).
pub fn vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let mut a = segments(a);
    let mut b = segments(b);
    loop {
        let ord = match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (Some(Segment::Tilde), Some(Segment::Tilde)) => continue,
            (Some(Segment::Caret), Some(Segment::Caret)) => continue,
            (Some(Segment::Tilde), _) => return Ordering::Less,
            (_, Some(Segment::Tilde)) => return Ordering::Greater,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(Segment::Caret), _) => return Ordering::Less,
            (_, Some(Segment::Caret)) => return Ordering::Greater,
            (Some(Segment::Digits(_)), Some(Segment::Alpha(_))) => return Ordering::Greater,
            (Some(Segment::Alpha(_)), Some(Segment::Digits(_))) => return Ordering::Less,
            (Some(Segment::Digits(x)), Some(Segment::Digits(y))) => cmp_numeric(x, y),
            (Some(Segment::Alpha(x)), Some(Segment::Alpha(y))) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
}

/// The workspace's N-V-R order: [`vercmp`] on version, then release
/// numerically (never lexically: "11" > "9"). Chain tie-breakers with `.then`.
pub fn cmp_nvr(va: &str, ra: u64, vb: &str, rb: u64) -> Ordering {
    vercmp(va, vb).then(ra.cmp(&rb))
}

/// Parse a release string into the integer [`cmp_nvr`] orders on. Releases
/// are numeric counters; an unparseable one sorts as 0 (oldest) rather than
/// failing a sort. Co-located with `cmp_nvr` so that default lives once.
pub fn parse_release(r: &str) -> u64 {
    r.parse::<u64>().unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Digit,
    Alpha,
    Tilde,
    Caret,
    Separator,
}

fn class(c: u8) -> Class {
    match c {
        b'0'..=b'9' => Class::Digit,
        b'a'..=b'z' | b'A'..=b'Z' => Class::Alpha,
        b'~' => Class::Tilde,
        b'^' => Class::Caret,
        _ => Class::Separator,
    }
}

enum Segment<'a> {
    Tilde,
    Caret,
    Digits(&'a [u8]),
    Alpha(&'a [u8]),
}

/// Maximal digit or alpha runs, each `~` and `^` on its own; any other
/// byte only separates.
fn segments(v: &str) -> impl Iterator<Item = Segment<'_>> {
    v.as_bytes()
        .chunk_by(|&x, &y| class(x) == class(y) && matches!(class(x), Class::Digit | Class::Alpha))
        .filter_map(|run| match class(run[0]) {
            Class::Digit => Some(Segment::Digits(run)),
            Class::Alpha => Some(Segment::Alpha(run)),
            Class::Tilde => Some(Segment::Tilde),
            Class::Caret => Some(Segment::Caret),
            Class::Separator => None,
        })
}

fn cmp_numeric(a: &[u8], b: &[u8]) -> Ordering {
    let a = strip_leading_zeros(a);
    let b = strip_leading_zeros(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn strip_leading_zeros(s: &[u8]) -> &[u8] {
    let zeros = s.iter().take_while(|&&c| c == b'0').count();
    &s[zeros..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ord(a: &str, b: &str) -> Ordering {
        vercmp(a, b)
    }

    // Found by the constraint_parse fuzz harness: each was accepted with an
    // operator or junk as its version, and did not survive Display.
    #[test]
    fn a_version_that_is_an_operator_or_carries_whitespace_is_rejected() {
        for s in ["===", "> =1.0", ">\t\t=, <2.0", "<\x0b=1", ">=1.0 2.0", "=1\x10", "!==1"] {
            assert!(VersionConstraint::parse(s).is_err(), "{s:?} must not parse");
        }
    }

    #[test]
    fn every_accepted_constraint_survives_display() {
        for s in ["*", "", "1.0", "==1.0", " >= 1.5 , < 2.0 ", "!=2", "<=1~rc1", ">1^git1"] {
            let c = VersionConstraint::parse(s).unwrap();
            assert_eq!(VersionConstraint::parse(&c.to_string()).unwrap(), c, "{s:?}");
        }
    }

    #[test]
    fn equal_versions() {
        assert_eq!(ord("1.0", "1.0"), Ordering::Equal);
        assert_eq!(ord("1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn numeric_comparison() {
        assert_eq!(ord("1.0", "2.0"), Ordering::Less);
        assert_eq!(ord("2.0", "1.0"), Ordering::Greater);
        assert_eq!(ord("10.0", "9.0"), Ordering::Greater);
        assert_eq!(ord("1.10", "1.9"), Ordering::Greater);
    }

    #[test]
    fn leading_zeros_stripped() {
        assert_eq!(ord("1.001", "1.1"), Ordering::Equal);
    }

    #[test]
    fn alpha_lower_than_numeric_segment() {
        assert_eq!(ord("1.0a", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn shorter_is_lower_when_otherwise_equal() {
        assert_eq!(ord("1.0", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn tilde_is_pre_release() {
        assert_eq!(ord("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(ord("1.0~rc1", "1.0~rc2"), Ordering::Less);
        assert_eq!(ord("1.0~rc2", "1.0~rc1"), Ordering::Greater);
    }

    #[test]
    fn caret_is_post_release() {
        assert_eq!(ord("1.0", "1.0^post"), Ordering::Less);
        assert_eq!(ord("1.0^post", "1.0"), Ordering::Greater);
    }

    #[test]
    fn a_bare_caret_is_not_a_separator() {
        assert_eq!(ord("1.0^", "1.0"), Ordering::Greater);
        assert_eq!(ord("1.0^1", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn separator_is_irrelevant() {
        assert_eq!(ord("1.0.0", "1-0-0"), Ordering::Equal);
    }

    #[test]
    fn parse_constraints() {
        let c = VersionConstraint::parse(">=1.5").unwrap();
        assert!(c.matches("1.5"));
        assert!(c.matches("2.0"));
        assert!(!c.matches("1.4"));

        let c = VersionConstraint::parse(">=1.5, <2.0").unwrap();
        assert!(c.matches("1.5"));
        assert!(c.matches("1.99"));
        assert!(!c.matches("2.0"));
        assert!(!c.matches("1.4"));

        let c = VersionConstraint::parse("*").unwrap();
        assert!(c.matches("anything"));

        let c = VersionConstraint::parse("").unwrap();
        assert!(c.matches("anything"));
    }

    #[test]
    fn parse_all_ops() {
        for s in &["=1.0", "==1.0", "!=1.0", "<1.0", "<=1.0", ">1.0", ">=1.0", "1.0"] {
            VersionConstraint::parse(s).unwrap();
        }
    }

    #[test]
    fn bad_constraints_rejected() {
        assert!(VersionConstraint::parse(">=").is_err());
        assert!(VersionConstraint::parse(">=1.0,").is_err());
    }

    fn only_atom(s: &str) -> Atom {
        match VersionConstraint::parse(s).unwrap() {
            VersionConstraint::All(mut atoms) => {
                assert_eq!(atoms.len(), 1, "expected single atom for {s:?}");
                atoms.pop().unwrap()
            }
            VersionConstraint::Any => panic!("{s:?} parsed as Any"),
        }
    }

    #[test]
    fn parse_assigns_exact_op_and_version() {
        // Pin both the operator AND the version slice for every prefix
        // shape. The `&&`/`==`/`!` mutants in Atom::parse's operator
        // detection ladder leave the parse succeeding but shift either the
        // op or the version body (e.g. a bare "1.0" mis-read as Lt ".0"),
        // so asserting the exact (op, version) pair is what kills them.
        for (s, op, ver) in [
            ("1.0", Op::Eq, "1.0"),
            ("=1.0", Op::Eq, "1.0"),
            ("==1.0", Op::Eq, "1.0"),
            ("!=1.0", Op::Ne, "1.0"),
            (">1.0", Op::Gt, "1.0"),
            (">=1.0", Op::Ge, "1.0"),
            ("<1.0", Op::Lt, "1.0"),
            ("<=1.0", Op::Le, "1.0"),
        ] {
            let a = only_atom(s);
            assert_eq!(a.op, op, "op for {s:?}");
            assert_eq!(a.version, ver, "version for {s:?}");
        }
    }

    #[test]
    fn cmp_nvr_orders_version_then_numeric_release() {
        // Same version: release breaks the tie, and it must compare
        // NUMERICALLY -- 9 < 11 -- not lexically (where "9" > "11"). This
        // case is the bug the shared helper exists to prevent.
        assert_eq!(cmp_nvr("1.0", 9, "1.0", 11), Ordering::Less);
        assert_eq!(cmp_nvr("1.0", 11, "1.0", 9), Ordering::Greater);
        assert_eq!(cmp_nvr("1.0", 3, "1.0", 3), Ordering::Equal);
        // Version dominates release: a higher version wins no matter how
        // large the loser's release.
        assert_eq!(cmp_nvr("1.10", 1, "1.9", 99), Ordering::Greater);
        // Version still routes through vercmp: a pre-release sorts below
        // its release even with a higher release number.
        assert_eq!(cmp_nvr("1.0~rc1", 5, "1.0", 1), Ordering::Less);
    }

    #[test]
    fn parse_release_defaults_unparseable_to_zero() {
        assert_eq!(parse_release("11"), 11);
        assert_eq!(parse_release("0"), 0);
        assert_eq!(parse_release(""), 0);
        assert_eq!(parse_release("git"), 0);
    }

    #[test]
    fn caret_both_sides_compares_continuation_tail() {
        // Both operands carry a '^' post-release marker: the (Some('^'),
        // Some('^')) arm must consume both carets and compare the tails,
        // so the higher tail wins. Deleting that arm collapses to the
        // single-caret arm (always Less), which the reverse direction
        // below catches.
        assert_eq!(ord("1.0^b", "1.0^a"), Ordering::Greater);
        assert_eq!(ord("1.0^a", "1.0^b"), Ordering::Less);
    }
}
