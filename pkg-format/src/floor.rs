//! The floor on pkg a repo's content derives: the table of client-rule
//! changes in `docs/design/manifest-schema-register.md` ("Client rules"), and
//! [`derive`], which repo-server runs when it rolls a repo's pins and writes
//! as the pins file's `min_pkg`.
//!
//! A row and its register entry land in the same commit. The rules themselves
//! live elsewhere (compose-disk's `NON_RUNTIME`, triggers-core's ruleset); a
//! test where both are visible compares each rule with its newest row's
//! [`Change::fingerprint`], so a rule change without a row fails its build.

use std::fmt;

use crate::Manifest;

/// `x.y.z`, compared numerically. A floor names a minor release, `x.y.0`, by
/// convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64, pub u64, pub u64);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl Version {
    /// Exactly `x.y.z`: three decimal integers, no leading zeros, nothing
    /// else. The form a floor is written in.
    pub fn parse_floor(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let mut next = || {
            let p = parts.next()?;
            let canonical = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && (p == "0" || !p.starts_with('0'));
            canonical.then(|| p.parse().ok()).flatten()
        };
        let v = Self(next()?, next()?, next()?);
        parts.next().is_none().then_some(v)
    }

    /// The first three components of a release, build or package version:
    /// `1.0.6`, `v1.0.6`, `1.0.6-12-g1a2b3c4` and `1.0.6+dirty` all give
    /// 1.0.6. A leading `v` is a tag spelling the version stamp allows.
    pub fn parse_leading(s: &str) -> Option<Self> {
        let s = s.strip_prefix('v').unwrap_or(s);
        Self::parse_floor(s.split(['-', '+', '~']).next()?)
    }
}

/// A client rule: something pkg applies to manifests it reads unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// Which subpkgs a bare name means: compose-disk's `NON_RUNTIME`.
    SubpkgExpansion,
    /// The fixed trigger ruleset: triggers-core's `default_ruleset`.
    TriggerRuleset,
}

/// What a repo publishes, as far as the floor is concerned.
#[derive(Debug, Clone, Copy)]
pub struct Content<'a> {
    /// The current manifests the repo's pins name.
    pub manifests: &'a [Manifest],
}

/// When a repo's content relies on a change.
#[derive(Clone, Copy)]
pub enum Relied {
    /// A baseline: the rule as it stood when the table started. No floor.
    Never,
    /// Every repo, whatever it publishes.
    Always,
    /// When the content makes the predicate true.
    When(fn(&Content<'_>) -> bool),
}

impl fmt::Debug for Relied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Relied::Never => "Never",
            Relied::Always => "Always",
            Relied::When(_) => "When(..)",
        })
    }
}

/// One change to a client rule.
#[derive(Debug, Clone, Copy)]
pub struct Change {
    pub rule: Rule,
    pub change: &'static str,
    /// The pkg release that ships the change.
    pub since: Version,
    pub relied: Relied,
    /// The rule's state after the change: its literal value, or `sha256:` and
    /// the hex digest of a canonical rendering.
    pub fingerprint: &'static str,
}

impl Change {
    pub fn relied_on(&self, content: &Content<'_>) -> bool {
        match self.relied {
            Relied::Never => false,
            Relied::Always => true,
            Relied::When(p) => p(content),
        }
    }
}

/// Every change, oldest first within each rule.
pub const CHANGES: &[Change] = &[
    Change {
        rule: Rule::SubpkgExpansion,
        change: "`locale` added to the non-runtime classes",
        since: Version(0, 0, 84),
        relied: Relied::When(has_class_locale),
        fingerprint: "debug,debugsrc,source,man,doc,info,lang,dev,staticdev,server,locale,python,perl,bash,lua",
    },
    Change {
        rule: Rule::TriggerRuleset,
        change: "baseline: the ruleset in docs/design/triggers.md",
        since: Version(0, 0, 0),
        relied: Relied::Never,
        fingerprint: "sha256:267d317cda4ea7f85c5ed9df03f12900d096a12f9a896058b2ae8acafa302c8a",
    },
];

/// The floor `content` derives: the newest `since` among the changes it
/// relies on, or `None` when it relies on none.
pub fn derive(content: &Content<'_>) -> Option<Version> {
    derive_from(CHANGES, content)
}

fn derive_from(changes: &[Change], content: &Content<'_>) -> Option<Version> {
    changes.iter().filter(|c| c.relied_on(content)).map(|c| c.since).max()
}

/// `rule`'s newest change: the one whose fingerprint must match the rule.
pub fn newest(rule: Rule) -> Option<&'static Change> {
    CHANGES.iter().rfind(|c| c.rule == rule)
}

/// The highest `since` in the table: no release may be tagged below it.
pub fn highest_since() -> Version {
    CHANGES.iter().map(|c| c.since).max().unwrap_or(Version(0, 0, 0))
}

/// The class of a subpkg: `locale/af` is `locale`.
fn class(subpkg: &str) -> &str {
    subpkg.split('/').next().unwrap_or(subpkg)
}

fn has_class_locale(c: &Content<'_>) -> bool {
    c.manifests.iter().any(|m| class(&m.package.subpkg) == "locale")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, subpkg: &str) -> Manifest {
        let mut m = crate::tests_support::minimal();
        m.package.name = name.into();
        m.package.subpkg = subpkg.into();
        m
    }

    #[test]
    fn a_floor_is_exactly_three_canonical_integers() {
        assert_eq!(Version::parse_floor("1.1.0"), Some(Version(1, 1, 0)));
        assert_eq!(Version::parse_floor("0.0.0"), Some(Version(0, 0, 0)));
        assert_eq!(Version::parse_floor("10.20.30"), Some(Version(10, 20, 30)));
        for bad in ["", "1", "1.1", "1.1.0.0", "1.1.0-1", "01.1.0", "1.01.0", "1.1.x", "1..0", " 1.1.0", "+1.1.0", "1.1.99999999999999999999"] {
            assert_eq!(Version::parse_floor(bad), None, "{bad:?}");
        }
        assert_eq!(Version(1, 1, 0).to_string(), "1.1.0");
    }

    #[test]
    fn a_version_counts_by_its_first_three_components() {
        assert_eq!(Version::parse_leading("1.0.6"), Some(Version(1, 0, 6)));
        assert_eq!(Version::parse_leading("1.0.6-12-g1a2b3c4"), Some(Version(1, 0, 6)));
        assert_eq!(Version::parse_leading("1.0.6+dirty"), Some(Version(1, 0, 6)));
        assert_eq!(Version::parse_leading("v1.0.6"), Some(Version(1, 0, 6)));
        assert_eq!(Version::parse_leading("v1.0.6-3-gabc-dirty"), Some(Version(1, 0, 6)));
        assert_eq!(Version::parse_leading("vv1.0.6"), None);
        assert_eq!(Version::parse_floor("v1.1.0"), None, "a floor is written bare");
        assert_eq!(Version::parse_leading("g1a2b3c4"), None);
        assert!(Version(1, 0, 10) > Version(1, 0, 9), "numeric, not lexical");
        assert!(Version(1, 1, 0) > Version(1, 0, 99));
    }

    #[test]
    fn content_relying_on_locale_derives_its_release() {
        let plain = [manifest("glibc", "lib"), manifest("glibc", "lang")];
        assert_eq!(derive(&Content { manifests: &plain }), None, "nothing relies on a change");
        let locales = [manifest("glibc", "lib"), manifest("glibc", "locale/af")];
        assert_eq!(derive(&Content { manifests: &locales }), Some(Version(0, 0, 84)));
        assert_eq!(derive(&Content { manifests: &[] }), None);
    }

    #[test]
    fn the_floor_is_the_newest_change_relied_on() {
        let row = |since, relied| Change { rule: Rule::SubpkgExpansion, change: "", since, relied, fingerprint: "" };
        let none = Content { manifests: &[] };
        let table = [row(Version(1, 1, 0), Relied::Always), row(Version(1, 3, 0), Relied::Never), row(Version(1, 2, 0), Relied::When(|_| true))];
        assert_eq!(derive_from(&table, &none), Some(Version(1, 2, 0)), "a baseline never raises the floor");
        assert_eq!(derive_from(&table[1..2], &none), None);
        assert_eq!(derive_from(&[row(Version(2, 0, 0), Relied::When(|_| false))], &none), None);
    }

    #[test]
    fn the_table_is_well_formed() {
        for c in CHANGES {
            assert!(!c.change.is_empty() && !c.fingerprint.is_empty(), "{c:?}");
            if let Some(hex) = c.fingerprint.strip_prefix("sha256:") {
                assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{c:?}");
            }
        }
        for rule in [Rule::SubpkgExpansion, Rule::TriggerRuleset] {
            let rows: Vec<&Change> = CHANGES.iter().filter(|c| c.rule == rule).collect();
            assert!(!rows.is_empty(), "{rule:?} has a row, so its fingerprint is checked");
            assert!(rows.windows(2).all(|w| w[0].since <= w[1].since), "{rule:?} rows are oldest first");
        }
        assert_eq!(newest(Rule::SubpkgExpansion).unwrap().since, Version(0, 0, 84));
        assert!(highest_since() >= Version(0, 0, 84));
    }

    #[test]
    fn the_release_targets_can_read_every_since_from_this_file() {
        let src = include_str!("floor.rs");
        let table = &src[src.find("pub const CHANGES").unwrap()..src.find("pub fn derive(").unwrap()];
        let written: Vec<Version> = table
            .lines()
            .filter_map(|l| l.trim().strip_prefix("since: Version(")?.strip_suffix("),").map(str::to_owned))
            .map(|v| Version::parse_floor(&v.replace(", ", ".")).expect("since: Version(x, y, z),"))
            .collect();
        let rows: Vec<Version> = CHANGES.iter().map(|c| c.since).collect();
        assert_eq!(written, rows, "the Makefile greps `since: Version(x, y, z)` from CHANGES");
    }
}
