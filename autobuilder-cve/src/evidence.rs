//! Per-source statements and their combination into a tier
//! (docs/design/vulnerability-data.md, "Evidence and confidence tiers").
//!
//! Pure functions over evidence rows; the journal layer loads the rows.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use version_line::compare;

use crate::model::{IdKind, Statement, Tier};
use crate::version::{fix_is_ahead, same_line};

/// One stored version statement (`vuln_evidence` row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRow {
    pub source: String,
    pub kind: IdKind,
    pub key: String,
    pub status: Statement,
    pub start: Option<String>,
    pub start_incl: bool,
    /// An inclusive end is a last affected version; `*` or `<prefix>.*`
    /// bounds a whole release line, as the kernel CNA writes it.
    pub end: Option<String>,
    pub end_incl: bool,
    /// CVE 5 `defaultStatus` of the `affected[]` entry the row came from.
    pub default_status: Option<Statement>,
}

/// A bound that is a commit id, not a version: hex only, at least seven
/// characters, with a letter unless it is a full 40-character id.
pub fn is_commit_id(s: &str) -> bool {
    s.len() >= 7
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && (s.len() == 40 || s.bytes().any(|b| b.is_ascii_alphabetic()))
}

impl EvidenceRow {
    fn commit_bounded(&self) -> bool {
        [&self.start, &self.end].into_iter().flatten().any(|b| is_commit_id(b))
    }

    fn bounded(&self) -> bool {
        self.start.is_some() || self.end.is_some()
    }

    fn covers(&self, version: &str) -> bool {
        let lower = match self.start.as_deref() {
            None => true,
            Some(s) => match compare(version, s) {
                Ordering::Greater => true,
                Ordering::Equal => self.start_incl,
                Ordering::Less => false,
            },
        };
        lower && self.below_end(version)
    }

    fn below_end(&self, version: &str) -> bool {
        let Some(end) = self.end.as_deref() else { return true };
        if !self.end_incl {
            return fix_is_ahead(version, end);
        }
        match end.strip_suffix('*') {
            Some(prefix) => {
                let prefix = prefix.trim_end_matches('.');
                prefix.is_empty()
                    || version == prefix
                    || version.starts_with(&format!("{prefix}."))
                    || compare(version, prefix) == Ordering::Less
            }
            None => compare(version, end) != Ordering::Greater,
        }
    }

    /// Human-readable range for review surfaces.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(s) = &self.start {
            parts.push(format!("{}{s}", if self.start_incl { ">=" } else { ">" }));
        }
        if let Some(e) = &self.end {
            parts.push(format!("{}{e}", if self.end_incl { "<=" } else { "<" }));
        }
        let range = if parts.is_empty() { "all versions".to_string() } else { parts.join(" ") };
        match self.status {
            Statement::Affected => range,
            Statement::Unaffected => format!("unaffected {range}"),
            Statement::Unknown => "no version data".to_string(),
        }
    }
}

/// One source's evaluated statement for one vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evaluated {
    pub statement: Statement,
    /// The fix on our release line ahead of us, or else the nearest fix
    /// of a range covering us; for `Unaffected` by line, the fix we carry.
    pub fix: Option<String>,
    /// The rows that decided, described.
    pub range: String,
}

/// Fixes this source names: exclusive ends of affected rows and starts of
/// unaffected carve-outs.
fn named_fixes<'a>(rows: &'a [&'a EvidenceRow]) -> impl Iterator<Item = &'a str> {
    rows.iter().filter_map(|r| match r.status {
        Statement::Affected if !r.end_incl => r.end.as_deref(),
        Statement::Unaffected => r.start.as_deref(),
        _ => None,
    })
}

fn min_version<'a>(it: impl Iterator<Item = &'a str>) -> Option<String> {
    it.min_by(|a, b| compare(a, b)).map(str::to_string)
}

/// Evaluate one source's rows (possibly over several identities of the
/// package) against `version`, with `line_src` projecting release lines.
///
/// Order of rules: an `unaffected` carve-out covering us wins; then a
/// covering affected range, unless it is bounded and a fix on our own line
/// is at or below us (a higher line's range reaching down over a line
/// that already fixed it); then the entry's `defaultStatus`, unless it
/// contradicts bounded affected ranges (`Unknown`); then, when
/// the source gave any bounds at all, we are outside them: `Unaffected`.
/// A source with no bounds and no default says nothing: `Unknown`.
pub fn evaluate(version: &str, rows: &[&EvidenceRow], line_src: &str) -> Evaluated {
    let known: Vec<&EvidenceRow> = rows
        .iter()
        .copied()
        .filter(|r| r.status != Statement::Unknown && !r.commit_bounded())
        .collect();
    let same_line_fixes: Vec<&str> =
        named_fixes(&known).filter(|f| same_line(version, f, line_src)).collect();
    let carried_fix = same_line_fixes
        .iter()
        .copied()
        .filter(|f| !fix_is_ahead(version, f))
        .max_by(|a, b| compare(a, b))
        .map(str::to_string);
    let fix_ahead = min_version(same_line_fixes.iter().copied().filter(|f| fix_is_ahead(version, f)));

    // An unaffected entry starting on our own line is a carve-out for us.
    // A broader one (starting on another line) yields to a fix on our line
    // ahead of us: that fix exists because our line is affected, as with a
    // bug backported into stable branches the broad entry predates.
    let covering_unaffected: Vec<&EvidenceRow> = known
        .iter()
        .copied()
        .filter(|r| r.status == Statement::Unaffected && r.covers(version))
        .collect();
    let own_line =
        |r: &&&EvidenceRow| r.start.as_deref().is_some_and(|s| same_line(version, s, line_src));
    if let Some(r) = covering_unaffected.iter().find(own_line) {
        return Evaluated { statement: Statement::Unaffected, fix: None, range: r.describe() };
    }
    if let Some(r) = covering_unaffected.first() {
        return match &fix_ahead {
            Some(f) => Evaluated {
                statement: Statement::Affected,
                fix: Some(f.clone()),
                range: format!("{} overridden: our line is fixed only in {f}", r.describe()),
            },
            None => Evaluated { statement: Statement::Unaffected, fix: None, range: r.describe() },
        };
    }

    let covering: Vec<&EvidenceRow> = known
        .iter()
        .copied()
        .filter(|r| r.status == Statement::Affected && r.covers(version))
        .collect();
    let affected = |range: String| {
        let covering_fix = min_version(
            covering.iter().filter(|r| !r.end_incl).filter_map(|r| r.end.as_deref()),
        );
        Evaluated { statement: Statement::Affected, fix: fix_ahead.clone().or(covering_fix), range }
    };
    let fixed_on_line = |range: String| Evaluated {
        statement: Statement::Unaffected,
        fix: carried_fix.clone(),
        range: format!("{range}; fixed on our line in {}", carried_fix.as_deref().unwrap_or("")),
    };
    let describe_all =
        |rs: &[&EvidenceRow]| rs.iter().map(|r| r.describe()).collect::<Vec<_>>().join(", ");

    if !covering.is_empty() {
        let range = describe_all(&covering);
        let open = covering.iter().any(|r| r.end.is_none());
        return if !open && carried_fix.is_some() { fixed_on_line(range) } else { affected(range) };
    }

    // Defaults only from entries that carry version data: a skipped `git`
    // entry's default says nothing about version numbers. Affected wins a
    // disagreement between entries.
    let defaults: Vec<Statement> = known.iter().filter_map(|r| r.default_status).collect();
    let default = if defaults.contains(&Statement::Affected) {
        Some(Statement::Affected)
    } else {
        defaults.first().copied()
    };
    // Nothing but bounded affected ranges plus a default of affected: the
    // default contradicts the bounds the source wrote ("through 2.8.3").
    let only_bounded_affected = known.iter().all(|r| r.status == Statement::Affected && r.end.is_some());
    match default {
        Some(Statement::Affected) if only_bounded_affected => {
            return Evaluated {
                statement: Statement::Unknown,
                fix: None,
                range: format!("default affected contradicts {}", describe_all(&known)),
            };
        }
        Some(Statement::Affected) => {
            let range = "default affected".to_string();
            return if carried_fix.is_some() { fixed_on_line(range) } else { affected(range) };
        }
        Some(Statement::Unaffected) => {
            return Evaluated {
                statement: Statement::Unaffected,
                fix: None,
                range: "default unaffected".into(),
            };
        }
        _ => {}
    }

    if known.iter().any(|r| r.bounded()) {
        Evaluated {
            statement: Statement::Unaffected,
            fix: None,
            range: format!("outside {}", describe_all(&known)),
        }
    } else {
        Evaluated { statement: Statement::Unknown, fix: None, range: "no version data".into() }
    }
}

/// Combine per-source statements into a tier. A `feed:` source is the
/// upstream itself and decides alone when it says anything; otherwise
/// agreement gives `Confirmed` / `NotAffected`, disagreement
/// `Conflicting`, and silence everywhere `Unversioned`.
pub fn combine<'a>(statements: impl IntoIterator<Item = (&'a str, Statement)>) -> Tier {
    let all: Vec<(&str, Statement)> = statements.into_iter().collect();
    let feed: Vec<Statement> = all
        .iter()
        .filter(|(s, st)| s.starts_with("feed:") && *st != Statement::Unknown)
        .map(|(_, st)| *st)
        .collect();
    let decisive = if feed.is_empty() {
        all.iter().map(|(_, st)| *st).filter(|st| *st != Statement::Unknown).collect()
    } else {
        feed
    };
    let affected = decisive.contains(&Statement::Affected);
    let unaffected = decisive.contains(&Statement::Unaffected);
    match (affected, unaffected) {
        (true, false) => Tier::Confirmed,
        (true, true) => Tier::Conflicting,
        (false, true) => Tier::NotAffected,
        (false, false) => Tier::Unversioned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use version_line::DEFAULT_LINE;

    fn row(status: Statement, start: Option<&str>, end: Option<&str>, end_incl: bool) -> EvidenceRow {
        EvidenceRow {
            source: "nvd".into(),
            kind: IdKind::Cpe,
            key: "v:p".into(),
            status,
            start: start.map(String::from),
            start_incl: true,
            end: end.map(String::from),
            end_incl,
            default_status: None,
        }
    }
    use Statement::{Affected, Unaffected, Unknown};

    fn eval(version: &str, rows: &[EvidenceRow]) -> Evaluated {
        let refs: Vec<&EvidenceRow> = rows.iter().collect();
        evaluate(version, &refs, DEFAULT_LINE)
    }

    #[test]
    fn exclusive_range_and_its_fix() {
        let rows = [row(Affected, Some("3.0.0"), Some("3.0.8"), false)];
        let e = eval("3.0.7", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Affected, Some("3.0.8")));
        assert_eq!(eval("3.0.8", &rows).statement, Unaffected);
        assert_eq!(eval("2.9.9", &rows).statement, Unaffected);
    }

    #[test]
    fn inclusive_end_is_last_affected_with_no_fix() {
        let rows = [row(Affected, None, Some("1.4.2"), true)];
        let e = eval("1.4.2", &rows);
        assert_eq!((e.statement, e.fix), (Affected, None));
        assert_eq!(eval("1.4.3", &rows).statement, Unaffected);
    }

    #[test]
    fn exclusive_start() {
        let mut r = row(Affected, Some("2.0"), None, false);
        r.start_incl = false;
        assert_eq!(eval("2.0", &[r.clone()]).statement, Unaffected);
        assert_eq!(eval("2.0.1", &[r]).statement, Affected);
    }

    #[test]
    fn open_range_is_affected_without_fix() {
        let e = eval("9.9", &[row(Affected, Some("0"), None, false)]);
        assert_eq!((e.statement, e.fix), (Affected, None));
    }

    #[test]
    fn same_line_fix_beats_a_higher_line_range_reaching_down() {
        let rows = [
            row(Affected, None, Some("3.1.2"), false),
            row(Affected, Some("3.0.0"), Some("3.0.9"), false),
        ];
        let e = eval("3.0.10", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Unaffected, Some("3.0.9")));
        let e = eval("3.0.5", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Affected, Some("3.0.9")));
        let e = eval("3.1.1", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Affected, Some("3.1.2")));
    }

    #[test]
    fn inclusive_broad_range_is_still_line_suppressed() {
        let rows = [
            row(Affected, None, Some("3.1.1"), true),
            row(Affected, Some("3.0.0"), Some("3.0.9"), false),
        ];
        assert_eq!(eval("3.0.10", &rows).statement, Unaffected);
    }

    #[test]
    fn open_covering_range_is_never_line_suppressed() {
        let rows = [
            row(Affected, Some("0"), None, false),
            row(Affected, Some("3.0.0"), Some("3.0.9"), false),
        ];
        assert_eq!(eval("3.0.10", &rows).statement, Affected);
    }

    fn kernel_rows() -> Vec<EvidenceRow> {
        let mut rows = vec![
            row(Affected, Some("6.1"), Some("6.1"), true),
            row(Unaffected, Some("0"), Some("6.1"), false),
            row(Unaffected, Some("6.1.50"), Some("6.1.*"), true),
            row(Unaffected, Some("6.6.5"), Some("6.6.*"), true),
            row(Unaffected, Some("6.7"), Some("*"), true),
        ];
        for r in &mut rows {
            r.source = "cve5".into();
            r.default_status = Some(Affected);
        }
        rows
    }

    #[test]
    fn kernel_cna_default_affected_with_branch_carve_outs() {
        let rows = kernel_rows();
        let e = eval("6.1.40", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Affected, Some("6.1.50")));
        assert_eq!(eval("6.1.50", &rows).statement, Unaffected);
        assert_eq!(eval("6.1.163", &rows).statement, Unaffected);
        assert_eq!(eval("6.6.4", &rows).statement, Affected);
        assert_eq!(eval("6.12.3", &rows).statement, Unaffected);
        assert_eq!(eval("5.15.100", &rows).statement, Unaffected);
    }

    #[test]
    fn default_status_comes_only_from_entries_with_version_data() {
        let mut r = row(Unknown, None, None, false);
        assert_eq!(eval("1.0", &[r.clone()]).statement, Unknown);
        // A skipped git entry's default (the kernel CNA writes unaffected)
        // says nothing about version numbers.
        r.default_status = Some(Unaffected);
        assert_eq!(eval("1.0", &[r.clone()]).statement, Unknown);
        let mut exact = row(Affected, Some("2.0"), Some("2.0"), true);
        exact.default_status = Some(Unaffected);
        assert_eq!(eval("1.0", &[r, exact.clone()]).statement, Unaffected);
        let mut other = row(Affected, Some("3.0"), None, false);
        other.default_status = Some(Affected);
        assert_eq!(eval("1.0", &[exact, other]).statement, Affected, "affected wins");
        assert_eq!(eval("1.0", &[]).statement, Unknown);
    }

    #[test]
    fn a_default_contradicting_bounded_ranges_says_nothing() {
        // Adobe/HPE/libexpat style: "affected <= 2.8.3", defaultStatus affected.
        let mut through = row(Affected, None, Some("2.8.3"), true);
        through.default_status = Some(Affected);
        assert_eq!(eval("2.8.3", &[through.clone()]).statement, Affected);
        let e = eval("2.9.0", &[through.clone()]);
        assert_eq!(e.statement, Unknown, "{}", e.range);
        // Beside an unaffected entry the default stands (the kernel's shape).
        let mut fixed = row(Unaffected, Some("2.9.1"), None, false);
        fixed.default_status = Some(Affected);
        assert_eq!(eval("2.9.0", &[through.clone(), fixed.clone()]).statement, Affected);
        assert_eq!(eval("2.9.1", &[through, fixed]).statement, Unaffected);
    }

    #[test]
    fn a_commit_id_bound_is_no_version_data() {
        assert!(is_commit_id("9cc451b91b74ba470fd72bd48c121e9f33d24c99"));
        assert!(is_commit_id("008ea09e"));
        assert!(is_commit_id("1234567890123456789012345678901234567890"));
        for v in ["1.2.3", "20240101", "0", "abc", "2.0-rc1", "deadbee.1"] {
            assert!(!is_commit_id(v), "{v}");
        }
        // libjxl CVE-2024-11403: "0.11.0 lessThan <commit>", default unaffected.
        let mut r = row(Affected, Some("0.11.0"), Some("9cc451b91b74ba470fd72bd48c121e9f33d24c99"), false);
        r.default_status = Some(Unaffected);
        assert_eq!(eval("0.12.0", &[r.clone()]).statement, Unknown);
        let bounded = row(Affected, None, Some("0.10.0"), false);
        assert_eq!(eval("0.12.0", &[r, bounded]).statement, Unaffected);
    }

    #[test]
    fn a_broad_unaffected_entry_yields_to_a_fix_ahead_on_our_line() {
        let rows = [
            row(Unaffected, Some("0"), Some("6.5"), false),
            row(Unaffected, Some("6.1.78"), Some("6.1.*"), true),
        ];
        let e = eval("6.1.50", &rows);
        assert_eq!((e.statement, e.fix.as_deref()), (Affected, Some("6.1.78")));
        assert_eq!(eval("6.1.78", &rows).statement, Unaffected);
        assert_eq!(eval("5.15.1", &rows).statement, Unaffected, "no fix named on 5.15");
    }

    #[test]
    fn rebuild_suffix_fix_is_still_ahead() {
        let rows = [row(Affected, None, Some("2.1.12-stable"), false)];
        assert_eq!(eval("2.1.12", &rows).statement, Affected);
    }

    #[test]
    fn describe_reads_back_the_bounds() {
        assert_eq!(row(Affected, Some("1.0"), Some("1.2"), false).describe(), ">=1.0 <1.2");
        assert_eq!(row(Unaffected, Some("6.1.50"), Some("6.1.*"), true).describe(), "unaffected >=6.1.50 <=6.1.*");
        assert_eq!(row(Affected, None, None, false).describe(), "all versions");
        assert_eq!(row(Unknown, None, None, false).describe(), "no version data");
    }

    #[test]
    fn combine_table() {
        assert_eq!(combine([("nvd", Affected), ("cve5", Affected)]), Tier::Confirmed);
        assert_eq!(combine([("nvd", Affected), ("cve5", Unknown)]), Tier::Confirmed);
        assert_eq!(combine([("nvd", Affected), ("cve5", Unaffected)]), Tier::Conflicting);
        assert_eq!(combine([("nvd", Unaffected), ("cve5", Unknown)]), Tier::NotAffected);
        assert_eq!(combine([("nvd", Unknown), ("cve5", Unknown)]), Tier::Unversioned);
        assert_eq!(combine([]), Tier::Unversioned);
    }

    #[test]
    fn a_feed_decides_alone() {
        assert_eq!(combine([("nvd", Affected), ("feed:curl", Unaffected)]), Tier::NotAffected);
        assert_eq!(combine([("nvd", Unaffected), ("feed:curl", Affected)]), Tier::Confirmed);
        assert_eq!(combine([("nvd", Affected), ("feed:curl", Unknown)]), Tier::Confirmed);
    }
}
