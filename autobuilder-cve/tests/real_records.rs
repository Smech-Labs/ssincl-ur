//! Evidence shapes transcribed from real records (CVE List V5 CNA
//! containers and NVD configurations, fetched 2026-10-23), evaluated at
//! versions whose answer is known.

use autobuilder_cve::{EvidenceRow, IdKind, Statement, Tier, combine, evaluate};
use version_line::DEFAULT_LINE;

use Statement::{Affected, Unaffected, Unknown};

fn r(
    source: &str,
    status: Statement,
    start: Option<&str>,
    end: Option<&str>,
    end_incl: bool,
    default_status: Option<Statement>,
) -> EvidenceRow {
    EvidenceRow {
        source: source.into(),
        kind: IdKind::Cna,
        key: "k".into(),
        status,
        start: start.map(String::from),
        start_incl: true,
        end: end.map(String::from),
        end_incl,
        default_status,
    }
}

fn tier(version: &str, rows: &[EvidenceRow]) -> (Tier, Vec<(String, Statement)>) {
    let mut by_source: std::collections::BTreeMap<&str, Vec<&EvidenceRow>> = Default::default();
    for row in rows {
        by_source.entry(row.source.as_str()).or_default().push(row);
    }
    let sts: Vec<(String, Statement)> = by_source
        .into_iter()
        .map(|(s, rs)| (s.to_string(), evaluate(version, &rs, DEFAULT_LINE).statement))
        .collect();
    (combine(sts.iter().map(|(s, st)| (s.as_str(), *st))), sts)
}

/// CVE-2024-26581 (netfilter): the kernel CNA's git entry (default
/// unaffected, skipped) and semver entry (default affected, per-branch
/// carve-outs), and NVD's per-branch ranges on cpe o:linux:linux_kernel.
fn cve_2024_26581() -> Vec<EvidenceRow> {
    let d = Some(Affected);
    vec![
        r("cve5", Unknown, None, None, false, Some(Unaffected)),
        r("cve5", Affected, Some("6.5"), Some("6.5"), true, d),
        r("cve5", Unaffected, Some("0"), Some("6.5"), false, d),
        r("cve5", Unaffected, Some("5.4.269"), Some("5.4.*"), true, d),
        r("cve5", Unaffected, Some("5.10.210"), Some("5.10.*"), true, d),
        r("cve5", Unaffected, Some("5.15.149"), Some("5.15.*"), true, d),
        r("cve5", Unaffected, Some("6.1.78"), Some("6.1.*"), true, d),
        r("cve5", Unaffected, Some("6.6.17"), Some("6.6.*"), true, d),
        r("cve5", Unaffected, Some("6.7.5"), Some("6.7.*"), true, d),
        r("cve5", Unaffected, Some("6.8"), Some("*"), true, d),
        r("nvd", Affected, Some("5.4.262"), Some("5.4.269"), false, None),
        r("nvd", Affected, Some("5.10.190"), Some("5.10.210"), false, None),
        r("nvd", Affected, Some("5.15.124"), Some("5.15.149"), false, None),
        r("nvd", Affected, Some("6.1.43"), Some("6.1.78"), false, None),
        r("nvd", Affected, Some("6.4.8"), Some("6.6.17"), false, None),
        r("nvd", Affected, Some("6.7"), Some("6.7.5"), false, None),
    ]
}

#[test]
fn kernel_backport_window_is_confirmed_by_both_sources() {
    let rows = cve_2024_26581();
    for v in ["6.1.50", "6.6.10", "5.15.140", "6.7.2", "6.5"] {
        assert_eq!(tier(v, &rows).0, Tier::Confirmed, "{v}: {:?}", tier(v, &rows).1);
    }
}

#[test]
fn kernel_fixed_branches_are_not_affected() {
    let rows = cve_2024_26581();
    for v in ["6.1.78", "6.1.163", "6.6.17", "6.12.3", "5.4.300", "6.8"] {
        assert_eq!(tier(v, &rows).0, Tier::NotAffected, "{v}: {:?}", tier(v, &rows).1);
    }
}

#[test]
fn kernel_before_the_backport_landed_is_a_visible_disagreement() {
    // NVD knows the bug reached 6.1 at 6.1.43; the CNA's semver entry
    // cannot say so. Surfaced, not guessed.
    assert_eq!(tier("6.1.10", &cve_2024_26581()).0, Tier::Conflicting);
}

/// CVE-2023-38545 (curl SOCKS5): NVD on cpe a:haxx:libcurl; the CNA's
/// degenerate `version == lessThan` entries as the parser normalizes them
/// (`< lessThan`).
fn cve_2023_38545() -> Vec<EvidenceRow> {
    vec![
        r("nvd", Affected, Some("7.69.0"), Some("8.4.0"), false, None),
        r("cve5", Affected, None, Some("8.4.0"), false, None),
        r("cve5", Unaffected, None, Some("7.69.0"), false, None),
    ]
}

#[test]
fn curl_socks5() {
    let rows = cve_2023_38545();
    assert_eq!(tier("8.3.0", &rows).0, Tier::Confirmed);
    assert_eq!(tier("7.69.0", &rows).0, Tier::Confirmed);
    assert_eq!(tier("8.4.0", &rows).0, Tier::NotAffected);
    assert_eq!(tier("7.68.0", &rows).0, Tier::NotAffected);
}

/// CVE-2022-37434 (zlib inflateGetHeader): an old MITRE record with n/a
/// CNA data; NVD says through 1.2.12 inclusive.
#[test]
fn zlib_inflate_get_header() {
    let rows = vec![
        r("cve5", Unknown, None, None, false, None),
        r("nvd", Affected, None, Some("1.2.12"), true, None),
    ];
    assert_eq!(tier("1.2.12", &rows).0, Tier::Confirmed);
    assert_eq!(tier("1.2.11", &rows).0, Tier::Confirmed);
    assert_eq!(tier("1.2.13", &rows).0, Tier::NotAffected);
    assert_eq!(tier("1.3.1", &rows).0, Tier::NotAffected);
}
