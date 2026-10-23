//! The identity matcher behind `cve_meta.matcher = v2`: tiers, coverage,
//! identity states, and verdict stickiness across the cutover.

use autobuilder_cve::{
    Coverage, CveStatus, IdKind, IdentityDecision, IdentityState, Tier, decide, decide_identity,
    get_group, matches_v2, open_in_memory, promotion_gate, propose_identity, scan,
    set_matcher_v2, set_untracked,
};
use rusqlite::{Connection, params};

fn journal() -> Connection {
    let conn = open_in_memory().unwrap();
    set_matcher_v2(&conn, true, "test").unwrap();
    conn
}

fn vuln(conn: &Connection, id: &str, state: &str, cvss: f64) {
    conn.execute(
        "INSERT OR REPLACE INTO vuln (vuln_id, aliases, state, summary, cvss_score)
         VALUES (?1, '[\"GHSA-xxxx\"]', ?2, ?3, ?4)",
        params![id, state, format!("summary of {id}"), cvss],
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn ev(
    conn: &Connection,
    id: &str,
    source: &str,
    kind: &str,
    key: &str,
    status: &str,
    start: Option<&str>,
    end: Option<&str>,
) {
    conn.execute(
        "INSERT INTO vuln_evidence (vuln_id, source, id_kind, id_key, status, start, \"end\",
         refreshed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'now')",
        params![id, source, kind, key, status, start, end],
    )
    .unwrap();
}

fn confirm(conn: &Connection, pkg: &str, kind: IdKind, key: &str) {
    decide_identity(conn, pkg, kind, key, IdentityDecision::Confirm, "checked", "sofar").unwrap();
}

fn kev(conn: &Connection, cve: &str) {
    conn.execute(
        "INSERT INTO cve_kev (cve_id, fetched_at) VALUES (?1, 'now')",
        params![cve],
    )
    .unwrap();
}

#[test]
fn an_unmapped_package_matches_nothing_even_with_evidence_under_its_name() {
    let conn = journal();
    vuln(&conn, "CVE-2026-1", "PUBLISHED", 9.8);
    ev(&conn, "CVE-2026-1", "nvd", "cpe", "zlib:zlib", "affected", None, Some("2.0"));
    let r = scan(&conn, "zlib", "1.3.2", "p").unwrap();
    assert!(r.group.is_none());
    assert_eq!(r.coverage, Some(Coverage::Unmapped));
    let g = get_group(&conn, &r.scan_id).unwrap().unwrap();
    assert_eq!((g.status, g.coverage), (CveStatus::Clean, Some(Coverage::Unmapped)));
    assert!(promotion_gate(&conn, "zlib", "1.3.2").is_ok());
}

#[test]
fn a_confirmed_identity_and_an_affected_range_need_review() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-1", "PUBLISHED", 9.8);
    ev(&conn, "CVE-2026-1", "nvd", "cpe", "zlib:zlib", "affected", Some("1.3.1"), Some("1.3.3"));
    ev(&conn, "CVE-2026-1", "cve5", "cna", "madler/zlib", "affected", None, Some("1.3.3"));

    let g = scan(&conn, "zlib", "1.3.2", "p").unwrap().group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!((g.confirmed_count, g.conflicting_count), (1, 0));
    assert_eq!(g.cve_ids, ["CVE-2026-1"]);
    assert_eq!(g.vuln_ids, ["CVE-2026-1"]);
    assert_eq!(g.fixed_version.as_deref(), Some("1.3.3"));
    assert_eq!(g.coverage, Some(Coverage::Mapped));
    assert!(promotion_gate(&conn, "zlib", "1.3.2").is_err());

    let set = matches_v2(&conn, "zlib", "1.3.2").unwrap();
    assert_eq!(set.matches.len(), 1);
    assert_eq!(set.matches[0].statements.len(), 1, "cna evidence is not ours");
    assert!(scan(&conn, "zlib", "1.3.3", "p").unwrap().group.is_none());
}

#[test]
fn disagreeing_sources_are_conflicting_and_block() {
    let conn = journal();
    confirm(&conn, "expat", IdKind::Cpe, "libexpat_project:libexpat");
    confirm(&conn, "expat", IdKind::Repo, "github.com/libexpat/libexpat");
    vuln(&conn, "CVE-2026-2", "PUBLISHED", 5.5);
    ev(&conn, "CVE-2026-2", "nvd", "cpe", "libexpat_project:libexpat", "affected", None, Some("2.9.1"));
    ev(&conn, "CVE-2026-2", "cve5", "repo", "github.com/libexpat/libexpat", "affected", None, Some("2.8.0"));

    let g = scan(&conn, "expat", "2.9.0", "p").unwrap().group.unwrap();
    assert_eq!((g.status, g.confirmed_count, g.conflicting_count), (CveStatus::NeedsReview, 0, 1));
    assert!(g.fixed_version.is_none(), "only Confirmed matches name the bump target");
}

#[test]
fn unversioned_blocks_only_with_kev() {
    let conn = journal();
    confirm(&conn, "foo", IdKind::Cna, "acme/foo");
    vuln(&conn, "CVE-2026-3", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-3", "cve5", "cna", "acme/foo", "unknown", None, None);

    let r = scan(&conn, "foo", "1.0", "p").unwrap();
    assert!(r.group.is_none());
    let g = get_group(&conn, &r.scan_id).unwrap().unwrap();
    assert_eq!((g.status, g.unversioned_count), (CveStatus::Clean, 1));

    kev(&conn, "CVE-2026-3");
    let g = scan(&conn, "foo", "1.0", "p").unwrap().group.unwrap();
    assert_eq!((g.status, g.kev_count), (CveStatus::NeedsReview, 1));
}

#[test]
fn rejected_records_and_proposed_identities_never_match() {
    let conn = journal();
    confirm(&conn, "foo", IdKind::Cna, "acme/foo");
    propose_identity(&conn, "foo", IdKind::Cpe, "acme:foo", IdentityState::Proposed, "name", "bot")
        .unwrap();
    vuln(&conn, "CVE-2026-4", "REJECTED", 9.0);
    ev(&conn, "CVE-2026-4", "cve5", "cna", "acme/foo", "affected", None, None);
    vuln(&conn, "CVE-2026-5", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-5", "nvd", "cpe", "acme:foo", "affected", None, None);
    assert!(matches_v2(&conn, "foo", "1.0").unwrap().matches.is_empty());
}

#[test]
fn a_derived_identity_matches_and_is_labelled_unconfirmed() {
    let conn = journal();
    propose_identity(&conn, "foo", IdKind::Cpe, "acme:foo", IdentityState::Derived, "two facts", "w")
        .unwrap();
    vuln(&conn, "CVE-2026-6", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-6", "nvd", "cpe", "acme:foo", "affected", None, Some("2.0"));
    let set = matches_v2(&conn, "foo", "1.0").unwrap();
    assert_eq!(set.coverage, Coverage::Derived);
    assert_eq!(set.matches[0].tier, Tier::Confirmed);
    assert!(!set.matches[0].statements[0].identity_confirmed());
}

#[test]
fn a_project_feed_overrides_nvd() {
    let conn = journal();
    confirm(&conn, "curl", IdKind::Cpe, "haxx:curl");
    confirm(&conn, "curl", IdKind::Osv, "curl/curl");
    vuln(&conn, "CVE-2026-7", "PUBLISHED", 7.5);
    ev(&conn, "CVE-2026-7", "nvd", "cpe", "haxx:curl", "affected", None, Some("8.22.0"));
    ev(&conn, "CVE-2026-7", "feed:curl", "osv", "curl/curl", "affected", Some("8.0.0"), Some("8.20.0"));
    assert!(scan(&conn, "curl", "8.21.0", "p").unwrap().group.is_none());
}

#[test]
fn untracked_packages_match_nothing() {
    let conn = journal();
    confirm(&conn, "ur-tool", IdKind::Cna, "ur/ur-tool");
    set_untracked(&conn, "ur-tool", true, "first party", "sofar").unwrap();
    vuln(&conn, "CVE-2026-8", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-8", "cve5", "cna", "ur/ur-tool", "affected", None, None);
    let r = scan(&conn, "ur-tool", "1.0", "p").unwrap();
    assert_eq!((r.group.is_none(), r.coverage), (true, Some(Coverage::Untracked)));
}

fn v1_waived_group(conn: &Connection) -> autobuilder_cve::GroupId {
    set_matcher_v2(conn, false, "test").unwrap();
    conn.execute(
        "INSERT INTO osv_vuln (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed,
         cvss_score, summary, \"references\", refreshed_at)
         VALUES ('DEBIAN-CVE-2026-10', 'CVE-2026-10', 'zlib', 'Debian', '0', NULL, 7.5, 's',
                 '[]', 'now')",
        [],
    )
    .unwrap();
    let id = scan(conn, "zlib", "1.3.2", "p").unwrap().group.unwrap().id;
    decide(conn, &id, CveStatus::Waived, "reviewed upstream", "sofar").unwrap();
    set_matcher_v2(conn, true, "test").unwrap();
    confirm(conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(conn, "CVE-2026-10", "PUBLISHED", 7.5);
    ev(conn, "CVE-2026-10", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    id
}

#[test]
fn a_verdict_survives_the_cutover_on_its_cve_id() {
    let conn = open_in_memory().unwrap();
    let id = v1_waived_group(&conn);
    let r = scan(&conn, "zlib", "1.3.2", "p").unwrap();
    assert_eq!(r.scan_id, id);
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!(g.status, CveStatus::Waived);
    assert_eq!(g.vuln_ids, ["CVE-2026-10"]);
}

#[test]
fn a_new_blocking_cve_after_the_cutover_reopens_the_group() {
    let conn = open_in_memory().unwrap();
    let id = v1_waived_group(&conn);
    vuln(&conn, "CVE-2026-11", "PUBLISHED", 5.0);
    ev(&conn, "CVE-2026-11", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    scan(&conn, "zlib", "1.3.2", "p").unwrap();
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().status, CveStatus::NeedsReview);
}

#[test]
fn rejected_is_permanent_under_v2() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-12", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-12", "nvd", "cpe", "zlib:zlib", "affected", None, None);
    let id = scan(&conn, "zlib", "1.0", "p").unwrap().group.unwrap().id;
    decide(&conn, &id, CveStatus::Rejected, "no", "sofar").unwrap();
    conn.execute("DELETE FROM vuln_evidence", []).unwrap();
    let r = scan(&conn, "zlib", "1.0", "p").unwrap();
    assert_eq!(r.group.unwrap().status, CveStatus::Rejected);
}
