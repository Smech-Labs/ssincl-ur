//! The identity matcher behind `cve_meta.matcher = v2`: tiers, coverage,
//! identity states, and verdict stickiness across the cutover.

use autobuilder_cve::{
    Coverage, CveStatus, Error, IdKind, IdentityDecision, IdentityState, Tier, VerdictStatus, decide, decide_identity,
    PromotionBlocked, get_group, group_cve_details, group_for, identities_for, matches_v2, open_in_memory, promotion_gate,
    propose_identity, record_local_patches, revoke_ruling, rule_not_affected, rulings_for, scan,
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
    assert_eq!(group_for(&conn, "zlib", "1.3.2").unwrap(), Some(g));
    assert_eq!(group_for(&conn, "zlib", "1.3.1").unwrap(), None);
    assert!(
        matches!(
            promotion_gate(&conn, "zlib", "1.3.2"),
            Err(autobuilder_cve::PromotionBlocked::NoIdentity { coverage: Coverage::Unmapped, .. })
        ),
        "a clean scan with no identity still needs the identity decided"
    );
}

#[test]
fn the_gate_wants_a_decided_identity() {
    use autobuilder_cve::PromotionBlocked::{NeedsReview, NoIdentity, NoScan};
    let conn = journal();
    for pkg in ["derived", "mapped", "untracked", "unmapped"] {
        scan(&conn, pkg, "1.0", "p").unwrap();
    }
    propose_identity(&conn, "derived", IdKind::Repo, "github.com/a/derived", IdentityState::Derived, "rule", "w")
        .unwrap();
    propose_identity(&conn, "mapped", IdKind::Repo, "github.com/a/mapped", IdentityState::Derived, "rule", "w").unwrap();
    confirm(&conn, "mapped", IdKind::Cpe, "a:mapped");
    set_untracked(&conn, "untracked", true, "first party", "sofar").unwrap();
    confirm(&conn, "unmapped", IdKind::Distro, "redhat/unmapped");

    let g = group_for(&conn, "derived", "1.0").unwrap().unwrap();
    match promotion_gate(&conn, "derived", "1.0") {
        Err(e @ NoIdentity { .. }) => {
            assert_eq!(e, NoIdentity { group_id: g.id.clone(), coverage: Coverage::Derived });
            assert!(e.to_string().contains(&format!("group {}", g.id)), "{e}");
        }
        other => panic!("derived-only: {other:?}"),
    }
    assert!(promotion_gate(&conn, "mapped", "1.0").is_ok());
    assert!(promotion_gate(&conn, "untracked", "1.0").is_ok());
    assert!(
        matches!(promotion_gate(&conn, "unmapped", "1.0"), Err(NoIdentity { coverage: Coverage::Unmapped, .. })),
        "a Red Hat name alone is not a decided identity"
    );
    assert_eq!(promotion_gate(&conn, "never", "1.0"), Err(NoScan));

    vuln(&conn, "CVE-2026-90", "PUBLISHED", 9.8);
    ev(&conn, "CVE-2026-90", "nvd", "cpe", "a:mapped", "affected", None, Some("2.0"));
    scan(&conn, "mapped", "1.0", "p").unwrap();
    assert!(matches!(promotion_gate(&conn, "mapped", "1.0"), Err(NeedsReview { .. })), "then the status decides");

    set_matcher_v2(&conn, false, "test").unwrap();
    assert!(promotion_gate(&conn, "derived", "1.0").is_ok(), "the schema-6 matcher has no identities to want");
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

/// S1 (review 2026-10-28): a submitter's proposal over a derived row
/// demoted it, dropped its matches and let the gate pass.
#[test]
fn a_proposal_cannot_demote_a_derived_identity() {
    let conn = journal();
    propose_identity(&conn, "foo", IdKind::Cpe, "acme:foo", IdentityState::Derived, "two facts", "w")
        .unwrap();
    vuln(&conn, "CVE-2026-9", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-9", "nvd", "cpe", "acme:foo", "affected", None, Some("2.0"));
    let e = propose_identity(&conn, "foo", IdKind::Cpe, "acme:foo", IdentityState::Proposed, "x", "agent");
    assert!(matches!(&e, Err(Error::InvalidIdentity { message, .. }) if message.contains("cannot demote")), "{e:?}");
    let row = &identities_for(&conn, "foo").unwrap()[0];
    assert_eq!((row.state, row.set_by.as_str()), (IdentityState::Derived, "w"));
    let set = matches_v2(&conn, "foo", "1.0").unwrap();
    assert_eq!((set.coverage, set.matches.len()), (Coverage::Derived, 1));

    let row = propose_identity(&conn, "foo", IdKind::Cpe, "acme:foo", IdentityState::Derived, "again", "w")
        .unwrap();
    assert_eq!((row.state, row.basis.as_str()), (IdentityState::Derived, "again"));
    propose_identity(&conn, "foo", IdKind::Cna, "acme/foo", IdentityState::Proposed, "name", "agent").unwrap();
    let row = propose_identity(&conn, "foo", IdKind::Cna, "acme/foo", IdentityState::Derived, "two facts", "w")
        .unwrap();
    assert_eq!(row.state, IdentityState::Derived);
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

/// F1 (review 2026-10-28): a v1 rescan after a v2 scan kept the v2
/// coverage, so the group's details came from the v2 matcher.
#[test]
fn a_v1_rescan_clears_what_a_v2_scan_wrote() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-11", "PUBLISHED", 7.5);
    ev(&conn, "CVE-2026-11", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    for v in ["1.3.1", "1.3.2"] {
        assert_eq!(scan(&conn, "zlib", v, "p").unwrap().coverage, Some(Coverage::Mapped));
    }
    set_matcher_v2(&conn, false, "rollback").unwrap();
    conn.execute(
        "INSERT INTO osv_vuln (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed,
         cvss_score, summary, \"references\", refreshed_at)
         VALUES ('OSV-11', 'CVE-2026-11', 'zlib', 'crates.io', '0', '1.3.2', 7.5, 's', '[]', 'now')",
        [],
    )
    .unwrap();
    scan(&conn, "zlib", "1.3.1", "p").unwrap();
    scan(&conn, "zlib", "1.3.2", "p").unwrap();
    for v in ["1.3.1", "1.3.2"] {
        let g = group_for(&conn, "zlib", v).unwrap().unwrap();
        assert_eq!((g.coverage, g.confirmed_count), (None, 0), "{v}");
        assert!(group_cve_details(&conn, &g.id).unwrap().iter().all(|d| d.applicability.is_some()), "{v}");
    }
    assert_eq!(group_for(&conn, "zlib", "1.3.2").unwrap().unwrap().status, CveStatus::Clean);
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
    decide(conn, &id, "CVE-2026-10", CveStatus::Waived, "reviewed upstream", "sofar").unwrap();
    vuln(conn, "CVE-2026-10", "PUBLISHED", 7.5);
    ev(conn, "CVE-2026-10", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    set_matcher_v2(conn, true, "test").unwrap();
    confirm(conn, "zlib", IdKind::Cpe, "zlib:zlib");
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
fn a_rejection_lasts_while_its_cve_matches_under_v2() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-12", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-12", "nvd", "cpe", "zlib:zlib", "affected", None, None);
    let id = scan(&conn, "zlib", "1.0", "p").unwrap().group.unwrap().id;
    decide(&conn, &id, "CVE-2026-12", CveStatus::Rejected, "no", "sofar").unwrap();
    assert_eq!(scan(&conn, "zlib", "1.0", "p").unwrap().group.unwrap().status, CveStatus::Rejected);
    conn.execute("DELETE FROM vuln_evidence", []).unwrap();
    assert!(scan(&conn, "zlib", "1.0", "p").unwrap().group.is_none(), "nothing blocks: Clean");
    assert!(promotion_gate(&conn, "zlib", "1.0").is_ok());
}

#[test]
fn v2_group_details_carry_tier_and_source_statements() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-20", "PUBLISHED", 9.8);
    ev(&conn, "CVE-2026-20", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    vuln(&conn, "CVE-2026-21", "PUBLISHED", 4.0);
    ev(&conn, "CVE-2026-21", "cve5", "cpe", "zlib:zlib", "unknown", None, None);
    let id = scan(&conn, "zlib", "1.3.2", "p").unwrap().group.unwrap().id;

    let d = autobuilder_cve::group_cve_details(&conn, &id).unwrap();
    let rows: Vec<_> = d.iter().map(|c| (c.osv_id.as_str(), c.tier)).collect();
    assert_eq!(
        rows,
        [("CVE-2026-20", Some(Tier::Confirmed)), ("CVE-2026-21", Some(Tier::Unversioned))]
    );
    assert_eq!(d[0].applicability, None);
    assert_eq!(d[0].statements[0].source, "nvd");
    assert_eq!(d[0].statements[0].range, "<1.3.3");
    assert_eq!(d[0].fixed_version.as_deref(), Some("1.3.3"));
}

#[test]
fn identity_preview_shows_matches_without_writing() {
    let conn = journal();
    vuln(&conn, "CVE-2026-30", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-30", "nvd", "cpe", "acme:foo", "affected", None, Some("2.0"));
    let out =
        autobuilder_cve::identity_preview(&conn, "foo", IdKind::Cpe, "ACME:Foo", &["1.0", "2.0"])
            .unwrap();
    assert_eq!(out[0].0, "1.0");
    assert_eq!((out[0].1.coverage, out[0].1.matches.len()), (Coverage::Derived, 1));
    assert!(out[1].1.matches.is_empty());
    assert!(autobuilder_cve::identities_for(&conn, "foo").unwrap().is_empty());
    assert!(autobuilder_cve::identity_preview(&conn, "foo", IdKind::Cpe, "foo", &["1"]).is_err());
}

#[test]
fn get_vuln_resolves_aliases_and_returns_all_evidence() {
    let conn = journal();
    vuln(&conn, "CVE-2026-40", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-40", "nvd", "cpe", "acme:foo", "affected", None, Some("2.0"));
    ev(&conn, "CVE-2026-40", "cve5", "cna", "acme/foo", "unknown", None, None);
    let rec = autobuilder_cve::get_vuln(&conn, "GHSA-xxxx").unwrap().unwrap();
    assert_eq!(rec.vuln_id, "CVE-2026-40");
    let sources: Vec<_> = rec.evidence.iter().map(|e| e.source.as_str()).collect();
    assert_eq!(sources, ["cve5", "nvd"]);
    assert!(autobuilder_cve::get_vuln(&conn, "CVE-1999-0001").unwrap().is_none());
}

/// F3 (review 2026-10-28): a lookup by id parsed every row's aliases. A
/// malformed aliases column elsewhere shows whether it still does.
#[test]
fn get_vuln_by_id_never_reads_other_rows() {
    let conn = journal();
    vuln(&conn, "CVE-2026-41", "PUBLISHED", 7.0);
    conn.execute("INSERT INTO vuln (vuln_id, aliases, state) VALUES ('CVE-2026-42', 'not json', 'PUBLISHED')", [])
        .unwrap();
    assert_eq!(autobuilder_cve::get_vuln(&conn, "CVE-2026-41").unwrap().unwrap().vuln_id, "CVE-2026-41");
    assert_eq!(autobuilder_cve::get_vuln(&conn, "CVE-2026-42").unwrap().unwrap().aliases, Vec::<String>::new());
}

#[test]
fn cpe_search_prefers_exact_products_and_escapes_wildcards() {
    let conn = journal();
    for (v, p, t, refs) in [
        ("madler", "zlib", "zlib", "[\"https://github.com/madler/zlib\"]"),
        ("zlib", "zlib", "zlib", "[\"https://zlib.net\"]"),
        ("acme", "zlib-ng", "zlib next gen", "[]"),
        ("acme", "foo_bar", "x", "[]"),
    ] {
        conn.execute(
            "INSERT INTO cpe_dict (vendor, product, title, \"references\") VALUES (?1,?2,?3,?4)",
            params![v, p, t, refs],
        )
        .unwrap();
    }
    let hits = autobuilder_cve::cpe_search(&conn, "ZLIB", 10).unwrap();
    let names: Vec<_> = hits.iter().map(|h| format!("{}:{}", h.vendor, h.product)).collect();
    assert_eq!(names, ["zlib:zlib", "madler:zlib", "acme:zlib-ng"]);
    let by_ref = autobuilder_cve::cpe_search(&conn, "github.com/madler", 10).unwrap();
    assert_eq!(by_ref[0].references, ["https://github.com/madler/zlib"]);
    assert!(autobuilder_cve::cpe_search(&conn, "z_ib", 10).unwrap().is_empty());
    assert!(autobuilder_cve::cpe_search(&conn, "o%b", 10).unwrap().is_empty());
    assert_eq!(autobuilder_cve::cpe_search(&conn, "o_b", 10).unwrap()[0].product, "foo_bar");
    assert!(autobuilder_cve::cpe_search(&conn, "  ", 10).unwrap().is_empty());
}

#[test]
fn prior_rulings_show_verdicts_on_shared_cves_newest_first() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-50", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-50", "nvd", "cpe", "zlib:zlib", "affected", None, Some("9.0"));
    vuln(&conn, "CVE-2026-51", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-51", "nvd", "cpe", "zlib:zlib", "affected", Some("1.2"), Some("9.0"));
    let g10 = scan(&conn, "zlib", "1.0", "p").unwrap().group.unwrap().id;
    let g11 = scan(&conn, "zlib", "1.1", "p").unwrap().group.unwrap().id;
    let g12 = scan(&conn, "zlib", "1.2", "p").unwrap().group.unwrap().id;
    decide(&conn, &g10, "CVE-2026-50", CveStatus::Waived, "unreachable on 1.0", "sofar").unwrap();
    decide(&conn, &g11, "CVE-2026-50", CveStatus::AcceptedRisk, "mitigated", "sofar").unwrap();
    let prior = autobuilder_cve::prior_rulings(&conn, &g12).unwrap();
    let got: Vec<_> = prior.iter().map(|p| (p.version.as_str(), p.verdict.status, p.vuln_id.as_str())).collect();
    assert_eq!(
        got,
        [("1.1", VerdictStatus::AcceptedRisk, "CVE-2026-50"), ("1.0", VerdictStatus::Waived, "CVE-2026-50")]
    );
    autobuilder_cve::revoke_verdict(&conn, &g11, "CVE-2026-50", "sofar").unwrap();
    let prior = autobuilder_cve::prior_rulings(&conn, &g12).unwrap();
    assert_eq!(prior.iter().map(|p| p.version.as_str()).collect::<Vec<_>>(), ["1.0"], "an undone verdict is not shown");
}

#[test]
fn unmapped_queue_and_vuln_packages() {
    let conn = journal();
    for pkg in ["a", "b", "c", "d"] {
        scan(&conn, pkg, "1.0", "p").unwrap();
    }
    confirm(&conn, "b", IdKind::Cpe, "acme:b");
    autobuilder_cve::propose_identity(&conn, "c", IdKind::Cpe, "acme:c", IdentityState::Proposed, "x", "y")
        .unwrap();
    set_untracked(&conn, "d", true, "first party", "sofar").unwrap();
    assert_eq!(autobuilder_cve::unmapped_packages(&conn, None, 10).unwrap(), ["a", "c"]);
    assert_eq!(autobuilder_cve::unmapped_packages(&conn, Some("a"), 10).unwrap(), ["c"]);

    vuln(&conn, "CVE-2026-60", "PUBLISHED", 5.0);
    ev(&conn, "CVE-2026-60", "nvd", "cpe", "acme:b", "affected", None, None);
    ev(&conn, "CVE-2026-60", "nvd", "cpe", "acme:c", "affected", None, None);
    let pk: Vec<_> = autobuilder_cve::vuln_packages(&conn, "CVE-2026-60")
        .unwrap()
        .into_iter()
        .map(|i| i.source_name)
        .collect();
    assert_eq!(pk, ["b"], "a proposed identity ties nothing");
}

#[test]
fn a_distro_identity_is_secondary() {
    let conn = journal();
    propose_identity(&conn, "usbredir", IdKind::Distro, "redhat/usbredir", IdentityState::Derived, "name", "w")
        .unwrap();
    vuln(&conn, "CVE-2026-8", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-8", "cve5", "distro", "redhat/usbredir", "unknown", None, None);
    let set = matches_v2(&conn, "usbredir", "0.15.0").unwrap();
    assert_eq!(set.coverage, Coverage::Unmapped, "a distro key is never coverage");
    assert_eq!((set.matches.len(), set.matches[0].tier), (1, Tier::Unversioned));
    let g = scan(&conn, "usbredir", "0.15.0", "p").unwrap().group.unwrap();
    assert_eq!((g.status, g.unversioned_count), (CveStatus::NeedsReview, 1), "no KEV needed");

    confirm(&conn, "usbredir", IdKind::Repo, "gitlab.freedesktop.org/spice/usbredir");
    vuln(&conn, "CVE-2026-9", "PUBLISHED", 7.0);
    ev(&conn, "CVE-2026-9", "cve5", "distro", "redhat/usbredir", "unknown", None, None);
    ev(&conn, "CVE-2026-9", "cve5", "repo", "gitlab.freedesktop.org/spice/usbredir", "affected", None, Some("0.16.0"));
    let set = matches_v2(&conn, "usbredir", "0.15.0").unwrap();
    assert_eq!(set.coverage, Coverage::Mapped);
    let m = set.matches.iter().find(|m| m.vuln_id == "CVE-2026-9").unwrap();
    assert_eq!(m.tier, Tier::Confirmed, "the upstream key alone decides");
    assert!(m.statements.iter().all(|s| s.identities.iter().all(|i| i.kind == IdKind::Repo)));
}

/// T4 (review 2026-10-28): NotAffected never blocks, even KEV-listed and
/// through a distro identity; matches_v2 filters it out, so only this pins it.
#[test]
fn which_tiers_block() {
    use autobuilder_cve::{IdentityRef, SourceStatement, Statement, VulnMatch};
    let m = |tier, kev, kind| VulnMatch {
        vuln_id: "CVE-2026-50".into(),
        cve_ids: Vec::new(),
        tier,
        fixed: None,
        statements: vec![SourceStatement {
            source: "nvd".into(),
            statement: Statement::Affected,
            range: String::new(),
            fix: None,
            identities: vec![IdentityRef { kind, key: "k".into(), state: IdentityState::Confirmed }],
        }],
        cvss: 9.0,
        kev,
        summary: None,
    };
    for kev in [false, true] {
        for kind in [IdKind::Cpe, IdKind::Distro] {
            assert!(!m(Tier::NotAffected, kev, kind).blocks());
            assert!(m(Tier::Confirmed, kev, kind).blocks());
            assert!(m(Tier::Conflicting, kev, kind).blocks());
            assert_eq!(m(Tier::Unversioned, kev, kind).blocks(), kev || kind == IdKind::Distro);
        }
    }
}

#[test]
fn identity_key_search_finds_the_keys_records_use_with_their_holders() {
    let conn = journal();
    for (id, key) in [("CVE-2026-71", "postgresql/postgresql"), ("CVE-2026-72", "postgresql/postgresql")] {
        vuln(&conn, id, "PUBLISHED", 5.0);
        ev(&conn, id, "cve5", "cna", key, "affected", None, Some("18.1"));
    }
    vuln(&conn, "CVE-2026-73", "PUBLISHED", 5.0);
    ev(&conn, "CVE-2026-73", "cve5", "cna", "dalibo/postgresql anonymizer", "affected", None, None);
    ev(&conn, "CVE-2026-73", "nvd", "cpe", "postgresql:postgresql", "affected", None, None);
    confirm(&conn, "postgresql", IdKind::Cpe, "postgresql:postgresql");

    let hits = autobuilder_cve::search_identity_keys(&conn, "PostgreSQL", None, 10).unwrap();
    let keys: Vec<_> = hits.iter().map(|h| (h.kind, h.key.as_str(), h.records)).collect();
    assert_eq!(
        keys,
        [
            (IdKind::Cna, "postgresql/postgresql", 2),
            (IdKind::Cna, "dalibo/postgresql anonymizer", 1),
            (IdKind::Cpe, "postgresql:postgresql", 1),
        ]
    );
    assert!(hits[0].claims.is_empty());
    assert_eq!(hits[2].claims[0].source_name, "postgresql");
    assert_eq!(hits[2].claims[0].state, IdentityState::Confirmed);

    let exact = autobuilder_cve::search_identity_keys(&conn, "postgresql:postgresql", None, 10).unwrap();
    assert_eq!(exact[0].key, "postgresql:postgresql", "an exact key sorts first");
    let cpe = autobuilder_cve::search_identity_keys(&conn, "postgres", Some(IdKind::Cpe), 10).unwrap();
    assert_eq!(cpe.len(), 1);
    assert!(autobuilder_cve::search_identity_keys(&conn, "po", None, 10).unwrap().is_empty());
    assert!(autobuilder_cve::search_identity_keys(&conn, "100%", None, 10).unwrap().is_empty(), "% is literal");
    assert_eq!(autobuilder_cve::search_identity_keys(&conn, "postgres", None, 1).unwrap().len(), 1);
}

#[test]
fn package_search_lists_scanned_names_with_coverage() {
    let conn = journal();
    for pkg in ["postgresql", "postgresql-jdbc", "libpq", "php"] {
        scan(&conn, pkg, "1.0", "p").unwrap();
    }
    confirm(&conn, "postgresql-jdbc", IdKind::Cpe, "postgresql:postgresql_jdbc_driver");
    let found = autobuilder_cve::search_packages(&conn, "POSTGRESQL", 10).unwrap();
    assert_eq!(
        found,
        [("postgresql".to_string(), Coverage::Unmapped), ("postgresql-jdbc".to_string(), Coverage::Mapped)]
    );
    assert!(autobuilder_cve::search_packages(&conn, "ph", 10).unwrap().is_empty());
    assert_eq!(autobuilder_cve::search_packages(&conn, "p_p", 10).unwrap(), [], "_ is literal");
}

/// perl-DBD-MariaDB: a confirmed identity left its group at the coverage
/// and CVE list of its last scan, so the gate read Clean over records the
/// new identity matched.
#[test]
fn an_identity_decision_rescans_the_packages_groups() {
    let conn = journal();
    let id = scan(&conn, "zlib", "1.3.2", "p").unwrap().scan_id;
    vuln(&conn, "CVE-2026-20", "PUBLISHED", 7.5);
    ev(&conn, "CVE-2026-20", "nvd", "cpe", "zlib:zlib", "affected", None, Some("1.3.3"));
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!((g.status, g.coverage), (CveStatus::Clean, Some(Coverage::Unmapped)));

    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!((g.status, g.coverage), (CveStatus::NeedsReview, Some(Coverage::Mapped)));
    assert_eq!(g.vuln_ids, ["CVE-2026-20"]);
    assert!(matches!(promotion_gate(&conn, "zlib", "1.3.2"), Err(PromotionBlocked::NeedsReview { .. })));

    decide_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityDecision::Reject, "namesake", "sofar").unwrap();
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!((g.status, g.coverage), (CveStatus::Clean, Some(Coverage::Unmapped)));

    set_untracked(&conn, "zlib", true, "first party", "sofar").unwrap();
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().coverage, Some(Coverage::Untracked));
    set_untracked(&conn, "zlib", false, "", "sofar").unwrap();
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().coverage, Some(Coverage::Unmapped));

    propose_identity(&conn, "zlib", IdKind::Cna, "madler/zlib", IdentityState::Derived, "rule", "w").unwrap();
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().coverage, Some(Coverage::Derived), "a new derived row too");
}

#[test]
fn a_ruling_clears_a_vulnerability_for_every_version_once() {
    let conn = journal();
    confirm(&conn, "linux", IdKind::Cna, "linux/linux");
    vuln(&conn, "CVE-2021-28688", "PUBLISHED", 7.8);
    ev(&conn, "CVE-2021-28688", "cve5", "cna", "linux/linux", "affected", Some("3.11"), None);
    let old = scan(&conn, "linux", "7.2.14", "p").unwrap().scan_id;
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::NeedsReview);

    assert!(matches!(
        rule_not_affected(&conn, "linux", "CVE-2021-28688", None, " ", "sofar"),
        Err(Error::BasisRequired { .. })
    ));
    assert!(matches!(rule_not_affected(&conn, "linux", "CVE-1999-1", None, "x", "sofar"), Err(Error::VulnNotFound { .. })));
    let r = rule_not_affected(&conn, "linux", "GHSA-xxxx", None, "open range nobody closed", "sofar").unwrap();
    assert_eq!(r.vuln_id, "CVE-2021-28688", "an alias rules the record");
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::Clean, "the existing group rescans");

    let next = scan(&conn, "linux", "7.3.1", "p").unwrap();
    assert!(next.group.is_none(), "a later version is clean too");
    let m = matches_v2(&conn, "linux", "7.3.1").unwrap();
    assert!(m.matches.is_empty());
    assert_eq!((m.ruled[0].vuln.vuln_id.as_str(), m.ruled[0].vuln.tier), ("CVE-2021-28688", Tier::Confirmed));
    assert!(matches_v2(&conn, "other", "7.3.1").unwrap().ruled.is_empty(), "per package");

    conn.execute("UPDATE vuln SET modified = '2999-01-01T00:00:00.000Z'", []).unwrap();
    assert_eq!(rulings_for(&conn, "linux").unwrap()[0].record_modified.as_deref(), Some("2999-01-01T00:00:00.000Z"));

    assert!(!revoke_ruling(&conn, "linux", "CVE-1999-1").unwrap(), "an unknown id revokes nothing");
    assert!(revoke_ruling(&conn, "linux", "GHSA-xxxx").unwrap(), "an alias revokes the record's ruling");
    assert!(rulings_for(&conn, "linux").unwrap().is_empty());
    assert!(!revoke_ruling(&conn, "linux", "CVE-2021-28688").unwrap());
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::NeedsReview);
}

#[test]
fn a_ruling_decides_alone_even_for_a_kev_record() {
    let conn = journal();
    confirm(&conn, "linux", IdKind::Cna, "linux/linux");
    vuln(&conn, "CVE-2021-28688", "PUBLISHED", 7.8);
    ev(&conn, "CVE-2021-28688", "cve5", "cna", "linux/linux", "affected", Some("3.11"), None);
    kev(&conn, "CVE-2021-28688");
    let g = scan(&conn, "linux", "7.2.14", "p").unwrap().scan_id;
    assert!(promotion_gate(&conn, "linux", "7.2.14").is_err());

    rule_not_affected(&conn, "linux", "CVE-2021-28688", None, "first", "a").unwrap();
    let r = rule_not_affected(&conn, "linux", "CVE-2021-28688", None, "second", "b").unwrap();
    assert_eq!((r.rationale.as_str(), r.set_by.as_str()), ("second", "b"), "a re-ruling replaces the row");
    assert_eq!(rulings_for(&conn, "linux").unwrap().len(), 1);
    let m = matches_v2(&conn, "linux", "7.2.14").unwrap();
    assert!(m.matches.is_empty());
    assert!(m.ruled[0].vuln.kev, "KEV is shown, not an override");
    assert_eq!(get_group(&conn, &g).unwrap().unwrap().status, CveStatus::Clean);
    assert!(promotion_gate(&conn, "linux", "7.2.14").is_ok());
}

#[test]
fn a_ruling_lifts_a_rejected_cve() {
    let conn = journal();
    confirm(&conn, "zlib", IdKind::Cpe, "zlib:zlib");
    vuln(&conn, "CVE-2026-12", "PUBLISHED", 9.0);
    ev(&conn, "CVE-2026-12", "nvd", "cpe", "zlib:zlib", "affected", None, None);
    let id = scan(&conn, "zlib", "1.0", "p").unwrap().group.unwrap().id;
    decide(&conn, &id, "CVE-2026-12", CveStatus::Rejected, "no", "sofar").unwrap();
    rule_not_affected(&conn, "zlib", "CVE-2026-12", None, "never built", "sofar").unwrap();
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().status, CveStatus::Clean, "the rejected CVE no longer matches");
}

#[test]
fn a_versioned_ruling_holds_from_its_floor_up() {
    let conn = journal();
    confirm(&conn, "libvirt", IdKind::Cna, "redhat/libvirt");
    vuln(&conn, "CVE-2018-5748", "PUBLISHED", 6.5);
    ev(&conn, "CVE-2018-5748", "cve5", "cna", "redhat/libvirt", "affected", Some("0.9"), None);
    let old = scan(&conn, "libvirt", "9.9.0", "p").unwrap().scan_id;
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::NeedsReview);

    assert!(matches!(
        rule_not_affected(&conn, "libvirt", "CVE-2018-5748", Some("ten"), "debian and red hat", "sofar"),
        Err(Error::InvalidVersion { .. })
    ));
    let r = rule_not_affected(&conn, "libvirt", "CVE-2018-5748", Some(" 10.0.0 "), "debian and red hat", "sofar").unwrap();
    assert_eq!(r.from_version.as_deref(), Some("10.0.0"));
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::NeedsReview, "below the floor it still matches");
    assert_eq!(matches_v2(&conn, "libvirt", "9.9.0").unwrap().matches.len(), 1);
    for v in ["10.0.0", "12.9.0"] {
        let m = matches_v2(&conn, "libvirt", v).unwrap();
        assert!(m.matches.is_empty(), "{v}");
        assert_eq!(m.ruled[0].ruling.from_version.as_deref(), Some("10.0.0"));
    }
    assert!(scan(&conn, "libvirt", "12.9.0", "p").unwrap().group.is_none(), "a later version is clean");

    rule_not_affected(&conn, "libvirt", "CVE-2018-5748", None, "never built", "sofar").unwrap();
    assert_eq!(rulings_for(&conn, "libvirt").unwrap()[0].from_version, None, "a new ruling replaces the floor");
    assert_eq!(get_group(&conn, &old).unwrap().unwrap().status, CveStatus::Clean);
}

#[test]
fn a_recipe_patch_named_for_a_cve_fixes_it_in_the_build() {
    let conn = journal();
    confirm(&conn, "zip", IdKind::Cna, "info-zip/zip");
    vuln(&conn, "CVE-2014-8139", "PUBLISHED", 7.8);
    ev(&conn, "CVE-2014-8139", "cve5", "cna", "info-zip/zip", "affected", Some("0"), None);
    let g = scan(&conn, "zip", "3.0", "p").unwrap().scan_id;
    assert_eq!(get_group(&conn, &g).unwrap().unwrap().status, CveStatus::NeedsReview);

    let rec = record_local_patches(&conn, "zip", "3.0", "7", &["patches/0001-zip-3.0-cve-2014-8139.patch", "0002-man.patch"]).unwrap();
    assert_eq!((rec.len(), rec[0].vuln_id.as_str(), rec[0].patch.as_str()), (1, "CVE-2014-8139", "0001-zip-3.0-cve-2014-8139.patch"));
    assert_eq!(get_group(&conn, &g).unwrap().unwrap().status, CveStatus::NeedsReview, "recording alone rescans nothing");
    let r = scan(&conn, "zip", "3.0", "p").unwrap();
    assert!(r.group.is_none(), "the build's own scan is clean");
    let m = matches_v2(&conn, "zip", "3.0").unwrap();
    assert!(m.matches.is_empty());
    assert_eq!((m.patched[0].vuln.vuln_id.as_str(), m.patched[0].patch.release.as_str()), ("CVE-2014-8139", "7"));
    assert!(matches_v2(&conn, "zip", "3.1").unwrap().patched.is_empty(), "per version");

    rule_not_affected(&conn, "zip", "CVE-2014-8139", None, "never built", "sofar").unwrap();
    let m = matches_v2(&conn, "zip", "3.0").unwrap();
    assert_eq!((m.ruled.len(), m.patched.len()), (1, 0), "a ruling wins over a patch");
    revoke_ruling(&conn, "zip", "CVE-2014-8139").unwrap();

    record_local_patches(&conn, "zip", "3.0", "8", &["0002-man.patch"]).unwrap();
    assert_eq!(scan(&conn, "zip", "3.0", "p").unwrap().group.map(|g| g.status), Some(CveStatus::NeedsReview), "a dropped patch reopens it");
}
