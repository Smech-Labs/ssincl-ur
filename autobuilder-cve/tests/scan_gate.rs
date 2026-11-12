//! End-to-end tests over a synthetic OSV index: scan, gate, decide.

use autobuilder_cve::{
    CveStatus, Error, GroupId, PromotionBlocked, Severity, VerdictStatus, clear_line_spec, decide, get_group,
    revoke_verdict,
    group_cve_details, line_spec_for, list_exposures, list_groups, list_line_specs, open_in_memory,
    ExposureFilter, GroupFilter, Page,
    open_or_init, promotion_gate, scan, set_line_spec,
};
use rusqlite::{Connection, params};

/// Insert one OSV record into the (cve-watcher-owned) index.
#[allow(clippy::too_many_arguments)]
fn osv(
    conn: &Connection,
    osv_id: &str,
    cve_aliases: &str,
    pkg: &str,
    introduced: Option<&str>,
    fixed: Option<&str>,
    cvss: f64,
    summary: &str,
) {
    conn.execute(
        "INSERT INTO osv_vuln
         (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
          cvss_score, summary, \"references\", refreshed_at)
         VALUES (?1,?2,?3,'Debian',?4,?5,'CVSS:3.1',?6,?7,'[]','2026-06-15T00:00:00.000Z')",
        params![osv_id, cve_aliases, pkg, introduced, fixed, cvss, summary],
    )
    .unwrap();
}

fn epss(conn: &Connection, cve: &str, score: f64) {
    conn.execute(
        "INSERT INTO cve_epss (cve_id, epss_score, epss_percentile, fetched_at)
         VALUES (?1, ?2, 0.9, '2026-06-15T00:00:00.000Z')",
        params![cve, score],
    )
    .unwrap();
}

fn kev(conn: &Connection, cve: &str) {
    conn.execute(
        "INSERT INTO cve_kev (cve_id, vendor_project, product, date_added,
         short_description, fetched_at)
         VALUES (?1, 'v', 'p', '2026-06-01', 'exploited', '2026-06-15T00:00:00.000Z')",
        params![cve],
    )
    .unwrap();
}

fn purl(name: &str, version: &str) -> String {
    format!("pkg:rpm/ur/{name}@{version}-1")
}

#[test]
fn clean_scan_records_sentinel_and_gate_passes() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("3.0.0"), Some("3.0.8"), 7.5, "x");

    // zlib has no index entry at all.
    let res = scan(&conn, "zlib", "1.3", &purl("zlib", "1.3")).unwrap();
    assert!(res.group.is_none(), "no hits -> clean");

    // A clean scan passes the gate...
    assert!(promotion_gate(&conn, "zlib", "1.3").is_ok());
    // ...but a never-scanned package does not.
    assert_eq!(
        promotion_gate(&conn, "never", "9").unwrap_err(),
        PromotionBlocked::NoScan
    );
}

#[test]
fn version_outside_range_is_clean() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("3.0.0"), Some("3.0.8"), 7.5, "x");
    // 3.0.8 is the fixed (exclusive) bound -> not affected.
    let res = scan(&conn, "openssl", "3.0.8", &purl("openssl", "3.0.8")).unwrap();
    assert!(res.group.is_none());
    assert!(promotion_gate(&conn, "openssl", "3.0.8").is_ok());
}

#[test]
fn hit_creates_needsreview_group_and_blocks_gate() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("3.0.0"), Some("3.0.8"), 7.5, "boom");
    osv(&conn, "OSV-2", "CVE-2026-0002", "openssl", Some("3.0.5"), None, 9.8, "kaboom");
    epss(&conn, "CVE-2026-0002", 0.7);
    kev(&conn, "CVE-2026-0002");

    let res = scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).unwrap();
    let g = res.group.expect("hits");
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!(g.cve_ids, vec!["CVE-2026-0001", "CVE-2026-0002"]);
    assert_eq!(g.osv_ids, vec!["OSV-1", "OSV-2"]);
    assert_eq!(g.max_severity, Severity::Critical);
    assert!((g.max_cvss - 9.8).abs() < 1e-5);
    assert!((g.max_epss - 0.7).abs() < 1e-5);
    assert_eq!(g.kev_count, 1);
    assert_eq!(g.fixed_version.as_deref(), Some("3.0.8"));
    assert!(g.summary.contains("boom"));
    assert!(g.scanned_at.ends_with('Z'), "scanned_at is RFC3339 UTC");

    match promotion_gate(&conn, "openssl", "3.0.7").unwrap_err() {
        PromotionBlocked::NeedsReview { cve_count, max_severity, .. } => {
            assert_eq!(cve_count, 2);
            assert_eq!(max_severity, Severity::Critical);
        }
        other => panic!("expected NeedsReview, got {other:?}"),
    }
}

#[test]
fn accepted_risk_and_waived_pass_the_gate() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "curl", Some("8.0"), Some("8.5"), 6.5, "y");
    let res = scan(&conn, "curl", "8.2", &purl("curl", "8.2")).unwrap();
    let id = res.scan_id;

    let g = decide(&conn, &id, "CVE-2026-0001", CveStatus::AcceptedRisk, "patched downstream", "alice").unwrap();
    assert_eq!(g.status, CveStatus::AcceptedRisk);
    assert_eq!(g.vuln_verdicts.len(), 1);
    assert_eq!((g.vuln_verdicts[0].vuln_id.as_str(), g.vuln_verdicts[0].decided_by.as_str()), ("CVE-2026-0001", "alice"));
    assert!(promotion_gate(&conn, "curl", "8.2").is_ok());

    // Correcting to Waived is allowed; history is retained.
    let g = decide(&conn, &id, "CVE-2026-0001", CveStatus::Waived, "feature not compiled", "bob").unwrap();
    assert_eq!(g.status, CveStatus::Waived);
    assert_eq!(g.vuln_verdicts.len(), 2);
    assert!(promotion_gate(&conn, "curl", "8.2").is_ok());
}

#[test]
fn a_rejection_blocks_until_it_is_undone() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "shellshock-ish");
    let res = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap();
    let id = res.scan_id;

    decide(&conn, &id, "CVE-2026-0001", CveStatus::Rejected, "no acceptable mitigation", "alice").unwrap();
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::Rejected { rationale, .. } => {
            assert_eq!(rationale, "CVE-2026-0001: no acceptable mitigation");
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    let g = revoke_verdict(&conn, &id, "CVE-2026-0001", "alice").unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview, "undone: it needs review again");
    assert_eq!(g.vuln_verdicts.last().unwrap().status, VerdictStatus::Revoked);
    assert!(g.current_verdicts().is_empty());
    assert!(matches!(
        revoke_verdict(&conn, &id, "CVE-2026-0001", "alice"),
        Err(Error::NoVerdict { .. })
    ));

    decide(&conn, &id, "CVE-2026-0001", CveStatus::Rejected, "still no mitigation", "alice").unwrap();
    let g = decide(&conn, &id, "CVE-2026-0001", CveStatus::AcceptedRisk, "changed my mind", "alice").unwrap();
    assert_eq!(g.status, CveStatus::AcceptedRisk, "a reject can be re-decided");
    assert!(promotion_gate(&conn, "bash", "5.1").is_ok());
    assert_eq!(g.vuln_verdicts.len(), 4, "every row is kept");
}

#[test]
fn a_rejected_cve_blocks_until_it_leaves_the_group() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "a");
    let id = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().scan_id;
    decide(&conn, &id, "CVE-2026-0001", CveStatus::Rejected, "no acceptable mitigation", "alice").unwrap();

    osv(&conn, "OSV-2", "CVE-2026-0002", "bash", Some("5.0"), Some("5.3"), 4.0, "b");
    let res = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap();
    assert_eq!(res.group.unwrap().status, CveStatus::Rejected, "a rejected CVE outranks an undecided one");
    let g = decide(&conn, &id, "CVE-2026-0002", CveStatus::Waived, "not built", "alice").unwrap();
    assert_eq!(g.status, CveStatus::Rejected);
    assert!(matches!(promotion_gate(&conn, "bash", "5.1"), Err(PromotionBlocked::Rejected { .. })));

    conn.execute("DELETE FROM osv_vuln WHERE osv_id = 'OSV-1'", []).unwrap();
    let g = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().group.unwrap();
    assert_eq!(g.status, CveStatus::Waived, "the rejected CVE left; the waived one remains");
    assert!(promotion_gate(&conn, "bash", "5.1").is_ok());

    conn.execute("DELETE FROM osv_vuln WHERE pkg_name = 'bash'", []).unwrap();
    assert!(scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().group.is_none());
    assert!(promotion_gate(&conn, "bash", "5.1").is_ok());
}

#[test]
fn decide_requires_rationale_and_valid_status() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "vim", Some("9.0"), Some("9.1"), 5.0, "z");
    let res = scan(&conn, "vim", "9.0.5", &purl("vim", "9.0.5")).unwrap();
    let id = res.scan_id;

    let v = "CVE-2026-0001";
    assert!(decide(&conn, &id, v, CveStatus::AcceptedRisk, "   ", "alice").is_err());
    assert!(decide(&conn, &id, v, CveStatus::Waived, "", "alice").is_err());
    // Clean / NeedsReview are scanner states, not reviewer decisions.
    assert!(decide(&conn, &id, v, CveStatus::NeedsReview, "x", "alice").is_err());
    assert!(decide(&conn, &id, v, CveStatus::Clean, "x", "alice").is_err());
    assert!(matches!(
        decide(&conn, &id, "CVE-2026-9999", CveStatus::Waived, "x", "alice"),
        Err(Error::NotInGroup { .. })
    ));
    assert!(matches!(revoke_verdict(&conn, &id, "CVE-2026-9999", "alice"), Err(Error::NoVerdict { .. })));
    // Still NeedsReview after the rejected attempts.
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
}

#[test]
fn rescan_with_new_cve_resets_settled_verdict() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "nginx", Some("1.20"), Some("1.30"), 6.0, "a");
    let res = scan(&conn, "nginx", "1.25", &purl("nginx", "1.25")).unwrap();
    let id = res.scan_id;
    decide(&conn, &id, "CVE-2026-0001", CveStatus::AcceptedRisk, "accepted", "alice").unwrap();
    assert!(promotion_gate(&conn, "nginx", "1.25").is_ok());

    // A new advisory appears covering the same version.
    osv(&conn, "OSV-2", "CVE-2026-0002", "nginx", Some("1.24"), Some("1.31"), 8.0, "b");
    let res2 = scan(&conn, "nginx", "1.25", &purl("nginx", "1.25")).unwrap();
    let g = res2.group.unwrap();
    assert_eq!(g.id, id, "same (name, version) -> same group row");
    assert_eq!(g.status, CveStatus::NeedsReview, "the new CVE has no verdict");
    assert_eq!(g.current_verdicts().len(), 1, "the old CVE keeps its verdict");
    assert!(promotion_gate(&conn, "nginx", "1.25").is_err());
    let g = decide(&conn, &id, "CVE-2026-0002", CveStatus::Waived, "not built", "bob").unwrap();
    assert_eq!(g.status, CveStatus::AcceptedRisk, "one accepted, one waived");
    assert!(promotion_gate(&conn, "nginx", "1.25").is_ok());
}

#[test]
fn rescan_without_new_cve_preserves_verdict() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "tar", Some("1.30"), Some("1.40"), 6.0, "a");
    let res = scan(&conn, "tar", "1.34", &purl("tar", "1.34")).unwrap();
    let id = res.scan_id;
    decide(&conn, &id, "CVE-2026-0001", CveStatus::AcceptedRisk, "ok", "alice").unwrap();

    // Re-scan, same advisory set.
    let g = scan(&conn, "tar", "1.34", &purl("tar", "1.34")).unwrap().group.unwrap();
    assert_eq!(g.status, CveStatus::AcceptedRisk, "verdict preserved");
    assert!(promotion_gate(&conn, "tar", "1.34").is_ok());
}

#[test]
fn open_range_with_no_fixed_matches() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "loglib", Some("1.0"), None, 10.0, "still vuln");
    let g = scan(&conn, "loglib", "2.5", &purl("loglib", "2.5")).unwrap().group.unwrap();
    assert_eq!(g.max_severity, Severity::Critical);
    assert!(g.fixed_version.is_none());
}

#[test]
fn record_with_no_cvss_is_unknown_severity() {
    let conn = open_in_memory().unwrap();
    conn.execute(
        "INSERT INTO osv_vuln
         (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
          cvss_score, summary, \"references\", refreshed_at)
         VALUES ('OSV-1','CVE-2026-0001','foo','Debian','1.0','2.0',NULL,
                 NULL,'no score','[]','2026-06-15T00:00:00.000Z')",
        [],
    )
    .unwrap();
    let g = scan(&conn, "foo", "1.5", &purl("foo", "1.5")).unwrap().group.unwrap();
    assert_eq!(g.max_severity, Severity::Unknown);
    assert_eq!(g.max_cvss, 0.0);
    assert_eq!(g.max_epss, 0.0);
    assert_eq!(g.kev_count, 0);
}

#[test]
fn list_groups_filters_by_status() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "a", Some("1"), Some("2"), 7.0, "x");
    osv(&conn, "OSV-2", "CVE-2026-0002", "b", Some("1"), Some("2"), 7.0, "y");
    scan(&conn, "a", "1.5", &purl("a", "1.5")).unwrap();
    let r = scan(&conn, "b", "1.5", &purl("b", "1.5")).unwrap();
    scan(&conn, "c", "1.0", &purl("c", "1.0")).unwrap(); // clean

    decide(&conn, &r.scan_id, "CVE-2026-0002", CveStatus::Waived, "fp", "alice").unwrap();

    let by = |status| GroupFilter { status, ..Default::default() };
    let n = |f: GroupFilter| list_groups(&conn, &f, Page::first(50)).unwrap().len();
    assert_eq!(n(by(Some(CveStatus::NeedsReview))), 1);
    assert_eq!(n(by(Some(CveStatus::Waived))), 1);
    assert_eq!(n(by(Some(CveStatus::Clean))), 1);
    assert_eq!(n(by(None)), 3);
    assert_eq!(n(GroupFilter { source_name: Some("b"), version: Some("1.5"), ..Default::default() }), 1);
    assert_eq!(n(GroupFilter { applicable: true, ..Default::default() }), 2);
    assert_eq!(n(GroupFilter { min_severity: Some(Severity::High), ..Default::default() }), 2);
    assert_eq!(n(GroupFilter { min_severity: Some(Severity::Critical), ..Default::default() }), 0);
    assert_eq!(n(GroupFilter { kev: true, ..Default::default() }), 0);
}

#[test]
fn list_groups_pages_by_keyset() {
    let conn = open_in_memory().unwrap();
    for name in ["a", "b", "c", "d", "e"] {
        scan(&conn, name, "1.0", &purl(name, "1.0")).unwrap();
    }
    let all = list_groups(&conn, &GroupFilter::default(), Page::first(50)).unwrap();
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = list_groups(&conn, &GroupFilter::default(), Page { after: after.as_deref(), limit: 2 }).unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 2);
        after = Some(page.last().unwrap().id.to_string());
        seen.extend(page.into_iter().map(|g| g.id));
    }
    assert_eq!(seen, all.into_iter().map(|g| g.id).collect::<Vec<_>>());
    let bad = list_groups(&conn, &GroupFilter::default(), Page { after: Some("nope"), limit: 2 });
    assert!(matches!(bad, Err(autobuilder_cve::Error::GroupNotFound { .. })));
}

#[test]
fn decide_on_unknown_group_errors() {
    let conn = open_in_memory().unwrap();
    let bogus = "01ARZ3NDEKTSV4RRFFQ69G5FAV".into();
    assert!(decide(&conn, &bogus, "CVE-2026-0001", CveStatus::Waived, "x", "alice").is_err());
    assert!(matches!(revoke_verdict(&conn, &bogus, "CVE-2026-0001", "alice"), Err(Error::GroupNotFound { .. })));
    assert!(get_group(&conn, &bogus).unwrap().is_none());
}

#[test]
fn open_or_init_persists_and_reopens_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");

    {
        let conn = open_or_init(&path).unwrap();
        osv(&conn, "OSV-1", "CVE-2026-0001", "gzip", Some("1.0"), Some("1.13"), 7.0, "x");
        scan(&conn, "gzip", "1.12", &purl("gzip", "1.12")).unwrap();
    }
    // Re-open: migrations are a no-op, the group survived.
    let conn = open_or_init(&path).unwrap();
    let g = get_group(&conn, &scan(&conn, "gzip", "1.12", &purl("gzip", "1.12")).unwrap().scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(g.source_name, "gzip");
    assert_eq!(g.status, CveStatus::NeedsReview);
}

#[test]
fn rescan_clean_stays_clean() {
    let conn = open_in_memory().unwrap();
    let first = scan(&conn, "musl", "1.2", &purl("musl", "1.2")).unwrap();
    let second = scan(&conn, "musl", "1.2", &purl("musl", "1.2")).unwrap();
    assert!(second.group.is_none());
    assert_eq!(first.scan_id, second.scan_id, "clean sentinel row reused");
    assert!(promotion_gate(&conn, "musl", "1.2").is_ok());
}

#[test]
fn decide_on_clean_group_is_rejected() {
    let conn = open_in_memory().unwrap();
    let res = scan(&conn, "expat", "2.5", &purl("expat", "2.5")).unwrap();
    assert!(res.group.is_none());
    // The clean sentinel has no finding to rule on.
    assert!(decide(&conn, &res.scan_id, "CVE-2026-0001", CveStatus::Waived, "x", "alice").is_err());
}

#[test]
fn promotion_blocked_displays() {
    let needs = PromotionBlocked::NeedsReview {
        group_id: GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        cve_count: 3,
        max_severity: Severity::High,
    };
    assert!(needs.to_string().contains("needs review"));
    assert!(needs.to_string().contains("High"));

    let rej = PromotionBlocked::Rejected {
        group_id: GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        rationale: "no fix".into(),
    };
    assert!(rej.to_string().contains("rejected"));
    assert!(rej.to_string().contains("no fix"));

    assert!(PromotionBlocked::NoScan.to_string().contains("never"));
    let bad = PromotionBlocked::JournalUnreadable { message: "disk I/O error".into() };
    assert!(bad.to_string().contains("unreadable"));
    assert!(bad.to_string().contains("disk I/O error"));
}

#[test]
fn gate_unknown_status_fails_closed_as_needs_review() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap();
    conn.execute("UPDATE cve_groups SET status = 'Bogus'", []).unwrap();
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::NeedsReview { cve_count, .. } => assert_eq!(cve_count, 1),
        other => panic!("expected NeedsReview, got {other:?}"),
    }
}

#[test]
fn gate_malformed_cve_ids_still_blocks_with_zero_count() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap();
    conn.execute("UPDATE cve_groups SET cve_ids = 'not json'", []).unwrap();
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::NeedsReview { cve_count, max_severity, .. } => {
            assert_eq!(cve_count, 0);
            assert_eq!(max_severity, Severity::Critical);
        }
        other => panic!("expected NeedsReview, got {other:?}"),
    }
}

#[test]
fn gate_reports_an_unreadable_journal_not_noscan() {
    let conn = open_in_memory().unwrap();
    conn.execute_batch("DROP TABLE cve_verdicts; DROP TABLE cve_groups;").unwrap();
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::JournalUnreadable { message } => {
            assert!(message.contains("cve_groups"), "{message}");
        }
        other => panic!("expected JournalUnreadable, got {other:?}"),
    }
}

#[test]
fn gate_rejected_with_unreadable_verdicts_is_journal_unreadable() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap();
    conn.execute("UPDATE cve_groups SET status = 'Rejected'", []).unwrap();
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::Rejected { rationale, .. } => assert_eq!(rationale, ""),
        other => panic!("expected Rejected, got {other:?}"),
    }
    conn.execute_batch("DROP TABLE cve_vuln_verdicts;").unwrap();
    assert!(matches!(
        promotion_gate(&conn, "bash", "5.1").unwrap_err(),
        PromotionBlocked::JournalUnreadable { .. }
    ));
}

#[test]
fn group_cve_details_enriches_from_index() {
    let conn = open_in_memory().unwrap();
    conn.execute(
        "INSERT INTO osv_vuln
         (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
          cvss_score, summary, \"references\", refreshed_at)
         VALUES ('OSV-1','CVE-2026-0001','ssl','Debian','1.0','2.0','CVSS:3.1/AV:N',
                 9.8,'rce','[{\"type\":\"ADVISORY\",\"url\":\"https://x/1\"}]',
                 '2026-06-15T00:00:00.000Z')",
        [],
    )
    .unwrap();
    epss(&conn, "CVE-2026-0001", 0.42);
    kev(&conn, "CVE-2026-0001");

    let res = scan(&conn, "ssl", "1.5", &purl("ssl", "1.5")).unwrap();
    let details = group_cve_details(&conn, &res.scan_id).unwrap();
    assert_eq!(details.len(), 1);
    let d = &details[0];
    assert_eq!(d.osv_id, "OSV-1");
    assert_eq!(d.cve_aliases, vec!["CVE-2026-0001"]);
    assert_eq!(d.cvss_vector.as_deref(), Some("CVSS:3.1/AV:N"));
    assert!((d.cvss_score.unwrap() - 9.8).abs() < 1e-5);
    assert!((d.epss_score.unwrap() - 0.42).abs() < 1e-5);
    assert!(d.kev);
    assert_eq!(d.fixed_version.as_deref(), Some("2.0"));
    assert_eq!(d.refs.len(), 1);
    assert_eq!(d.refs[0].kind, "ADVISORY");
    assert_eq!(d.refs[0].url, "https://x/1");

    // Unknown group -> empty.
    assert!(group_cve_details(&conn, &GroupId::from("nope")).unwrap().is_empty());
}

#[test]
fn group_cve_details_shows_the_version_relevant_fix_and_source() {
    // A CVE backported to several branches: one range fixes it in the old
    // 3.0.x line, another in the 3.6.x line. For openssl 3.6.2 the detail
    // must show the fix we'd actually upgrade to (3.6.3), not an arbitrary
    // earlier branch (3.0.20), and must carry the source feed.
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-2", "CVE-2026-9", "openssl", Some("0"), Some("3.0.20"), 9.1, "cms");
    osv(&conn, "OSV-2", "CVE-2026-9", "openssl", Some("3.6.0"), Some("3.6.3"), 9.1, "cms");

    let res = scan(&conn, "openssl", "3.6.2", &purl("openssl", "3.6.2")).unwrap();
    let details = group_cve_details(&conn, &res.scan_id).unwrap();
    assert_eq!(details.len(), 1);
    let d = &details[0];
    assert_eq!(d.fixed_version.as_deref(), Some("3.6.3"), "the in-branch fix, not 3.0.20");
    assert_eq!(d.source, "Debian");
}

#[test]
fn list_exposures_reads_watcher_rows() {
    let conn = open_in_memory().unwrap();
    // No exposures yet.
    let all = |conn: &rusqlite::Connection| list_exposures(conn, &ExposureFilter::default(), Page::first(50)).unwrap();
    assert!(all(&conn).is_empty());

    // cve-watcher writes a post-promotion exposure.
    conn.execute(
        "INSERT INTO cve_exposures
         (id, source_name, version, purl, osv_id, cve_aliases, severity, cvss_vector,
          cvss_score, epss_score, epss_percentile, kev, fixed_version, \"references\",
          detected_at, rebuild_proposed_at)
         VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FAV','openssl','3.0.7','pkg:rpm/ur/openssl@3.0.7-1',
                 'OSV-9','CVE-2026-9999','Critical','CVSS:3.1',9.9,0.88,0.99,1,'3.0.8',
                 '[{\"type\":\"FIX\",\"url\":\"https://x/fix\"}]','2026-06-15T01:00:00.000Z',NULL)",
        [],
    )
    .unwrap();

    let rows = all(&conn);
    assert_eq!(rows.len(), 1);
    let e = &rows[0];
    assert_eq!(e.source_name, "openssl");
    assert_eq!(e.cve_aliases, vec!["CVE-2026-9999"]);
    assert_eq!(e.severity, Severity::Critical);
    assert!(e.kev);
    assert_eq!(e.refs[0].kind, "FIX");
    assert!(e.rebuild_proposed_at.is_none());
    // Pre-release-capture rows (this insert omitted "release") read as None.
    assert_eq!(e.release, None);

    // A row that carries the promoted release (the R in N-V-R) reads it back.
    conn.execute(
        "INSERT INTO cve_exposures
         (id, source_name, version, \"release\", purl, osv_id, cve_aliases, severity,
          cvss_vector, cvss_score, epss_score, epss_percentile, kev, fixed_version,
          \"references\", detected_at, rebuild_proposed_at)
         VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FB0','bash','5.2',4,'pkg:rpm/ur/bash@5.2',
                 'OSV-10','CVE-2026-1000','High','CVSS:3.1',7.1,0.10,0.20,0,'5.3',
                 '[]','2026-06-15T02:00:00.000Z',NULL)",
        [],
    )
    .unwrap();
    let rows = all(&conn);
    let bash = rows.iter().find(|r| r.source_name == "bash").unwrap();
    assert_eq!(bash.release, Some(4));
    assert_eq!((rows[1].vuln_id.as_deref(), rows[1].tier), (None, None), "a schema-6 row");

    conn.execute(
        "UPDATE cve_exposures SET vuln_id = 'CVE-2026-1000', tier = 'Conflicting',
             rebuild_proposed_at = '2026-06-15T03:00:00.000Z' WHERE source_name = 'bash'",
        [],
    )
    .unwrap();
    let pick = |f: ExposureFilter| {
        list_exposures(&conn, &f, Page::first(50)).unwrap().into_iter().map(|e| e.source_name).collect::<Vec<_>>()
    };
    assert_eq!(pick(ExposureFilter { tier: Some(autobuilder_cve::Tier::Conflicting), ..Default::default() }), ["bash"]);
    assert_eq!(pick(ExposureFilter { kev: true, ..Default::default() }), ["openssl"]);
    assert_eq!(pick(ExposureFilter { unstamped: true, ..Default::default() }), ["openssl"]);
    assert_eq!(pick(ExposureFilter { source_name: Some("bash"), ..Default::default() }), ["bash"]);
    let page = list_exposures(&conn, &ExposureFilter::default(), Page { after: Some(&rows[0].id), limit: 5 }).unwrap();
    assert_eq!(page.iter().map(|e| e.source_name.as_str()).collect::<Vec<_>>(), ["openssl"]);
    let bash = &all(&conn)[0];
    assert_eq!((bash.vuln_id.as_deref(), bash.tier), (Some("CVE-2026-1000"), Some(autobuilder_cve::Tier::Conflicting)));
    let bad = list_exposures(&conn, &ExposureFilter::default(), Page { after: Some("nope"), limit: 5 });
    assert!(matches!(bad, Err(autobuilder_cve::Error::ExposureNotFound { .. })));
}

#[test]
fn clean_then_hit_flips_to_needsreview() {
    let conn = open_in_memory().unwrap();
    // First scan clean.
    let res = scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).unwrap();
    assert!(res.group.is_none());
    assert!(promotion_gate(&conn, "openssl", "3.0.7").is_ok());

    // Advisory lands later covering the already-scanned version.
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("3.0.0"), Some("3.0.8"), 7.5, "x");
    let res = scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert!(promotion_gate(&conn, "openssl", "3.0.7").is_err());
}

// -- Branch-aware applicability (the openssl 3.5.7 review scenario) --------

#[test]
fn same_branch_fix_auto_clears_to_fixed_on_branch() {
    let conn = open_in_memory().unwrap();
    // Debian record: our-branch fix at 3.5.5, higher-branch fix at 3.6.2,
    // both expressed as [0, fixed). openssl 3.5.7 matches via [0,3.6.2) but
    // already carries the 3.5.5 fix.
    osv(&conn, "OSV-A", "CVE-2026-2673", "openssl", Some("0"), Some("3.5.5"), 6.5, "cmp");
    osv(&conn, "OSV-A", "CVE-2026-2673", "openssl", Some("0"), Some("3.6.2"), 6.5, "cmp");

    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::FixedOnBranch);
    assert_eq!(g.applicable_count, 0);
    assert_eq!(g.cve_ids.len(), 1, "the CVE is still recorded, just not live");
    // Auto-cleared groups pass the gate without a human.
    assert!(promotion_gate(&conn, "openssl", "3.5.7").is_ok());

    let details = group_cve_details(&conn, &g.id).unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].applicability.unwrap().as_str(), "AlreadyFixedOnBranch");
    assert_eq!(details[0].branch_fix.as_deref(), Some("3.5.5"));
}

#[test]
fn higher_branch_only_cve_needs_review() {
    let conn = open_in_memory().unwrap();
    // CVE-2026-28386: only a 3.6.x fix, no 3.5.x range. Debian introduced=0
    // makes it match 3.5.7 spuriously; we keep it in review (amber) rather
    // than auto-clear or hide it.
    osv(&conn, "OSV-B", "CVE-2026-28386", "openssl", Some("0"), Some("3.6.2"), 7.5, "cfb");

    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!(g.applicable_count, 1);
    assert!(promotion_gate(&conn, "openssl", "3.5.7").is_err());

    let details = group_cve_details(&conn, &g.id).unwrap();
    assert_eq!(details[0].applicability.unwrap().as_str(), "HigherBranchOnly");
    assert_eq!(details[0].branch_fix, None);
}

#[test]
fn kev_is_never_branch_suppressed() {
    let conn = open_in_memory().unwrap();
    // Same-branch fix below us would normally auto-clear -- but a KEV entry
    // forces the group to stay in review.
    osv(&conn, "OSV-C", "CVE-2026-9999", "openssl", Some("0"), Some("3.5.5"), 9.8, "rce");
    osv(&conn, "OSV-C", "CVE-2026-9999", "openssl", Some("0"), Some("3.6.2"), 9.8, "rce");
    kev(&conn, "CVE-2026-9999");

    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert!(promotion_gate(&conn, "openssl", "3.5.7").is_err());
}

#[test]
fn mixed_group_counts_only_live_cves() {
    let conn = open_in_memory().unwrap();
    // 22-of-25 shape in miniature: two already-fixed-on-branch, one
    // higher-branch-only. Only the last is live.
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("0"), Some("3.5.5"), 6.5, "a");
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("0"), Some("3.6.2"), 6.5, "a");
    osv(&conn, "OSV-2", "CVE-2026-0002", "openssl", Some("0"), Some("3.5.6"), 7.5, "b");
    osv(&conn, "OSV-2", "CVE-2026-0002", "openssl", Some("0"), Some("3.6.3"), 7.5, "b");
    osv(&conn, "OSV-3", "CVE-2026-0003", "openssl", Some("0"), Some("3.6.3"), 5.0, "c");

    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.cve_ids.len(), 3);
    assert_eq!(g.applicable_count, 1);
    assert_eq!(g.status, CveStatus::NeedsReview);

    let details = group_cve_details(&conn, &g.id).unwrap();
    let live: Vec<_> = details
        .iter()
        .filter(|d| d.applicability.unwrap().as_str() != "AlreadyFixedOnBranch")
        .collect();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].cve_aliases, vec!["CVE-2026-0003".to_string()]);
}

#[test]
fn same_branch_fix_ahead_of_us_stays_applicable() {
    let conn = open_in_memory().unwrap();
    // We are 3.5.4; our branch fixes at 3.5.6 -- genuinely exposed, must not
    // be suppressed.
    osv(&conn, "OSV-D", "CVE-2026-0004", "openssl", Some("0"), Some("3.5.6"), 7.5, "d");
    osv(&conn, "OSV-D", "CVE-2026-0004", "openssl", Some("0"), Some("3.6.3"), 7.5, "d");

    let res = scan(&conn, "openssl", "3.5.4", &purl("openssl", "3.5.4")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!(g.applicable_count, 1);
    let details = group_cve_details(&conn, &g.id).unwrap();
    assert_eq!(details[0].applicability.unwrap().as_str(), "Applicable");
    assert_eq!(details[0].branch_fix.as_deref(), Some("3.5.6"));
}

#[test]
fn fixed_on_branch_reopens_when_a_live_cve_appears() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("0"), Some("3.5.5"), 6.5, "a");
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("0"), Some("3.6.2"), 6.5, "a");
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    assert_eq!(res.group.unwrap().status, CveStatus::FixedOnBranch);

    // A genuinely-applicable CVE lands later.
    osv(&conn, "OSV-2", "CVE-2026-0002", "openssl", Some("0"), None, 8.0, "open");
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!(g.applicable_count, 1);
}

// -- Upstream-authoritative OSV preference (#4) ----------------------------

/// Insert an OSV record with an explicit ecosystem (the `osv` helper hard-
/// codes Debian). Upstream ecosystems like "OpenSSL" carry precise ranges.
#[allow(clippy::too_many_arguments)]
fn osv_eco(
    conn: &Connection,
    osv_id: &str,
    cve_aliases: &str,
    pkg: &str,
    ecosystem: &str,
    introduced: Option<&str>,
    fixed: Option<&str>,
    cvss: f64,
) {
    conn.execute(
        "INSERT INTO osv_vuln
         (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
          cvss_score, summary, \"references\", refreshed_at)
         VALUES (?1,?2,?3,?4,?5,?6,'CVSS:3.1',?7,'x','[]','2026-06-15T00:00:00.000Z')",
        params![osv_id, cve_aliases, pkg, ecosystem, introduced, fixed, cvss],
    )
    .unwrap();
}

#[test]
fn authoritative_record_supersedes_coarse_distro_and_excludes_us() {
    let conn = open_in_memory().unwrap();
    // Debian: introduced=0, fixed=3.6.2 -> spuriously covers 3.5.7.
    osv(&conn, "DEBIAN-CVE-2026-28386", "CVE-2026-28386", "openssl",
        Some("0"), Some("3.6.2"), 7.5, "cfb");
    // OpenSSL (authoritative): the real range is 3.6.0..3.6.2 -- 3.5.7 excluded.
    osv_eco(&conn, "OSV-OPENSSL-1", "CVE-2026-28386", "openssl", "OpenSSL",
        Some("3.6.0"), Some("3.6.2"), 7.5);

    // The authoritative record excludes us and supersedes the distro one:
    // the CVE drops entirely -> clean scan.
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    assert!(res.group.is_none(), "authoritative range excludes 3.5.7 -> no group");
    assert!(promotion_gate(&conn, "openssl", "3.5.7").is_ok());
}

#[test]
fn authoritative_record_that_matches_keeps_one_clean_hit() {
    let conn = open_in_memory().unwrap();
    // Both flag 3.6.1; the authoritative record confirms it. Distro dropped,
    // authoritative kept -> a single record, genuinely applicable.
    osv(&conn, "DEBIAN-CVE-2026-28386", "CVE-2026-28386", "openssl",
        Some("0"), Some("3.6.2"), 7.5, "cfb");
    osv_eco(&conn, "OSV-OPENSSL-1", "CVE-2026-28386", "openssl", "OpenSSL",
        Some("3.6.0"), Some("3.6.2"), 7.5);

    let res = scan(&conn, "openssl", "3.6.1", &purl("openssl", "3.6.1")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.osv_ids, vec!["OSV-OPENSSL-1".to_string()], "distro record dropped");
    assert_eq!(g.applicable_count, 1);
}

#[test]
fn distro_record_survives_when_no_authoritative_source() {
    let conn = open_in_memory().unwrap();
    // No upstream record: distro data is all we have -- fall back to it.
    osv(&conn, "DEBIAN-CVE-2026-9999", "CVE-2026-9999", "openssl",
        Some("0"), None, 8.0, "open");
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.cve_ids, vec!["CVE-2026-9999".to_string()]);
    assert_eq!(g.applicable_count, 1);
}

#[test]
fn ecosystem_authority_classification() {
    use autobuilder_cve::ecosystem_is_authoritative;
    assert!(!ecosystem_is_authoritative("Debian"));
    assert!(!ecosystem_is_authoritative("Alpine"));
    assert!(!ecosystem_is_authoritative("AlmaLinux"));
    assert!(ecosystem_is_authoritative("OpenSSL"));
    assert!(ecosystem_is_authoritative("PyPI"));
    assert!(ecosystem_is_authoritative("crates.io"));
}

#[test]
fn applicable_count_is_distinct_cves_not_records() {
    let conn = open_in_memory().unwrap();
    // One higher-branch-only CVE flagged by three distro feeds -- three
    // records, one live CVE. applicable_count must be 1, never 3.
    for (id, eco) in [
        ("DEBIAN-CVE-2026-1", "Debian"),
        ("ALMA-CVE-2026-1", "AlmaLinux"),
        ("ALPINE-CVE-2026-1", "Alpine"),
    ] {
        osv_eco(&conn, id, "CVE-2026-1", "openssl", eco, Some("0"), Some("3.6.2"), 7.5);
    }
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.cve_ids.len(), 1);
    assert_eq!(g.applicable_count, 1, "distinct CVEs, not the 3 records");
    assert!(g.applicable_count <= g.cve_ids.len() as u32);
}

// -- Per-source line projection (journal table, threaded into scan) --------

#[test]
fn line_spec_changes_tier_label_for_a_single_track_project() {
    let conn = open_in_memory().unwrap();
    // curl: CVE fixed in 8.21.0, our version 8.20.0 is inside the range.
    osv(&conn, "OSV-1", "CVE-2026-1", "curl", Some("8.11.1"), Some("8.21.0"), 7.5, "x");

    // Default (major.minor): 8.20 vs 8.21 look like different lines.
    let g = scan(&conn, "curl", "8.20.0", &purl("curl", "8.20.0")).unwrap().group.unwrap();
    assert_eq!(
        group_cve_details(&conn, &g.id).unwrap()[0].applicability.unwrap().as_str(),
        "HigherBranchOnly"
    );

    // Curate curl as single-track; re-scan -> genuinely Applicable.
    set_line_spec(&conn, "curl", "return v.major", "alice").unwrap();
    let g = scan(&conn, "curl", "8.20.0", &purl("curl", "8.20.0")).unwrap().group.unwrap();
    assert_eq!(
        group_cve_details(&conn, &g.id).unwrap()[0].applicability.unwrap().as_str(),
        "Applicable"
    );
}

#[test]
fn line_spec_can_flip_the_gate_via_suppression() {
    let conn = open_in_memory().unwrap();
    // A CVE backported to 8.5.0 and re-fixed at 8.22.0; our 8.21.0 matches
    // via the 8.22.0 range. Under major.minor no fix is on our "8.21" line.
    osv(&conn, "OSV-1", "CVE-2026-2", "curl", Some("0"), Some("8.5.0"), 7.5, "x");
    osv(&conn, "OSV-1", "CVE-2026-2", "curl", Some("0"), Some("8.22.0"), 7.5, "x");

    let g = scan(&conn, "curl", "8.21.0", &purl("curl", "8.21.0")).unwrap().group.unwrap();
    assert_eq!(g.status, CveStatus::NeedsReview);
    assert_eq!(g.applicable_count, 1);
    assert!(promotion_gate(&conn, "curl", "8.21.0").is_err());

    // Single-track: 8.5.0 is on our line and below us -> AlreadyFixedOnBranch
    // -> the group auto-clears and the gate passes.
    set_line_spec(&conn, "curl", "return v.major", "alice").unwrap();
    let g = scan(&conn, "curl", "8.21.0", &purl("curl", "8.21.0")).unwrap().group.unwrap();
    assert_eq!(g.status, CveStatus::FixedOnBranch);
    assert_eq!(g.applicable_count, 0);
    assert!(promotion_gate(&conn, "curl", "8.21.0").is_ok());
}

#[test]
fn line_spec_crud_and_validation() {
    let conn = open_in_memory().unwrap();
    assert_eq!(line_spec_for(&conn, "curl").unwrap(), None);

    set_line_spec(&conn, "curl", "return v.major", "alice").unwrap();
    assert_eq!(line_spec_for(&conn, "curl").unwrap().as_deref(), Some("return v.major"));
    assert_eq!(list_line_specs(&conn).unwrap().len(), 1);

    // Replace.
    set_line_spec(&conn, "curl", "return v.major, v.minor", "bob").unwrap();
    assert_eq!(
        line_spec_for(&conn, "curl").unwrap().as_deref(),
        Some("return v.major, v.minor")
    );

    // Invalid Lua is rejected, not stored.
    assert!(set_line_spec(&conn, "openssl", "return v.major ==", "alice").is_err());
    assert_eq!(line_spec_for(&conn, "openssl").unwrap(), None);

    // Clear reverts to default.
    assert!(clear_line_spec(&conn, "curl").unwrap());
    assert_eq!(line_spec_for(&conn, "curl").unwrap(), None);
    assert!(!clear_line_spec(&conn, "curl").unwrap());
}

// -- OSV package-name aliases (false-negative fix) -------------------------

#[test]
fn alias_lets_scan_match_records_filed_under_a_distro_name() {
    let conn = open_in_memory().unwrap();
    // The CVE is filed only under "openssl3" (a distro alias), not "openssl".
    osv(&conn, "OSV-1", "CVE-2026-1", "openssl3", Some("0"), Some("3.6.0"), 9.8, "boom");

    // Without an alias, a scan of "openssl" misses it entirely.
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    assert!(res.group.is_none(), "no alias -> false negative");

    // Curate the alias; now the record is matched.
    autobuilder_cve::add_alias(&conn, "openssl", "openssl3", "alice").unwrap();
    let res = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap();
    let g = res.group.unwrap();
    assert_eq!(g.cve_ids, vec!["CVE-2026-1".to_string()]);
    // group_cve_details also resolves the alias-filed record.
    let details = group_cve_details(&conn, &g.id).unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].osv_id, "OSV-1");
}

#[test]
fn alias_crud_and_validation() {
    let conn = open_in_memory().unwrap();
    assert!(autobuilder_cve::aliases_for(&conn, "curl").unwrap().is_empty());

    autobuilder_cve::add_alias(&conn, "curl", "libcurl", "alice").unwrap();
    autobuilder_cve::add_alias(&conn, "curl", "curl3", "alice").unwrap();
    assert_eq!(autobuilder_cve::aliases_for(&conn, "curl").unwrap(), vec!["curl3", "libcurl"]);
    assert_eq!(autobuilder_cve::list_aliases(&conn).unwrap().len(), 2);

    // Empty and self-alias are rejected.
    assert!(autobuilder_cve::add_alias(&conn, "curl", "  ", "alice").is_err());
    assert!(autobuilder_cve::add_alias(&conn, "curl", "curl", "alice").is_err());

    assert!(autobuilder_cve::remove_alias(&conn, "curl", "curl3").unwrap());
    assert_eq!(autobuilder_cve::aliases_for(&conn, "curl").unwrap(), vec!["libcurl"]);
    assert!(!autobuilder_cve::remove_alias(&conn, "curl", "curl3").unwrap());
}

#[test]
fn unreadable_alias_or_line_spec_table_fails_the_scan() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl3", Some("3.0.0"), Some("3.0.8"), 7.5, "x");
    conn.execute_batch("DROP TABLE cve_pkg_aliases;").unwrap();
    assert!(scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).is_err());
    assert!(promotion_gate(&conn, "openssl", "3.0.7").is_err());

    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "openssl", Some("3.0.0"), Some("3.0.8"), 7.5, "x");
    let id = scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).unwrap().scan_id;
    conn.execute_batch("DROP TABLE cve_line_specs;").unwrap();
    assert!(scan(&conn, "openssl", "3.0.7", &purl("openssl", "3.0.7")).is_err());
    assert!(group_cve_details(&conn, &id).is_err());
}

#[test]
fn verdict_history_follows_insertion_not_ulid_order() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    let id = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().scan_id;
    for (vid, why) in [("01ZZZZZZZZZZZZZZZZZZZZZZZZ", "first"), ("01AAAAAAAAAAAAAAAAAAAAAAAA", "second")] {
        conn.execute(
            "INSERT INTO cve_vuln_verdicts (id, group_id, vuln_id, status, rationale, decided_by, decided_at)
             VALUES (?1, ?2, 'CVE-2026-0001', 'Rejected', ?3, 'alice', '2026-06-15T00:00:00.000Z')",
            params![vid, id, why],
        )
        .unwrap();
    }
    conn.execute("UPDATE cve_groups SET status = 'Rejected'", []).unwrap();
    let g = get_group(&conn, &id).unwrap().unwrap();
    let order: Vec<&str> = g.vuln_verdicts.iter().map(|v| v.rationale.as_str()).collect();
    assert_eq!(order, ["first", "second"]);
    match promotion_gate(&conn, "bash", "5.1").unwrap_err() {
        PromotionBlocked::Rejected { rationale, .. } => assert_eq!(rationale, "CVE-2026-0001: second"),
        other => panic!("expected Rejected, got {other:?}"),
    }
}

#[test]
fn decide_failing_mid_write_leaves_no_orphan_verdict() {
    let conn = open_in_memory().unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    let id = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().scan_id;
    conn.execute_batch(
        "CREATE TRIGGER no_waive BEFORE UPDATE OF status ON cve_groups
         WHEN NEW.status = 'Waived' BEGIN SELECT RAISE(ABORT, 'boom'); END;",
    )
    .unwrap();
    assert!(decide(&conn, &id, "CVE-2026-0001", CveStatus::Waived, "not built", "alice").is_err());
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM cve_vuln_verdicts", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().status, CveStatus::NeedsReview);
}

#[test]
fn a_verdict_survives_concurrent_scans() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    let conn = open_or_init(&path).unwrap();
    osv(&conn, "OSV-1", "CVE-2026-0001", "bash", Some("5.0"), Some("5.3"), 9.1, "x");
    let id = scan(&conn, "bash", "5.1", &purl("bash", "5.1")).unwrap().scan_id;
    drop(conn);

    let open = || {
        let c = open_or_init(&path).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
        c
    };
    std::thread::scope(|s| {
        let scanner = open();
        s.spawn(move || {
            for _ in 0..200 {
                scan(&scanner, "bash", "5.1", &purl("bash", "5.1")).unwrap();
            }
        });
        let rejecter = open();
        std::thread::sleep(std::time::Duration::from_millis(5));
        decide(&rejecter, &id, "CVE-2026-0001", CveStatus::Rejected, "no mitigation", "alice").unwrap();
    });

    let conn = open();
    let g = get_group(&conn, &id).unwrap().unwrap();
    assert_eq!(g.status, CveStatus::Rejected, "no scan overwrote the decision");
    assert_eq!(g.vuln_verdicts.len(), 1);
}

fn v1_only_journal(path: &std::path::Path) {
    let c = Connection::open(path).unwrap();
    c.execute_batch(include_str!("../migrations/0001_initial.sql")).unwrap();
    c.execute(
        "INSERT INTO schema_version (version, applied_at) VALUES (1, '2026-06-15T00:00:00.000Z')",
        [],
    )
    .unwrap();
}

#[test]
fn concurrent_open_of_an_old_journal_migrates_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    v1_only_journal(&path);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..4).map(|_| s.spawn(|| open_or_init(&path).map(drop))).collect();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    });
    let conn = open_or_init(&path).unwrap();
    let versions: Vec<i64> = conn
        .prepare("SELECT version FROM schema_version ORDER BY version")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(versions, (1..=autobuilder_cve::SCHEMA_VERSION).collect::<Vec<_>>());
}

#[test]
fn every_connection_enforces_foreign_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    drop(open_or_init(&path).unwrap());
    let conn = open_or_init(&path).unwrap();
    let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
    assert_eq!(fk, 1);
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "wal");
    let orphan = conn.execute(
        "INSERT INTO cve_verdicts (id, group_id, status, rationale, decided_by, decided_at)
         VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FAV', 'nope', 'Waived', 'x', 'alice', 'now')",
        [],
    );
    assert!(orphan.is_err(), "verdict for a missing group must be refused");
}

#[test]
fn upgrading_a_v1_journal_keeps_groups_and_backfills_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    v1_only_journal(&path);
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO cve_groups (id, source_name, version, purl, cve_ids, osv_ids,
             max_severity, max_cvss, summary, status, scanned_at)
             VALUES ('01ARZ3NDEKTSV4RRFFQ69G5FAV', 'bash', '5.1', 'pkg:rpm/ur/bash@5.1-1',
             '[\"CVE-1\",\"CVE-2\"]', '[\"OSV-1\"]', 'High', 7.5, 's', 'Waived',
             '2026-06-15T00:00:00.000Z')",
            [],
        )
        .unwrap();
    let conn = open_or_init(&path).unwrap();
    let g = get_group(&conn, &GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FAV")).unwrap().unwrap();
    assert_eq!(g.status, CveStatus::Waived);
    assert_eq!(g.cve_ids, ["CVE-1", "CVE-2"]);
    assert_eq!(g.applicable_count, 2);
    assert!(promotion_gate(&conn, "bash", "5.1").is_ok());
}

#[test]
fn migration_12_carries_each_decided_groups_latest_verdict_to_its_cves() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    v1_only_journal(&path);
    let c = Connection::open(&path).unwrap();
    for (id, name, status) in [
        ("01ARZ3NDEKTSV4RRFFQ69G5FA1", "bash", "Waived"),
        ("01ARZ3NDEKTSV4RRFFQ69G5FA2", "curl", "NeedsReview"),
        ("01ARZ3NDEKTSV4RRFFQ69G5FA3", "tar", "Rejected"),
    ] {
        c.execute(
            "INSERT INTO cve_groups (id, source_name, version, purl, cve_ids, osv_ids,
             max_severity, max_cvss, summary, status, scanned_at)
             VALUES (?1, ?2, '1.0', 'p', '[\"CVE-1\",\"CVE-2\"]', '[]', 'High', 7.5, 's', ?3,
             '2026-06-15T00:00:00.000Z')",
            params![id, name, status],
        )
        .unwrap();
    }
    for (vid, gid, status, why) in [
        ("01V1", "01ARZ3NDEKTSV4RRFFQ69G5FA1", "AcceptedRisk", "first"),
        ("01V2", "01ARZ3NDEKTSV4RRFFQ69G5FA1", "Waived", "second"),
        ("01V3", "01ARZ3NDEKTSV4RRFFQ69G5FA2", "Waived", "before a new CVE"),
        ("01V4", "01ARZ3NDEKTSV4RRFFQ69G5FA3", "Rejected", "no fix"),
    ] {
        c.execute(
            "INSERT INTO cve_verdicts (id, group_id, status, rationale, decided_by, decided_at)
             VALUES (?1, ?2, ?3, ?4, 'alice', '2026-06-15T00:00:00.000Z')",
            params![vid, gid, status, why],
        )
        .unwrap();
    }
    drop(c);
    let conn = open_or_init(&path).unwrap();
    let carried = |gid: &str| {
        let g = get_group(&conn, &GroupId::from(gid)).unwrap().unwrap();
        g.vuln_verdicts.iter().map(|v| (v.vuln_id.clone(), v.status, v.rationale.clone())).collect::<Vec<_>>()
    };
    let w = |s| [("CVE-1".to_string(), s, "second".to_string()), ("CVE-2".to_string(), s, "second".to_string())];
    assert_eq!(carried("01ARZ3NDEKTSV4RRFFQ69G5FA1"), w(VerdictStatus::Waived), "the latest verdict, to each CVE");
    assert!(carried("01ARZ3NDEKTSV4RRFFQ69G5FA2").is_empty(), "a group in review gets none");
    assert_eq!(carried("01ARZ3NDEKTSV4RRFFQ69G5FA3").len(), 2);
    assert_eq!(get_group(&conn, &GroupId::from("01ARZ3NDEKTSV4RRFFQ69G5FA1")).unwrap().unwrap().verdicts.len(), 2, "old rows stay");
}

#[test]
fn a_journal_from_a_newer_binary_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    drop(open_or_init(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (999, '2026-06-15T00:00:00.000Z')",
            [],
        )
        .unwrap();
    match open_or_init(&path) {
        Err(autobuilder_cve::Error::SchemaTooNew { found: 999, supported, .. }) => {
            assert_eq!(supported, autobuilder_cve::SCHEMA_VERSION);
        }
        other => panic!("expected SchemaTooNew, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn a_line_spec_that_fails_at_runtime_never_suppresses_a_cve() {
    for bad in ["return v.nope.x", "return {}", "while true do end"] {
        let conn = open_in_memory().unwrap();
        osv(&conn, "OSV-A", "CVE-2026-2673", "openssl", Some("0"), Some("3.5.5"), 6.5, "cmp");
        osv(&conn, "OSV-A", "CVE-2026-2673", "openssl", Some("0"), Some("3.6.2"), 6.5, "cmp");
        conn.execute(
            "INSERT INTO cve_line_specs (source_name, line_src, set_by, set_at)
             VALUES ('openssl', ?1, 'alice', 'now')",
            params![bad],
        )
        .unwrap();
        let g = scan(&conn, "openssl", "3.5.7", &purl("openssl", "3.5.7")).unwrap().group.unwrap();
        assert_eq!(g.status, CveStatus::NeedsReview, "{bad}");
        assert_eq!(g.applicable_count, 1, "{bad}");
        assert!(promotion_gate(&conn, "openssl", "3.5.7").is_err(), "{bad}");
        let details = group_cve_details(&conn, &g.id).unwrap();
        assert_eq!(details[0].applicability.unwrap().as_str(), "HigherBranchOnly", "{bad}");
    }
}
