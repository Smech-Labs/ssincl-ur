//! Identity curation, coverage, recommendations and the matcher switch.

use autobuilder_cve::{
    Coverage, CveStatus, Error, IdKind, IdentityDecision, IdentityState, coverage_for, decide,
    decide_identity, get_group, identities_for, list_identities, matcher_v2, open_in_memory,
    promotion_gate, propose_identity, recommend, recommendations_for, scan, set_matcher_v2,
    set_untracked, withdraw_proposed,
};
use rusqlite::{Connection, params};

fn open_group(conn: &Connection, pkg: &str, version: &str) -> autobuilder_cve::GroupId {
    conn.execute(
        "INSERT INTO osv_vuln (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed,
         cvss_score, summary, \"references\", refreshed_at)
         VALUES ('OSV-1', 'CVE-2026-0001', ?1, 'crates.io', '0', NULL, 7.5, 's', '[]', 'now')",
        params![pkg],
    )
    .unwrap();
    let r = scan(conn, pkg, version, "pkg:rpm/ur/x@1-1").unwrap();
    r.group.expect("hit").id
}

#[test]
fn propose_writes_derived_and_proposed_rows_with_normalized_keys() {
    let conn = open_in_memory().unwrap();
    let row = propose_identity(
        &conn,
        "curl",
        IdKind::Repo,
        "https://github.com/curl/curl.git",
        IdentityState::Derived,
        "recipe source and CPE dictionary agree",
        "cve-watcher",
    )
    .unwrap();
    assert_eq!(row.key, "github.com/curl/curl");
    assert_eq!(row.state, IdentityState::Derived);

    let row = propose_identity(
        &conn, "curl", IdKind::Cpe, "Haxx:Curl", IdentityState::Proposed, "name only", "agent",
    )
    .unwrap();
    assert_eq!(row.key, "haxx:curl");
    assert_eq!(identities_for(&conn, "curl").unwrap().len(), 2);
}

#[test]
fn propose_refuses_curator_states_bad_keys_and_empty_basis() {
    let conn = open_in_memory().unwrap();
    for state in [IdentityState::Confirmed, IdentityState::Rejected] {
        let e = propose_identity(&conn, "curl", IdKind::Cpe, "haxx:curl", state, "b", "a");
        assert!(matches!(e, Err(Error::InvalidIdentity { .. })), "{state:?}");
    }
    let e = propose_identity(&conn, "curl", IdKind::Cpe, "curl", IdentityState::Derived, "b", "a");
    assert!(matches!(e, Err(Error::InvalidIdentity { .. })));
    let e =
        propose_identity(&conn, "curl", IdKind::Cpe, "haxx:curl", IdentityState::Derived, " ", "a");
    assert!(matches!(e, Err(Error::BasisRequired { .. })));
    assert!(identities_for(&conn, "curl").unwrap().is_empty());
}

#[test]
fn propose_never_overwrites_a_curator_decision() {
    let conn = open_in_memory().unwrap();
    for (key, decision) in [("haxx:curl", IdentityDecision::Confirm), ("curl:curl", IdentityDecision::Reject)] {
        decide_identity(&conn, "curl", IdKind::Cpe, key, decision, "checked", "sofar").unwrap();
        let e = propose_identity(&conn, "curl", IdKind::Cpe, key, IdentityState::Derived, "b", "bot");
        assert!(matches!(e, Err(Error::InvalidIdentity { .. })), "{key}");
    }
    let states: Vec<_> = identities_for(&conn, "curl").unwrap().into_iter().map(|i| i.state).collect();
    assert_eq!(states, [IdentityState::Rejected, IdentityState::Confirmed]);
}

#[test]
fn withdraw_drops_only_the_writers_stale_proposals() {
    let conn = open_in_memory().unwrap();
    let p = |kind, key: &str, state, by: &str| propose_identity(&conn, "bluez", kind, key, state, "b", by).unwrap();
    p(IdKind::Cpe, "linux:linux_kernel", IdentityState::Proposed, "cve-watcher");
    p(IdKind::Cpe, "bluez:bluez-utils", IdentityState::Proposed, "cve-watcher");
    p(IdKind::Cpe, "bluez:bluez", IdentityState::Derived, "cve-watcher");
    p(IdKind::Cna, "intel/bluez", IdentityState::Proposed, "cve-submitter");
    p(IdKind::Cpe, "kernel:util-linux", IdentityState::Proposed, "cve-watcher");
    decide_identity(&conn, "bluez", IdKind::Cpe, "kernel:util-linux", IdentityDecision::Reject, "mismatch", "sofar").unwrap();

    let keep = [(IdKind::Cpe, "bluez:bluez-utils".to_string())].into_iter().collect();
    assert_eq!(withdraw_proposed(&conn, "bluez", "cve-watcher", &keep).unwrap(), 1);
    let rows: Vec<String> =
        identities_for(&conn, "bluez").unwrap().iter().map(|i| format!("{}={}", i.key, i.state.as_str())).collect();
    assert_eq!(rows, ["intel/bluez=proposed", "bluez:bluez=derived", "bluez:bluez-utils=proposed", "kernel:util-linux=rejected"]);
}

#[test]
fn decide_confirms_a_proposal_and_requires_a_note() {
    let conn = open_in_memory().unwrap();
    propose_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityState::Proposed, "b", "bot")
        .unwrap();
    let e = decide_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityDecision::Confirm, "", "s");
    assert!(matches!(e, Err(Error::BasisRequired { .. })));
    let row =
        decide_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityDecision::Confirm, "ok", "sofar")
            .unwrap();
    assert_eq!((row.state, row.basis.as_str(), row.set_by.as_str()), (IdentityState::Confirmed, "ok", "sofar"));
}

#[test]
fn coverage_follows_identity_states_and_untracked() {
    let conn = open_in_memory().unwrap();
    assert_eq!(coverage_for(&conn, "zlib").unwrap(), Coverage::Unmapped);
    propose_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityState::Proposed, "b", "bot")
        .unwrap();
    assert_eq!(coverage_for(&conn, "zlib").unwrap(), Coverage::Unmapped);
    propose_identity(&conn, "zlib", IdKind::Repo, "github.com/madler/zlib", IdentityState::Derived, "b", "bot")
        .unwrap();
    assert_eq!(coverage_for(&conn, "zlib").unwrap(), Coverage::Derived);
    decide_identity(&conn, "zlib", IdKind::Cpe, "zlib:zlib", IdentityDecision::Confirm, "ok", "s").unwrap();
    assert_eq!(coverage_for(&conn, "zlib").unwrap(), Coverage::Mapped);

    let e = set_untracked(&conn, "ur-tool", true, "  ", "s");
    assert!(matches!(e, Err(Error::BasisRequired { .. })));
    set_untracked(&conn, "ur-tool", true, "first-party", "s").unwrap();
    assert_eq!(coverage_for(&conn, "ur-tool").unwrap(), Coverage::Untracked);
    set_untracked(&conn, "ur-tool", false, "", "s").unwrap();
    assert_eq!(coverage_for(&conn, "ur-tool").unwrap(), Coverage::Unmapped);
}

#[test]
fn list_identities_filters_by_state_and_pages() {
    let conn = open_in_memory().unwrap();
    for pkg in ["a", "b", "c", "d"] {
        propose_identity(&conn, pkg, IdKind::Cpe, &format!("v:{pkg}"), IdentityState::Proposed, "b", "x")
            .unwrap();
    }
    propose_identity(&conn, "b", IdKind::Cpe, "v:b2", IdentityState::Derived, "b", "x").unwrap();

    let p1 = list_identities(&conn, Some(IdentityState::Proposed), None, 3).unwrap();
    let names: Vec<_> = p1.iter().map(|i| i.source_name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c"]);
    let p2 = list_identities(&conn, Some(IdentityState::Proposed), p1.last(), 3).unwrap();
    let names: Vec<_> = p2.iter().map(|i| i.source_name.as_str()).collect();
    assert_eq!(names, ["d"]);
    assert_eq!(list_identities(&conn, None, None, 100).unwrap().len(), 5);
}

#[test]
fn recommend_records_without_moving_status_or_gate() {
    let conn = open_in_memory().unwrap();
    let id = open_group(&conn, "serde", "1.0.0");
    let rec = recommend(&conn, &id, CveStatus::Waived, "unreachable path", "agent").unwrap();
    assert_eq!(rec.status, CveStatus::Waived);
    assert_eq!(get_group(&conn, &id).unwrap().unwrap().status, CveStatus::NeedsReview);
    assert!(promotion_gate(&conn, "serde", "1.0.0").is_err());
    assert_eq!(recommendations_for(&conn, &id).unwrap(), [rec]);
}

#[test]
fn recommend_refuses_what_decide_refuses() {
    let conn = open_in_memory().unwrap();
    let id = open_group(&conn, "serde", "1.0.0");
    assert!(matches!(
        recommend(&conn, &id, CveStatus::Clean, "x", "a"),
        Err(Error::InvalidDecision { .. })
    ));
    assert!(matches!(
        recommend(&conn, &id, CveStatus::Waived, " ", "a"),
        Err(Error::RationaleRequired { .. })
    ));
    assert!(matches!(
        recommend(&conn, &"01NOPE".into(), CveStatus::Waived, "x", "a"),
        Err(Error::GroupNotFound { .. })
    ));
    let v = get_group(&conn, &id).unwrap().unwrap().blocking_ids().pop_first().unwrap();
    decide(&conn, &id, &v, CveStatus::Rejected, "no", "sofar").unwrap();
    assert!(recommend(&conn, &id, CveStatus::Waived, "x", "a").is_ok(), "a rejection can be undone, so it can be advised on");

    let clean = scan(&conn, "zlib", "1.3.2", "p").unwrap().scan_id;
    assert!(matches!(
        recommend(&conn, &clean, CveStatus::Waived, "x", "a"),
        Err(Error::NothingToDecide { .. })
    ));
}

#[test]
fn matcher_switch_defaults_off_and_toggles() {
    let conn = open_in_memory().unwrap();
    assert!(!matcher_v2(&conn).unwrap());
    set_matcher_v2(&conn, true, "sofar").unwrap();
    assert!(matcher_v2(&conn).unwrap());
    set_matcher_v2(&conn, false, "sofar").unwrap();
    assert!(!matcher_v2(&conn).unwrap());
}
