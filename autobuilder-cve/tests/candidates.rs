//! Identity candidates, opinions and the exact-key bulk confirm.

use autobuilder_cve::{
    Coverage, IdKind, IdentityDecision, IdentityOpinionIn, IdentityState, OpinionVerdict, confirm_exact_derived,
    confirm_opinion_backed, coverage_for, decide_identity, exact_derived_identities, file_identity_opinion,
    gate_queue, host_path, identities_for, identity_candidates, identity_opinions_for, key_detail, open_in_memory,
    opinion_backed_identities, propose_identity, set_untracked,
};
use rusqlite::{Connection, params};

fn ev(conn: &Connection, id: &str, source: &str, kind: &str, key: &str) {
    conn.execute(
        "INSERT OR IGNORE INTO vuln (vuln_id, aliases, state, summary) VALUES (?1, '[]', 'PUBLISHED', 's')",
        params![id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO vuln_evidence (vuln_id, source, id_kind, id_key, status, refreshed_at)
         VALUES (?1, ?2, ?3, ?4, 'affected', 'now')",
        params![id, source, kind, key],
    )
    .unwrap();
}

fn opinion(src: &str, kind: Option<IdKind>, key: Option<&str>, verdict: OpinionVerdict) -> IdentityOpinionIn {
    IdentityOpinionIn {
        source_name: src.into(),
        kind,
        key: key.map(Into::into),
        verdict,
        confidence: 0.9,
        rationale: "the records describe the DNS resolver".into(),
        model: "test-model".into(),
    }
}

fn unbound() -> Connection {
    let conn = open_in_memory().unwrap();
    for i in 1..=3 {
        ev(&conn, &format!("CVE-2026-{i}"), "nvd", "cpe", "nlnetlabs:unbound");
    }
    ev(&conn, "CVE-2026-1", "cve5", "cna", "nlnet labs/unbound");
    ev(&conn, "CVE-2026-4", "cve5", "cna", "acme/libunbound");
    ev(&conn, "CVE-2026-5", "cve5", "cna", "acme/unbound-ish");
    ev(&conn, "CVE-2026-6", "cve5", "repo", "github.com/nlnetlabs/unbound");
    conn.execute(
        "INSERT INTO cpe_dict (vendor, product, title, \"references\")
         VALUES ('nlnet', 'resolver', 't', '[\"https://nlnetlabs.nl/projects/unbound/about/\"]')",
        [],
    )
    .unwrap();
    conn
}

#[test]
fn candidates_spell_the_name_and_follow_the_recipe_urls() {
    let conn = unbound();
    let urls = ["https://nlnetlabs.nl/projects/unbound/", "https://github.com/NLnetLabs/unbound/archive/x.tar.gz"];
    let c = identity_candidates(&conn, "unbound", &urls, 50).unwrap();
    let keys: Vec<(IdKind, &str, u64)> = c.iter().map(|c| (c.kind, c.key.as_str(), c.records)).collect();
    assert_eq!(
        keys,
        [
            (IdKind::Cpe, "nlnetlabs:unbound", 3),
            (IdKind::Repo, "github.com/nlnetlabs/unbound", 1),
            (IdKind::Cna, "nlnet labs/unbound", 1),
            (IdKind::Cpe, "nlnet:resolver", 0),
        ]
    );
    assert!(c[0].why[0].contains("spells unbound"));
    let ids: Vec<&str> = c[0].samples.iter().map(|s| s.vuln_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2026-3", "CVE-2026-2", "CVE-2026-1"], "newest first, three at most");
    assert!(c[3].samples.is_empty());
    assert!(c[3].why[0].contains("nlnetlabs.nl"));
    assert!(identity_candidates(&conn, "unbound", &[], 50).unwrap().iter().all(|c| c.kind != IdKind::Repo));
}

#[test]
fn a_name_spells_a_key_across_separators() {
    let conn = open_in_memory().unwrap();
    ev(&conn, "CVE-2026-1", "nvd", "cpe", "gnome:gdk-pixbuf");
    ev(&conn, "CVE-2026-2", "osv", "osv", "pypi/typing_extensions");
    ev(&conn, "CVE-2026-3", "nvd", "cpe", "gnome:gdk-pixbuf-extra");
    let keys = |name: &str| -> Vec<String> {
        identity_candidates(&conn, name, &[], 50).unwrap().into_iter().map(|c| c.key).collect()
    };
    assert_eq!(keys("gdk-pixbuf"), ["gnome:gdk-pixbuf"]);
    assert_eq!(keys("python-typing-extensions"), ["pypi/typing_extensions"]);
}

#[test]
fn decided_rows_drop_out_and_opinions_rank() {
    let conn = unbound();
    decide_identity(&conn, "unbound", IdKind::Cna, "nlnet labs/unbound", IdentityDecision::Reject, "n", "sofar")
        .unwrap();
    file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cpe), Some("nlnetlabs:unbound"), OpinionVerdict::Different),
        "bot",
    )
    .unwrap();
    propose_identity(&conn, "unbound", IdKind::Cpe, "acme:dns", IdentityState::Proposed, "a guess", "bot").unwrap();
    file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cpe), Some("acme:dns"), OpinionVerdict::SameProject),
        "bot",
    )
    .unwrap();
    let c = identity_candidates(&conn, "unbound", &[], 50).unwrap();
    let keys: Vec<&str> = c.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["acme:dns", "nlnetlabs:unbound"], "same_project first, different last, rejected gone");
    assert_eq!(c[0].state, Some(IdentityState::Proposed));
    assert_eq!(c[1].opinion.as_ref().unwrap().verdict, OpinionVerdict::Different);
}

#[test]
fn an_opinion_proposes_only_a_key_the_package_lacks() {
    let conn = unbound();
    let o = file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cpe), Some("cpe:2.3:a:NLnetLabs:Unbound:*"), OpinionVerdict::SameProject),
        "bot",
    )
    .unwrap();
    assert_eq!(o.key.as_deref(), Some("nlnetlabs:unbound"), "the key is normalized");
    let rows = identities_for(&conn, "unbound").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, IdentityState::Proposed);
    assert!(rows[0].basis.starts_with("opinion (test-model, 0.90): "));

    propose_identity(
        &conn,
        "unbound",
        IdKind::Cna,
        "nlnet labs/unbound",
        IdentityState::Derived,
        "rule",
        "cve-watcher",
    )
    .unwrap();
    file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cna), Some("nlnet labs/unbound"), OpinionVerdict::SameProject),
        "bot",
    )
    .unwrap();
    let cna = identities_for(&conn, "unbound").unwrap().into_iter().find(|i| i.kind == IdKind::Cna).unwrap();
    assert_eq!((cna.state, cna.basis.as_str()), (IdentityState::Derived, "rule"), "an existing row is left alone");

    file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cpe), Some("nlnetlabs:unbound"), OpinionVerdict::Unsure),
        "bot",
    )
    .unwrap();
    let newest = identity_opinions_for(&conn, "unbound").unwrap();
    assert_eq!(newest.len(), 2, "one per key");
    let cpe = newest.iter().find(|o| o.kind == Some(IdKind::Cpe)).unwrap();
    assert_eq!(cpe.verdict, OpinionVerdict::Unsure, "the newest opinion wins");
}

#[test]
fn malformed_opinions_are_refused() {
    let conn = unbound();
    let bad = [
        opinion("unbound", Some(IdKind::Cpe), Some("nlnetlabs:unbound"), OpinionVerdict::FirstParty),
        opinion("unbound", None, None, OpinionVerdict::SameProject),
        opinion("unbound", Some(IdKind::Cpe), None, OpinionVerdict::Unsure),
        opinion("unbound", Some(IdKind::Cpe), Some("unbound"), OpinionVerdict::Unsure),
        IdentityOpinionIn { confidence: 1.5, ..opinion("unbound", None, None, OpinionVerdict::FirstParty) },
        IdentityOpinionIn { confidence: f64::NAN, ..opinion("unbound", None, None, OpinionVerdict::FirstParty) },
        IdentityOpinionIn { rationale: " ".into(), ..opinion("unbound", None, None, OpinionVerdict::FirstParty) },
        IdentityOpinionIn { model: "".into(), ..opinion("unbound", None, None, OpinionVerdict::FirstParty) },
    ];
    for o in &bad {
        assert!(file_identity_opinion(&conn, o, "bot").is_err(), "{o:?}");
    }
    let fp = file_identity_opinion(&conn, &opinion("pkg", None, None, OpinionVerdict::FirstParty), "bot").unwrap();
    assert_eq!((fp.kind, fp.key), (None, None));
    assert!(identities_for(&conn, "pkg").unwrap().is_empty(), "first_party writes no identity");
}

#[test]
fn exact_derived_keys_confirm_in_one_decision() {
    let conn = open_in_memory().unwrap();
    let derive = |src: &str, kind: IdKind, key: &str| {
        propose_identity(&conn, src, kind, key, IdentityState::Derived, "rule", "cve-watcher").unwrap();
    };
    derive("rust-serde", IdKind::Osv, "crates.io/serde");
    derive("curl", IdKind::Repo, "github.com/curl/curl");
    derive("curl", IdKind::Cpe, "haxx:curl");
    derive("llvm", IdKind::Repo, "github.com/llvm/llvm-project");
    derive("clang", IdKind::Repo, "github.com/llvm/llvm-project");
    let rows = exact_derived_identities(&conn).unwrap();
    let keys: Vec<(&str, &str)> = rows.iter().map(|i| (i.source_name.as_str(), i.key.as_str())).collect();
    assert_eq!(
        keys,
        [("curl", "github.com/curl/curl"), ("rust-serde", "crates.io/serde")],
        "shared and fuzzy keys stay"
    );

    assert!(confirm_exact_derived(&conn, 3, "exact keys", "sofar").is_err(), "a stale count is refused");
    assert_eq!(exact_derived_identities(&conn).unwrap().len(), 2, "and changes nothing");
    assert!(confirm_exact_derived(&conn, 2, " ", "sofar").is_err(), "a note is required");
    let done = confirm_exact_derived(&conn, 2, "exact keys", "sofar").unwrap();
    assert!(done.iter().all(|i| i.state == IdentityState::Confirmed && i.set_by == "sofar"));
    assert_eq!(coverage_for(&conn, "rust-serde").unwrap(), Coverage::Mapped);
    assert_eq!(coverage_for(&conn, "llvm").unwrap(), Coverage::Derived);
    assert!(exact_derived_identities(&conn).unwrap().is_empty());
}

fn group(conn: &Connection, id: &str, src: &str, version: &str, status: &str, at: &str) {
    conn.execute(
        "INSERT INTO cve_groups (id, source_name, version, purl, cve_ids, osv_ids, max_severity, max_cvss,
             summary, status, scanned_at)
         VALUES (?1, ?2, ?3, 'pkg:generic/x', '[]', '[]', 'None', 0.0, '', ?4, ?5)",
        params![id, src, version, status, at],
    )
    .unwrap();
}

#[test]
fn opinion_backed_rows_confirm_at_a_threshold() {
    let conn = open_in_memory().unwrap();
    let said = |src: &str, kind: IdKind, key: &str, verdict: OpinionVerdict, confidence: f64| {
        file_identity_opinion(&conn, &IdentityOpinionIn { confidence, ..opinion(src, Some(kind), Some(key), verdict) }, "bot")
            .unwrap();
    };
    said("unbound", IdKind::Cpe, "nlnetlabs:unbound", OpinionVerdict::SameProject, 0.95);
    said("chrony", IdKind::Cpe, "tuxfamily:chrony", OpinionVerdict::SameProject, 0.8);
    said("mail", IdKind::Cpe, "apple:mail", OpinionVerdict::Different, 0.99);
    propose_identity(&conn, "mail", IdKind::Cpe, "apple:mail", IdentityState::Proposed, "spells it", "bot").unwrap();
    said("llvm", IdKind::Repo, "github.com/llvm/llvm-project", OpinionVerdict::SameProject, 0.99);
    said("clang", IdKind::Repo, "github.com/llvm/llvm-project", OpinionVerdict::SameProject, 0.99);
    said("curl", IdKind::Cpe, "haxx:curl", OpinionVerdict::SameProject, 0.99);
    set_untracked(&conn, "curl", true, "first party", "sofar").unwrap();
    propose_identity(&conn, "pdns", IdKind::Cpe, "powerdns:recursor", IdentityState::Derived, "rule", "w").unwrap();
    said("pdns", IdKind::Cpe, "powerdns:recursor", OpinionVerdict::SameProject, 0.99);
    said("pdns", IdKind::Cpe, "powerdns:recursor", OpinionVerdict::Unsure, 0.99);

    let keys = |min| -> Vec<String> {
        opinion_backed_identities(&conn, min).unwrap().into_iter().map(|(i, _)| i.source_name).collect()
    };
    assert_eq!(keys(0.9), ["unbound"], "shared, untracked, different and superseded opinions stay out");
    assert_eq!(keys(0.8), ["chrony", "unbound"]);
    assert!(opinion_backed_identities(&conn, 1.5).is_err());
    assert!(opinion_backed_identities(&conn, -0.1).is_err());
    assert!(opinion_backed_identities(&conn, f64::NAN).is_err());
    assert!(keys(1.0).is_empty(), "1.0 is a valid threshold nothing here reaches");

    assert!(confirm_opinion_backed(&conn, 0.8, 1, "reader agrees", "sofar").is_err(), "a stale count");
    assert_eq!(keys(0.8).len(), 2, "and nothing changed");
    let done = confirm_opinion_backed(&conn, 0.8, 2, "reader agrees", "sofar").unwrap();
    assert!(done.iter().all(|i| i.state == IdentityState::Confirmed));
    assert_eq!(coverage_for(&conn, "chrony").unwrap(), Coverage::Mapped);
    assert!(keys(0.0).is_empty());
}

#[test]
fn the_gate_queue_lists_what_the_gate_refuses() {
    let conn = open_in_memory().unwrap();
    group(&conn, "G1", "unbound", "1.20", "Clean", "2026-01-01T00:00:00.000Z");
    group(&conn, "G2", "unbound", "1.21", "NeedsReview", "2026-02-01T00:00:00.000Z");
    group(&conn, "G3", "unbound", "1.19", "NeedsReview", "2025-12-01T00:00:00.000Z");
    group(&conn, "G4", "curl", "8.2", "Clean", "2026-01-01T00:00:00.000Z");
    group(&conn, "G5", "zlib", "1.3", "Clean", "2026-01-01T00:00:00.000Z");
    group(&conn, "G6", "ur-tool", "0.1", "Clean", "2026-01-01T00:00:00.000Z");
    propose_identity(&conn, "unbound", IdKind::Cpe, "nlnetlabs:unbound", IdentityState::Derived, "rule", "w").unwrap();
    propose_identity(&conn, "unbound", IdKind::Distro, "redhat/unbound", IdentityState::Derived, "rh", "w").unwrap();
    decide_identity(&conn, "unbound", IdKind::Distro, "redhat/unbound", IdentityDecision::Confirm, "rh", "sofar").unwrap();
    file_identity_opinion(
        &conn,
        &opinion("unbound", Some(IdKind::Cpe), Some("nlnetlabs:unbound"), OpinionVerdict::SameProject),
        "bot",
    )
    .unwrap();
    propose_identity(&conn, "curl", IdKind::Cpe, "haxx:curl", IdentityState::Derived, "rule", "w").unwrap();
    decide_identity(&conn, "curl", IdKind::Cpe, "haxx:curl", IdentityDecision::Confirm, "n", "sofar").unwrap();
    set_untracked(&conn, "ur-tool", true, "first party", "sofar").unwrap();

    let q = gate_queue(&conn).unwrap();
    let names: Vec<&str> = q.iter().map(|e| e.source_name.as_str()).collect();
    assert_eq!(names, ["unbound", "zlib"]);
    let u = &q[0];
    assert_eq!((u.coverage, u.group_id.as_str(), u.version.as_str(), u.needs_review), (Coverage::Derived, "G2", "1.21", 2));
    assert_eq!(u.pending.len(), 1, "the confirmed distro row is not pending");
    assert_eq!(u.opinions.len(), 1);
    assert_eq!((q[1].coverage, q[1].pending.len()), (Coverage::Unmapped, 0));
}

#[test]
fn a_key_lists_its_holders_and_its_newest_records() {
    let conn = unbound();
    conn.execute("UPDATE vuln SET published = '2026-0' || substr(vuln_id, -1) || '-01'", []).unwrap();
    propose_identity(&conn, "unbound", IdKind::Cpe, "nlnetlabs:unbound", IdentityState::Derived, "spelled", "w").unwrap();
    propose_identity(&conn, "libunbound", IdKind::Cpe, "nlnetlabs:unbound", IdentityState::Proposed, "guess", "w").unwrap();
    decide_identity(&conn, "libunbound", IdKind::Cpe, "nlnetlabs:unbound", IdentityDecision::Reject, "namesake", "c")
        .unwrap();

    let d = key_detail(&conn, IdKind::Cpe, "nlnetlabs:unbound", 2).unwrap();
    assert_eq!(d.records, 3);
    let held: Vec<_> = d.holders.iter().map(|i| (i.source_name.as_str(), i.state)).collect();
    assert_eq!(held, [("libunbound", IdentityState::Rejected), ("unbound", IdentityState::Derived)]);
    let ids: Vec<_> = d.vulns.iter().map(|v| v.vuln_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2026-3", "CVE-2026-2"], "newest first, cut at the limit");
    assert!(d.vulns.iter().all(|v| v.evidence.len() == 1 && v.evidence[0].key == "nlnetlabs:unbound"));

    let cve1 = key_detail(&conn, IdKind::Cpe, "nlnetlabs:unbound", 10).unwrap();
    let one = cve1.vulns.iter().find(|v| v.vuln_id == "CVE-2026-1").unwrap();
    assert_eq!(one.evidence.len(), 1, "the record's cna row is not under this key");

    let zero = key_detail(&conn, IdKind::Cpe, "nlnetlabs:unbound", 0).unwrap();
    assert_eq!((zero.records, zero.holders.len(), zero.vulns.len()), (3, 2, 0), "a zero limit still counts");

    let none = key_detail(&conn, IdKind::Repo, "example.org/nothing", 10).unwrap();
    assert_eq!((none.records, none.holders.len(), none.vulns.len()), (0, 0, 0));
}

#[test]
fn a_hosting_site_reference_gathers_no_cpe_candidates() {
    let conn = unbound();
    for (vendor, product) in (0..12).map(|i| (format!("v{i}"), format!("mod{i}"))) {
        conn.execute(
            "INSERT INTO cpe_dict (vendor, product, title, \"references\")
             VALUES (?1, ?2, 't', '[\"https://metacpan.org/release/X\", \"https://example.net/hub/\"]')",
            params![vendor, product],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO cpe_dict (vendor, product, title, \"references\")
         VALUES ('perl', 'dbi', 't', '[\"https://metacpan.org/dist/DBI\"]')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO cpe_dict (vendor, product, title, \"references\")
         VALUES ('bestpractical', 'rt-extension-mobileui', 't',
                 '[\"https://cpan.metacpan.org/authors/id/A/AL/ALEXMV/RT-Extension-MobileUI-1.04.tar.gz\"]')",
        [],
    )
    .unwrap();
    let urls = [
        "https://metacpan.org/dist/DBI",
        "https://example.net/hub/DBI-1.656.tgz",
        "https://cpan.metacpan.org/authors/id/H/HM/HMBRAND/DBI-1.656.tgz",
    ];
    let c = identity_candidates(&conn, "perl-DBI", &urls, 50).unwrap();
    let keys: Vec<&str> = c.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["perl:dbi"], "only the path that names the project");
}

#[test]
fn host_path_keeps_only_the_host_of_odd_urls() {
    let hp = host_path;
    let some = |h: &str, p: &str| Some((h.to_string(), p.to_string()));
    assert_eq!(hp("https://[::1]:8080/a/b"), some("[::1]:8080", "a/b"), "IPv6 literal and port stay in the host");
    assert_eq!(hp("https://user:pw@Example.org/x"), some("example.org", "x"));
    assert_eq!(hp("https://h.org/a@b/c"), some("h.org", "a@b/c"), "an @ in the path is not userinfo");
    assert_eq!(hp("https://h.org?x=a@b/c"), some("h.org", ""), "nor in the query");
    assert_eq!(hp("https://h.org#a@b"), some("h.org", ""));
    assert_eq!(hp("https://example.org./x"), some("example.org.", "x"), "a trailing dot is kept");
    assert_eq!(hp("https://www.h.org"), some("h.org", ""));
    assert_eq!(hp("https://B\u{dc}CHER.de/x"), some("b\u{dc}cher.de", "x"), "only ASCII folds");
    assert_eq!(hp("https://"), None);
    assert_eq!(hp("https://user@/x"), None);
    assert_eq!(hp("h.org/x"), None, "no scheme");
    let long = format!("https://{}/{}", "a".repeat(10_000), "b".repeat(10_000));
    assert_eq!(hp(&long).map(|(h, p)| (h.len(), p.len())), Some((10_000, 10_000)));
}
