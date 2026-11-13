// Render/constructor kills: Display bodies and the from_manifests
// builder are reachable but not asserted by the topical suites, so a
// stubbed `Ok(Default::default())` body or an empty-index substitution
// goes unnoticed. Pin the observable output.

mod common;

use common::simple;
use pkg_format::Capability;
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, Resolver, Selected,
};

// Selected Display: the "{id}@{version}-{release}" rendering. The release is
// part of the label because a bare version is not even a unique label.
#[test]
fn selected_renders_id_at_nvr() {
    let s = Selected::new(PackageId::new("openssl", "lib"), "3.5.0", 3, "ab".repeat(32));
    assert_eq!(s.to_string(), "openssl/lib@3.5.0-3");
    assert_eq!(s.nvr(), "3.5.0-3");
}

// RepoIndex::from_manifests (index.rs:61): the builder must actually
// ingest the iterator, not return an empty index.
#[test]
fn repo_index_from_manifests_ingests_every_entry() {
    let repo = RepoIndex::from_manifests([
        simple("zlib", "bin", "1.0"),
        simple("openssl", "bin", "3.0"),
    ]);
    assert_eq!(repo.manifests().count(), 2);
    assert!(!repo.candidates(&PackageId::new("zlib", "bin")).is_empty());
}

// ConflictReason Display (error.rs:76): the reason body of a rendered
// conflict must carry its detail text. A stubbed fmt that writes nothing
// leaves the parenthetical empty.
#[test]
fn conflict_reason_renders_no_version_matches_detail() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("zlib", "bin", "1.0"));
    repo.insert(common::manifest(
        "app", "bin", "1.0",
        &[("zlib/bin", ">=5.0")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("no available version matches"), "{msg}");
    assert!(msg.contains("have: 1.0"), "{msg}");
}

#[test]
fn an_empty_available_list_renders_as_none() {
    let reason = pkg_resolve::ConflictReason::NoVersionMatches {
        available: Vec::new(),
        constraint: "*".into(),
    };
    assert!(reason.to_string().ends_with("have: (none)"), "{reason}");
}

// Conflict Display, one-party case (error.rs:64): a capability nothing
// provides is a missing dependency, not a conflict. Naming the requirer as
// its own blocker ("xrandr/bin requires 'interp:nickle' but xrandr/bin
// blocks it") reads as a conflicts entry the operator will not find,
// because there isn't one.
#[test]
fn missing_provider_does_not_accuse_the_requirer_of_blocking_itself() {
    let mut app = simple("xrandr", "bin", "1.5.4");
    app.deps.requires.insert(Capability::interp("nickle"), String::new());
    let mut repo = RepoIndex::new();
    repo.insert(app);
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("xrandr", "bin")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(!msg.contains("blocks it"), "nothing blocks it: {msg}");
    assert!(msg.contains("xrandr/bin requires 'interp:nickle"), "{msg}");
    assert!(msg.contains("no installed or candidate package provides"), "{msg}");
}

// The same Display must keep naming the blocker when there really is a
// second party -- the one-party case is a carve-out, not a removal.
#[test]
fn explicit_conflict_still_names_the_blocking_package() {
    let mut repo = RepoIndex::new();
    repo.insert(common::manifest("b", "bin", "1.0", &[], &[], &[], false));
    repo.insert(common::manifest("a", "bin", "1.0", &[], &[], &[("b/bin", "*")], false));
    repo.insert(common::manifest(
        "app", "bin", "1.0",
        &[("a/bin", "*"), ("b/bin", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("a/bin requires"), "{msg}");
    assert!(msg.contains("but b/bin blocks it"), "{msg}");
}

// RepoIndex::into_manifests hands back every manifest, by value, in the
// order manifests() walks them: an index rebuilt from it ranks providers
// the same way.
#[test]
fn repo_index_into_manifests_keeps_every_entry_in_order() {
    let build = || {
        RepoIndex::from_manifests([
            simple("zlib", "bin", "1.0"),
            simple("openssl", "bin", "3.0"),
            simple("openssl", "bin", "3.1"),
        ])
    };
    let label = |m: &pkg_format::Manifest| format!("{}/{}", m.package.name, m.package.version);
    let walked: Vec<String> = build().manifests().map(label).collect();
    let moved: Vec<String> = build().into_manifests().map(|m| label(&m)).collect();
    assert_eq!(moved, walked);
    assert_eq!(moved.len(), 3);
}
