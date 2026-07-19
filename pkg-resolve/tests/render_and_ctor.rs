// Render/constructor kills: Display bodies and the from_manifests
// builder are reachable but not asserted by the topical suites, so a
// stubbed `Ok(Default::default())` body or an empty-index substitution
// goes unnoticed. Pin the observable output.

mod common;

use common::simple;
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
