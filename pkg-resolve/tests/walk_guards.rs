// The walk's placement guards on soname (virtual) requires: one chosen
// instance per single-installable id, holds respected, removed ids not
// re-picked. Review 2026-09-28 F-1 and F-2.

mod common;

use common::simple;
use pkg_format::{Capability, Manifest, ProvideAttrs};
use pkg_resolve::{
    ConflictReason, Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, Selected,
    StateView,
};

fn lib(name: &str, version: &str, soname: &str) -> Manifest {
    let mut m = simple(name, "lib", version);
    m.deps.provides.insert(Capability::soname(soname), ProvideAttrs::default());
    m
}

fn bin(name: &str, version: &str, soname: &str) -> Manifest {
    let mut m = simple(name, "bin", version);
    m.deps.requires.insert(Capability::soname(soname), String::new());
    m
}

fn id(name: &str, sub: &str) -> PackageId {
    PackageId::new(name, sub)
}

fn converge(m: &Manifest) -> Goal {
    Goal::Converge(Selected::from_manifest(m))
}

/// State foo/lib 1 (libfoo.so.1) and bar/bin 1 linking it; repo carries
/// foo/lib 1 and 2, and 2 ships only libfoo.so.2.
fn soname_bump() -> (StateView, RepoIndex) {
    let state = StateView::from_manifests([
        lib("foo", "1", "libfoo.so.1"),
        bin("bar", "1", "libfoo.so.1"),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(lib("foo", "1", "libfoo.so.1"));
    repo.insert(lib("foo", "2", "libfoo.so.2"));
    repo.insert(bin("bar", "1", "libfoo.so.1"));
    (state, repo)
}

#[test]
fn soname_require_does_not_rechoose_a_replaced_single_installable() {
    let (state, repo) = soname_bump();
    let goals = [converge(&lib("foo", "2", "libfoo.so.2")), converge(&bin("bar", "1", "libfoo.so.1"))];
    let err = Resolver::from_both(&repo, &state).resolve(&goals).unwrap_err();
    let ResolutionError::Conflict(c) = &err else { panic!("expected Conflict, got {err:?}") };
    assert_eq!(c.requirer, id("bar", "bin"));
    assert_eq!(c.conflicting, id("foo", "lib"));
    assert!(matches!(&c.reason, ConflictReason::NoVersionMatches { available, .. } if available == &["2"]), "{c}");
}

#[test]
fn forced_soname_clash_drops_the_edge_and_keeps_one_build() {
    let (state, repo) = soname_bump();
    let goals = [converge(&lib("foo", "2", "libfoo.so.2")), converge(&bin("bar", "1", "libfoo.so.1"))];
    let (closure, relaxed) = Resolver::from_both(&repo, &state).resolve_forced(&goals).unwrap();
    // The walk refuses the edge and the dependent check sees bar lose it.
    assert!(!relaxed.is_empty(), "{relaxed:?}");
    assert!(relaxed.iter().all(|e| e.to_string().contains("bar/bin")), "{relaxed:?}");
    assert!(closure.install.is_empty(), "{closure:?}");
    assert_eq!(closure.upgrade.len(), 1, "{closure:?}");
    assert_eq!(closure.upgrade[0].1.version, "2");
}

#[test]
fn fresh_install_never_places_two_builds_of_one_id() {
    let mut repo = RepoIndex::new();
    repo.insert(lib("foo", "1", "libfoo.so.1"));
    repo.insert(lib("foo", "2", "libfoo.so.2"));
    repo.insert(bin("bar", "1", "libfoo.so.1"));
    let goals = [
        Goal::Install(PackageSpec::exact(id("foo", "lib"), "2")),
        Goal::Install(PackageSpec::any(id("bar", "bin"))),
    ];
    let err = Resolver::from_repo(&repo).resolve(&goals).unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err:?}");
}

#[test]
fn soname_require_does_not_replace_a_held_instance() {
    let state = StateView::from_manifests([lib("foo", "1", "libfoo.so.1")]);
    let mut repo = RepoIndex::new();
    repo.insert(lib("foo", "2", "libfoo.so.2"));
    repo.insert(bin("baz", "1", "libfoo.so.2"));
    let goals = [Goal::Hold(id("foo", "lib")), Goal::Install(PackageSpec::any(id("baz", "bin")))];
    let err = Resolver::from_both(&repo, &state).resolve(&goals).unwrap_err();
    assert!(
        matches!(err, ResolutionError::HoldViolated { ref id, ref version } if id.name == "foo" && version == "1"),
        "{err:?}"
    );
}

#[test]
fn a_held_id_may_still_serve_a_soname_it_already_ships() {
    let state = StateView::from_manifests([lib("foo", "1", "libfoo.so.1")]);
    let mut repo = RepoIndex::new();
    repo.insert(lib("foo", "1", "libfoo.so.1"));
    repo.insert(bin("baz", "1", "libfoo.so.1"));
    let goals = [Goal::Hold(id("foo", "lib")), Goal::Install(PackageSpec::any(id("baz", "bin")))];
    let closure = Resolver::from_both(&repo, &state).resolve(&goals).unwrap();
    assert_eq!(closure.install.len(), 1, "{closure:?}");
    assert!(closure.upgrade.is_empty(), "{closure:?}");
}

#[test]
fn a_blocked_provider_falls_through_to_another_name() {
    let (state, mut repo) = soname_bump();
    repo.insert(lib("compat", "1", "libfoo.so.1"));
    let goals = [converge(&lib("foo", "2", "libfoo.so.2")), converge(&bin("bar", "1", "libfoo.so.1"))];
    let closure = Resolver::from_both(&repo, &state).resolve(&goals).unwrap();
    assert_eq!(closure.install.len(), 1, "{closure:?}");
    assert_eq!(closure.install[0].id, id("compat", "lib"));
}

fn needs_pkg(name: &str, version: &str, dep: &str) -> Manifest {
    let mut m = simple(name, "bin", version);
    m.deps.requires.insert(Capability::package(dep), String::new());
    m
}

fn assert_removal_blocked(err: &ResolutionError, removed: &str, dependent: &str) {
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, dependent: d, .. } => {
            assert_eq!(being_removed.to_string(), removed);
            assert_eq!(d.to_string(), dependent);
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn a_removed_id_is_not_repicked_from_the_same_build_in_the_repo() {
    let state = StateView::from_manifests([simple("foo", "lib", "1"), needs_pkg("bar", "1", "foo/lib")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "1"));
    repo.insert(needs_pkg("bar", "1", "foo/lib"));
    let goals = [Goal::Remove(id("foo", "lib")), converge(&needs_pkg("bar", "1", "foo/lib"))];
    let err = Resolver::from_both(&repo, &state).resolve(&goals).unwrap_err();
    assert_removal_blocked(&err, "foo/lib", "bar/bin");
}

#[test]
fn a_removed_id_is_not_upgraded_to_a_newer_build_in_the_repo() {
    let state = StateView::from_manifests([simple("foo", "lib", "1"), needs_pkg("bar", "1", "foo/lib")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "2"));
    repo.insert(needs_pkg("bar", "1", "foo/lib"));
    let goals = [Goal::Remove(id("foo", "lib")), converge(&needs_pkg("bar", "1", "foo/lib"))];
    let err = Resolver::from_both(&repo, &state).resolve(&goals).unwrap_err();
    assert_removal_blocked(&err, "foo/lib", "bar/bin");
}

#[test]
fn a_removed_soname_provider_is_not_repicked_for_a_new_consumer() {
    let state = StateView::from_manifests([lib("openssl", "3.5", "libssl.so.3")]);
    let mut repo = RepoIndex::new();
    repo.insert(lib("openssl", "3.5", "libssl.so.3"));
    repo.insert(bin("curl", "8", "libssl.so.3"));
    let goals = [Goal::Remove(id("openssl", "lib")), Goal::Install(PackageSpec::any(id("curl", "bin")))];
    let err = Resolver::from_both(&repo, &state).resolve(&goals).unwrap_err();
    assert_removal_blocked(&err, "openssl/lib", "curl/bin");
}

#[test]
fn forced_removal_wins_over_the_walk_and_is_reported_once() {
    let state = StateView::from_manifests([simple("foo", "lib", "1"), needs_pkg("bar", "1", "foo/lib")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "1"));
    repo.insert(needs_pkg("bar", "1", "foo/lib"));
    let goals = [Goal::Remove(id("foo", "lib")), converge(&needs_pkg("bar", "1", "foo/lib"))];
    let (closure, relaxed) = Resolver::from_both(&repo, &state).resolve_forced(&goals).unwrap();
    assert_eq!(closure.remove.len(), 1, "{closure:?}");
    assert!(closure.install.is_empty() && closure.upgrade.is_empty(), "{closure:?}");
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    assert_removal_blocked(&relaxed[0], "foo/lib", "bar/bin");
}

// Review 2026-09-28 SEC-1: a virtual capability goes to the best-ranked
// provider id, never to the highest version across names.

#[test]
fn an_earlier_inserted_provider_beats_a_higher_version_under_another_name() {
    let mut repo = RepoIndex::new();
    repo.insert(lib("zz-thirdparty", "99", "libssl.so.3"));
    repo.insert(lib("openssl", "3.5.4", "libssl.so.3"));
    repo.insert(bin("curl", "8", "libssl.so.3"));
    let closure = Resolver::from_repo(&repo)
        .resolve(&[Goal::Install(PackageSpec::any(id("curl", "bin")))])
        .unwrap();
    let names: Vec<String> = closure.install.iter().map(|s| s.id.to_string()).collect();
    assert_eq!(names, ["curl/bin", "zz-thirdparty/lib"]);

    let mut repo = RepoIndex::new();
    repo.insert(lib("openssl", "3.5.4", "libssl.so.3"));
    repo.insert(lib("zz-thirdparty", "99", "libssl.so.3"));
    repo.insert(bin("curl", "8", "libssl.so.3"));
    let closure = Resolver::from_repo(&repo)
        .resolve(&[Goal::Install(PackageSpec::any(id("curl", "bin")))])
        .unwrap();
    let names: Vec<String> = closure.install.iter().map(|s| s.id.to_string()).collect();
    assert_eq!(names, ["curl/bin", "openssl/lib"]);
}

#[test]
fn within_the_ranked_id_the_highest_build_still_wins() {
    let mut repo = RepoIndex::new();
    repo.insert(lib("openssl", "3.0", "libssl.so.3"));
    repo.insert(lib("zz-thirdparty", "99", "libssl.so.3"));
    repo.insert(lib("openssl", "3.5.4", "libssl.so.3"));
    repo.insert(bin("curl", "8", "libssl.so.3"));
    let closure = Resolver::from_repo(&repo)
        .resolve(&[Goal::Install(PackageSpec::any(id("curl", "bin")))])
        .unwrap();
    assert!(closure.install.iter().any(|s| s.id == id("openssl", "lib") && s.version == "3.5.4"), "{closure:?}");
}

#[test]
fn an_installed_provider_is_ranked_by_the_repo_not_by_version() {
    // openssl needs zlib, so choosing it shows up in the closure; the
    // version-highest zz-thirdparty would pull nothing.
    let mut openssl = lib("openssl", "3.5.4", "libssl.so.3");
    openssl.deps.requires.insert(Capability::package("zlib/lib"), String::new());
    let state = StateView::from_manifests([lib("zz-thirdparty", "99", "libssl.so.3"), openssl.clone()]);
    let mut repo = RepoIndex::new();
    repo.insert(openssl);
    repo.insert(lib("zz-thirdparty", "99", "libssl.so.3"));
    repo.insert(simple("zlib", "lib", "1.3"));
    repo.insert(bin("curl", "8", "libssl.so.3"));
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Install(PackageSpec::any(id("curl", "bin")))])
        .unwrap();
    let names: Vec<String> = closure.install.iter().map(|s| s.id.to_string()).collect();
    assert_eq!(names, ["curl/bin", "zlib/lib"]);
}

#[test]
fn removing_and_placing_one_single_installable_id_is_contradictory() {
    let state = StateView::from_manifests([simple("foo", "lib", "1")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "2"));
    let resolver = Resolver::from_both(&repo, &state);
    for goals in [
        vec![Goal::Remove(id("foo", "lib")), Goal::Install(PackageSpec::any(id("foo", "lib")))],
        vec![Goal::Converge(Selected::from_manifest(&simple("foo", "lib", "2"))), Goal::Remove(id("foo", "lib"))],
        vec![
            Goal::RemoveOne(Selected::from_manifest(&simple("foo", "lib", "1"))),
            Goal::Install(PackageSpec::any(id("foo", "lib"))),
        ],
    ] {
        let err = resolver.resolve_forced(&goals).unwrap_err();
        assert_eq!(err, ResolutionError::ContradictoryGoals(id("foo", "lib")));
    }
}

#[test]
fn dropping_one_kernel_while_adding_another_is_coherent() {
    let kernel = |v: &str| common::manifest("kernel", "bin", v, &[], &[], &[], true);
    let state = StateView::from_manifests([kernel("6.1"), kernel("6.5")]);
    let mut repo = RepoIndex::new();
    repo.insert(kernel("6.9"));
    let goals = [
        Goal::RemoveOne(Selected::from_manifest(&kernel("6.1"))),
        Goal::Install(PackageSpec::exact(id("kernel", "bin"), "6.9")),
    ];
    let closure = Resolver::from_both(&repo, &state).resolve(&goals).unwrap();
    assert_eq!(closure.remove.len(), 1);
    assert_eq!(closure.install.len(), 1);
}
