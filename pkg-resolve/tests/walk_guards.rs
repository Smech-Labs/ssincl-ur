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
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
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
