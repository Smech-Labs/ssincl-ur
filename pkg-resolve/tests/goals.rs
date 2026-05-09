mod common;

use common::{manifest, simple};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
    VersionConstraint,
};

#[test]
fn remove_explicit_package() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver.resolve(&[Goal::Remove(PackageId::new("foo", "main"))]).unwrap();
    assert_eq!(closure.remove, vec![PackageId::new("foo", "main")]);
    assert!(closure.install.is_empty());
}

#[test]
fn remove_unknown_errors_not_found() {
    let state = StateView::default();
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("ghost", "main"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NotFound(_)), "{err}");
}

#[test]
fn upgrade_chooses_higher_version_from_repo() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "1.2"));
    repo.insert(simple("foo", "main", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Upgrade(PackageId::new("foo", "main"))])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(PackageId::new("foo", "main"), PackageId::new("foo", "main"))]
    );
    assert!(closure.install.is_empty());
}

#[test]
fn upgrade_with_no_higher_version_errors() {
    let state = StateView::from_manifests([simple("foo", "main", "2.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "1.0"));
    repo.insert(simple("foo", "main", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[Goal::Upgrade(PackageId::new("foo", "main"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NoCandidate { .. }), "{err}");
}

#[test]
fn hold_blocks_upgrade() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("foo", "main")),
            Goal::Upgrade(PackageId::new("foo", "main")),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn hold_blocks_remove() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("foo", "main")),
            Goal::Remove(PackageId::new("foo", "main")),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn explicit_conflict_rejected() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "a", "main", "1.0",
        &[],
        &[],
        &[("b/main", "*")],
        false,
    ));
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("a/main", "*"), ("b/main", "*")],
        &[], &[], false,
    ));
    repo.insert(simple("b", "main", "1.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("conflicts"), "msg: {msg}");
}

#[test]
fn version_range_constraint_excludes_out_of_range() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "0.9"));
    repo.insert(simple("foo", "main", "2.5"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "main"),
            constraint: VersionConstraint::parse(">=1.0, <2.0").unwrap(),
        })])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn install_into_state_emits_install_only_for_new_packages() {
    let state = StateView::from_manifests([simple("dep", "main", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("dep/main", "*")],
        &[], &[], false,
    ));
    repo.insert(simple("dep", "main", "1.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap();
    assert_eq!(closure.install, vec![PackageId::new("app", "main")]);
    assert!(closure.upgrade.is_empty());
}
