mod common;

use common::{manifest, sel, simple};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
    VersionConstraint,
};

#[test]
fn remove_explicit_package() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver.resolve(&[Goal::Remove(PackageId::new("foo", "main"))]).unwrap();
    assert_eq!(closure.remove, vec![sel("foo", "main", "1.0")]);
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
        vec![(sel("foo", "main", "1.0"), sel("foo", "main", "2.0"))]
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
fn hold_on_non_installed_id_rejected() {
    // Regression: pre-fix, Goal::Hold(id) for an id not present in state
    // was silently accepted. Because install_goal only consulted the
    // holds set when `!installed.is_empty()`, the operator could issue
    // Hold(foo) followed by Install(foo, ...) and the install would
    // succeed -- the hold pinned nothing because there was nothing to
    // pin, but no error was surfaced. Per the spec ("pins every
    // installed instance"), holding a not-installed id is meaningless.
    // Post-fix the resolver rejects it with HoldOnNonInstalled so the
    // operator can either install first or drop the Hold.
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "1.0"));
    let state = StateView::new();
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("foo", "main")),
            Goal::Install(PackageSpec {
                id: PackageId::new("foo", "main"),
                constraint: VersionConstraint::any(),
            }),
        ])
        .unwrap_err();
    assert!(
        matches!(err, ResolutionError::HoldOnNonInstalled(ref id) if id == &PackageId::new("foo", "main")),
        "{err}"
    );
}

#[test]
fn hold_alone_on_non_installed_id_rejected() {
    // Even with no follow-on goal, a Hold for an id that's not installed
    // is meaningless and should refuse, not silently succeed with an
    // empty closure. Mirrors the existing "Remove of non-installed is
    // NotFound" precedent in remove_goal.
    let state = StateView::new();
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Hold(PackageId::new("foo", "main"))])
        .unwrap_err();
    assert!(
        matches!(err, ResolutionError::HoldOnNonInstalled(ref id) if id == &PackageId::new("foo", "main")),
        "{err}"
    );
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
    assert_eq!(closure.install, vec![sel("app", "main", "1.0")]);
    assert!(closure.upgrade.is_empty());
}
