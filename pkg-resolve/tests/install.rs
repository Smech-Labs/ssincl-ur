mod common;

use common::{manifest, simple};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView};

#[test]
fn install_single_package_no_deps() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("hello", "main", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("hello", "main")))])
        .unwrap();
    assert_eq!(closure.install, vec![PackageId::new("hello", "main")]);
    assert!(closure.remove.is_empty());
    assert!(closure.upgrade.is_empty());
}

#[test]
fn install_picks_highest_satisfying_version() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "1.0.0"));
    repo.insert(simple("foo", "main", "1.5.0"));
    repo.insert(simple("foo", "main", "2.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "main"),
            constraint: pkg_resolve::VersionConstraint::parse(">=1.5, <2.0").unwrap(),
        })])
        .unwrap();
    assert_eq!(closure.install, vec![PackageId::new("foo", "main")]);
}

#[test]
fn install_pulls_in_required_packages() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("lib/main", ">=2.0")],
        &[], &[], false,
    ));
    repo.insert(simple("lib", "main", "2.5"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap();
    let mut got = closure.install.clone();
    got.sort();
    assert_eq!(got, vec![PackageId::new("app", "main"), PackageId::new("lib", "main")]);
}

#[test]
fn install_resolves_virtual_provides() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("libfoo.so.1", "*")],
        &[], &[], false,
    ));
    repo.insert(manifest("foo", "libs", "3.2", &[], &["libfoo.so.1"], &[], false));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap();
    assert!(closure.install.contains(&PackageId::new("foo", "libs")));
    assert!(closure.install.contains(&PackageId::new("app", "main")));
}

#[test]
fn install_fails_when_no_candidate_matches_constraint() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "main"),
            constraint: pkg_resolve::VersionConstraint::parse(">=2.0").unwrap(),
        })])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("foo/main"), "msg: {msg}");
}

#[test]
fn missing_virtual_provider_explains() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("libmissing.so.7", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("libmissing.so.7"), "msg: {msg}");
}

#[test]
fn install_already_satisfied_by_state_is_noop() {
    let state = StateView::from_manifests([simple("foo", "main", "1.5")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "main"),
            constraint: pkg_resolve::VersionConstraint::parse(">=1.0").unwrap(),
        })])
        .unwrap();
    assert!(closure.install.is_empty(), "{:?}", closure);
    assert!(closure.upgrade.is_empty());
}

#[test]
fn deterministic_install_order() {
    let mut repo = RepoIndex::new();
    for n in &["zlib", "openssl", "alpine"] {
        repo.insert(simple(n, "main", "1.0"));
    }
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("zlib/main", "*"), ("openssl/main", "*"), ("alpine/main", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let goal = [Goal::Install(PackageSpec::any(PackageId::new("app", "main")))];
    let a = resolver.resolve(&goal).unwrap();
    let b = resolver.resolve(&goal).unwrap();
    assert_eq!(a.install, b.install);
}
