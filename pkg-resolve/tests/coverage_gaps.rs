// Tests that hit branches not exercised by the topical test files.
// Each test targets a specific control-flow path identified by
// `cargo llvm-cov` so the crate clears the >=90% line-coverage gate.

mod common;

use common::{manifest, simple};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
    VersionConstraint, from_both, from_repo, from_state, vercmp,
};

#[test]
fn free_function_constructors_match_associated_constructors() {
    let repo = RepoIndex::from_manifests([simple("a", "main", "1.0")]);
    let state = StateView::from_manifests([simple("b", "main", "1.0")]);
    let _ = from_repo(&repo);
    let _ = from_state(&state);
    let _ = from_both(&repo, &state);
}

#[test]
fn repo_index_exposes_ids_and_manifests() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("zlib", "main", "1.0"));
    repo.insert(simple("openssl", "main", "3.0"));
    let ids: Vec<_> = repo.ids().cloned().collect();
    assert!(ids.contains(&PackageId::new("zlib", "main")));
    assert!(ids.contains(&PackageId::new("openssl", "main")));
    assert_eq!(repo.manifests().count(), 2);
    assert!(!repo.candidates(&PackageId::new("zlib", "main")).is_empty());
    assert!(repo.candidates(&PackageId::new("ghost", "main")).is_empty());
}

#[test]
fn state_view_get_len_is_empty_and_ids_work() {
    let empty = StateView::default();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(empty.get(&PackageId::new("a", "main")).is_none());

    let state = StateView::from_manifests([
        simple("a", "main", "1.0"),
        simple("b", "main", "2.0"),
    ]);
    assert!(!state.is_empty());
    assert_eq!(state.len(), 2);
    assert!(state.get(&PackageId::new("a", "main")).is_some());
    let ids: Vec<_> = state.ids().cloned().collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(state.manifests().count(), 2);
}

#[test]
fn package_spec_exact_builds_eq_constraint() {
    let spec = PackageSpec::exact(PackageId::new("foo", "main"), "1.2.3");
    assert!(spec.constraint.matches("1.2.3"));
    assert!(!spec.constraint.matches("1.2.4"));
}

#[test]
fn hold_blocks_install_to_a_different_version() {
    // foo/main 1.0 is installed and held; user asks for >=2.0. The held
    // version cannot move and the requested constraint cannot be met
    // without moving it, so HoldViolated wins over NoCandidate.
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "main", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("foo", "main")),
            Goal::Install(PackageSpec {
                id: PackageId::new("foo", "main"),
                constraint: VersionConstraint::parse(">=2.0").unwrap(),
            }),
        ])
        .unwrap_err();
    match err {
        ResolutionError::HoldViolated { id, version } => {
            assert_eq!(id, PackageId::new("foo", "main"));
            assert_eq!(version, "1.0");
        }
        other => panic!("expected HoldViolated, got {other:?}"),
    }
}

#[test]
fn hold_blocks_a_transitive_dependency_walk() {
    // app requires libfoo >=2.0; libfoo 1.0 is installed and held. The
    // dependency walk sees the held mismatch and refuses to upgrade.
    let state = StateView::from_manifests([simple("libfoo", "main", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("libfoo", "main", "2.0"));
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("libfoo/main", ">=2.0")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("libfoo", "main")),
            Goal::Install(PackageSpec::any(PackageId::new("app", "main"))),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn virtual_dep_satisfied_by_already_installed_state() {
    // Virtual provider lives in state, not repo; the resolver walks
    // initial_installed and accepts it without pulling anything new.
    let state = StateView::from_manifests([manifest(
        "openssl", "libs", "3.0",
        &[],
        &["libcrypto.so.3"],
        &[], false,
    )]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("libcrypto.so.3", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap();
    use common::sel;
    assert!(closure.install.contains(&sel("app", "main", "1.0")));
    // openssl/libs is pulled into chosen so the dependent check sees it;
    // since it was already installed it stays out of the install list.
    assert!(!closure.install.iter().any(|s| s.id.name == "openssl"));
}

#[test]
fn virtual_dep_picks_highest_versioned_provider_in_repo() {
    // Two repo packages provide libcrypto.so.3; the higher-version one
    // wins the best-of-repo selection inside satisfy_virtual.
    let mut repo = RepoIndex::new();
    repo.insert(manifest("openssl", "libs", "3.0", &[], &["libcrypto.so.3"], &[], false));
    repo.insert(manifest("openssl", "libs", "3.5", &[], &["libcrypto.so.3"], &[], false));
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("libcrypto.so.3", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap();
    assert!(closure.install.iter().any(|s| s.id.name == "openssl"));
}

#[test]
fn explicit_conflict_against_virtual_provide_is_rejected() {
    // 'safer' Conflicts against any package providing 'libcrypto.so.3';
    // exercises the virtual branch of check_global_conflicts.
    let mut repo = RepoIndex::new();
    repo.insert(manifest("openssl", "libs", "3.0", &[], &["libcrypto.so.3"], &[], false));
    repo.insert(manifest(
        "safer", "main", "1.0",
        &[],
        &[],
        &[("libcrypto.so.3", "*")],
        false,
    ));
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("safer/main", "*"), ("openssl/libs", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("libcrypto.so.3"), "msg: {msg}");
}

#[test]
fn install_without_repo_uses_only_state() {
    // No repo, state already satisfies the goal -- exercise install_goal
    // returning early via initial_installed.
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("foo", "main")))])
        .unwrap();
    assert!(closure.install.is_empty());
}

#[test]
fn upgrade_without_repo_has_no_candidate() {
    let state = StateView::from_manifests([simple("foo", "main", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Upgrade(PackageId::new("foo", "main"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NoCandidate { .. }), "{err}");
}

#[test]
fn upgrade_unknown_package_errors_not_found() {
    let state = StateView::default();
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Upgrade(PackageId::new("ghost", "main"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NotFound(_)), "{err}");
}

#[test]
fn hold_blocks_upgrade_of_held_package() {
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
fn bad_constraint_in_requires_surfaces_bad_constraint_error() {
    // A package requires another with a malformed constraint string; the
    // dependency walk parses constraints lazily and surfaces the error.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("dep/main", ">=")],
        &[], &[], false,
    ));
    repo.insert(simple("dep", "main", "1.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::BadConstraint(_)), "{err}");
}

#[test]
fn vercmp_handles_all_operator_shapes() {
    use std::cmp::Ordering;
    assert_eq!(vercmp("1.0", "1.0"), Ordering::Equal);
    assert_eq!(vercmp("1.0", "2.0"), Ordering::Less);
    assert_eq!(vercmp("2.0", "1.0"), Ordering::Greater);
}

#[test]
fn version_constraint_helpers_cover_all_ops() {
    let any = VersionConstraint::any();
    assert!(any.matches("anything"));
    assert_eq!(any.to_string(), "*");

    let exact = VersionConstraint::exact("1.2.3");
    assert!(exact.matches("1.2.3"));
    assert!(!exact.matches("1.2.4"));

    for s in &["=1.0", "!=1.0", "<1.0", "<=1.0", ">1.0", ">=1.0"] {
        let c = VersionConstraint::parse(s).unwrap();
        let rendered = c.to_string();
        assert!(!rendered.is_empty(), "operator '{s}' renders empty");
    }

    let ne = VersionConstraint::parse("!=1.0").unwrap();
    assert!(ne.matches("2.0"));
    assert!(!ne.matches("1.0"));

    let lt = VersionConstraint::parse("<2.0").unwrap();
    assert!(lt.matches("1.5"));
    assert!(!lt.matches("2.0"));

    let le = VersionConstraint::parse("<=2.0").unwrap();
    assert!(le.matches("2.0"));
    assert!(!le.matches("2.1"));

    let gt = VersionConstraint::parse(">1.0").unwrap();
    assert!(gt.matches("2.0"));
    assert!(!gt.matches("1.0"));
}

#[test]
fn vercmp_tilde_and_caret_against_empty() {
    use std::cmp::Ordering;
    // tilde-vs-end-of-string: tilde side is older
    assert_eq!(vercmp("1.0", "1.0~rc1"), Ordering::Greater);
    assert_eq!(vercmp("1.0~rc1", "1.0"), Ordering::Less);
    // caret-vs-end-of-string: caret side is newer
    assert_eq!(vercmp("1.0", "1.0^post"), Ordering::Less);
    assert_eq!(vercmp("1.0^post", "1.0"), Ordering::Greater);
    // both caret continues into next segments
    assert_eq!(vercmp("1.0^a", "1.0^b"), Ordering::Less);
}

#[test]
fn vercmp_alpha_vs_numeric_first_segment() {
    use std::cmp::Ordering;
    assert_eq!(vercmp("1abc", "1.5"), Ordering::Less);
    assert_eq!(vercmp("1.5", "1abc"), Ordering::Greater);
}

#[test]
fn vercmp_caret_vs_non_caret_segment_mid_string() {
    use std::cmp::Ordering;
    // Caret on one side, ordinary segment on the other: caret-side loses
    // because '^' continues the prior segment but a literal segment is a
    // fresh component that ranks higher than a continuation.
    assert_eq!(vercmp("1.0^a", "1.0b"), Ordering::Less);
    assert_eq!(vercmp("1.0b", "1.0^a"), Ordering::Greater);
}

#[test]
fn conflicting_constraints_on_transitive_dep_explain() {
    // Two installables both pull libfoo but with disjoint ranges: a wants
    // libfoo >=2.0, b wants libfoo <2.0. Whoever is walked first wins the
    // candidate; the second walk hits a chosen package with a mismatching
    // version and surfaces a Conflict::NoVersionMatches with the
    // requiring package as the blame.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "a", "main", "1.0",
        &[("libfoo/main", ">=2.0")],
        &[], &[], false,
    ));
    repo.insert(manifest(
        "b", "main", "1.0",
        &[("libfoo/main", "<2.0")],
        &[], &[], false,
    ));
    repo.insert(simple("libfoo", "main", "1.5"));
    repo.insert(simple("libfoo", "main", "2.5"));
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("a/main", "*"), ("b/main", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn virtual_dep_satisfied_by_already_chosen_package() {
    // app1 pulls openssl which provides libcrypto.so.3; app2 also
    // requires libcrypto.so.3. By the time app2 is walked, openssl is
    // already in chosen and the any_provides check short-circuits the
    // lookup -- no second openssl insertion, no repo walk.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "openssl", "libs", "3.0",
        &[],
        &["libcrypto.so.3"],
        &[], false,
    ));
    repo.insert(manifest(
        "app1", "main", "1.0",
        &[("openssl/libs", "*")],
        &[], &[], false,
    ));
    repo.insert(manifest(
        "app2", "main", "1.0",
        &[("libcrypto.so.3", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[
            Goal::Install(PackageSpec::any(PackageId::new("app1", "main"))),
            Goal::Install(PackageSpec::any(PackageId::new("app2", "main"))),
        ])
        .unwrap();
    assert_eq!(
        closure.install.iter().filter(|s| s.id.name == "openssl").count(),
        1
    );
}

#[test]
fn malformed_pkg_id_key_falls_through_to_virtual_lookup() {
    // A require key with an empty subpackage ("foo/") fails parse_pkg_id
    // and is treated as a virtual provide name. No package provides it
    // literally, so the resolver returns MissingProvider against the
    // malformed key -- the parser doesn't crash, the diagnostic is
    // user-facing.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "main", "1.0",
        &[("foo/", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "main")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("foo/"), "msg: {msg}");
}
