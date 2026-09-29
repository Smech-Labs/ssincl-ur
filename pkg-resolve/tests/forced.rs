//! `Resolver::resolve_forced` -- the resolver half of the operator's
//! `--force`. The contract under test is the line between goals and
//! edges: what the operator named is placed strictly, what the graph
//! inferred on their behalf may be dropped. See
//! docs/components/pkg-resolve.md, "Forced resolution".

mod common;

use common::{manifest, simple};
use pkg_format::Capability;
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, Selected, StateView,
    VersionConstraint,
};

fn install(name: &str) -> Goal {
    Goal::Install(PackageSpec::any(PackageId::new(name, "bin")))
}

fn ranged(name: &str, constraint: &str) -> PackageSpec {
    PackageSpec {
        id: PackageId::new(name, "bin"),
        constraint: VersionConstraint::parse(constraint).unwrap(),
    }
}

fn ids(sels: &[Selected]) -> Vec<String> {
    sels.iter().map(|s| s.id.to_string()).collect()
}

/// A manifest requiring an interpreter no fixture ships -- the shape of
/// the xrandr/nickle wedge that prompted the flag.
fn needs_interp(name: &str, interp: &str) -> pkg_format::Manifest {
    let mut m = simple(name, "bin", "1.0");
    m.deps.requires.insert(Capability::interp(interp), String::new());
    m
}

#[test]
fn missing_provider_is_dropped_and_reported() {
    let mut repo = RepoIndex::new();
    repo.insert(needs_interp("xrandr", "nickle"));
    let resolver = Resolver::from_repo(&repo);

    // Control: strict resolution refuses, which is the behaviour force
    // exists to get past. Without this the test could pass on a
    // resolver that never had a problem to begin with.
    assert!(resolver.resolve(&[install("xrandr")]).is_err());

    let (closure, relaxed) = resolver.resolve_forced(&[install("xrandr")]).unwrap();
    assert_eq!(ids(&closure.install), ["xrandr/bin"]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    let msg = relaxed[0].to_string();
    assert!(msg.contains("interp:nickle"), "{msg}");
}

#[test]
fn the_satisfiable_rest_of_the_closure_still_resolves() {
    // Forcing must drop the one bad edge, not degrade to "install the
    // named package alone" -- the dependencies that CAN be satisfied
    // are exactly what makes the result usable.
    let mut repo = RepoIndex::new();
    let mut xrandr = manifest("xrandr", "bin", "1.0", &[("libxrandr/lib", "*")], &[], &[], false);
    xrandr.deps.requires.insert(Capability::interp("nickle"), String::new());
    repo.insert(xrandr);
    repo.insert(manifest("libxrandr", "lib", "1.0", &[("libx11/lib", "*")], &[], &[], false));
    repo.insert(simple("libx11", "lib", "1.0"));
    let resolver = Resolver::from_repo(&repo);

    let (closure, relaxed) = resolver.resolve_forced(&[install("xrandr")]).unwrap();
    let mut got = ids(&closure.install);
    got.sort();
    assert_eq!(got, ["libx11/lib", "libxrandr/lib", "xrandr/bin"]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
}

#[test]
fn every_relaxation_is_reported_not_just_the_first() {
    // A silent cap would understate the damage on exactly the closures
    // where the operator most needs the full list.
    let mut repo = RepoIndex::new();
    let mut app = manifest("app", "bin", "1.0", &[("helper/bin", "*")], &[], &[], false);
    app.deps.requires.insert(Capability::interp("nickle"), String::new());
    repo.insert(app);
    let mut helper = simple("helper", "bin", "1.0");
    helper.deps.requires.insert(Capability::interp("drgn"), String::new());
    helper.deps.requires.insert(Capability::soname("libghost.so.9"), String::new());
    repo.insert(helper);
    let resolver = Resolver::from_repo(&repo);

    let (closure, relaxed) = resolver.resolve_forced(&[install("app")]).unwrap();
    let mut got = ids(&closure.install);
    got.sort();
    assert_eq!(got, ["app/bin", "helper/bin"]);
    let joined = relaxed.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n");
    assert_eq!(relaxed.len(), 3, "{joined}");
    for missing in ["interp:nickle", "interp:drgn", "soname:libghost.so.9"] {
        assert!(joined.contains(missing), "{missing} missing from:\n{joined}");
    }
}

#[test]
fn a_clean_resolution_reports_nothing_and_matches_strict() {
    // Force is passed speculatively far more often than it is needed;
    // when nothing needed relaxing it must be a no-op, not a subtly
    // different closure.
    let mut repo = RepoIndex::new();
    repo.insert(manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false));
    repo.insert(simple("lib", "lib", "1.0"));
    let resolver = Resolver::from_repo(&repo);

    let strict = resolver.resolve(&[install("app")]).unwrap();
    let (forced, relaxed) = resolver.resolve_forced(&[install("app")]).unwrap();
    assert!(relaxed.is_empty(), "{relaxed:?}");
    assert_eq!(strict, forced);
}

#[test]
fn a_dependency_no_version_satisfies_is_dropped() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("app", "bin", "1.0", &[("lib/lib", ">=5.0")], &[], &[], false));
    repo.insert(simple("lib", "lib", "1.0"));
    let resolver = Resolver::from_repo(&repo);

    assert!(resolver.resolve(&[install("app")]).is_err());
    let (closure, relaxed) = resolver.resolve_forced(&[install("app")]).unwrap();
    assert_eq!(ids(&closure.install), ["app/bin"]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    assert!(relaxed[0].to_string().contains("no available version matches"), "{:?}", relaxed[0]);
}

#[test]
fn an_explicit_conflict_between_closure_members_is_overridden() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("b", "bin", "1.0"));
    repo.insert(manifest("a", "bin", "1.0", &[], &[], &[("b/bin", "*")], false));
    repo.insert(manifest("app", "bin", "1.0", &[("a/bin", "*"), ("b/bin", "*")], &[], &[], false));
    let resolver = Resolver::from_repo(&repo);

    assert!(resolver.resolve(&[install("app")]).is_err());
    let (closure, relaxed) = resolver.resolve_forced(&[install("app")]).unwrap();
    let mut got = ids(&closure.install);
    got.sort();
    assert_eq!(got, ["a/bin", "app/bin", "b/bin"]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    assert!(relaxed[0].to_string().contains("conflicts"), "{:?}", relaxed[0]);
}

#[test]
fn a_removal_an_installed_dependent_still_needs_is_overridden() {
    // pkg remove --force refused here long before the GC override it
    // was documented as could run, so the flag was unreachable on the
    // one command it was written for.
    let state = StateView::from_manifests([
        simple("lib", "lib", "1.0"),
        manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let goals = [Goal::Remove(PackageId::new("lib", "lib"))];

    assert!(matches!(
        resolver.resolve(&goals).unwrap_err(),
        ResolutionError::DependentBlocksRemoval { .. }
    ));
    let (closure, relaxed) = resolver.resolve_forced(&goals).unwrap();
    assert_eq!(ids(&closure.remove), ["lib/lib"]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    assert!(relaxed[0].to_string().contains("app/bin"), "{:?}", relaxed[0]);
}

// ---- what force must NOT relax ----

#[test]
fn a_package_the_repo_does_not_have_still_refuses() {
    // The typo guard. Force proceeds past consequences; it cannot
    // conjure bytes, and a closure with nothing in it is not a
    // successful install.
    let repo = RepoIndex::new();
    let resolver = Resolver::from_repo(&repo);
    let err = resolver.resolve_forced(&[install("ghost")]).unwrap_err();
    assert!(
        matches!(err, ResolutionError::NoCandidate { ref name, .. } if name == "ghost/bin"),
        "{err}"
    );
}

#[test]
fn a_dependency_on_a_package_no_repo_has_is_dropped() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("app", "bin", "1.0", &[("ghost/lib", "*")], &[], &[], false));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver.resolve(&[install("app")]).unwrap_err();
    let ResolutionError::Conflict(c) = &err else { panic!("expected Conflict, got {err:?}") };
    assert_eq!(c.requirer, PackageId::new("app", "bin"));
    assert!(
        matches!(&c.reason, pkg_resolve::ConflictReason::MissingProvider { missing } if missing == "ghost/lib"),
        "{c}"
    );

    let (closure, relaxed) = resolver.resolve_forced(&[install("app")]).unwrap();
    assert_eq!(ids(&closure.install), ["app/bin"]);
    assert_eq!(relaxed, vec![err]);
}

#[test]
fn a_named_goal_no_version_satisfies_still_refuses() {
    // Same edge case as a_dependency_no_version_satisfies_is_dropped,
    // on the other side of the goal/edge line: here the unplaceable
    // package is the one the operator typed.
    let mut repo = RepoIndex::new();
    repo.insert(simple("app", "bin", "1.0"));
    let resolver = Resolver::from_repo(&repo);
    let spec = ranged("app", ">=5.0");
    let err = resolver.resolve_forced(&[Goal::Install(spec)]).unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn a_hold_still_refuses() {
    // A hold is a standing operator instruction, not a safety check.
    // Force overriding it would mean the newer of two operator
    // instructions silently wins, which makes a pin worthless.
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0"));
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let spec = ranged("foo", ">=2.0");
    let goals = [Goal::Hold(PackageId::new("foo", "bin")), Goal::Install(spec)];
    let err = resolver.resolve_forced(&goals).unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn two_versions_of_a_single_installable_goal_still_refuse() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0"));
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_repo(&repo);
    let goals = [
        Goal::Install(PackageSpec::exact(PackageId::new("foo", "bin"), "1.0")),
        Goal::Install(PackageSpec::exact(PackageId::new("foo", "bin"), "2.0")),
    ];
    let err = resolver.resolve_forced(&goals).unwrap_err();
    assert!(matches!(err, ResolutionError::MultiVersionDisallowed(_)), "{err}");
}

#[test]
fn malformed_metadata_still_refuses() {
    // A require nothing can parse is a producer-side bug. Relaxing it
    // would turn a loud packaging error into a silently thinner
    // closure on every forced install thereafter.
    let mut repo = RepoIndex::new();
    repo.insert(manifest("app", "bin", "1.0", &[("lib/lib", ">=")], &[], &[], false));
    repo.insert(simple("lib", "lib", "1.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver.resolve_forced(&[install("app")]).unwrap_err();
    assert!(matches!(err, ResolutionError::BadConstraint(_)), "{err}");
}

#[test]
fn is_relaxable_covers_exactly_the_documented_variants() {
    let id = || PackageId::new("a", "bin");
    assert!(ResolutionError::DependentBlocksRemoval {
        being_removed: id(),
        dependent: id(),
        requirement: "x".into(),
    }
    .is_relaxable());
    assert!(ResolutionError::DependentBlocksReplacement {
        being_replaced: id(),
        dependent: id(),
        requirement: "x".into(),
    }
    .is_relaxable());
    for strict in [
        ResolutionError::NotFound(id()),
        ResolutionError::HoldViolated { id: id(), version: "1.0".into() },
        ResolutionError::HoldOnNonInstalled(id()),
        ResolutionError::ContradictoryGoals(id()),
        ResolutionError::MultiVersionDisallowed("a/bin".into()),
        ResolutionError::BadConstraint("junk".into()),
        ResolutionError::BadVersion("junk".into()),
        ResolutionError::NoCandidate { name: "a".into(), constraint: "*".into() },
    ] {
        assert!(!strict.is_relaxable(), "{strict} must not be relaxable");
    }
}
