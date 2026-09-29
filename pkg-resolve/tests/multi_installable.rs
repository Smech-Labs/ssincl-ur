// Multi-installable parallel-install semantics. Spec:
// docs/components/pkg-resolve.md. Each test pins one of the goal
// shapes (Install / Remove / Converge / Hold) so a future regression
// shows up as a single failing test, not a smear across files.

mod common;

use common::{manifest, sel, simple};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
    VersionConstraint,
};

fn multi(name: &str, sub: &str, version: &str) -> pkg_format::Manifest {
    manifest(name, sub, version, &[], &[], &[], true)
}

#[test]
fn install_adds_alongside_existing_multi_installable_version() {
    // kernel/bin 6.1 is already installed; user asks for kernel/bin >=6.5.
    // Repo has kernel/bin 6.5 marked multi-installable. The new version
    // is added; the old version is not displaced. closure.install carries
    // the new version, closure.upgrade is empty, closure.remove is empty.
    let state = StateView::from_manifests([multi("kernel", "bin", "6.1")]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.5"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("kernel", "bin"),
            constraint: VersionConstraint::parse(">=6.5").unwrap(),
        })])
        .unwrap();
    assert_eq!(closure.install, vec![sel("kernel", "bin", "6.5")]);
    assert!(closure.upgrade.is_empty(), "{:?}", closure);
    assert!(closure.remove.is_empty(), "{:?}", closure);
}

#[test]
fn single_installable_install_still_upgrades_existing_version() {
    // Sanity check: a non-multi-installable package whose installed
    // version doesn't match the constraint upgrades, not adds alongside.
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "bin"),
            constraint: VersionConstraint::parse(">=2.0").unwrap(),
        })])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(sel("foo", "bin", "1.0"), sel("foo", "bin", "2.0"))]
    );
    assert!(closure.install.is_empty(), "{:?}", closure);
}

#[test]
fn converge_of_multi_installable_adds_alongside() {
    // Converging a multi-installable onto an artifact it does not have adds
    // that instance; existing instances stay. Nothing is displaced, so the
    // new candidate lands in `install`, not `upgrade`.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.10"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Converge(sel("kernel", "bin", "6.10"))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("kernel", "bin", "6.10")]);
    assert!(closure.upgrade.is_empty(), "{:?}", closure);
    assert!(closure.remove.is_empty(), "{:?}", closure);
}

#[test]
fn converge_of_multi_installable_is_not_bounded_by_the_highest_installed() {
    // Convergence is identity, so a multi-installable may be pointed at an
    // artifact BELOW what is already installed: with 6.1 and 6.5 present,
    // converging onto 6.2 adds 6.2 alongside them. There is no
    // higher-than-installed floor, which is exactly what makes reverting to
    // an older kernel expressible.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.2"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Converge(sel("kernel", "bin", "6.2"))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("kernel", "bin", "6.2")]);
    assert!(closure.remove.is_empty(), "{:?}", closure);
}

#[test]
fn remove_drops_every_installed_instance() {
    // Goal::Remove(kernel/bin) removes both installed versions; the
    // closure carries a Selected per version.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::Remove(PackageId::new("kernel", "bin"))])
        .unwrap();
    let mut got = closure.remove.clone();
    got.sort();
    assert_eq!(
        got,
        vec![sel("kernel", "bin", "6.1"), sel("kernel", "bin", "6.5")]
    );
}

#[test]
fn install_already_satisfied_by_any_existing_multi_instance() {
    // Two kernel versions installed (6.1 and 6.5). An Install with a
    // permissive constraint is satisfied by either -- no new install
    // is required, closure is empty.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.10"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("kernel", "bin"),
            constraint: VersionConstraint::parse(">=6.0").unwrap(),
        })])
        .unwrap();
    assert!(closure.install.is_empty(), "{:?}", closure);
}

#[test]
fn hold_blocks_remove_of_multi_installable() {
    // Hold(kernel/bin) refuses Remove(kernel/bin); the user has to
    // unhold first.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("kernel", "bin")),
            Goal::Remove(PackageId::new("kernel", "bin")),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn hold_blocks_converge_of_multi_installable() {
    // Same as above for Converge. Hold disables every version-set change on
    // the id, including add-alongside ones: a held kernel does not silently
    // grow a second instance.
    let state = StateView::from_manifests([multi("kernel", "bin", "6.1")]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.5"));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("kernel", "bin")),
            Goal::Converge(sel("kernel", "bin", "6.5")),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn hold_does_not_block_multi_installable_install_alongside() {
    // Hold pins existing instances; adding a new version alongside does
    // not change any existing instance, so it should succeed under hold.
    let state = StateView::from_manifests([multi("kernel", "bin", "6.1")]);
    let mut repo = RepoIndex::new();
    repo.insert(multi("kernel", "bin", "6.5"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("kernel", "bin")),
            Goal::Install(PackageSpec {
                id: PackageId::new("kernel", "bin"),
                constraint: VersionConstraint::parse(">=6.5").unwrap(),
            }),
        ])
        .unwrap();
    assert_eq!(closure.install, vec![sel("kernel", "bin", "6.5")]);
}

#[test]
fn dependency_against_id_satisfied_by_any_multi_instance() {
    // app requires kernel/bin >=6.0; multiple kernel versions are
    // installed and one of them matches. Dep walk picks any satisfying
    // version (any constraint hit short-circuits).
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("kernel/bin", ">=6.0")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("app", "bin", "1.0")]);
}

#[test]
fn remove_blocked_when_dependent_still_needs_provided_version() {
    // dependent requires kernel/bin >=6.5; state has 6.1 + 6.5. Remove
    // of kernel/bin drops both, leaving the dependent unsatisfied --
    // refuse with DependentBlocksRemoval.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
        manifest(
            "headers", "bin", "1.0",
            &[("kernel/bin", ">=6.5")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("kernel", "bin"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err}");
}

#[test]
fn state_view_drops_duplicate_multi_installable_version_inserts() {
    // Inserting the same (id, version) twice for a multi-installable
    // package is a no-op; the resolver should not see two copies.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.1"),
    ]);
    assert_eq!(state.versions(&PackageId::new("kernel", "bin")).len(), 1);
}

#[test]
fn state_view_single_installable_insert_replaces() {
    // Conversely, inserting a non-multi-installable package twice with
    // different versions keeps only the latest insertion.
    let mut state = StateView::new();
    state.insert(simple("foo", "bin", "1.0"));
    state.insert(simple("foo", "bin", "2.0"));
    let versions = state.versions(&PackageId::new("foo", "bin"));
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].package.version, "2.0");
}

#[test]
fn dep_satisfaction_from_state_picks_highest_regardless_of_insert_order() {
    // Regression: pre-fix, satisfy_pkg_id walked installed versions
    // in insert order and picked the FIRST matching one. State's
    // Vec<&Manifest> is insert-ordered, so two runs with the same
    // goals AND the same final state could produce DIFFERENT
    // closures depending purely on the order the caller loaded
    // manifests. The workspace-wide reproducibility invariant
    // forbids that. Post-fix the resolver picks the highest
    // matching version via vercmp, mirroring what pick_candidate
    // does on the repo side.
    //
    // Two state-view orderings of the same set: kernel/bin 6.1 +
    // kernel/bin 6.5 (both multi-installable) + an app that
    // requires kernel/bin *. The closure must be byte-identical.
    let app = manifest(
        "app",
        "bin",
        "1.0",
        &[("kernel/bin", "*")],
        &[],
        &[],
        false,
    );

    let low_first = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
        app.clone(),
    ]);
    let high_first = StateView::from_manifests([
        multi("kernel", "bin", "6.5"),
        multi("kernel", "bin", "6.1"),
        app.clone(),
    ]);

    let repo = RepoIndex::new();
    let goal = Goal::Install(PackageSpec {
        id: PackageId::new("app", "bin"),
        constraint: VersionConstraint::any(),
    });

    let c_low = Resolver::from_both(&repo, &low_first)
        .resolve(std::slice::from_ref(&goal))
        .unwrap();
    let c_high = Resolver::from_both(&repo, &high_first)
        .resolve(&[goal])
        .unwrap();

    assert_eq!(
        c_low, c_high,
        "closure must be invariant under state-insert ordering of multi-installable peers"
    );
}

#[test]
fn an_install_goal_met_by_installed_instances_anchors_the_highest() {
    // Found by the insertion-order proptest: install_goal took the first
    // matching installed instance, so which instance's requires the walk
    // followed depended on load order.
    let mut old = multi("kernel", "bin", "6.1");
    old.deps.requires.insert(pkg_format::Capability::package("ghost/bin"), String::new());
    let new = multi("kernel", "bin", "6.5");
    let goal = [Goal::Install(pkg_resolve::PackageSpec::any(PackageId::new("kernel", "bin")))];
    let repo = RepoIndex::new();
    for state in [
        StateView::from_manifests([old.clone(), new.clone()]),
        StateView::from_manifests([new.clone(), old.clone()]),
    ] {
        let closure = Resolver::from_both(&repo, &state).resolve(&goal).unwrap();
        assert_eq!(closure, Default::default());
    }
}
