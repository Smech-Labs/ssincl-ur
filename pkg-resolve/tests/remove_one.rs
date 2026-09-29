// Spec: docs/components/pkg-resolve.md, "Goal semantics for
// multi-installable packages". Goal::RemoveOne(Selected) drops the one
// installed instance carrying sel.digest; the rest of the id's instances
// stay put. Hold and dependent rules apply.

mod common;

use common::{digest_for, manifest, sel, simple};
use pkg_resolve::{Goal, PackageId, RepoIndex, ResolutionError, Resolver, Selected, StateView};

fn multi(name: &str, sub: &str, version: &str) -> pkg_format::Manifest {
    manifest(name, sub, version, &[], &[], &[], true)
}

#[test]
fn remove_one_drops_only_the_named_instance() {
    // State has two multi-installable kernels. RemoveOne(kernel/bin@6.1)
    // produces a closure that names only 6.1; 6.5 survives.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::RemoveOne(sel("kernel", "bin", "6.1"))])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("kernel", "bin", "6.1")]);
    assert!(closure.install.is_empty());
    assert!(closure.upgrade.is_empty());
}

#[test]
fn remove_one_on_unknown_version_is_not_found() {
    // 6.9 is not installed; RemoveOne should refuse rather than be a noop.
    let state = StateView::from_manifests([multi("kernel", "bin", "6.1")]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::RemoveOne(sel("kernel", "bin", "6.9"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NotFound(_)), "{err}");
}

#[test]
fn remove_one_on_held_id_is_hold_violated() {
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("kernel", "bin")),
            Goal::RemoveOne(sel("kernel", "bin", "6.1")),
        ])
        .unwrap_err();
    match err {
        ResolutionError::HoldViolated { id, version } => {
            assert_eq!(id, PackageId::new("kernel", "bin"));
            assert_eq!(version, "6.1");
        }
        other => panic!("expected HoldViolated, got {other:?}"),
    }
}

#[test]
fn remove_one_works_on_single_installable_when_version_matches() {
    // For single-installable, RemoveOne is just a more precise Remove.
    // If the version matches, the closure looks identical.
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::RemoveOne(sel("foo", "bin", "1.0"))])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("foo", "bin", "1.0")]);
}

#[test]
fn remove_one_on_single_installable_wrong_version_is_not_found() {
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::RemoveOne(sel("foo", "bin", "2.0"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::NotFound(_)), "{err}");
}

#[test]
fn remove_one_allowed_when_other_instance_still_satisfies_dependent() {
    // app requires kernel/bin >=6.0. State has 6.1 and 6.5; removing
    // only 6.1 still leaves 6.5 to satisfy the dependent, so the
    // RemoveOne succeeds.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
        manifest(
            "app", "bin", "1.0",
            &[("kernel/bin", ">=6.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::RemoveOne(sel("kernel", "bin", "6.1"))])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("kernel", "bin", "6.1")]);
}

#[test]
fn remove_one_blocked_when_it_was_the_only_satisfying_instance() {
    // app requires kernel/bin >=6.5. State has 6.1 (doesn't satisfy)
    // and 6.5 (does). Removing 6.5 leaves the dependent unsatisfied;
    // refuse with DependentBlocksRemoval.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
        manifest(
            "app", "bin", "1.0",
            &[("kernel/bin", ">=6.5")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::RemoveOne(sel("kernel", "bin", "6.5"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, dependent, .. } => {
            assert_eq!(being_removed, PackageId::new("kernel", "bin"));
            assert_eq!(dependent, PackageId::new("app", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn remove_one_then_remove_other_is_equivalent_to_remove_id() {
    // Two RemoveOne goals targeting both installed versions should
    // produce the same closure as a single Remove(id) -- just in a
    // potentially different order.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
    ]);
    let r1 = Resolver::from_state(&state);
    let c1 = r1
        .resolve(&[
            Goal::RemoveOne(sel("kernel", "bin", "6.1")),
            Goal::RemoveOne(sel("kernel", "bin", "6.5")),
        ])
        .unwrap();
    let r2 = Resolver::from_state(&state);
    let c2 = r2
        .resolve(&[Goal::Remove(PackageId::new("kernel", "bin"))])
        .unwrap();
    assert_eq!(c1, c2);
}

#[test]
fn remove_one_does_not_remove_other_chosen_dep_instances() {
    // A package that requires kernel/bin >=6.0 (no specific version)
    // is in state; RemoveOne(kernel/bin@6.1) succeeds and leaves the
    // dependent satisfied via 6.5. The chosen-version map should not
    // pull 6.1 back into the final set because it's explicitly removed.
    let state = StateView::from_manifests([
        multi("kernel", "bin", "6.1"),
        multi("kernel", "bin", "6.5"),
        manifest(
            "app", "bin", "1.0",
            &[("kernel/bin", ">=6.0")],
            &[], &[], false,
        ),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "newapp", "bin", "1.0",
        &[("kernel/bin", ">=6.0")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[
            Goal::RemoveOne(sel("kernel", "bin", "6.1")),
            Goal::Install(pkg_resolve::PackageSpec::any(PackageId::new(
                "newapp", "bin",
            ))),
        ])
        .unwrap();
    assert!(closure.remove.contains(&sel("kernel", "bin", "6.1")));
    // The newly-installed dependent should be present; its dep walk
    // should pick the 6.5 surviving instance, not the 6.1 being removed.
    assert!(closure.install.iter().any(|s| s.id == PackageId::new("newapp", "bin")));
}


/// The installed foo/bin 1.0-1 bytes under a release-2 label, the way a
/// Selected built from an index record of a same-bytes rebuild looks.
fn relabeled_foo() -> Selected {
    Selected::new(PackageId::new("foo", "bin"), "1.0", 2, digest_for("foo", "bin", "1.0", 1))
}

#[test]
fn remove_one_under_another_label_still_blocks_on_a_dependent() {
    let state = StateView::from_manifests([
        simple("foo", "bin", "1.0"),
        manifest("bar", "bin", "1.0", &[("foo/bin", "*")], &[], &[], false),
    ]);
    let err = Resolver::from_state(&state)
        .resolve(&[Goal::RemoveOne(relabeled_foo())])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err:?}");
}

#[test]
fn remove_one_reports_the_installed_label() {
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let closure = Resolver::from_state(&state)
        .resolve(&[Goal::RemoveOne(relabeled_foo())])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("foo", "bin", "1.0")]);
}
