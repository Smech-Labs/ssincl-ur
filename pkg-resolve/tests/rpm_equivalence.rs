// Resolver-equivalence vs RPM. Spec test requirement
// (docs/components/pkg-resolve.md, "Test requirements"):
//
//   "Resolver-equivalence: known-good resolvable scenarios from RPM
//    produce equivalent closures."
//
// Each test below pins one canonical RPM/dnf scenario, names the
// expected RPM behaviour in a comment, and asserts pkg-resolve
// produces the equivalent Closure. The scenarios cover the
// dependency-shape catalogue an MVP resolver has to model
// correctly: simple install, transitive requires, virtual
// provides, version ranges, conflicts, single- vs multi-instance
// install, upgrade replace, dependent-blocked remove, hold /
// versionlock.
//
// The Ur Project's multi-installable flag maps onto dnf's installonlypkgs
// (kernel, kernel-core, etc.). Single-installable maps onto the
// rest of the RPM graph -- one version of each name per system,
// installs of a newer version replace the older one.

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
fn rpm_eq_simple_install() {
    // RPM/dnf: `dnf install hello` on an empty system installs one
    // package. Closure: install=[hello@1.0.0], remove=[], upgrade=[].
    let mut repo = RepoIndex::new();
    repo.insert(simple("hello", "bin", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("hello", "bin")))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("hello", "bin", "1.0.0")]);
    assert!(closure.remove.is_empty());
    assert!(closure.upgrade.is_empty());
}

#[test]
fn rpm_eq_transitive_requires() {
    // RPM/dnf: `dnf install app`. app Requires: zlib >= 1.2. dnf
    // pulls zlib in transitively. Closure has both.
    let mut repo = RepoIndex::new();
    repo.insert(simple("zlib", "bin", "1.2.13"));
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("zlib/bin", ">=1.2")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    let mut got = closure.install.clone();
    got.sort();
    assert_eq!(
        got,
        vec![sel("app", "bin", "1.0"), sel("zlib", "bin", "1.2.13")]
    );
}

#[test]
fn rpm_eq_virtual_provider_auto_selected() {
    // RPM/dnf: app Requires: libcrypto.so.3 (a soname / virtual
    // provide). openssl-libs Provides: libcrypto.so.3. dnf picks
    // openssl-libs to satisfy the dep.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "openssl", "lib", "3.0",
        &[],
        &["libcrypto.so.3"],
        &[], false,
    ));
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("libcrypto.so.3", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(closure.install.contains(&sel("app", "bin", "1.0")));
    assert!(closure.install.contains(&sel("openssl", "lib", "3.0")));
}

#[test]
fn rpm_eq_highest_version_in_range_wins() {
    // RPM/dnf: when multiple versions match the constraint, dnf picks
    // the newest. Constraint ">=1.5, <2.0" against {1.0, 1.5, 2.0}
    // yields 1.5.
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0.0"));
    repo.insert(simple("foo", "bin", "1.5.0"));
    repo.insert(simple("foo", "bin", "2.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "bin"),
            constraint: VersionConstraint::parse(">=1.5, <2.0").unwrap(),
        })])
        .unwrap();
    assert_eq!(closure.install, vec![sel("foo", "bin", "1.5.0")]);
}

#[test]
fn rpm_eq_unsatisfiable_constraint_fails() {
    // RPM/dnf: if no available version satisfies the constraint, the
    // operation fails. ">=2.0" against {1.0.0} cannot be met.
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "bin"),
            constraint: VersionConstraint::parse(">=2.0").unwrap(),
        })])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn rpm_eq_explicit_conflict_rejected() {
    // RPM/dnf: app Requires a and b; a Conflicts: b. dnf refuses to
    // install both. Same behaviour here.
    let mut repo = RepoIndex::new();
    repo.insert(manifest(
        "a", "bin", "1.0",
        &[],
        &[],
        &[("b/bin", "*")],
        false,
    ));
    repo.insert(simple("b", "bin", "1.0"));
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("a/bin", "*"), ("b/bin", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn rpm_eq_converge_replaces_single_installable() {
    // RPM/dnf: for a non-installonly package, moving to a different version
    // replaces the installed one rather than stacking it. Closure has the
    // pair (old, new). We reach that state by converging onto 2.0 rather
    // than by asking for "the newest", but the resulting closure is the
    // same shape dnf produces.
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0"));
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Converge(sel("foo", "bin", "2.0"))])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(sel("foo", "bin", "1.0"), sel("foo", "bin", "2.0"))]
    );
    assert!(closure.install.is_empty());
    assert!(closure.remove.is_empty());
}

#[test]
fn rpm_eq_remove_blocked_by_dependent() {
    // RPM/dnf: `dnf remove zlib` refuses if app still requires it.
    // Equivalent: DependentBlocksRemoval.
    let state = StateView::from_manifests([
        simple("zlib", "bin", "1.3"),
        manifest(
            "app", "bin", "1.0",
            &[("zlib/bin", "*")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("zlib", "bin"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err}");
}

#[test]
fn rpm_eq_disjoint_constraints_fail() {
    // RPM/dnf: app Requires: a, b; a Requires: lib >=2.0; b Requires:
    // lib <2.0. The constraint set is unsatisfiable -- dnf surfaces
    // a conflict and refuses to install.
    let mut repo = RepoIndex::new();
    repo.insert(simple("lib", "bin", "1.5"));
    repo.insert(simple("lib", "bin", "2.5"));
    repo.insert(manifest(
        "a", "bin", "1.0",
        &[("lib/bin", ">=2.0")],
        &[], &[], false,
    ));
    repo.insert(manifest(
        "b", "bin", "1.0",
        &[("lib/bin", "<2.0")],
        &[], &[], false,
    ));
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("a/bin", "*"), ("b/bin", "*")],
        &[], &[], false,
    ));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

#[test]
fn rpm_eq_hold_acts_like_versionlock() {
    // RPM/dnf with dnf-plugin-versionlock: a held package refuses any
    // version change. Hold + Converge is rejected.
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let err = resolver
        .resolve(&[
            Goal::Hold(PackageId::new("foo", "bin")),
            Goal::Converge(sel("foo", "bin", "2.0")),
        ])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::HoldViolated { .. }), "{err}");
}

#[test]
fn rpm_eq_installonly_kernel_side_by_side() {
    // RPM/dnf: kernel and kernel-core are in installonlypkgs by default.
    // Installing a newer kernel does not replace the old one -- both
    // coexist until installonly_limit prunes the oldest. Our
    // multi-installable flag models the same behaviour.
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
    // dnf would add 6.5; 6.1 stays installed; no upgrade pair.
    assert_eq!(closure.install, vec![sel("kernel", "bin", "6.5")]);
    assert!(closure.upgrade.is_empty());
    assert!(closure.remove.is_empty());
}

#[test]
fn rpm_eq_state_already_satisfies_is_noop() {
    // RPM/dnf: `dnf install foo` when foo is already installed at a
    // satisfying version is a no-op. Our closure for the same scenario
    // is empty (no install, no upgrade, no remove).
    let state = StateView::from_manifests([simple("foo", "bin", "1.5")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec {
            id: PackageId::new("foo", "bin"),
            constraint: VersionConstraint::parse(">=1.0").unwrap(),
        })])
        .unwrap();
    assert!(closure.install.is_empty(), "{:?}", closure);
    assert!(closure.upgrade.is_empty());
    assert!(closure.remove.is_empty());
}

// DELIBERATE DIVERGENCE from RPM/dnf, recorded here because this file is
// where the equivalence claims live.
//
// dnf has a max-over-repo update verb: `dnf upgrade foo` scans the repo and
// picks the highest version above what is installed. We do not, and there is
// no goal that does. The producer decides what is current by moving a pin,
// and the client converges onto whatever artifact that pointer names --
// which may be higher, lower, or an identical N-V-R from another repo. A
// client that instead took max-over-repo would climb straight past a pin the
// moment a repo still carried a newer build, which is precisely the failure
// the pin model exists to prevent.
//
// So with 1.0 installed and {1.2, 2.0} available, nothing moves on its own.
#[test]
fn no_max_over_repo_update_verb() {
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0"));
    repo.insert(simple("foo", "bin", "1.2"));
    repo.insert(simple("foo", "bin", "2.0"));
    let resolver = Resolver::from_both(&repo, &state);

    // An unconstrained Install is satisfied by what is already there.
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("foo", "bin")))])
        .unwrap();
    assert!(closure.upgrade.is_empty(), "{closure:?}");
    assert!(closure.install.is_empty(), "{closure:?}");

    // Reaching 2.0 requires naming 2.0. That is the pin's job.
    let closure = resolver
        .resolve(&[Goal::Converge(sel("foo", "bin", "2.0"))])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(sel("foo", "bin", "1.0"), sel("foo", "bin", "2.0"))]
    );
}
