// Branch-precise kills for resolver.rs selection, blame, and conflict
// paths that the topical suites reach but do not pin tightly enough.
// Each test is built so a single mutation in the named function flips an
// observable closure or error, not just a coverage line.

mod common;

use common::{manifest, sel, simple};
use pkg_format::{Capability, ProvideAttrs};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, Selected, StateView,
};

// pick_candidate (==Greater): with three matching candidates inserted in
// ascending order, the "highest wins" loop must keep upgrading `best`.
// `== -> !=` freezes best at the first (lowest) candidate.
#[test]
fn install_picks_highest_among_several_matching_candidates() {
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "1.0"));
    repo.insert(simple("foo", "bin", "2.0"));
    repo.insert(simple("foo", "bin", "3.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("foo", "bin")))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("foo", "bin", "3.0")]);
}

// satisfy_virtual repo branch (==Greater at 478): two repo providers of
// the same virtual capability; the higher version must win. `== -> !=`
// keeps the lower one.
#[test]
fn virtual_provider_from_repo_is_the_highest_version() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("openssl", "lib", "3.0", &[], &["libcrypto.so.3"], &[], false));
    repo.insert(manifest("openssl", "lib", "3.5", &[], &["libcrypto.so.3"], &[], false));
    repo.insert(manifest("app", "bin", "1.0", &[("libcrypto.so.3", "*")], &[], &[], false));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(
        closure.install.contains(&sel("openssl", "lib", "3.5")),
        "expected the 3.5 provider, got {:?}",
        closure.install
    );
}

// satisfy_virtual state branch (&& at 462): the state filter must keep
// only manifests that actually provide. `&& -> ||` lets a non-provider
// with a higher version win the max_by, so the real provider's transitive
// requires (zlib) never get pulled.
#[test]
fn virtual_provider_from_state_must_actually_provide() {
    // bar/lib 9.0 is a higher-versioned non-provider; openssl/lib 3.0 is
    // the real provider and drags in zlib. The && keeps bar out of the
    // running so zlib lands in the closure.
    let state = StateView::from_manifests([
        simple("bar", "lib", "9.0"),
        manifest("openssl", "lib", "3.0", &[("zlib/bin", "*")], &["libcrypto.so.3"], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("zlib", "bin", "1.0"));
    repo.insert(manifest("app", "bin", "1.0", &[("libcrypto.so.3", "*")], &[], &[], false));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(
        closure.install.contains(&sel("zlib", "bin", "1.0")),
        "openssl must be chosen as provider and pull zlib, got {:?}",
        closure.install
    );
}

// parse_pkg_id (|| at 686): a key with a non-empty name but empty subpkg
// ("foo/") is NOT a package coordinate and must fall through to virtual
// matching, where a provider satisfies it. `|| -> &&` makes parse_pkg_id
// accept the malformed coordinate and look it up as a real package id,
// which has no candidate -> error instead of the clean virtual match.
#[test]
fn empty_subpkg_key_resolves_as_virtual_not_package() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("prov", "bin", "1.0", &[], &["foo/"], &[], false));
    repo.insert(manifest("app", "bin", "1.0", &[("foo/", "*")], &[], &[], false));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(closure.install.contains(&sel("prov", "bin", "1.0")), "{:?}", closure.install);
}

// find_blame_in_removed (&& at 631 and 632): when several packages are
// removed at once, the blame must be the one whose name AND subpkg AND
// version all match the unsatisfied requirement. aaa/bin sorts first in
// the removal set and shares the subpkg "bin" with the requirement, so
// loosening either && to || mis-blames aaa instead of libc.
#[test]
fn blame_requires_full_name_subpkg_and_version_match() {
    let state = StateView::from_manifests([
        simple("aaa", "bin", "9.0"),
        simple("libc", "bin", "2.38"),
        manifest("app", "bin", "1.0", &[("libc/bin", ">=2.0")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[
            Goal::Remove(PackageId::new("aaa", "bin")),
            Goal::Remove(PackageId::new("libc", "bin")),
        ])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, .. } => {
            assert_eq!(being_removed, PackageId::new("libc", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval blaming libc, got {other:?}"),
    }
}

// check_global_conflicts pkg-id branch (!= at 542): A conflicts B/bin
// >=2.0 and only B (at 2.5) matches that range; A and app are at 1.0.
// `!= -> ==` skips the real B and finds no version-matching package, so
// the conflict is silently dropped.
#[test]
fn pkg_id_conflict_against_matching_version_is_rejected() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("a", "bin", "1.0", &[], &[], &[("b/bin", ">=2.0")], false));
    repo.insert(simple("b", "bin", "2.5"));
    repo.insert(manifest("app", "bin", "1.0", &[("a/bin", "*"), ("b/bin", "*")], &[], &[], false));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::Conflict(_)), "{err}");
}

// promote_to_requirer (field deletes at 760/761): a transitive dep that
// no candidate satisfies surfaces a Conflict whose requirer/requirement
// are rewritten to the *requiring* package and the dep key. Dropping
// either field leaves the inner (dep-centric) values, so the diagnostic
// names the wrong package or the wrong requirement.
#[test]
fn promoted_conflict_names_the_requiring_package_and_key() {
    let mut repo = RepoIndex::new();
    repo.insert(manifest("app", "bin", "1.0", &[("zlib/bin", ">=5.0")], &[], &[], false));
    repo.insert(simple("zlib", "bin", "1.0"));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("app/bin"), "requirer should be app/bin: {msg}");
    assert!(msg.contains("requires 'package:zlib/bin'"), "requirement should be the dep key: {msg}");
}

// install_goal state-match path (delete ! at 192): an already-installed,
// constraint-satisfying package must still have its requires enqueued so
// a missing transitive dep gets pulled. `!chosen_contains -> chosen_contains`
// makes the body never run, so the dep walk is skipped.
#[test]
fn installed_package_still_pulls_its_missing_transitive_dep() {
    let state = StateView::from_manifests([manifest(
        "app", "bin", "1.0",
        &[("libfoo/bin", "*")],
        &[], &[], false,
    )]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("libfoo", "bin", "1.0"));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(closure.install.contains(&sel("libfoo", "bin", "1.0")), "{:?}", closure.install);
}

// satisfy_pkg_id installed-match path (delete ! at 408): a dependency
// satisfied by an installed version must still enqueue that version's
// own requires. Inverting the guard skips the enqueue, dropping the
// grandchild dep.
#[test]
fn dep_satisfied_by_state_still_pulls_its_grandchild() {
    let state = StateView::from_manifests([manifest(
        "libfoo", "bin", "1.0",
        &[("libbar/bin", "*")],
        &[], &[], false,
    )]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("libbar", "bin", "1.0"));
    repo.insert(manifest("app", "bin", "1.0", &[("libfoo/bin", ">=1.0")], &[], &[], false));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(closure.install.contains(&sel("libbar", "bin", "1.0")), "{:?}", closure.install);
}

// satisfy_pkg_id hold check (&& at 415): a single-installable dep whose
// installed version misses the constraint and is NOT held must upgrade
// from the repo. `&& -> ||` makes the not-held single-installable trip
// HoldViolated.
#[test]
fn unheld_single_installable_dep_upgrades_instead_of_hold_violation() {
    let state = StateView::from_manifests([simple("libfoo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("libfoo", "bin", "2.0"));
    repo.insert(manifest("app", "bin", "1.0", &[("libfoo/bin", ">=2.0")], &[], &[], false));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .unwrap();
    assert!(
        closure.upgrade.contains(&(sel("libfoo", "bin", "1.0"), sel("libfoo", "bin", "2.0"))),
        "{:?}",
        closure.upgrade
    );
}

// final_manifests replaced-version drop (delete ! at 516 and 517): when a
// single-installable is upgraded, the old version must leave the final
// set. If it lingers, an `app conflicts foo <2.0` clause that the new
// foo 2.0 clears spuriously fires against the retained foo 1.0.
#[test]
fn upgraded_old_version_leaves_final_set() {
    let state = StateView::from_manifests([simple("foo", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "bin", "2.0"));
    repo.insert(manifest(
        "app", "bin", "1.0",
        &[("foo/bin", ">=2.0")],
        &[],
        &[("foo/bin", "<2.0")],
        false,
    ));
    let resolver = Resolver::from_both(&repo, &state);
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("app", "bin")))])
        .expect("foo 1.0 must drop out so the <2.0 conflict does not fire");
    assert!(
        closure.upgrade.contains(&(sel("foo", "bin", "1.0"), sel("foo", "bin", "2.0"))),
        "{:?}",
        closure.upgrade
    );
}

fn install(name: &str) -> Goal {
    Goal::Install(PackageSpec::any(PackageId::new(name, "bin")))
}

fn install_exact(name: &str, version: &str) -> Goal {
    Goal::Install(PackageSpec::exact(PackageId::new(name, "bin"), version))
}

// install_goal's chosen_contains guard: a Converge that relabels the
// installed bytes must not be undone by a later Install the relabel
// already satisfies.
#[test]
fn install_after_a_relabel_converge_keeps_the_converged_label() {
    let digest = "d".repeat(64);
    let installed = common::build_at("foo", "bin", "1.0", 1, &digest);
    let relabeled = common::build_at("foo", "bin", "2.0", 1, &digest);
    let state = StateView::from_manifests([installed.clone()]);
    let mut repo = RepoIndex::new();
    repo.insert(relabeled.clone());
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Converge(Selected::from_manifest(&relabeled)), install("foo")])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(Selected::from_manifest(&installed), Selected::from_manifest(&relabeled))]
    );
}

// departs: a same-digest relabel is not a replacement, so a dependent
// whose bound misses only the new label is not refused.
#[test]
fn a_relabel_does_not_trip_a_dependents_version_bound() {
    let digest = "d".repeat(64);
    let installed = common::build_at("foo", "bin", "1.0", 1, &digest);
    let relabeled = common::build_at("foo", "bin", "2.0", 1, &digest);
    let state = StateView::from_manifests([
        installed.clone(),
        manifest("app", "bin", "1.0", &[("foo/bin", "<2.0")], &[], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(relabeled.clone());
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Converge(Selected::from_manifest(&relabeled))])
        .unwrap();
    assert_eq!(
        closure.upgrade,
        vec![(Selected::from_manifest(&installed), Selected::from_manifest(&relabeled))]
    );
}

// departs: a multi-installable build joining beside an installed
// single-installable one does not replace it, so a dependent pinned to
// the old version is still satisfied.
#[test]
fn a_multi_installable_build_does_not_displace_the_installed_single_one() {
    let state = StateView::from_manifests([
        simple("foo", "bin", "1.0"),
        manifest("app", "bin", "1.0", &[("foo/bin", "<2.0")], &[], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest("foo", "bin", "2.0", &[], &[], &[], true));
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[install_exact("foo", "2.0")])
        .unwrap();
    assert_eq!(closure.install, vec![sel("foo", "bin", "2.0")]);
    assert!(closure.upgrade.is_empty(), "{:?}", closure.upgrade);
}

// refusal's chosen blocker: only a single-installable chosen build of the
// id blocks another; a multi-installable one leaves the installed
// provider usable.
#[test]
fn a_chosen_multi_installable_build_does_not_block_an_installed_provider() {
    let state = StateView::from_manifests([manifest("foo", "bin", "1.0", &[], &["virt"], &[], false)]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest("foo", "bin", "2.0", &[], &[], &[], true));
    repo.insert(manifest("app", "bin", "1.0", &[("virt", "*")], &[], &[], false));
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[install_exact("foo", "2.0"), install("app")])
        .unwrap();
    assert_eq!(closure.install, vec![sel("app", "bin", "1.0"), sel("foo", "bin", "2.0")]);
}

// refusal: a repo build of an id being removed is no provider, even
// though that build itself is not the removed instance.
#[test]
fn a_repo_build_of_a_removed_id_is_not_a_provider() {
    let state = StateView::from_manifests([simple("x", "bin", "1.0")]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest("x", "bin", "2.0", &[], &["virt"], &[], false));
    repo.insert(manifest("app", "bin", "1.0", &[("virt", "*")], &[], &[], false));
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Remove(PackageId::new("x", "bin")), install("app")])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, dependent, .. } => {
            assert_eq!(being_removed, PackageId::new("x", "bin"));
            assert_eq!(dependent, PackageId::new("app", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

// refusal_rank: a hold outranks a removal even when the removal was
// refused first.
#[test]
fn a_hold_refusal_outranks_an_earlier_removal_refusal() {
    let state = StateView::from_manifests([
        simple("h", "bin", "1.0"),
        manifest("x", "bin", "1.0", &[], &["virt"], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(manifest("h", "bin", "2.0", &[], &["virt"], &[], false));
    repo.insert(manifest("app", "bin", "1.0", &[("virt", "*")], &[], &[], false));
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[
            Goal::Hold(PackageId::new("h", "bin")),
            Goal::Remove(PackageId::new("x", "bin")),
            install("app"),
        ])
        .unwrap_err();
    match err {
        ResolutionError::HoldViolated { id, .. } => assert_eq!(id, PackageId::new("h", "bin")),
        other => panic!("expected HoldViolated, got {other:?}"),
    }
}

// refusal_rank: a removal outranks an earlier version clash, and between
// two removals the first refused is the one reported.
#[test]
fn a_removal_refusal_outranks_a_clash_and_the_first_removal_wins() {
    let state = StateView::from_manifests([
        manifest("aaa", "bin", "1.0", &[], &["virt"], &[], false),
        manifest("xa", "bin", "1.0", &[], &["virt"], &[], false),
        manifest("xb", "bin", "1.0", &[], &["virt"], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("aaa", "bin", "2.0"));
    repo.insert(manifest("app", "bin", "1.0", &[("virt", "*")], &[], &[], false));
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[
            install_exact("aaa", "2.0"),
            Goal::Remove(PackageId::new("xa", "bin")),
            Goal::Remove(PackageId::new("xb", "bin")),
            install("app"),
        ])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, .. } => {
            assert_eq!(being_removed, PackageId::new("xa", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

// provides: a perl module provide is met by shipping the module; the
// provider's package version is not the module's version.
#[test]
fn a_perl_module_require_ignores_the_provider_package_version() {
    let mut app = simple("app", "bin", "1.0");
    app.deps.requires.insert(Capability::perl("Foo::Bar"), ">=2.0".into());
    let mut module = simple("perl-foo-bar", "lib", "1.0");
    module.deps.provides.insert(Capability::perl("Foo::Bar"), ProvideAttrs::default());
    let mut repo = RepoIndex::new();
    repo.insert(app);
    repo.insert(module);
    let closure = Resolver::from_repo(&repo).resolve(&[install("app")]).unwrap();
    assert_eq!(closure.install, vec![sel("app", "bin", "1.0"), sel("perl-foo-bar", "lib", "1.0")]);
}

// provides fallback arm: a provide's own `abi` version, not the provider's
// package version, meets the constraint -- ruby ships gem:json at json's.
fn gem(name: &str) -> Capability {
    Capability::new(pkg_format::Namespace::new("gem").unwrap(), name)
}

fn gem_app(constraint: &str) -> pkg_format::Manifest {
    let mut app = simple("app", "bin", "1.0");
    app.deps.requires.insert(gem("json"), constraint.into());
    app
}

fn gem_provider(package_version: &str, abi: Option<&str>) -> pkg_format::Manifest {
    let mut ruby = simple("ruby", "data", package_version);
    ruby.deps.provides.insert(gem("json"), ProvideAttrs { abi: abi.map(str::to_string) });
    ruby
}

#[test]
fn a_versioned_provide_is_matched_on_its_own_version() {
    let mut repo = RepoIndex::new();
    repo.insert(gem_app(">=2.7"));
    repo.insert(gem_provider("4.0.9", Some("2.18.0")));
    let closure = Resolver::from_repo(&repo).resolve(&[install("app")]).unwrap();
    assert_eq!(closure.install, vec![sel("app", "bin", "1.0"), sel("ruby", "data", "4.0.9")]);

    let mut repo = RepoIndex::new();
    repo.insert(gem_app("<3"));
    repo.insert(gem_provider("4.0.9", Some("2.18.0")));
    assert!(Resolver::from_repo(&repo).resolve(&[install("app")]).is_ok());
}

#[test]
fn a_versioned_provide_below_the_floor_is_refused_and_named() {
    let mut repo = RepoIndex::new();
    repo.insert(gem_app(">=3"));
    repo.insert(gem_provider("4.0.9", Some("2.18.0")));
    let resolver = Resolver::from_repo(&repo);
    let err = resolver.resolve(&[install("app")]).unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("ruby/data at 2.18.0"), "{msg}");
}

#[test]
fn an_unversioned_provide_still_answers_with_the_package_version() {
    let mut repo = RepoIndex::new();
    repo.insert(gem_app(">=4"));
    repo.insert(gem_provider("4.0.9", None));
    assert!(Resolver::from_repo(&repo).resolve(&[install("app")]).is_ok());

    let mut repo = RepoIndex::new();
    repo.insert(gem_app(">=5"));
    repo.insert(gem_provider("4.0.9", None));
    assert!(Resolver::from_repo(&repo).resolve(&[install("app")]).is_err());
}
