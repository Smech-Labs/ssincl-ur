// Branch-precise kills for resolver.rs selection, blame, and conflict
// paths that the topical suites reach but do not pin tightly enough.
// Each test is built so a single mutation in the named function flips an
// observable closure or error, not just a coverage line.

mod common;

use common::{manifest, sel, simple};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView};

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
