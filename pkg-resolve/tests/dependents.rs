mod common;

use common::{manifest, sel, simple};
use pkg_format::{Capability, Manifest, ProvideAttrs};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView};

#[test]
fn direct_dependent_blocks_remove() {
    let state = StateView::from_manifests([
        simple("libc", "bin", "2.38"),
        manifest(
            "app", "bin", "1.0",
            &[("libc/bin", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("libc", "bin"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            requirement,
        } => {
            assert_eq!(being_removed, PackageId::new("libc", "bin"));
            assert_eq!(dependent, PackageId::new("app", "bin"));
            assert!(requirement.contains("libc/bin"));
            assert!(requirement.contains(">=2.0"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn removing_dependent_and_provider_together_is_allowed() {
    let state = StateView::from_manifests([
        simple("libc", "bin", "2.38"),
        manifest(
            "app", "bin", "1.0",
            &[("libc/bin", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[
            Goal::Remove(PackageId::new("app", "bin")),
            Goal::Remove(PackageId::new("libc", "bin")),
        ])
        .unwrap();
    let mut got = closure.remove.clone();
    got.sort();
    assert_eq!(
        got,
        vec![sel("app", "bin", "1.0"), sel("libc", "bin", "2.38")]
    );
}

#[test]
fn virtual_provider_blocks_remove_when_only_provider() {
    let state = StateView::from_manifests([
        manifest(
            "openssl", "lib", "3.0",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "app", "bin", "1.0",
            &[("libcrypto.so.3", "*")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("openssl", "lib"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            requirement,
        } => {
            assert_eq!(being_removed, PackageId::new("openssl", "lib"));
            assert_eq!(dependent, PackageId::new("app", "bin"));
            assert!(requirement.contains("libcrypto.so.3"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn virtual_provider_remove_allowed_when_alternative_provider_exists() {
    let state = StateView::from_manifests([
        manifest(
            "openssl", "lib", "3.0",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "boring", "lib", "1.5",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "app", "bin", "1.0",
            &[("libcrypto.so.3", "*")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::Remove(PackageId::new("openssl", "lib"))])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("openssl", "lib", "3.0")]);
}

#[test]
fn transitive_dependent_blocks_remove() {
    let state = StateView::from_manifests([
        simple("c", "bin", "1.0"),
        manifest("b", "bin", "1.0", &[("c/bin", "*")], &[], &[], false),
        manifest("a", "bin", "1.0", &[("b/bin", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("c", "bin"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            ..
        } => {
            assert_eq!(being_removed, PackageId::new("c", "bin"));
            assert_eq!(dependent, PackageId::new("b", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn cycle_remove_one_half_blocked() {
    let state = StateView::from_manifests([
        manifest("a", "bin", "1.0", &[("b/bin", "*")], &[], &[], false),
        manifest("b", "bin", "1.0", &[("a/bin", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("a", "bin"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err}");
}

#[test]
fn cycle_remove_both_halves_allowed() {
    let state = StateView::from_manifests([
        manifest("a", "bin", "1.0", &[("b/bin", "*")], &[], &[], false),
        manifest("b", "bin", "1.0", &[("a/bin", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[
            Goal::Remove(PackageId::new("a", "bin")),
            Goal::Remove(PackageId::new("b", "bin")),
        ])
        .unwrap();
    let mut got = closure.remove.clone();
    got.sort();
    assert_eq!(
        got,
        vec![sel("a", "bin", "1.0"), sel("b", "bin", "1.0")]
    );
}

#[test]
fn pre_existing_inconsistency_does_not_block_remove() {
    // app requires libfoo/bin >=2.0, but installed libfoo is only 1.0.
    // The state was already inconsistent before any goal; removing libfoo
    // is not what broke app's requirement, and refusing the remove on
    // those grounds would leave the user unable to clean up a broken
    // system. Allow the remove.
    let state = StateView::from_manifests([
        simple("libfoo", "bin", "1.0"),
        manifest(
            "app", "bin", "1.0",
            &[("libfoo/bin", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::Remove(PackageId::new("libfoo", "bin"))])
        .unwrap();
    assert_eq!(closure.remove, vec![sel("libfoo", "bin", "1.0")]);
}

#[test]
fn explain_failure_renders_dependent_block() {
    let state = StateView::from_manifests([
        simple("zlib", "bin", "1.3"),
        manifest("app", "bin", "1.0", &[("zlib/bin", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("zlib", "bin"))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("zlib/bin"), "msg: {msg}");
    assert!(msg.contains("app/bin"), "msg: {msg}");
    assert!(msg.contains("still requires"), "msg: {msg}");
}

#[test]
fn install_does_not_trigger_dependent_check() {
    // Install-only goals must not invoke dependent checking; explicit_remove
    // is empty so the new code path is a no-op.
    let mut repo = RepoIndex::new();
    repo.insert(simple("hello", "bin", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(pkg_resolve::PackageSpec::any(
            PackageId::new("hello", "bin"),
        ))])
        .unwrap();
    assert_eq!(closure.install, vec![sel("hello", "bin", "1.0.0")]);
}

// Review 2026-09-28 F-4: replacing an installed build must re-check the
// installed packages that are not part of the goal.

fn upgrade_breaking_bar() -> (StateView, RepoIndex) {
    let state = StateView::from_manifests([
        simple("foo", "lib", "1"),
        manifest("bar", "bin", "1", &[("foo/lib", "<2")], &[], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "2"));
    (state, repo)
}

fn assert_bar_blocks_foo(err: &ResolutionError) {
    match err {
        ResolutionError::DependentBlocksReplacement { being_replaced, dependent, .. } => {
            assert_eq!(being_replaced, &PackageId::new("foo", "lib"));
            assert_eq!(dependent, &PackageId::new("bar", "bin"));
        }
        other => panic!("expected DependentBlocksReplacement, got {other:?}"),
    }
}

#[test]
fn scoped_converge_that_breaks_an_installed_dependent_is_refused() {
    let (state, repo) = upgrade_breaking_bar();
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Converge(sel("foo", "lib", "2"))])
        .unwrap_err();
    assert_bar_blocks_foo(&err);
}

#[test]
fn install_of_an_exact_version_that_breaks_a_dependent_is_refused() {
    let (state, repo) = upgrade_breaking_bar();
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Install(PackageSpec::exact(PackageId::new("foo", "lib"), "2"))])
        .unwrap_err();
    assert_bar_blocks_foo(&err);
}

#[test]
fn scoped_converge_that_drops_a_linked_soname_is_refused() {
    let lib = |v: &str, so: &str| -> Manifest {
        let mut m = simple("foo", "lib", v);
        m.deps.provides.insert(Capability::soname(so), ProvideAttrs::default());
        m
    };
    let mut bar = simple("bar", "bin", "1");
    bar.deps.requires.insert(Capability::soname("libfoo.so.1"), String::new());
    let state = StateView::from_manifests([lib("1", "libfoo.so.1"), bar]);
    let mut repo = RepoIndex::new();
    repo.insert(lib("2", "libfoo.so.2"));
    let err = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Converge(sel("foo", "lib", "2"))])
        .unwrap_err();
    assert_bar_blocks_foo(&err);
}

#[test]
fn forced_scoped_converge_breaks_the_dependent_and_says_so() {
    let (state, repo) = upgrade_breaking_bar();
    let (closure, relaxed) = Resolver::from_both(&repo, &state)
        .resolve_forced(&[Goal::Converge(sel("foo", "lib", "2"))])
        .unwrap();
    assert_eq!(closure.upgrade, vec![(sel("foo", "lib", "1"), sel("foo", "lib", "2"))]);
    assert_eq!(relaxed.len(), 1, "{relaxed:?}");
    assert_bar_blocks_foo(&relaxed[0]);
}

#[test]
fn an_upgrade_the_dependent_still_accepts_is_not_refused() {
    let state = StateView::from_manifests([
        simple("foo", "lib", "1"),
        manifest("bar", "bin", "1", &[("foo/lib", ">=1")], &[], &[], false),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(simple("foo", "lib", "2"));
    let closure = Resolver::from_both(&repo, &state)
        .resolve(&[Goal::Converge(sel("foo", "lib", "2"))])
        .unwrap();
    assert_eq!(closure.upgrade, vec![(sel("foo", "lib", "1"), sel("foo", "lib", "2"))]);
}
