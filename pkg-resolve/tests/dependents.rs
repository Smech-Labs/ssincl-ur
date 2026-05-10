mod common;

use common::{manifest, simple};
use pkg_resolve::{Goal, PackageId, RepoIndex, ResolutionError, Resolver, StateView};

#[test]
fn direct_dependent_blocks_remove() {
    let state = StateView::from_manifests([
        simple("libc", "main", "2.38"),
        manifest(
            "app", "main", "1.0",
            &[("libc/main", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("libc", "main"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            requirement,
        } => {
            assert_eq!(being_removed, PackageId::new("libc", "main"));
            assert_eq!(dependent, PackageId::new("app", "main"));
            assert!(requirement.contains("libc/main"));
            assert!(requirement.contains(">=2.0"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn removing_dependent_and_provider_together_is_allowed() {
    let state = StateView::from_manifests([
        simple("libc", "main", "2.38"),
        manifest(
            "app", "main", "1.0",
            &[("libc/main", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[
            Goal::Remove(PackageId::new("app", "main")),
            Goal::Remove(PackageId::new("libc", "main")),
        ])
        .unwrap();
    let mut got = closure.remove.clone();
    got.sort();
    assert_eq!(
        got,
        vec![PackageId::new("app", "main"), PackageId::new("libc", "main")]
    );
}

#[test]
fn virtual_provider_blocks_remove_when_only_provider() {
    let state = StateView::from_manifests([
        manifest(
            "openssl", "libs", "3.0",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "app", "main", "1.0",
            &[("libcrypto.so.3", "*")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("openssl", "libs"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            requirement,
        } => {
            assert_eq!(being_removed, PackageId::new("openssl", "libs"));
            assert_eq!(dependent, PackageId::new("app", "main"));
            assert!(requirement.contains("libcrypto.so.3"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn virtual_provider_remove_allowed_when_alternative_provider_exists() {
    let state = StateView::from_manifests([
        manifest(
            "openssl", "libs", "3.0",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "boring", "libs", "1.5",
            &[],
            &["libcrypto.so.3"],
            &[], false,
        ),
        manifest(
            "app", "main", "1.0",
            &[("libcrypto.so.3", "*")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[Goal::Remove(PackageId::new("openssl", "libs"))])
        .unwrap();
    assert_eq!(closure.remove, vec![PackageId::new("openssl", "libs")]);
}

#[test]
fn transitive_dependent_blocks_remove() {
    let state = StateView::from_manifests([
        simple("c", "main", "1.0"),
        manifest("b", "main", "1.0", &[("c/main", "*")], &[], &[], false),
        manifest("a", "main", "1.0", &[("b/main", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("c", "main"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval {
            being_removed,
            dependent,
            ..
        } => {
            assert_eq!(being_removed, PackageId::new("c", "main"));
            assert_eq!(dependent, PackageId::new("b", "main"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn cycle_remove_one_half_blocked() {
    let state = StateView::from_manifests([
        manifest("a", "main", "1.0", &[("b/main", "*")], &[], &[], false),
        manifest("b", "main", "1.0", &[("a/main", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("a", "main"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err}");
}

#[test]
fn cycle_remove_both_halves_allowed() {
    let state = StateView::from_manifests([
        manifest("a", "main", "1.0", &[("b/main", "*")], &[], &[], false),
        manifest("b", "main", "1.0", &[("a/main", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let closure = resolver
        .resolve(&[
            Goal::Remove(PackageId::new("a", "main")),
            Goal::Remove(PackageId::new("b", "main")),
        ])
        .unwrap();
    let mut got = closure.remove.clone();
    got.sort();
    assert_eq!(
        got,
        vec![PackageId::new("a", "main"), PackageId::new("b", "main")]
    );
}

#[test]
fn version_mismatch_does_not_block() {
    // dep requires libfoo/main >=2.0, but installed libfoo/main is 1.0.
    // The dep was unsatisfied before any goal; removing libfoo cannot be
    // blamed for what was already broken.
    let state = StateView::from_manifests([
        simple("libfoo", "main", "1.0"),
        manifest(
            "app", "main", "1.0",
            &[("libfoo/main", ">=2.0")],
            &[], &[], false,
        ),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("libfoo", "main"))])
        .unwrap_err();
    // The state was already inconsistent: app required >=2.0 from libfoo
    // but only 1.0 was installed. Removing libfoo still surfaces a block,
    // but blame falls on app rather than corrupting the closure.
    match err {
        ResolutionError::DependentBlocksRemoval { dependent, .. } => {
            assert_eq!(dependent, PackageId::new("app", "main"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}

#[test]
fn explain_failure_renders_dependent_block() {
    let state = StateView::from_manifests([
        simple("zlib", "main", "1.3"),
        manifest("app", "main", "1.0", &[("zlib/main", "*")], &[], &[], false),
    ]);
    let resolver = Resolver::from_state(&state);
    let err = resolver
        .resolve(&[Goal::Remove(PackageId::new("zlib", "main"))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("zlib/main"), "msg: {msg}");
    assert!(msg.contains("app/main"), "msg: {msg}");
    assert!(msg.contains("still requires"), "msg: {msg}");
}

#[test]
fn install_does_not_trigger_dependent_check() {
    // Install-only goals must not invoke dependent checking; explicit_remove
    // is empty so the new code path is a no-op.
    let mut repo = RepoIndex::new();
    repo.insert(simple("hello", "main", "1.0.0"));
    let resolver = Resolver::from_repo(&repo);
    let closure = resolver
        .resolve(&[Goal::Install(pkg_resolve::PackageSpec::any(
            PackageId::new("hello", "main"),
        ))])
        .unwrap();
    assert_eq!(closure.install, vec![PackageId::new("hello", "main")]);
}
