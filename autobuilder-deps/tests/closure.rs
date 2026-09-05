//! `closure()` tests: direct-dep expansion via the stub resolver,
//! dedup across deps, deterministic sort, error propagation.

use autobuilder_deps::{Error, closure};

mod common;
use common::{StubResolver, manifest, recipe, registry};

#[test]
fn no_build_deps_yields_empty_closure() {
    let r = registry(vec![recipe("leaf", &[], &[])]);
    let resolver = StubResolver::new(Vec::new());
    let out = closure(&r, &"leaf".into(), &resolver).unwrap();
    assert!(out.is_empty());
    assert!(resolver.calls.borrow().is_empty());
}

#[test]
fn recipe_not_in_registry_errors() {
    let r = registry(Vec::new());
    let resolver = StubResolver::new(Vec::new());
    match closure(&r, &"ghost".into(), &resolver) {
        Err(Error::RecipeUnknown { name }) => assert_eq!(name, "ghost"),
        other => panic!("expected RecipeUnknown, got {other:?}"),
    }
}

#[test]
fn direct_deps_resolve_to_manifests() {
    let r = registry(vec![recipe("foo", &["m4"], &["autoconf"])]);
    let resolver = StubResolver::new(vec![
        ("m4", vec![manifest("m4", "bin", "1.4.21", 1)]),
        (
            "autoconf",
            vec![
                manifest("autoconf", "bin", "2.72", 1),
                manifest("m4", "bin", "1.4.21", 1), // duplicate across deps
            ],
        ),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(
        out,
        vec![
            manifest("autoconf", "bin", "2.72", 1),
            manifest("m4", "bin", "1.4.21", 1),
        ]
    );
}

#[test]
fn dedup_is_by_full_manifest_tuple() {
    // Same name+sub, different version -> two separate manifests.
    let r = registry(vec![recipe("foo", &["libfoo", "libbar"], &[])]);
    let resolver = StubResolver::new(vec![
        ("libfoo", vec![manifest("zstd", "bin", "1.5.5", 1)]),
        ("libbar", vec![manifest("zstd", "bin", "1.5.6", 1)]),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(out.len(), 2);
}

#[test]
fn output_sorted_for_determinism() {
    let r = registry(vec![recipe("foo", &["zlib", "acl"], &[])]);
    let resolver = StubResolver::new(vec![
        ("zlib", vec![manifest("zlib", "bin", "1.3", 1)]),
        ("acl", vec![manifest("acl", "bin", "2.3", 1)]),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(
        out,
        vec![
            manifest("acl", "bin", "2.3", 1),
            manifest("zlib", "bin", "1.3", 1),
        ]
    );
}

#[test]
fn resolver_error_propagates() {
    let r = registry(vec![recipe("foo", &["unknown"], &[])]);
    let resolver = StubResolver::new(Vec::new());
    match closure(&r, &"foo".into(), &resolver) {
        Err(Error::RecipeUnknown { name }) => assert_eq!(name, "unknown"),
        other => panic!("expected RecipeUnknown, got {other:?}"),
    }
}

#[test]
fn each_direct_dep_resolved_at_most_once() {
    // foo lists `m4` in both `needed` and `host_only`; the resolver
    // should be asked once.
    let r = registry(vec![recipe("foo", &["m4"], &["m4"])]);
    let resolver = StubResolver::new(vec![(
        "m4",
        vec![manifest("m4", "bin", "1.4.21", 1)],
    )]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(resolver.calls.borrow().len(), 1);
}
