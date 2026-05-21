//! `closure()` tests: direct-dep expansion via the stub resolver,
//! dedup across deps, deterministic sort, error propagation.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use autobuilder_core::{LuaScript, SourcesToml, UpstreamTree};
use autobuilder_deps::{
    ClosureResolver, Error, ManifestRef, RecipeName, RecipeRef, Registry, RegistryHeader,
    RegistryToml, Stage, closure,
};
use autobuilder_patch::PatchSeries;

struct StubResolver {
    table: BTreeMap<RecipeName, Vec<ManifestRef>>,
    calls: RefCell<Vec<RecipeName>>,
}

impl StubResolver {
    fn new(table: Vec<(&str, Vec<ManifestRef>)>) -> Self {
        let mut map: BTreeMap<RecipeName, Vec<ManifestRef>> = BTreeMap::new();
        for (k, v) in table {
            map.insert(k.into(), v);
        }
        Self { table: map, calls: RefCell::new(Vec::new()) }
    }
}

impl ClosureResolver for StubResolver {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, Error> {
        self.calls.borrow_mut().push(name.clone());
        match self.table.get(name) {
            Some(v) => Ok(v.clone()),
            None => Err(Error::RecipeUnknown { name: name.as_str().to_string() }),
        }
    }
}

fn manifest(name: &str, sub: &str, version: &str, release: u64) -> ManifestRef {
    ManifestRef {
        name: name.into(),
        subpackage: sub.into(),
        version: version.into(),
        release,
    }
}

fn recipe(name: &str, needed: &[&str], host: &[&str]) -> RecipeRef {
    RecipeRef {
        name: name.into(),
        version: "1.0".into(),
        release: 0,
        sha256: "0".repeat(64),
        tree: UpstreamTree {
            root: PathBuf::from(format!("/tmp/{name}")),
            sources: SourcesToml { sources: Vec::new() },
            overrides: Default::default(),
            patches: PatchSeries { patches: Vec::new() },
            lua: Option::<LuaScript>::None,
        },
        build_deps_needed: needed.iter().map(|s| (*s).into()).collect(),
        build_deps_host_only: host.iter().map(|s| (*s).into()).collect(),
        stage_min: Stage::MIN_DEFAULT,
        stage_max: Stage::MAX_DEFAULT,
        abi: Default::default(),
    }
}

fn registry(recipes: Vec<RecipeRef>) -> Registry {
    let mut map = BTreeMap::new();
    for r in recipes {
        map.insert(r.name.clone(), r);
    }
    Registry {
        root: PathBuf::from("/tmp/reg"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "test".into(),
                description: String::new(),
                seed: "stub".into(),
                stage_max: None,
                require_pins: false,
                required_in_closure: None,
            },
            recipes: Vec::new(),
        },
        recipes: map,
    }
}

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
        ("m4", vec![manifest("m4", "main", "1.4.21", 1)]),
        (
            "autoconf",
            vec![
                manifest("autoconf", "main", "2.72", 1),
                manifest("m4", "main", "1.4.21", 1), // duplicate across deps
            ],
        ),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(
        out,
        vec![
            manifest("autoconf", "main", "2.72", 1),
            manifest("m4", "main", "1.4.21", 1),
        ]
    );
}

#[test]
fn dedup_is_by_full_manifest_tuple() {
    // Same name+sub, different version -> two separate manifests.
    let r = registry(vec![recipe("foo", &["libfoo", "libbar"], &[])]);
    let resolver = StubResolver::new(vec![
        ("libfoo", vec![manifest("zstd", "main", "1.5.5", 1)]),
        ("libbar", vec![manifest("zstd", "main", "1.5.6", 1)]),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(out.len(), 2);
}

#[test]
fn output_sorted_for_determinism() {
    let r = registry(vec![recipe("foo", &["zlib", "acl"], &[])]);
    let resolver = StubResolver::new(vec![
        ("zlib", vec![manifest("zlib", "main", "1.3", 1)]),
        ("acl", vec![manifest("acl", "main", "2.3", 1)]),
    ]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(
        out,
        vec![
            manifest("acl", "main", "2.3", 1),
            manifest("zlib", "main", "1.3", 1),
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
        vec![manifest("m4", "main", "1.4.21", 1)],
    )]);
    let out = closure(&r, &"foo".into(), &resolver).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(resolver.calls.borrow().len(), 1);
}
