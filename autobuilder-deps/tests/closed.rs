//! `check_closed()` tests: the closed-subset invariant. A registry is
//! closed when every manifest in every recipe's resolved build-time
//! closure is produced by a recipe in that same registry. Escapes are
//! manifests whose `name` names no registry recipe (i.e. the resolver
//! dragged in a seed-only package).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use autobuilder_deps::{
    ClosureResolver, Error, ManifestRef, RecipeName, RecipeRef, Registry, RegistryHeader,
    RegistryToml, Stage, check_closed,
};

mod common;
use common::stub_tree;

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
    recipe_staged(name, needed, host, Stage::MAX_DEFAULT)
}

fn recipe_staged(name: &str, needed: &[&str], host: &[&str], stage_max: Stage) -> RecipeRef {
    RecipeRef {
        name: name.into(),
        version: "1.0".into(),
        release: 0,
        sha256: "0".repeat(64),
        tree: stub_tree(&format!("/tmp/{name}"), name),
        build_deps_needed: needed.iter().map(|s| (*s).into()).collect(),
        build_deps_host_only: host.iter().map(|s| (*s).into()).collect(),
        stage_min: Stage::MIN_DEFAULT,
        stage_max,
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
fn empty_registry_is_closed() {
    let r = registry(Vec::new());
    let resolver = StubResolver::new(Vec::new());
    assert!(check_closed(&r, &resolver).is_ok());
}

#[test]
fn no_build_deps_is_closed() {
    let r = registry(vec![recipe("leaf", &[], &[])]);
    let resolver = StubResolver::new(Vec::new());
    assert!(check_closed(&r, &resolver).is_ok());
}

#[test]
fn fully_registry_produced_closure_is_closed() {
    // foo needs m4 + autoconf; both are registry recipes and both
    // resolve to manifests named after registry recipes.
    let r = registry(vec![
        recipe("foo", &["m4"], &["autoconf"]),
        recipe("m4", &[], &[]),
        recipe("autoconf", &["m4"], &[]),
    ]);
    let resolver = StubResolver::new(vec![
        ("m4", vec![manifest("m4", "bin", "1.4.21", 1)]),
        (
            "autoconf",
            vec![
                manifest("autoconf", "bin", "2.72", 1),
                manifest("m4", "bin", "1.4.21", 1),
            ],
        ),
    ]);
    assert!(check_closed(&r, &resolver).is_ok());
}

#[test]
fn seed_only_manifest_escapes() {
    // foo's declared dep m4 is a registry recipe, but m4's resolved
    // closure drags in `libseed`, which no recipe produces. That is the
    // exact leak order()'s UnknownDep cannot see.
    let r = registry(vec![recipe("foo", &["m4"], &[]), recipe("m4", &[], &[])]);
    let resolver = StubResolver::new(vec![(
        "m4",
        vec![
            manifest("m4", "bin", "1.4.21", 1),
            manifest("libseed", "lib", "9.0", 1),
        ],
    )]);
    match check_closed(&r, &resolver) {
        Err(Error::ClosureEscape { count, escapes }) => {
            assert_eq!(count, 1);
            assert_eq!(escapes, "foo -> libseed/lib 9.0-1");
        }
        other => panic!("expected ClosureEscape, got {other:?}"),
    }
}

#[test]
fn subpackage_of_registry_recipe_is_not_an_escape() {
    // The resolver returns gcc's `c++` subpackage: name=gcc (a registry
    // recipe), subpackage=c++. Membership is by name, so this is closed
    // even though no recipe is literally named "gcc-c++".
    let r = registry(vec![recipe("foo", &["gcc"], &[]), recipe("gcc", &[], &[])]);
    let resolver = StubResolver::new(vec![(
        "gcc",
        vec![
            manifest("gcc", "bin", "15.2.0", 1),
            manifest("gcc", "c++", "15.2.0", 1),
            manifest("gcc", "lib", "15.2.0", 1),
        ],
    )]);
    assert!(check_closed(&r, &resolver).is_ok());
}

#[test]
fn stage0_recipe_is_exempt_as_subject() {
    // A pure-seed recipe (stage_max == stage0) builds only against the
    // seed sysroot; its closure resolving to a non-registry manifest is
    // expected, not an escape.
    let r = registry(vec![recipe_staged("seedy", &["m4"], &[], Stage::Stage0)]);
    let resolver = StubResolver::new(vec![(
        "m4",
        vec![manifest("libseed", "lib", "9.0", 1)],
    )]);
    let out = check_closed(&r, &resolver);
    assert!(out.is_ok(), "stage0 recipe should be exempt, got {out:?}");
}

#[test]
fn multiple_escapes_are_sorted_and_deduped() {
    // Two recipes both pull the same escaping manifest (one dedup-able
    // edge each from a shared dep) plus a distinct escape each. Output
    // is sorted; the two identical `bar -> libseed` edges that would
    // arise from bar listing `dep` twice collapse to one.
    let r = registry(vec![
        recipe("zeta", &["depz"], &[]),
        recipe("bar", &["depb"], &["depb"]),
        recipe("depz", &[], &[]),
        recipe("depb", &[], &[]),
    ]);
    let resolver = StubResolver::new(vec![
        ("depz", vec![manifest("libz", "lib", "1.0", 1)]),
        ("depb", vec![manifest("libseed", "lib", "9.0", 1)]),
    ]);
    match check_closed(&r, &resolver) {
        Err(Error::ClosureEscape { count, escapes }) => {
            assert_eq!(count, 2);
            // BTreeMap recipe iteration + sort -> bar before zeta.
            assert_eq!(
                escapes,
                "bar -> libseed/lib 9.0-1; zeta -> libz/lib 1.0-1"
            );
        }
        other => panic!("expected ClosureEscape, got {other:?}"),
    }
}

#[test]
fn self_produced_manifest_is_not_an_escape() {
    // A recipe whose own dep resolves to a manifest named after itself
    // is closed -- it is in the registry.
    let r = registry(vec![recipe("foo", &["foo-helper"], &[]), recipe("foo-helper", &[], &[])]);
    let resolver = StubResolver::new(vec![(
        "foo-helper",
        vec![manifest("foo-helper", "bin", "1.0", 0)],
    )]);
    assert!(check_closed(&r, &resolver).is_ok());
}

#[test]
fn resolver_error_propagates() {
    // A needed name the resolver cannot resolve surfaces as the
    // resolver's own error, not as ClosureEscape.
    let r = registry(vec![recipe("foo", &["mystery"], &[]), recipe("mystery", &[], &[])]);
    let resolver = StubResolver::new(Vec::new());
    match check_closed(&r, &resolver) {
        Err(Error::RecipeUnknown { name }) => assert_eq!(name, "mystery"),
        other => panic!("expected RecipeUnknown, got {other:?}"),
    }
}

#[test]
fn a_shared_dep_is_resolved_once_per_sweep() {
    // Three consumers all build against m4. A real resolver runs a full
    // install-closure per call, so check_closed must ask once, not once
    // per consumer.
    let r = registry(vec![
        recipe("a", &["m4"], &[]),
        recipe("b", &["m4"], &[]),
        recipe("c", &["m4"], &[]),
        recipe("m4", &[], &[]),
    ]);
    let resolver = StubResolver::new(vec![("m4", vec![manifest("m4", "bin", "1.4.21", 1)])]);
    assert!(check_closed(&r, &resolver).is_ok());
    let m4_calls = resolver
        .calls
        .borrow()
        .iter()
        .filter(|n| n.as_str() == "m4")
        .count();
    assert_eq!(m4_calls, 1, "m4 resolved {m4_calls} times, expected 1");
}
