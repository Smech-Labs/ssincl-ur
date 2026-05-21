//! Byte-reproducibility of BuildOrder serialization.
//!
//! The MVP gate is: identical registry input produces a serialized
//! BuildOrder that is byte-identical across runs. With sorted layers
//! and `serde(transparent)` recipe names, TOML output is a function
//! of layers only and has no source of nondeterminism.

use std::collections::BTreeMap;
use std::path::PathBuf;

use autobuilder_core::{LuaScript, SourcesToml, UpstreamTree};
use autobuilder_deps::{
    BuildOrder, RecipeName, RecipeRef, Registry, RegistryHeader, RegistryToml, Stage, order,
};
use autobuilder_patch::PatchSeries;

fn recipe(name: &str, needed: &[&str]) -> RecipeRef {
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
        build_deps_host_only: Vec::new(),
        stage_min: Stage::MIN_DEFAULT,
        stage_max: Stage::MAX_DEFAULT,
        abi: Default::default(),
    }
}

fn registry(rs: Vec<RecipeRef>) -> Registry {
    let mut map: BTreeMap<RecipeName, RecipeRef> = BTreeMap::new();
    for r in rs {
        map.insert(r.name.clone(), r);
    }
    Registry {
        root: PathBuf::from("/tmp/reg"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "t".into(),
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
fn toml_serialization_is_byte_identical_across_runs() {
    let r = registry(vec![
        recipe("zlib", &[]),
        recipe("acl", &[]),
        recipe("make", &["zlib", "acl"]),
        recipe("gcc", &["make"]),
    ]);
    let a = toml::to_string(&order(&r, Stage::Native).unwrap()).unwrap();
    let b = toml::to_string(&order(&r, Stage::Native).unwrap()).unwrap();
    assert_eq!(a, b);
    assert!(!a.is_empty());
}

#[test]
fn toml_round_trips_through_deserialization() {
    let r = registry(vec![
        recipe("a", &[]),
        recipe("b", &["a"]),
        recipe("c", &["b"]),
    ]);
    let ord = order(&r, Stage::Native).unwrap();
    let s = toml::to_string(&ord).unwrap();
    let back: BuildOrder = toml::from_str(&s).unwrap();
    assert_eq!(ord, back);
}

#[test]
fn toml_matches_expected_shape() {
    // Pin the wire format so unintentional changes break the test.
    let r = registry(vec![recipe("a", &[]), recipe("b", &["a"])]);
    let ord = order(&r, Stage::Native).unwrap();
    let s = toml::to_string(&ord).unwrap();
    assert_eq!(s, "layers = [[\"a\"], [\"b\"]]\n");
}
