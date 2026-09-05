//! Byte-reproducibility of BuildOrder serialization.
//!
//! The MVP gate is: identical registry input produces a serialized
//! BuildOrder that is byte-identical across runs. With sorted layers
//! and `serde(transparent)` recipe names, TOML output is a function
//! of layers only and has no source of nondeterminism.

use autobuilder_deps::{BuildOrder, RecipeRef, Stage, order};

mod common;
use common::registry;

fn recipe(name: &str, needed: &[&str]) -> RecipeRef {
    common::recipe(name, needed, &[])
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
