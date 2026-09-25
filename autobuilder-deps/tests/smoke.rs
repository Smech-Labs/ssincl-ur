//! Surface smoke: public types link, value-equality contracts hold.
//! Real closure / load behavior is exercised in `tests/closure.rs`,
//! `tests/closed.rs`, and `tests/load.rs`.

use autobuilder_deps::{ManifestRef, RecipeName};

#[test]
fn recipe_name_round_trips() {
    let n: RecipeName = "m4".into();
    assert_eq!(n.as_str(), "m4");
}

#[test]
fn recipe_name_from_owned_string() {
    let n: RecipeName = String::from("gcc").into();
    assert_eq!(n.as_str(), "gcc");
}

#[test]
fn manifest_ref_value_equality() {
    let a = ManifestRef {
        name: "m4".into(),
        subpackage: "bin".into(),
        version: "1.4.21".into(),
        release: 1,
    };
    let b = a.clone();
    assert_eq!(a, b);
}

