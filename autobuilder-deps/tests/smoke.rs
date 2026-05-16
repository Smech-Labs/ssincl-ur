//! Surface smoke: scaffold compiles, public types link, the
//! still-unimplemented `load()` returns `Error::NotImplemented`.
//! Real DAG / closure behavior is exercised in `tests/order.rs` and
//! `tests/closure.rs`.

use std::path::PathBuf;
use std::str::FromStr;

use autobuilder_deps::{BuildOrder, Error, ManifestRef, RecipeName, Stage, load};

#[test]
fn stage_round_trips_via_string() {
    for s in ["stage0", "stage1", "stage2", "native"] {
        let parsed = Stage::from_str(s).unwrap();
        assert_eq!(parsed.to_string(), s);
    }
}

#[test]
fn stage_total_order_matches_bootstrap_chain() {
    assert!(Stage::Stage0 < Stage::Stage1);
    assert!(Stage::Stage1 < Stage::Stage2);
    assert!(Stage::Stage2 < Stage::Native);
}

#[test]
fn stage_defaults_widest_possible_range() {
    assert_eq!(Stage::MIN_DEFAULT, Stage::Stage0);
    assert_eq!(Stage::MAX_DEFAULT, Stage::Native);
}

#[test]
fn stage_unknown_value_errors() {
    let err = Stage::from_str("prod").unwrap_err();
    assert!(matches!(err, Error::StageUnknown { .. }));
}

#[test]
fn recipe_name_round_trips() {
    let n: RecipeName = "m4".into();
    assert_eq!(n.as_str(), "m4");
}

#[test]
fn load_is_unimplemented() {
    let err = load(&PathBuf::from("/nonexistent")).unwrap_err();
    assert!(matches!(err, Error::NotImplemented));
}

#[test]
fn build_order_equality_is_by_layers() {
    let a = BuildOrder { layers: vec![vec!["m4".into()], vec!["make".into()]] };
    let b = BuildOrder { layers: vec![vec!["m4".into()], vec!["make".into()]] };
    assert_eq!(a, b);
}

#[test]
fn manifest_ref_value_equality() {
    let a = ManifestRef {
        name: "m4".into(),
        subpackage: "main".into(),
        version: "1.4.21".into(),
        release: 1,
    };
    let b = a.clone();
    assert_eq!(a, b);
}

