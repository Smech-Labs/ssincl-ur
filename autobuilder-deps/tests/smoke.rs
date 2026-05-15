//! Surface smoke: scaffold compiles, public types link, stubs return
//! `Error::NotImplemented`. Real DAG / load tests land with the
//! implementing phase.

use std::path::PathBuf;
use std::str::FromStr;

use autobuilder_deps::{
    BuildOrder, ClosureResolver, Error, ManifestRef, RecipeName, Registry, Stage, closure, load,
    order,
};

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
fn order_is_unimplemented() {
    let r = empty_registry();
    let err = order(&r, Stage::Native).unwrap_err();
    assert!(matches!(err, Error::NotImplemented));
}

#[test]
fn closure_is_unimplemented() {
    let r = empty_registry();
    let n: RecipeName = "m4".into();
    let resolver = FailResolver;
    let err = closure(&r, &n, &resolver).unwrap_err();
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

struct FailResolver;
impl ClosureResolver for FailResolver {
    fn resolve(&self, _name: &RecipeName) -> Result<Vec<ManifestRef>, Error> {
        unreachable!("scaffold returns NotImplemented before reaching the resolver");
    }
}

fn empty_registry() -> Registry {
    use autobuilder_deps::{RegistryHeader, RegistryToml};
    Registry {
        root: PathBuf::from("/tmp/empty"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "empty".into(),
                description: String::new(),
                seed: "bootstrap-assets@stub".into(),
                stage_max: None,
            },
            recipes: Vec::new(),
        },
        recipes: Default::default(),
    }
}
