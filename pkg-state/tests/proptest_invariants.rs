mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{manifest, regular};
use pkg_format::Manifest;
use pkg_state::{PackageId, State};
use proptest::prelude::*;
use tempfile::TempDir;

#[derive(Debug, Clone)]
enum Op {
    Add(String, String),
    Remove(usize),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        ("[a-z][a-z0-9]{0,5}", "[a-z][a-z0-9]{0,4}").prop_map(|(n, s)| Op::Add(n, s)),
        (0usize..16).prop_map(Op::Remove),
    ]
}

fn file_path_for(id: &PackageId) -> String {
    format!("/usr/bin/{}-{}", id.name, id.subpkg.replace('/', "_"))
}

fn ops_strategy() -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(op_strategy(), 0..30)
}

fn install(state: &mut State, name: &str, subpkg: &str, file: &str) -> Option<PackageId> {
    let m = manifest(name, subpkg, vec![regular(file)]);
    let id = PackageId::from_manifest(&m);
    if state.get(&id).is_some() {
        return None;
    }
    let mut txn = state.begin_transaction().ok()?;
    txn.add(m).ok()?;
    txn.commit().ok()?;
    Some(id)
}

fn drop_pkg(state: &mut State, id: &PackageId) -> bool {
    if state.get(id).is_none() {
        return false;
    }
    let mut txn = state.begin_transaction().unwrap();
    txn.remove(id).unwrap();
    txn.commit().unwrap();
    true
}

// 10_000 cases is the pkg-state MVP target. Override via env for
// faster local iteration (e.g. PKG_STATE_PROPTEST_CASES=256).
fn proptest_cases() -> u32 {
    std::env::var("PKG_STATE_PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: proptest_cases(),
        ..ProptestConfig::default()
    })]

    #[test]
    fn random_sequences_preserve_invariants(ops in ops_strategy()) {
        let tmp = TempDir::new().unwrap();
        let mut state = State::open(tmp.path()).unwrap();
        let mut shadow: BTreeMap<PackageId, String> = BTreeMap::new();

        for op in ops {
            match op {
                Op::Add(name, subpkg) => {
                    let probe = PackageId::new(&name, &subpkg);
                    let file = file_path_for(&probe);
                    if let Some(id) = install(&mut state, &name, &subpkg, &file) {
                        shadow.insert(id, file);
                    }
                }
                Op::Remove(idx) => {
                    if shadow.is_empty() { continue; }
                    let key: PackageId = shadow.keys().nth(idx % shadow.len()).cloned().unwrap();
                    if drop_pkg(&mut state, &key) {
                        shadow.remove(&key);
                    }
                }
            }
            check_consistency(&state, &shadow);
        }

        let reopened = State::open(tmp.path()).unwrap();
        check_consistency(&reopened, &shadow);
    }
}

fn check_consistency(state: &State, shadow: &BTreeMap<PackageId, String>) {
    let live: BTreeSet<PackageId> = state.list().map(|(id, _)| id.clone()).collect();
    let expected: BTreeSet<PackageId> = shadow.keys().cloned().collect();
    assert_eq!(live, expected);
    for (id, file) in shadow {
        let m: &Manifest = state.get(id).expect("present");
        assert_eq!(&m.package.name, &id.name);
        assert_eq!(&m.package.subpkg, &id.subpkg);
        assert_eq!(
            state.owner_of(std::path::Path::new(file)),
            Some(id),
            "owner_of mismatch for {file}"
        );
    }
}
