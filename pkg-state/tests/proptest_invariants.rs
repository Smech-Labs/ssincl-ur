// Random transaction sequences against a shadow model.
//
// Two things this asserts that the earlier version did not, both of
// them the shape every data-loss defect this crate has had took:
//
//   * The store on disk is compared against the live `State` after
//     every transaction, manifest bytes included. Each of those defects
//     showed up as an in-memory map that still listed a package the
//     store no longer held; a model checked only against the live view
//     agrees with it right up to the next open.
//
//   * The coordinates generated actually reach the shapes where one
//     package's directory sits inside another's. Subpkgs are drawn from
//     a pool with prefixes of each other ("lang", "lang/en",
//     "lang/en/US"), multi-installable variants nest a directory under
//     the plain (name, subpkg) path, and "bin/1.0.0-1" names the same
//     directory as the variant 1.0.0-1 of "bin". The old strategy drew
//     a single lowercase segment and could not produce any of them.
//
// Transactions carry several operations rather than one, so the commit
// loops run against each other, and an add whose id is already
// installed is generated rather than skipped.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{manifest, multi_installable_manifest, regular};
use pkg_format::Manifest;
use pkg_state::{PackageId, State};
use proptest::prelude::*;
use tempfile::TempDir;

const NAMES: &[&str] = &["a", "ab"];
const SUBPKGS: &[&str] = &["bin", "lang", "lang/en", "lang/en/US", "bin/1.0.0-1"];

#[derive(Debug, Clone)]
struct Coord {
    name: &'static str,
    subpkg: &'static str,
    multi: bool,
    version: u8,
}

impl Coord {
    fn manifest(&self) -> Manifest {
        let version = format!("{}.0.0", self.version);
        let files = vec![regular(&format!(
            "/usr/lib/{}-{}-{}-{}",
            self.name,
            self.subpkg.replace('/', "_"),
            if self.multi { "m" } else { "s" },
            self.version
        ))];
        if self.multi {
            multi_installable_manifest(self.name, self.subpkg, &version, 1, files)
        } else {
            let mut m = manifest(self.name, self.subpkg, files);
            m.package.version = version;
            m
        }
    }
}

#[derive(Debug, Clone)]
enum Op {
    Add(Coord),
    Remove(usize),
}

fn coord_strategy() -> impl Strategy<Value = Coord> {
    (
        prop::sample::select(NAMES),
        prop::sample::select(SUBPKGS),
        any::<bool>(),
        1u8..=2,
    )
        .prop_map(|(name, subpkg, multi, version)| Coord {
            name,
            subpkg,
            multi,
            version,
        })
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        coord_strategy().prop_map(Op::Add),
        (0usize..24).prop_map(Op::Remove),
    ]
}

fn txns_strategy() -> impl Strategy<Value = Vec<Vec<Op>>> {
    prop::collection::vec(prop::collection::vec(op_strategy(), 1..4), 0..10)
}

// One transaction. Removes are staged before adds, which is the order
// the crate requires for a package that changes mode or moves across
// the subpkg/variant split, and the order pkg-install uses. Anything
// the API refuses abandons the whole transaction, so the shadow only
// ever records what actually committed.
fn apply(state: &mut State, ops: &[Op], shadow: &mut BTreeMap<PackageId, Manifest>) {
    let Ok(mut txn) = state.begin_transaction() else {
        return;
    };

    let mut removed: Vec<PackageId> = Vec::new();
    for op in ops {
        let Op::Remove(idx) = op else { continue };
        if shadow.is_empty() {
            continue;
        }
        let id = shadow.keys().nth(idx % shadow.len()).cloned().unwrap();
        if removed.contains(&id) {
            continue;
        }
        if txn.remove(&id).is_err() {
            return;
        }
        removed.push(id);
    }

    let mut added: Vec<(PackageId, Manifest)> = Vec::new();
    for op in ops {
        let Op::Add(coord) = op else { continue };
        let m = coord.manifest();
        let id = PackageId::from_manifest(&m);
        if added.iter().any(|(existing, _)| existing == &id) {
            continue;
        }
        if txn.add(m.clone()).is_err() {
            return;
        }
        added.push((id, m));
    }

    if txn.commit().is_err() {
        return;
    }
    for id in removed {
        shadow.remove(&id);
    }
    for (id, m) in added {
        shadow.insert(id, m);
    }
}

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
    fn random_transactions_preserve_invariants(txns in txns_strategy()) {
        let tmp = TempDir::new().unwrap();
        let mut state = State::open(tmp.path()).unwrap();
        let mut shadow: BTreeMap<PackageId, Manifest> = BTreeMap::new();

        for ops in &txns {
            apply(&mut state, ops, &mut shadow);
            check_live(&state, &shadow);
            check_store(tmp.path(), &shadow);
        }

        let reader = State::open_readonly(tmp.path()).expect("readable without the lock");
        agrees("reader vs model", &reader, &shadow);
    }
}

// Display is ambiguous across the subpkg/variant split -- a/lang/en is
// both (a, "lang/en") and (a, "lang", variant "en") -- so name the
// three fields.
fn label(id: &PackageId) -> String {
    format!("{}:{}:{:?}", id.name, id.subpkg, id.variant)
}

fn toml_of(m: &Manifest) -> String {
    String::from_utf8(pkg_format::canonical_bytes(m)).expect("canonical bytes are utf-8")
}

fn agrees(why: &str, state: &State, shadow: &BTreeMap<PackageId, Manifest>) {
    let got: Vec<String> = state.list().map(|(id, _)| label(id)).collect();
    let want: Vec<String> = shadow.keys().map(label).collect();
    assert_eq!(got, want, "{why}: installed set");
    for (id, m) in shadow {
        let held = state.get(id).expect("present, per the set comparison above");
        assert_eq!(toml_of(held), toml_of(m), "{why}: manifest for {}", label(id));
    }
}

fn check_live(state: &State, shadow: &BTreeMap<PackageId, Manifest>) {
    agrees("live state vs model", state, shadow);
    for (id, m) in shadow {
        for f in &m.files {
            assert_eq!(
                state.owner_of(Path::new(f.path())),
                Some(id),
                "owner_of mismatch for {}",
                f.path()
            );
        }
    }
}

// The one the model alone cannot see: what a fresh open finds. A
// transaction that mutated a directory it did not own committed
// cleanly, left the live map intact, and only lost the package here.
fn check_store(root: &Path, shadow: &BTreeMap<PackageId, Manifest>) {
    let reopened = State::open(root).expect("the store must stay openable");
    agrees("store vs model", &reopened, shadow);

    let staging = root.join("installed.staging");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "a settled store holds no transaction directories"
    );
}
