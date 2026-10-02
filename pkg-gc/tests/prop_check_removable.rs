mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{install, manifest, place_file, regular};
use elf_read::fixtures::build_elf64;
use pkg_gc::{RemoveBlocker, Scanner};
use pkg_state::{PackageId, State};
use proptest::prelude::*;
use tempfile::tempdir;

#[derive(Debug, Clone)]
struct Pkg {
    libs: Vec<usize>,
    bins: Vec<Vec<usize>>,
}

fn soname(i: usize) -> String {
    format!("libs{i}.so.1")
}

fn id(i: usize) -> PackageId {
    PackageId::new(format!("p{i}"), "lib")
}

fn bin_path(pkg: usize, k: usize) -> String {
    format!("/usr/bin/p{pkg}-{k}")
}

fn run(pkgs: &[Pkg], candidates: &BTreeSet<usize>) -> BTreeMap<PackageId, Vec<RemoveBlocker>> {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    for (i, p) in pkgs.iter().enumerate() {
        let mut files = Vec::new();
        for (k, s) in p.libs.iter().enumerate() {
            let path = format!("/usr/lib/p{i}/lib{k}.so.1");
            place_file(rootfs.path(), &path, &build_elf64(Some(&soname(*s)), &[]));
            files.push(regular(&path));
        }
        for (k, needs) in p.bins.iter().enumerate() {
            let needed: Vec<String> = needs.iter().map(|s| soname(*s)).collect();
            let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
            place_file(rootfs.path(), &bin_path(i, k), &build_elf64(None, &needed));
            files.push(regular(&bin_path(i, k)));
        }
        install(&mut state, manifest(&format!("p{i}"), "lib", "1.0", files));
    }
    let set: BTreeSet<PackageId> = candidates.iter().map(|i| id(*i)).collect();
    Scanner::new(rootfs.path(), proc_dir.path()).check_removable_set(&state, &set)
}

fn check_against_model(pkgs: &[Pkg], candidates: &BTreeSet<usize>) {
    let blocked = run(pkgs, candidates);
    let mut want = BTreeSet::new();
    for &c in candidates {
        let provided: BTreeSet<String> = pkgs[c].libs.iter().map(|s| soname(*s)).collect();
        let held = (0..pkgs.len()).filter(|o| !candidates.contains(o)).any(|o| {
            pkgs[o].bins.iter().flatten().any(|s| provided.contains(&soname(*s)))
        });
        if held {
            want.insert(id(c));
        }
        let Some(blockers) = blocked.get(&id(c)) else { continue };
        let mut blamed = BTreeSet::new();
        for blocker in blockers {
            let RemoveBlocker::InstalledBinaryNeeds { binary, soname: s } = blocker else {
                panic!("unexpected blocker for p{c}: {blocker:?}");
            };
            assert!(provided.contains(s), "p{c} blamed for {s}, which it does not provide");
            let real = (0..pkgs.len()).filter(|o| !candidates.contains(o)).any(|o| {
                pkgs[o].bins.iter().enumerate().any(|(k, needs)| {
                    bin_path(o, k) == binary.to_str().unwrap()
                        && needs.iter().any(|n| soname(*n) == *s)
                })
            });
            assert!(real, "p{c} blamed on {binary:?} needing {s}, which no retained binary does");
            blamed.insert(s.clone());
        }
        // Every needed soname is reported, not just the first one found.
        let needed: BTreeSet<String> = (0..pkgs.len())
            .filter(|o| !candidates.contains(o))
            .flat_map(|o| pkgs[o].bins.iter().flatten().map(|s| soname(*s)))
            .filter(|s| provided.contains(s))
            .collect();
        assert_eq!(blamed, needed, "p{c}: every needed soname must be named");
    }
    let got: BTreeSet<PackageId> = blocked.keys().cloned().collect();
    assert_eq!(got, want);
}

fn pkg() -> impl Strategy<Value = Pkg> {
    (
        prop::collection::vec(0..4usize, 0..3),
        prop::collection::vec(prop::collection::vec(0..4usize, 0..3), 0..3),
    )
        .prop_map(|(libs, bins)| Pkg { libs, bins })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn blocked_set_matches_the_dt_needed_model(
        pkgs in prop::collection::vec(pkg(), 1..8),
        mask in prop::collection::vec(any::<bool>(), 8),
    ) {
        let candidates: BTreeSet<usize> = (0..pkgs.len()).filter(|i| mask[*i]).collect();
        check_against_model(&pkgs, &candidates);
    }
}

#[test]
fn a_mixed_set_blocks_only_the_held_candidate() {
    let pkgs = [
        Pkg { libs: vec![0], bins: vec![] },
        Pkg { libs: vec![1], bins: vec![] },
        Pkg { libs: vec![], bins: vec![vec![0]] },
    ];
    let blocked = run(&pkgs, &[0, 1].into());
    assert_eq!(blocked.keys().cloned().collect::<Vec<_>>(), vec![id(0)]);
    check_against_model(&pkgs, &[0, 1].into());
}

#[test]
fn one_retained_binary_needing_two_candidates_blocks_both() {
    let pkgs = [
        Pkg { libs: vec![0], bins: vec![] },
        Pkg { libs: vec![1], bins: vec![] },
        Pkg { libs: vec![], bins: vec![vec![0, 1]] },
    ];
    let blocked = run(&pkgs, &[0, 1].into());
    assert_eq!(blocked.keys().cloned().collect::<Vec<_>>(), vec![id(0), id(1)]);
    check_against_model(&pkgs, &[0, 1].into());
}
