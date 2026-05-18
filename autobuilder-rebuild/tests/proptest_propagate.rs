//! Property tests for `propagate`.
//!
//! Generate random (library set, consumer set) worlds. Pick one
//! library and remove one of its sonames -- a synthetic ABI break.
//! Then assert the invariants the spec calls out:
//!
//!   1. No false positives: every emitted job's recipe is one
//!      that produced at least one consumer requiring the
//!      removed soname.
//!   2. No false negatives: every consumer that required the
//!      removed soname has its recipe in the output.
//!   3. Determinism: two runs on the same inputs yield identical
//!      `Vec<RebuildJob>` byte-for-byte.
//!   4. Sortedness: jobs ordered by recipe name; each recipe
//!      appears at most once.

mod common;
use common::{StubIndex, mk_manifest};

use std::collections::BTreeSet;

use autobuilder_rebuild::{JobId, RecipeName, propagate};
use proptest::collection::vec;
use proptest::prelude::*;

/// (library_recipe_name, sonames it provides). Sonames are
/// "lib<idx>.so.<sn>" where idx is the library's position.
type LibraryUniverse = Vec<(String, Vec<String>)>;

/// (consumer_pkg_name, consumer_recipe_name, soname references).
/// References are (lib_idx, sn_idx) into LibraryUniverse.
type ConsumerSet = Vec<(String, String, Vec<(usize, usize)>)>;

fn arb_libraries() -> impl Strategy<Value = LibraryUniverse> {
    (1usize..=6)
        .prop_flat_map(|n| {
            (0..n)
                .map(|i| {
                    vec(1u32..=3, 1..=3).prop_map(move |majors| {
                        let sonames: Vec<String> = majors
                            .into_iter()
                            .map(|m| format!("lib{i}.so.{m}"))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        (format!("lib{i}"), sonames)
                    })
                })
                .collect::<Vec<_>>()
        })
}

fn arb_consumers(
    libs: LibraryUniverse,
) -> impl Strategy<Value = ConsumerSet> {
    let total_sonames: Vec<(usize, usize)> = libs
        .iter()
        .enumerate()
        .flat_map(|(li, (_, snames))| {
            (0..snames.len()).map(move |si| (li, si))
        })
        .collect();
    let n_total = total_sonames.len();
    (0usize..=10).prop_flat_map(move |n_consumers| {
        let total_sonames = total_sonames.clone();
        let n_total = n_total;
        (0..n_consumers)
            .map(move |ci| {
                let total_sonames = total_sonames.clone();
                let max_refs = if n_total == 0 {
                    0
                } else {
                    n_total.min(4)
                };
                vec(0usize..=max_refs.saturating_sub(1).max(0), 0..=max_refs)
                    .prop_map(move |picks| {
                        let mut refs: BTreeSet<(usize, usize)> = BTreeSet::new();
                        for p in picks {
                            if let Some(s) = total_sonames.get(p).copied() {
                                refs.insert(s);
                            }
                        }
                        (
                            format!("consumer{ci}"),
                            format!("recipe-consumer{ci}"),
                            refs.into_iter().collect(),
                        )
                    })
            })
            .collect::<Vec<_>>()
    })
}

/// Build the full world: libraries, consumers, and the (lib_idx,
/// sn_idx) pair to remove as the synthetic ABI break.
fn arb_world() -> impl Strategy<
    Value = (LibraryUniverse, ConsumerSet, (usize, usize)),
> {
    arb_libraries().prop_flat_map(|libs| {
        let libs2 = libs.clone();
        let n_libs = libs.len();
        let n_sonames_per_lib: Vec<usize> =
            libs.iter().map(|(_, s)| s.len()).collect();
        let cons = arb_consumers(libs);
        (Just(libs2), cons, 0usize..n_libs).prop_flat_map(
            move |(libs, cons, lib_pick)| {
                let n = n_sonames_per_lib[lib_pick];
                (Just(libs), Just(cons), Just(lib_pick), 0usize..n)
                    .prop_map(|(libs, cons, lib_pick, sn_pick)| {
                        (libs, cons, (lib_pick, sn_pick))
                    })
            },
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn propagate_correctness((libs, consumers, (lib_idx, sn_idx)) in arb_world()) {
        let (lib_name, lib_sonames) = &libs[lib_idx];
        let removed_soname = lib_sonames[sn_idx].clone();

        // Previous build provides all sonames; candidate drops
        // the picked one.
        let prev_provides: Vec<&str> =
            lib_sonames.iter().map(|s| s.as_str()).collect();
        let cand_provides: Vec<&str> = lib_sonames
            .iter()
            .filter(|s| s.as_str() != removed_soname)
            .map(|s| s.as_str())
            .collect();
        let previous =
            mk_manifest(lib_name, "1.0", &prev_provides, &[]);
        let candidate =
            mk_manifest(lib_name, "2.0", &cand_provides, &[]);

        // Build the index from the consumer set. Each consumer
        // requires its referenced sonames.
        let mut idx = StubIndex::new();
        for (pkg, recipe, refs) in &consumers {
            let req: Vec<String> = refs
                .iter()
                .map(|(li, si)| libs[*li].1[*si].clone())
                .collect();
            let req_refs: Vec<&str> =
                req.iter().map(|s| s.as_str()).collect();
            idx.insert(pkg, recipe, &req_refs);
        }

        // Expected set of consumer-recipes that should rebuild:
        // any consumer that requires the removed soname.
        let mut expected: BTreeSet<String> = BTreeSet::new();
        for (_pkg, recipe, refs) in &consumers {
            for (li, si) in refs {
                if libs[*li].1[*si] == removed_soname {
                    expected.insert(recipe.clone());
                    break;
                }
            }
        }

        let jobs = propagate(
            &candidate,
            &RecipeName::from(lib_name.as_str()),
            Some(&previous),
            false,
            &idx,
            JobId::from("job-x"),
            1,
            None,
        )
        .unwrap();

        let actual: BTreeSet<String> =
            jobs.iter().map(|j| j.recipe.as_str().to_string()).collect();

        // Property 1+2: actual == expected. Combined into one
        // assertion since equality of BTreeSets implies both
        // no-false-positives (subset) and no-false-negatives
        // (superset).
        prop_assert_eq!(&actual, &expected,
            "actual rebuild set does not match expected for removed soname {} from {}",
            removed_soname, lib_name);

        // Property 3: determinism.
        let jobs2 = propagate(
            &candidate,
            &RecipeName::from(lib_name.as_str()),
            Some(&previous),
            false,
            &idx,
            JobId::from("job-x"),
            1,
            None,
        )
        .unwrap();
        prop_assert_eq!(&jobs, &jobs2);

        // Property 4: sortedness + dedup.
        let names: Vec<&str> =
            jobs.iter().map(|j| j.recipe.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        prop_assert_eq!(&names, &sorted);
        let unique: BTreeSet<&&str> = names.iter().collect();
        prop_assert_eq!(unique.len(), names.len());
    }

    #[test]
    fn force_rebuild_covers_every_indexed_recipe(
        (libs, consumers, _pick) in arb_world(),
    ) {
        let (lib_name, lib_sonames) = &libs[0];
        let provides: Vec<&str> =
            lib_sonames.iter().map(|s| s.as_str()).collect();
        let previous =
            mk_manifest(lib_name, "1.0", &provides, &[]);
        let candidate =
            mk_manifest(lib_name, "1.1", &provides, &[]); // no change

        let mut idx = StubIndex::new();
        let mut all_recipes: BTreeSet<String> = BTreeSet::new();
        for (pkg, recipe, refs) in &consumers {
            let req: Vec<String> = refs
                .iter()
                .map(|(li, si)| libs[*li].1[*si].clone())
                .collect();
            let req_refs: Vec<&str> =
                req.iter().map(|s| s.as_str()).collect();
            idx.insert(pkg, recipe, &req_refs);
            all_recipes.insert(recipe.clone());
        }

        let jobs = propagate(
            &candidate,
            &RecipeName::from(lib_name.as_str()),
            Some(&previous),
            true, // force-rebuild
            &idx,
            JobId::from("job-y"),
            1,
            None,
        )
        .unwrap();

        let actual: BTreeSet<String> =
            jobs.iter().map(|j| j.recipe.as_str().to_string()).collect();
        prop_assert_eq!(&actual, &all_recipes,
            "force-rebuild should blast every indexed recipe");
    }
}
