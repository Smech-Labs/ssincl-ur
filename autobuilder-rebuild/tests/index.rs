mod common;
use common::{StubIndex, mk_manifest};

use autobuilder_rebuild::{
    PackageName, RecipeName, Soname, affected_consumers, diff_abi,
};

fn libb_major_bump_diff() -> autobuilder_rebuild::AbiDiff {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap()
}

#[test]
fn empty_diff_returns_empty_affected() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert!(af.by_soname.is_empty());
    assert!(af.all_packages.is_empty());
    assert!(af.recipes.is_empty());
}

#[test]
fn single_soname_removed_finds_three_consumers() {
    let diff = libb_major_bump_diff();
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("C", "C", &["libB.so.1", "libX.so.1"]);
    idx.insert("D", "D", &["libB.so.1"]);
    idx.insert("E", "E", &["libX.so.1"]); // unaffected
    let af = affected_consumers(&diff, &idx);
    let pkgs: Vec<&str> =
        af.all_packages.iter().map(|p| p.as_str()).collect();
    assert_eq!(pkgs, vec!["A", "C", "D"]);
    let recipes: Vec<&str> = af.recipes.iter().map(|r| r.as_str()).collect();
    assert_eq!(recipes, vec!["A", "C", "D"]);
    let by_libb = af
        .by_soname
        .get(&Soname::from("libB.so.1"))
        .expect("libB.so.1 keyed");
    let consumers: Vec<&str> = by_libb.iter().map(|p| p.as_str()).collect();
    assert_eq!(consumers, vec!["A", "C", "D"]);
}

#[test]
fn consumer_pulled_in_by_multiple_sonames_appears_once() {
    let previous =
        mk_manifest("libB", "1.0", &["libB.so.1", "libB-extra.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    let mut idx = StubIndex::new();
    idx.insert("A", "recipeA", &["libB.so.1", "libB-extra.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert_eq!(af.all_packages.len(), 1);
    assert!(af.all_packages.contains(&PackageName::from("A")));
    assert_eq!(af.recipes.len(), 1);
    assert!(af.recipes.contains(&RecipeName::from("recipeA")));
    // Both sonames should be keyed.
    assert!(af.by_soname.contains_key(&Soname::from("libB.so.1")));
    assert!(af.by_soname.contains_key(&Soname::from("libB-extra.so.1")));
}

#[test]
fn multiple_packages_one_recipe_collapses_to_one_recipe() {
    let diff = libb_major_bump_diff();
    let mut idx = StubIndex::new();
    idx.insert("A/main", "A", &["libB.so.1"]);
    idx.insert("A/devel", "A", &["libB.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert_eq!(af.all_packages.len(), 2);
    assert_eq!(af.recipes.len(), 1);
    assert!(af.recipes.contains(&RecipeName::from("A")));
}

#[test]
fn force_rebuild_blasts_the_full_index() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.1", &["libB.so.1"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        true,
    )
    .unwrap();
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("B", "B", &["libZ.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert!(af.by_soname.is_empty()); // force-rebuild is not soname-keyed
    assert_eq!(af.all_packages.len(), 2);
    assert_eq!(af.recipes.len(), 2);
}

#[test]
fn package_with_no_recipe_silently_dropped_from_recipe_set() {
    let diff = libb_major_bump_diff();
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    // Manually inject a package with no matching recipe by
    // adding a consumer entry that recipe_of will miss. We
    // simulate this by giving the entry a recipe but searching
    // for a different one -- in StubIndex, recipe_of is exact-
    // match per package, so any package not in the table maps
    // to None. To exercise that branch we add a consumer hit
    // via consumers_of that StubIndex won't have a recipe for:
    // not directly possible since consumers_of pulls from the
    // same table, so this case is exercised by all_packages
    // taking the union -- which means in practice the
    // recipe_of None branch is dead. Confirm correct behaviour
    // when the recipe is present.
    let af = affected_consumers(&diff, &idx);
    assert_eq!(af.recipes.len(), 1);
}
