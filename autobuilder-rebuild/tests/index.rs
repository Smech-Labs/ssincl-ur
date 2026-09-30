mod common;
use common::{StubIndex, mk_manifest};

use autobuilder_rebuild::{
    PackageName, RecipeName, AbiCap, ReverseDepIndex, affected_consumers,
    diff_abi,
};

fn libb_major_bump_diff() -> autobuilder_rebuild::AbiDiff {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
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
    )
    .unwrap();
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert!(af.by_cap.is_empty());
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
        .by_cap
        .get(&AbiCap::soname("libB.so.1"))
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
    assert!(af.by_cap.contains_key(&AbiCap::soname("libB.so.1")));
    assert!(af.by_cap.contains_key(&AbiCap::soname("libB-extra.so.1")));
}

#[test]
fn multiple_packages_one_recipe_collapses_to_one_recipe() {
    let diff = libb_major_bump_diff();
    let mut idx = StubIndex::new();
    idx.insert("A/bin", "A", &["libB.so.1"]);
    idx.insert("A/dev", "A", &["libB.so.1"]);
    let af = affected_consumers(&diff, &idx);
    assert_eq!(af.all_packages.len(), 2);
    assert_eq!(af.recipes.len(), 1);
    assert!(af.recipes.contains(&RecipeName::from("A")));
}

struct OrphanIndex(StubIndex);

impl ReverseDepIndex for OrphanIndex {
    fn consumers_of(&self, cap: &AbiCap) -> Vec<PackageName> {
        let mut out = self.0.consumers_of(cap);
        out.push(PackageName::from("orphan/bin"));
        out
    }

    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName> {
        self.0.recipe_of(pkg)
    }
}

#[test]
fn consumer_without_recipe_stays_in_packages_but_not_recipes() {
    let diff = libb_major_bump_diff();
    let mut stub = StubIndex::new();
    stub.insert("A", "A", &["libB.so.1"]);
    let af = affected_consumers(&diff, &OrphanIndex(stub));
    let pkgs: Vec<&str> = af.all_packages.iter().map(|p| p.as_str()).collect();
    assert_eq!(pkgs, vec!["A", "orphan/bin"]);
    let recipes: Vec<&str> = af.recipes.iter().map(|r| r.as_str()).collect();
    assert_eq!(recipes, vec!["A"]);
}
