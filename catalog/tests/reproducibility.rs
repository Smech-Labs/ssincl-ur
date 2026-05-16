//! Reproducibility: identical inputs produce identical Catalog
//! values. Loading the same on-disk catalog twice in one process
//! must yield equal values.

mod common;

use common::Fixture;

#[test]
fn load_twice_against_same_fixture_returns_equal_values() {
    let fx = Fixture::build();
    let a = catalog::load(fx.root(), &fx.owner_pk, 1).unwrap();
    let b = catalog::load(fx.root(), &fx.owner_pk, 1).unwrap();
    assert_eq!(a, b);
}

#[test]
fn rewriting_catalog_with_whitespace_only_diff_preserves_equality() {
    // Re-serialize with leading and trailing whitespace; re-sign and
    // reload. The Catalog value should compare equal (TOML ignores
    // leading/trailing whitespace at the file level).
    let mut fx = Fixture::build();
    let a = catalog::load(fx.root(), &fx.owner_pk, 1).unwrap();

    let normalized = format!("\n{}\n", fx.catalog_toml.trim_end());
    fx.replace_catalog(normalized);
    let b = catalog::load(fx.root(), &fx.owner_pk, 1).unwrap();
    assert_eq!(a, b);
}
