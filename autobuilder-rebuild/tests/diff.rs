mod common;
use common::mk_manifest;

use autobuilder_rebuild::{
    AbiDiff, Error, RecipeName, Soname, diff_abi, is_abi_break,
};

#[test]
fn first_build_records_added_sonames_no_break() {
    let candidate = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let diff = diff_abi(None, &candidate, RecipeName::from("libB"), false).unwrap();
    assert_eq!(diff.sonames_added, vec![Soname::from("libB.so.1")]);
    assert!(diff.sonames_removed.is_empty());
    assert_eq!(diff.new_version, "1.0");
    assert_eq!(diff.old_version, "");
    assert!(!is_abi_break(&diff));
}

#[test]
fn unchanged_sonames_no_break() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.1", &["libB.so.1"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert!(diff.sonames_added.is_empty());
    assert!(diff.sonames_removed.is_empty());
    assert!(!is_abi_break(&diff));
}

#[test]
fn added_only_no_break() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest(
        "libB",
        "1.2",
        &["libB.so.1", "libB-extra.so.1"],
        &[],
    );
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert_eq!(diff.sonames_added, vec![Soname::from("libB-extra.so.1")]);
    assert!(diff.sonames_removed.is_empty());
    assert!(!is_abi_break(&diff));
}

#[test]
fn removed_soname_breaks() {
    let previous =
        mk_manifest("libB", "1.0", &["libB.so.1", "libB.so.2"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert_eq!(diff.sonames_removed, vec![Soname::from("libB.so.1")]);
    assert!(diff.sonames_added.is_empty());
    assert!(is_abi_break(&diff));
}

#[test]
fn major_bump_records_both_added_and_removed() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert_eq!(diff.sonames_removed, vec![Soname::from("libB.so.1")]);
    assert_eq!(diff.sonames_added, vec![Soname::from("libB.so.2")]);
    assert!(is_abi_break(&diff));
}

#[test]
fn force_rebuild_consumers_triggers_without_soname_change() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.1", &["libB.so.1"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        true,
    )
    .unwrap();
    assert!(diff.sonames_removed.is_empty());
    assert!(diff.force_rebuild_consumers);
    assert!(is_abi_break(&diff));
}

#[test]
fn package_keys_are_not_misread_as_sonames() {
    // pkg-format encodes package-level deps as "name/subpkg"
    // keys; those must not be treated as sonames.
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let mut candidate = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    candidate
        .deps
        .provides
        .insert(pkg_format::Capability::package("glibc/main"), Default::default());
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert!(diff.sonames_added.is_empty());
    assert!(diff.sonames_removed.is_empty());
}

#[test]
fn name_mismatch_is_an_error() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libC", "1.0", &["libC.so.1"], &[]);
    let err = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap_err();
    assert!(matches!(err, Error::NameMismatch { .. }));
}

#[test]
fn diff_is_deterministic() {
    let previous = mk_manifest(
        "libB",
        "1.0",
        &["libB.so.1", "libC.so.1", "libA.so.1"],
        &[],
    );
    let candidate = mk_manifest("libB", "2.0", &["libQ.so.1", "libA.so.2"], &[]);
    let a = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    let b = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    assert_eq!(a, b);
    // Sorted output.
    let removed: Vec<&str> =
        a.sonames_removed.iter().map(|s| s.as_str()).collect();
    let added: Vec<&str> =
        a.sonames_added.iter().map(|s| s.as_str()).collect();
    assert_eq!(removed, vec!["libA.so.1", "libB.so.1", "libC.so.1"]);
    assert_eq!(added, vec!["libA.so.2", "libQ.so.1"]);
}

#[allow(dead_code)]
fn _unused_diff_type_assertion(_d: AbiDiff) {}
