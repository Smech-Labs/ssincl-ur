mod common;
use common::{StubIndex, mk_manifest};

use pkg_format::{Capability, Manifest, ProvideAttrs};

use autobuilder_rebuild::{
    AbiCap, JobId, RecipeName, affected_consumers, diff_abi, propagate,
};

fn with_provides(
    name: &str,
    version: &str,
    caps: Vec<(Capability, ProvideAttrs)>,
) -> Manifest {
    let mut m = mk_manifest(name, version, &[], &[]);
    m.deps.provides = caps.into_iter().collect();
    m
}

fn sha2(version: &str, hash: &str) -> Manifest {
    with_provides(
        "rust-sha2",
        version,
        vec![(
            Capability::rustlib("sha2"),
            ProvideAttrs { abi: Some(hash.into()) },
        )],
    )
}

fn perl(version: &str) -> Manifest {
    with_provides(
        "perl",
        version,
        vec![(Capability::perlapi(version), ProvideAttrs::default())],
    )
}

#[test]
fn rustlib_hash_bump_is_a_removal_and_an_addition() {
    let diff = diff_abi(
        Some(&sha2("0.10.8", "aaaa")),
        &sha2("0.10.9", "bbbb"),
        RecipeName::from("rust-sha2"),
    )
    .unwrap();
    assert_eq!(diff.caps_removed, vec![AbiCap::rustlib("sha2", "aaaa")]);
    assert_eq!(diff.caps_added, vec![AbiCap::rustlib("sha2", "bbbb")]);
}

#[test]
fn rustlib_hash_bump_rebuilds_only_exact_hash_consumers() {
    let mut idx = StubIndex::new();
    idx.insert_caps("rust-hmac/lib", "rust-hmac", &[AbiCap::rustlib("sha2", "aaaa")]);
    idx.insert_caps("rust-pbkdf2/lib", "rust-pbkdf2", &[AbiCap::rustlib("sha2", "bbbb")]);
    idx.insert("libfoo", "libfoo", &["libsha2.so.1"]);
    let jobs = propagate(
        &sha2("0.10.9", "bbbb"),
        &RecipeName::from("rust-sha2"),
        Some(&sha2("0.10.8", "aaaa")),
        &idx,
        JobId::from("job-sha2"),
        1,
        None,
    )
    .unwrap();
    let names: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(names, vec!["rust-hmac"]);
    assert_eq!(jobs[0].cause, "abi-rebuild-of: rust-sha2@0.10.9");
}

#[test]
fn rustlib_same_hash_is_no_break() {
    let mut idx = StubIndex::new();
    idx.insert_caps("rust-hmac/lib", "rust-hmac", &[AbiCap::rustlib("sha2", "aaaa")]);
    let jobs = propagate(
        &sha2("0.10.8", "aaaa"),
        &RecipeName::from("rust-sha2"),
        Some(&sha2("0.10.8", "aaaa")),
        &idx,
        JobId::from("job-sha2"),
        1,
        None,
    )
    .unwrap();
    assert!(jobs.is_empty());
}

#[test]
fn perlapi_bump_rebuilds_modules_on_the_old_interpreter() {
    let diff = diff_abi(
        Some(&perl("5.42.2")),
        &perl("5.44.0"),
        RecipeName::from("perl"),
    )
    .unwrap();
    assert_eq!(diff.caps_removed, vec![AbiCap::perlapi("5.42.2")]);
    assert_eq!(diff.caps_added, vec![AbiCap::perlapi("5.44.0")]);

    let mut idx = StubIndex::new();
    idx.insert_caps("perl-dbi/lib", "perl-dbi", &[AbiCap::perlapi("5.42.2")]);
    idx.insert_caps("perl-new/lib", "perl-new", &[AbiCap::perlapi("5.44.0")]);
    let af = affected_consumers(&diff, &idx);
    let recipes: Vec<&str> = af.recipes.iter().map(|r| r.as_str()).collect();
    assert_eq!(recipes, vec!["perl-dbi"]);
}

#[test]
fn mixed_namespace_break_walks_every_removed_cap() {
    let old = with_provides(
        "mixed",
        "1",
        vec![
            (Capability::soname("libmixed.so.1"), ProvideAttrs::default()),
            (
                Capability::rustlib("mixed"),
                ProvideAttrs { abi: Some("aaaa".into()) },
            ),
        ],
    );
    let new = with_provides(
        "mixed",
        "2",
        vec![
            (Capability::soname("libmixed.so.2"), ProvideAttrs::default()),
            (
                Capability::rustlib("mixed"),
                ProvideAttrs { abi: Some("bbbb".into()) },
            ),
        ],
    );
    let mut idx = StubIndex::new();
    idx.insert("c-user", "c-user", &["libmixed.so.1"]);
    idx.insert_caps("rust-user/lib", "rust-user", &[AbiCap::rustlib("mixed", "aaaa")]);
    let jobs = propagate(
        &new,
        &RecipeName::from("mixed"),
        Some(&old),
        &idx,
        JobId::from("job-mixed"),
        1,
        None,
    )
    .unwrap();
    let names: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(names, vec!["c-user", "rust-user"]);
}
