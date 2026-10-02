//! Surface smoke: the crate links, the public types are reachable,
//! and the simple error paths fire as expected. Real wire tests
//! (extract a payload from a stage repo, check the resulting tree)
//! live alongside the dispatcher's worker integration once
//! sysroot-mount lands; running them here would require checking
//! in a payload fixture, which we don't want to.

use std::fs;
use std::path::PathBuf;

use pkg_sysroot::{AssembleRequest, AssembleSummary, Error, InstalledPackage, assemble};

#[test]
fn assemble_summary_default_is_empty() {
    let s = AssembleSummary::default();
    assert!(s.installed.is_empty());
    assert_eq!(s.bytes_extracted, 0);
}

#[test]
fn installed_package_is_pub() {
    // Just verifying the type exposes all the fields callers need.
    let p = InstalledPackage {
        name: "x".into(),
        subpkg: "bin".into(),
        version: "1.0".into(),
        release: 1,
        arch: "x86_64".into(),
        file_count: 7,
        payload_sha256: "00".repeat(32),
        manifest_sha256: "11".repeat(32),
        origin: PathBuf::from("/stage0"),
    };
    assert_eq!(p.name, "x");
    assert_eq!(p.file_count, 7);
}

#[test]
fn assemble_with_nonexistent_stage_repo_errors_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let absent = tmp.path().join("definitely-not-here");
    let sysroot = tmp.path().join("sysroot");
    let install: Vec<String> = vec!["bash".into()];
    let pins = std::collections::BTreeMap::new();
    let req = AssembleRequest {
        context: pkg_sysroot::Context::Build,
        stage_repos: &[&absent as &std::path::Path],
        install: &install,
        sysroot: &sysroot,
        pins: &pins,
        soft_pins: false,
    };
    let err = assemble(&req).unwrap_err();
    assert!(matches!(err, Error::NotADirectory(_)));
}

#[test]
fn assemble_with_no_packages_creates_empty_sysroot() {
    let tmp = tempfile::tempdir().unwrap();
    // A minimal "stage repo": just an empty pkgs/ dir.
    let stage = tmp.path().join("stage");
    fs::create_dir_all(stage.join("pkgs")).unwrap();
    let sysroot = tmp.path().join("sysroot");
    let install: Vec<String> = Vec::new();
    let pins = std::collections::BTreeMap::new();
    let req = AssembleRequest {
        context: pkg_sysroot::Context::Build,
        stage_repos: &[&stage as &std::path::Path],
        install: &install,
        sysroot: &sysroot,
        pins: &pins,
        soft_pins: false,
    };
    let s = assemble(&req).expect("assemble with empty install set should succeed");
    assert!(s.installed.is_empty());
    assert_eq!(s.bytes_extracted, 0);
    assert!(sysroot.is_dir(), "sysroot must be created even when empty");
}

#[test]
fn assemble_subpkg_syntax_resolves_to_name_slash_subpkg() {
    // No assertion on package lookup here -- just confirm the
    // "name/subpkg" syntax parses to a NotFound (the package
    // doesn't exist in this empty stage), not a "bin" hardcoded
    // default. Surfaces the slash split via the error payload.
    let tmp = tempfile::tempdir().unwrap();
    let stage: PathBuf = tmp.path().join("stage");
    fs::create_dir_all(stage.join("pkgs")).unwrap();
    let sysroot = tmp.path().join("sysroot");
    let install: Vec<String> = vec!["m4/lang".into()];
    let pins = std::collections::BTreeMap::new();
    let req = AssembleRequest {
        context: pkg_sysroot::Context::Build,
        stage_repos: &[&stage as &std::path::Path],
        install: &install,
        sysroot: &sysroot,
        pins: &pins,
        soft_pins: false,
    };
    let err = assemble(&req).unwrap_err();
    assert!(
        matches!(&err, Error::PackageNotFound { name, subpkg, .. } if name == "m4" && subpkg == "lang"),
        "got {err:?}"
    );
}

/// Name-level shadowing: the first repo carrying a name owns every subpkg of
/// it. A subpkg only the lower repo has must NOT be pulled in -- doing so
/// assembles one package from two repos, at two different builds. Both repos
/// here publish `expect 5.45.4-8`, which is the live Base/Common case.
#[test]
fn subpkg_missing_from_the_owning_repo_is_not_taken_from_a_lower_one() {
    let tmp = tempfile::tempdir().unwrap();
    let upper = tmp.path().join("common");
    let lower = tmp.path().join("base");
    // Upper owns the name (ships bin); only the lower ships dev.
    touch_pkg_meta(&upper, "expect", "bin", "5.45.4", 8, "x86_64");
    touch_pkg_meta(&lower, "expect", "bin", "5.45.4", 8, "x86_64");
    touch_pkg_meta(&lower, "expect", "dev", "5.45.4", 8, "noarch");

    let sysroot = tmp.path().join("sysroot");
    let install: Vec<String> = vec!["expect/dev".into()];
    let pins = std::collections::BTreeMap::new();
    let req = AssembleRequest {
        context: pkg_sysroot::Context::Build,
        stage_repos: &[&upper as &std::path::Path, &lower as &std::path::Path],
        install: &install,
        sysroot: &sysroot,
        pins: &pins,
        soft_pins: false,
    };
    let err = assemble(&req).unwrap_err();
    assert!(
        matches!(&err, Error::PackageNotFound { name, subpkg, .. }
                 if name == "expect" && subpkg == "dev"),
        "expect/dev must be shadowed with the rest of the name, got {err:?}"
    );
}

/// Shadowing hides a name the upper repo owns; it does not truncate the
/// chain. A name only the lower repo carries still resolves -- it gets past
/// resolution and fails later, on the placeholder manifest bytes.
#[test]
fn name_only_in_a_lower_repo_still_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let upper = tmp.path().join("common");
    let lower = tmp.path().join("base");
    touch_pkg_meta(&upper, "expect", "bin", "5.45.4", 8, "x86_64");
    touch_pkg_meta(&lower, "openssl", "lib", "3.5.7", 3, "x86_64");

    let sysroot = tmp.path().join("sysroot");
    let install: Vec<String> = vec!["openssl/lib".into()];
    let pins = std::collections::BTreeMap::new();
    let req = AssembleRequest {
        context: pkg_sysroot::Context::Build,
        stage_repos: &[&upper as &std::path::Path, &lower as &std::path::Path],
        install: &install,
        sysroot: &sysroot,
        pins: &pins,
        soft_pins: false,
    };
    let err = assemble(&req).unwrap_err();
    assert!(
        !matches!(&err, Error::PackageNotFound { .. }),
        "openssl/lib is only in the lower repo and must still resolve, got {err:?}"
    );
}

fn touch_pkg_meta(root: &std::path::Path, name: &str, sub: &str, ver: &str, rel: u32, arch: &str) {
    let dir = root
        .join("pkgs")
        .join(name)
        .join(sub)
        .join(ver)
        .join(rel.to_string())
        .join(arch);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("pkg-meta"), b"# placeholder: resolution never gets past this\n").unwrap();
}
