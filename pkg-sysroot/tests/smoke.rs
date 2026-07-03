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
