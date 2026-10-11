//! Closure resolution for the `interp` namespace (shebang autodep). An
//! interpreter capability is requires-only: it is satisfied by a manifest
//! *shipping* the interpreter file, never by a provides table. See
//! docs/design/autobuilder.md.

mod common;

use std::collections::BTreeMap;

use common::sel;
use pkg_format::{
    Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, RegularFile, Signature,
};
use pkg_resolve::{
    Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, StateView,
};

fn reg(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.to_string(),
        mode: 0o755,
        ..Default::default()
    })
}

/// A manifest with explicit interp-namespace requires and a file list.
fn pkg(name: &str, version: &str, interp_requires: &[&str], files: &[&str]) -> Manifest {
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for k in interp_requires {
        req.insert(Capability::interp(*k), String::new());
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: common::digest_for(name, "bin", version, 1),
            size: 0,
        },
        deps: Deps {
            requires: req,
            provides: BTreeMap::<Capability, ProvideAttrs>::new(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: files.iter().map(|p| reg(p)).collect(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn install(repo: &RepoIndex, want: &str) -> Result<Vec<pkg_resolve::Selected>, String> {
    Resolver::from_repo(repo)
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new(want, "bin")))])
        .map(|c| c.install)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn absolute_shebang_pulls_in_the_interpreter_package() {
    // automake/aclocal is `#!/usr/bin/perl`; perl ships /usr/bin/perl.
    let mut repo = RepoIndex::new();
    repo.insert(pkg("automake", "1.17", &["/usr/bin/perl"], &["/usr/bin/aclocal"]));
    repo.insert(pkg("perl", "5.40", &[], &["/usr/bin/perl"]));

    let got = install(&repo, "automake").expect("resolves");
    assert!(got.contains(&sel("perl", "bin", "5.40")), "perl pulled in: {got:?}");
}

#[test]
fn env_indirection_resolves_by_basename_under_bindir() {
    // `#!/usr/bin/env python3`: env edge + bare python3 edge.
    let mut repo = RepoIndex::new();
    repo.insert(pkg("tool", "1.0", &["/usr/bin/env", "python3"], &["/usr/bin/tool"]));
    repo.insert(pkg("coreutils", "9.5", &[], &["/usr/bin/env"]));
    repo.insert(pkg("python", "3.12", &[], &["/usr/bin/python3"]));

    let got = install(&repo, "tool").expect("resolves");
    assert!(got.contains(&sel("coreutils", "bin", "9.5")), "env -> coreutils: {got:?}");
    assert!(got.contains(&sel("python", "bin", "3.12")), "python3 -> python: {got:?}");
}

#[test]
fn bare_interpreter_outside_bindir_does_not_satisfy() {
    // A data file named `python3` outside a PATH dir is not an interpreter.
    let mut repo = RepoIndex::new();
    repo.insert(pkg("tool", "1.0", &["python3"], &["/usr/bin/tool"]));
    repo.insert(pkg("decoy", "1.0", &[], &["/usr/share/decoy/python3"]));

    assert!(
        install(&repo, "tool").is_err(),
        "a non-bindir basename must not satisfy a bare interp require"
    );
}

#[test]
fn unsatisfied_interpreter_fails_the_closure() {
    let mut repo = RepoIndex::new();
    repo.insert(pkg("automake", "1.17", &["/usr/bin/perl"], &["/usr/bin/aclocal"]));

    assert!(
        install(&repo, "automake").is_err(),
        "no package ships /usr/bin/perl -- closure must fail"
    );
}

#[test]
fn interpreter_shipped_by_self_is_satisfied_without_a_second_package() {
    // bash ships /usr/bin/sh and its scripts shebang it -- no self-elision
    // needed; the manifest's own file entry satisfies the require.
    let mut repo = RepoIndex::new();
    repo.insert(pkg("bash", "5.2", &["/usr/bin/sh"], &["/usr/bin/sh", "/usr/bin/bashbug"]));

    let got = install(&repo, "bash").expect("self-satisfied");
    assert_eq!(got, vec![sel("bash", "bin", "5.2")]);
}

#[test]
fn removing_the_interpreter_package_is_blocked_by_its_script_user() {
    let state = StateView::from_manifests([
        pkg("automake", "1.17", &["/usr/bin/perl"], &["/usr/bin/aclocal"]),
        pkg("perl", "5.40", &[], &["/usr/bin/perl"]),
    ]);
    let err = Resolver::from_state(&state)
        .resolve(&[Goal::Remove(PackageId::new("perl", "bin"))])
        .unwrap_err();
    match err {
        ResolutionError::DependentBlocksRemoval { being_removed, dependent, .. } => {
            assert_eq!(being_removed, PackageId::new("perl", "bin"));
            assert_eq!(dependent, PackageId::new("automake", "bin"));
        }
        other => panic!("expected DependentBlocksRemoval, got {other:?}"),
    }
}
