//! Closure resolution for the `rustlib` namespace (compiled Rust crate
//! libraries). A crate package provides `rustlib:<crate>` with the rustc
//! metadata hash in its `abi` attribute; a consumer requires it at that exact
//! hash. The requires are build-provenance: honored by a build-closure
//! (ResolveMode::Build), skipped by an install/runtime resolution. See
//! docs/design/rustlib-capability.md.

mod common;

use std::collections::BTreeMap;

use common::sel;
use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolveMode, Resolver, Selected};

/// A crate package: subpkg `rustlib`, provides `rustlib:<name>` at `abi`,
/// and requires each `(dep, dep_hash)` in the `rustlib` namespace.
fn crate_pkg(name: &str, version: &str, abi: &str, requires: &[(&str, &str)]) -> Manifest {
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    prov.insert(Capability::rustlib(name), ProvideAttrs { abi: Some(abi.into()) });
    pkg(name, "rustlib", version, requires, prov)
}

/// A Rust tool: subpkg `bin`, requires each `(crate, hash)` in `rustlib`.
fn tool(name: &str, version: &str, requires: &[(&str, &str)]) -> Manifest {
    pkg(name, "bin", version, requires, BTreeMap::new())
}

fn pkg(
    name: &str,
    subpkg: &str,
    version: &str,
    rustlib_requires: &[(&str, &str)],
    provides: BTreeMap<Capability, ProvideAttrs>,
) -> Manifest {
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for (dep, hash) in rustlib_requires {
        req.insert(Capability::rustlib(*dep), (*hash).to_string());
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: common::digest_for(name, subpkg, version, 1),
            size: 0,
        },
        deps: Deps { requires: req, provides, conflicts: BTreeMap::new() },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn resolve(repo: &RepoIndex, want: &str, sub: &str, mode: ResolveMode) -> Result<Vec<Selected>, String> {
    Resolver::from_repo(repo)
        .with_mode(mode)
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new(want, sub)))])
        .map(|c| c.install)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn build_closure_stages_the_linked_crate() {
    let mut repo = RepoIndex::new();
    repo.insert(tool("ca-trust", "1.0", &[("serde", "8e10780bb61636e1")]));
    repo.insert(crate_pkg("serde", "1.0.200", "8e10780bb61636e1", &[]));

    let got = resolve(&repo, "ca-trust", "bin", ResolveMode::Build).expect("resolves");
    assert!(
        got.contains(&sel("serde", "rustlib", "1.0.200")),
        "crate staged for the compile: {got:?}"
    );
}

#[test]
fn install_skips_the_crate_a_binary_links_statically() {
    let mut repo = RepoIndex::new();
    repo.insert(tool("ca-trust", "1.0", &[("serde", "8e10780bb61636e1")]));
    repo.insert(crate_pkg("serde", "1.0.200", "8e10780bb61636e1", &[]));

    // The very same require is inert at install time -- a shipped binary needs
    // no crate at run time -- so ca-trust installs alone even though a
    // provider exists.
    let got = resolve(&repo, "ca-trust", "bin", ResolveMode::Install).expect("resolves");
    assert_eq!(got, vec![sel("ca-trust", "bin", "1.0")]);
}

#[test]
fn build_closure_is_transitive_over_crate_deps() {
    let mut repo = RepoIndex::new();
    repo.insert(tool("ca-trust", "1.0", &[("serde", "aaaa000000000001")]));
    repo.insert(crate_pkg("serde", "1.0.200", "aaaa000000000001", &[("serde_derive", "bbbb000000000002")]));
    repo.insert(crate_pkg("serde_derive", "1.0.200", "bbbb000000000002", &[]));

    let got = resolve(&repo, "ca-trust", "bin", ResolveMode::Build).expect("resolves");
    assert!(got.contains(&sel("serde", "rustlib", "1.0.200")), "direct: {got:?}");
    assert!(
        got.contains(&sel("serde_derive", "rustlib", "1.0.200")),
        "transitive crate dep: {got:?}"
    );
}

#[test]
fn exact_hash_mismatch_fails_the_build_closure() {
    // A crate at the same name+version but a DIFFERENT metadata hash (a rustc
    // epoch or a dep ripple) does not satisfy the consumer's linked hash.
    let mut repo = RepoIndex::new();
    repo.insert(tool("ca-trust", "1.0", &[("serde", "8e10780bb61636e1")]));
    repo.insert(crate_pkg("serde", "1.0.200", "ffffffffffffffff", &[]));

    assert!(
        resolve(&repo, "ca-trust", "bin", ResolveMode::Build).is_err(),
        "obsolete-hash provider must not satisfy an exact-hash rustlib require"
    );
}
