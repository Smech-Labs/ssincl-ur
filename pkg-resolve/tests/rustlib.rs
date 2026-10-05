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
    // A crate library being compiled stages the crate it links: the requirer
    // itself provides a rustlib capability, so its require is a real link edge
    // (the .rlib the compile needs), not a shipped binary's build provenance.
    let mut repo = RepoIndex::new();
    repo.insert(crate_pkg("consumer", "1.0", "c0c0c0c0c0c0c0c0", &[("serde", "8e10780bb61636e1")]));
    repo.insert(crate_pkg("serde", "1.0.200", "8e10780bb61636e1", &[]));

    let got = resolve(&repo, "consumer", "rustlib", ResolveMode::Build).expect("resolves");
    assert!(
        got.contains(&sel("serde", "rustlib", "1.0.200")),
        "crate staged for the compile: {got:?}"
    );
}

#[test]
fn build_skips_a_shipped_binary_tools_provenance_crates() {
    // A shipped Rust binary is statically linked: its rustlib requires are pure
    // build provenance (rebuild-trigger metadata), never staged into a buildroot
    // that merely runs the tool. Honoring them would force the tool's exact
    // build-time crate abis to be present -- unsatisfiable when the consuming
    // build's overlay carries a different crate version (the cbindgen/indexmap
    // regression: cbindgen from the base, indexmap shadowed by a dev overlay).
    let mut repo = RepoIndex::new();
    repo.insert(tool("cbindgen", "0.29.0", &[("indexmap", "56014fe6b4a6cc9d")]));
    // A different-abi indexmap is present, exactly as a dev overlay would carry.
    repo.insert(crate_pkg("indexmap", "2.13.0", "b403601e9bc06506", &[]));

    let got = resolve(&repo, "cbindgen", "bin", ResolveMode::Build)
        .expect("resolves despite the abi-mismatched crate");
    assert_eq!(
        got,
        vec![sel("cbindgen", "bin", "0.29.0")],
        "the tool installs alone; its statically-linked crates are not staged: {got:?}"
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
    // Staging climbs the crate-library link graph: a compiled consumer stages
    // its dep and its dep's deps. The requirers all provide rustlib, so every
    // hop is a real link edge.
    let mut repo = RepoIndex::new();
    repo.insert(crate_pkg("consumer", "1.0", "c0c0c0c0c0c0c0c0", &[("serde", "aaaa000000000001")]));
    repo.insert(crate_pkg("serde", "1.0.200", "aaaa000000000001", &[("serde_derive", "bbbb000000000002")]));
    repo.insert(crate_pkg("serde_derive", "1.0.200", "bbbb000000000002", &[]));

    let got = resolve(&repo, "consumer", "rustlib", ResolveMode::Build).expect("resolves");
    assert!(got.contains(&sel("serde", "rustlib", "1.0.200")), "direct: {got:?}");
    assert!(
        got.contains(&sel("serde_derive", "rustlib", "1.0.200")),
        "transitive crate dep: {got:?}"
    );
}

#[test]
fn exact_hash_mismatch_fails_the_build_closure() {
    // A crate at the same name+version but a DIFFERENT metadata hash (a rustc
    // epoch or a dep ripple) does not satisfy a compiled consumer's linked hash:
    // the .rlib it must link is unavailable. (For a crate library -- whose
    // requires ARE honored; a shipped binary's provenance requires never fail a
    // buildroot, see build_skips_a_shipped_binary_tools_provenance_crates.)
    let mut repo = RepoIndex::new();
    repo.insert(crate_pkg("consumer", "1.0", "c0c0c0c0c0c0c0c0", &[("serde", "8e10780bb61636e1")]));
    repo.insert(crate_pkg("serde", "1.0.200", "ffffffffffffffff", &[]));

    assert!(
        resolve(&repo, "consumer", "rustlib", ResolveMode::Build).is_err(),
        "obsolete-hash provider must not satisfy an exact-hash rustlib require"
    );
}

/// A crate package whose `rustlib:` provide carries no hash.
fn hashless_crate(name: &str) -> Manifest {
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    prov.insert(Capability::rustlib(name), ProvideAttrs { abi: None });
    pkg(name, "rustlib", "1.0", &[], prov)
}

#[test]
fn a_hashless_provide_does_not_satisfy_an_exact_hash_require() {
    let mut repo = RepoIndex::new();
    repo.insert(hashless_crate("dep"));
    repo.insert(crate_pkg("app", "1.0", "aaaa", &[("dep", "1234abcd")]));
    let err = resolve(&repo, "app", "rustlib", ResolveMode::Build).unwrap_err();
    assert!(err.contains("MissingProvider"), "{err}");
}

#[test]
fn a_hashless_provide_satisfies_an_unconstrained_require() {
    let mut repo = RepoIndex::new();
    repo.insert(hashless_crate("dep"));
    repo.insert(crate_pkg("app", "1.0", "aaaa", &[("dep", "")]));
    let got = resolve(&repo, "app", "rustlib", ResolveMode::Build).unwrap();
    assert!(got.iter().any(|s| s.id == PackageId::new("dep", "rustlib")), "{got:?}");
}

#[test]
fn a_hashless_provide_is_never_matched_on_its_package_version() {
    let mut repo = RepoIndex::new();
    repo.insert(hashless_crate("dep"));
    repo.insert(crate_pkg("app", "1.0", "aaaa", &[("dep", "1.0")]));
    let err = resolve(&repo, "app", "rustlib", ResolveMode::Build).unwrap_err();
    assert!(err.contains("MissingProvider"), "{err}");
}

/// The message that cost an afternoon during the rustc-1.99.0 wave: a
/// re-cut crate leaves its old hash unprovided, and the plain refusal
/// reads as "the crate is gone" when the crate is right there at a new
/// hash. `explain_failure` names what is on offer.
#[test]
fn explain_failure_names_the_hash_a_rehashed_crate_does_provide() {
    let mut repo = RepoIndex::new();
    repo.insert(crate_pkg("adler", "1.0.2", "7f3a11ee22bb33cc", &[]));
    repo.insert(crate_pkg("miniz_oxide", "0.7.4", "aaaa", &[("adler", "5e71c402c1d802ee")]));
    let resolver = Resolver::from_repo(&repo).with_mode(ResolveMode::Build);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("miniz_oxide", "rustlib")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("no installed or candidate package provides 'rustlib:adler'"), "{msg}");
    assert!(msg.contains("IS provided"), "{msg}");
    assert!(msg.contains("adler/rustlib at 7f3a11ee22bb33cc"), "{msg}");
}

/// A capability genuinely nothing provides keeps the bare refusal: the
/// hint must not fire on the case it would mislead.
#[test]
fn explain_failure_adds_no_hint_when_nothing_provides_the_crate_at_all() {
    let mut repo = RepoIndex::new();
    repo.insert(crate_pkg("miniz_oxide", "0.7.4", "aaaa", &[("adler", "5e71c402c1d802ee")]));
    let resolver = Resolver::from_repo(&repo).with_mode(ResolveMode::Build);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("miniz_oxide", "rustlib")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("no installed or candidate package provides 'rustlib:adler'"), "{msg}");
    assert!(!msg.contains("IS provided"), "{msg}");
}

/// A soname floor against a lower interface token takes the same shape --
/// the provider is present, the interface is not what was linked.
#[test]
fn explain_failure_names_the_soname_interface_on_offer() {
    use pkg_format::Namespace;

    let mut lib = pkg("libgpg-error", "lib", "1.50", &[], BTreeMap::new());
    lib.deps.provides.insert(
        Capability::soname("libgpg-error.so.0"),
        ProvideAttrs { abi: Some("32.1".into()) },
    );
    let mut app = pkg("gpgme", "bin", "1.24", &[], BTreeMap::new());
    app.deps.requires.insert(
        Capability::new(Namespace::soname(), "libgpg-error.so.0"),
        ">=42.1".into(),
    );
    let mut repo = RepoIndex::new();
    repo.insert(lib);
    repo.insert(app);
    let resolver = Resolver::from_repo(&repo);
    let err = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new("gpgme", "bin")))])
        .unwrap_err();
    let msg = resolver.explain_failure(&err);
    assert!(msg.contains("libgpg-error/lib at 32.1"), "{msg}");
}
