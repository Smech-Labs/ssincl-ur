//! Closure resolution for the `pkgconfig` namespace (the `-sys` crate consumer
//! edge). A dev package that ships `<module>.pc` provides `pkgconfig:<module>`;
//! its `.pc`'s `Requires:` modules become `pkgconfig:<dep>` requires on that
//! same package, so the transitive `.pc` chain resolves. Those requires are
//! build-provenance honored ONLY in the `-sys` build-sysroot pass
//! (ResolveMode::SysBuild): the buildroot runtime-requires closure
//! (ResolveMode::Build) and the install/runtime resolver must skip them. See
//! docs/design/rustlib-capability.md and autobuilder-core::pkgconfig_autodep.

mod common;

use std::collections::BTreeMap;

use common::sel;
use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolveMode, Resolver, Selected};

/// A dev package: subpkg `dev`, provides `pkgconfig:<name>` and requires each
/// listed module in the `pkgconfig` namespace (its `.pc` `Requires:` chain).
fn dev_pkg(name: &str, version: &str, requires: &[&str]) -> Manifest {
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    prov.insert(Capability::pkgconfig(name), ProvideAttrs::default());
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for dep in requires {
        req.insert(Capability::pkgconfig(*dep), String::new());
    }
    pkg(name, "dev", version, req, prov)
}

/// A `-sys` crate consumer: subpkg `rustlib`, requires a top pkgconfig module.
fn sys_consumer(name: &str, version: &str, requires: &[&str]) -> Manifest {
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for dep in requires {
        req.insert(Capability::pkgconfig(*dep), String::new());
    }
    pkg(name, "rustlib", version, req, BTreeMap::new())
}

fn pkg(
    name: &str,
    subpkg: &str,
    version: &str,
    requires: BTreeMap<Capability, String>,
    provides: BTreeMap<Capability, ProvideAttrs>,
) -> Manifest {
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
        deps: Deps { requires, provides, conflicts: BTreeMap::new() },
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
fn sysbuild_stages_the_pc_provider() {
    let mut repo = RepoIndex::new();
    repo.insert(sys_consumer("libz-sys", "1.0", &["zlib"]));
    repo.insert(dev_pkg("zlib", "1.3.2", &[]));

    let got = resolve(&repo, "libz-sys", "rustlib", ResolveMode::SysBuild).expect("resolves");
    assert!(
        got.contains(&sel("zlib", "dev", "1.3.2")),
        "the .pc provider's dev is staged for the -sys compile: {got:?}"
    );
}

#[test]
fn build_and_install_skip_the_pc_provider() {
    let mut repo = RepoIndex::new();
    repo.insert(sys_consumer("libz-sys", "1.0", &["zlib"]));
    repo.insert(dev_pkg("zlib", "1.3.2", &[]));

    // The buildroot runtime-requires closure and the install/runtime resolver
    // both skip pkgconfig requires: the consumer resolves alone even though a
    // provider exists. This is the anti-wedge guard (elfutils/dev ->
    // pkgconfig:liblzma must not leak into the buildroot closure).
    for mode in [ResolveMode::Build, ResolveMode::Install] {
        let got = resolve(&repo, "libz-sys", "rustlib", mode).expect("resolves");
        assert_eq!(got, vec![sel("libz-sys", "rustlib", "1.0")], "{mode:?} must not stage the provider");
    }
}

#[test]
fn sysbuild_walks_the_transitive_pc_chain() {
    // cairo.pc Requires freetype2, fontconfig; freetype2.pc Requires zlib.
    // A -sys crate over cairo stages the whole chain's dev packages.
    let mut repo = RepoIndex::new();
    repo.insert(sys_consumer("cairo-sys", "1.0", &["cairo"]));
    repo.insert(dev_pkg("cairo", "1.18.4", &["freetype2", "fontconfig"]));
    repo.insert(dev_pkg("freetype2", "2.13.3", &["zlib"]));
    repo.insert(dev_pkg("fontconfig", "2.15.0", &[]));
    repo.insert(dev_pkg("zlib", "1.3.2", &[]));

    let got = resolve(&repo, "cairo-sys", "rustlib", ResolveMode::SysBuild).expect("resolves");
    for (name, ver) in [
        ("cairo", "1.18.4"),
        ("freetype2", "2.13.3"),
        ("fontconfig", "2.15.0"),
        ("zlib", "1.3.2"),
    ] {
        assert!(got.contains(&sel(name, "dev", ver)), "chain member {name} staged: {got:?}");
    }
}

#[test]
fn sysbuild_unprovided_module_wedges() {
    // With the consumer edge honored, an unprovided module is a hard failure --
    // this is exactly the state the Common producer-bump wave cleared before
    // the edge could be enabled.
    let mut repo = RepoIndex::new();
    repo.insert(sys_consumer("libfoo-sys", "1.0", &["nonesuch"]));

    assert!(
        resolve(&repo, "libfoo-sys", "rustlib", ResolveMode::SysBuild).is_err(),
        "SysBuild honors pkgconfig: an unprovided module must fail"
    );
}
