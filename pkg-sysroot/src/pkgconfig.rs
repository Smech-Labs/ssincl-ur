//! The pkg-config closure of a build sysroot: explicit `pkgconfig:<module>`
//! build-deps plus the `Requires:` of the declared deps' own `.pc` files,
//! resolved in `ResolveMode::SysBuild`. Shared by the farm worker and
//! `pkg build` so both stage the same sysroot. See docs/design/buildroot.md,
//! Axis 4.

use std::collections::BTreeSet;

use pkg_format::{Manifest, Namespace};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolveMode, Resolver, StateView};

use crate::Error;

const PREFIX: &str = "pkgconfig:";
const SYNTH_NAME: &str = "__sysbuild_pkgconfig_root__";

pub fn is_pkgconfig_dep(name: &str) -> bool {
    name.starts_with(PREFIX)
}

/// `pkgconfig:` requires of `declared` that nothing in `staged` provides.
/// `declared` must hold only the recipe's own build deps: an injected tool's
/// `.pc` chain (elfutils/dev -> liblzma) is the leak Build mode prevents.
pub fn inherited_pkgconfig_reqs(declared: &[Manifest], staged: &[Manifest]) -> Vec<String> {
    let ns = Namespace::pkgconfig();
    let provided: BTreeSet<&str> = staged
        .iter()
        .flat_map(|m| m.deps.provides.keys())
        .filter(|c| c.namespace == ns)
        .map(|c| c.name.as_str())
        .collect();
    let out: BTreeSet<String> = declared
        .iter()
        .flat_map(|m| m.deps.requires.keys())
        .filter(|c| c.namespace == ns && !provided.contains(c.name.as_str()))
        .map(|c| format!("{PREFIX}{}", c.name))
        .collect();
    out.into_iter().collect()
}

/// Every package the `pkgconfig:` modules in `reqs` need staged on top of
/// `staged`, following each provider's own `.pc` chain. The requires ride a
/// synthetic goal, so requires reachable only from `staged` are never walked.
/// `index` is consumed because the goal is inserted into it.
pub fn pkgconfig_closure(
    mut index: RepoIndex,
    staged: &[Manifest],
    reqs: &[String],
) -> Result<Vec<PackageId>, Error> {
    if reqs.is_empty() {
        return Ok(Vec::new());
    }
    let synth = synthetic_goal(reqs);
    let goal = Goal::Install(PackageSpec::exact(
        PackageId::new(SYNTH_NAME, synth.package.subpkg.clone()),
        synth.package.version.clone(),
    ));
    index.insert(synth);
    let state = StateView::from_manifests(staged.iter().cloned());
    let resolver = Resolver::from_both(&index, &state).with_mode(ResolveMode::SysBuild);
    let closure = resolver
        .resolve(&[goal])
        .map_err(|e| Error::PkgconfigClosure(resolver.explain_failure(&e)))?;
    let ids: BTreeSet<PackageId> = closure
        .install
        .into_iter()
        .map(|s| s.id)
        .filter(|id| id.name != SYNTH_NAME)
        .collect();
    Ok(ids.into_iter().collect())
}

fn synthetic_goal(reqs: &[String]) -> Manifest {
    use pkg_format::*;
    let requires = reqs
        .iter()
        .map(|r| (Capability::pkgconfig(r.strip_prefix(PREFIX).unwrap_or(r)), String::new()))
        .collect();
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: SYNTH_NAME.into(),
            subpkg: "bin".into(),
            version: "0".into(),
            release: 0,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps {
            requires,
            provides: Default::default(),
            conflicts: Default::default(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Default::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{Capability, ProvideAttrs};

    fn m(name: &str, subpkg: &str, requires: &[Capability], provides: &[Capability]) -> Manifest {
        let mut out = synthetic_goal(&[]);
        out.package.name = name.into();
        out.package.subpkg = subpkg.into();
        out.package.version = "1.0".into();
        out.package.release = 1;
        out.deps.requires = requires.iter().map(|c| (c.clone(), String::new())).collect();
        out.deps.provides = provides
            .iter()
            .map(|c| (c.clone(), ProvideAttrs::default()))
            .collect();
        out
    }

    fn pc(module: &str) -> Capability {
        Capability::pkgconfig(module)
    }

    #[test]
    fn is_pkgconfig_dep_matches_only_the_namespace() {
        assert!(is_pkgconfig_dep("pkgconfig:glib-2.0"));
        assert!(!is_pkgconfig_dep("glib2-devel"));
        assert!(!is_pkgconfig_dep("rust-libc"));
    }

    #[test]
    fn inherited_harvests_only_unstaged_modules() {
        let gdk = m(
            "gdk-pixbuf",
            "dev",
            &[pc("libjpeg"), pc("libtiff-4"), pc("glib-2.0")],
            &[pc("gdk-pixbuf-2.0")],
        );
        let glib = m("glib", "dev", &[], &[pc("glib-2.0")]);
        let staged = vec![gdk.clone(), glib];
        assert_eq!(
            inherited_pkgconfig_reqs(&[gdk], &staged),
            vec!["pkgconfig:libjpeg", "pkgconfig:libtiff-4"]
        );
    }

    #[test]
    fn inherited_is_empty_when_every_module_is_staged() {
        let secret = m("libsecret", "dev", &[pc("libgcrypt")], &[pc("libsecret-1")]);
        let gcrypt = m("libgcrypt", "dev", &[], &[pc("libgcrypt")]);
        assert!(inherited_pkgconfig_reqs(std::slice::from_ref(&secret), &[secret.clone(), gcrypt]).is_empty());
    }

    #[test]
    fn inherited_ignores_undeclared_staged_requires() {
        let elfutils = m("elfutils", "dev", &[pc("liblzma")], &[pc("libelf")]);
        assert!(inherited_pkgconfig_reqs(&[], &[elfutils]).is_empty());
    }

    #[test]
    fn inherited_ignores_other_namespaces_and_dedups() {
        let a = m(
            "cairo",
            "dev",
            &[Capability::soname("libz.so.1"), Capability::package("cairo/lib"), pc("glib-2.0")],
            &[pc("cairo")],
        );
        let b = m("libnotify", "dev", &[pc("glib-2.0")], &[pc("libnotify")]);
        let staged = vec![a.clone(), b.clone()];
        assert_eq!(inherited_pkgconfig_reqs(&[a, b], &staged), vec!["pkgconfig:glib-2.0"]);
    }

    #[test]
    fn closure_is_empty_without_requires() {
        assert!(pkgconfig_closure(RepoIndex::new(), &[], &[]).unwrap().is_empty());
    }

    #[test]
    fn closure_follows_the_pc_chain_and_skips_staged() {
        let mut index = RepoIndex::new();
        index.insert(m("curl", "dev", &[pc("libidn2"), pc("zlib")], &[pc("libcurl")]));
        index.insert(m("libidn2", "dev", &[pc("libunistring")], &[pc("libidn2")]));
        index.insert(m("libunistring", "dev", &[], &[pc("libunistring")]));
        index.insert(m("zlib", "dev", &[], &[pc("zlib")]));
        let staged = vec![m("zlib", "dev", &[], &[pc("zlib")])];
        let got = pkgconfig_closure(index, &staged, &["pkgconfig:libidn2".into()]).unwrap();
        let names: Vec<&str> = got.iter().map(|id| id.name.as_str()).collect();
        assert_eq!(names, vec!["libidn2", "libunistring"]);
    }

    #[test]
    fn closure_fails_on_an_unprovided_module() {
        let e = pkgconfig_closure(RepoIndex::new(), &[], &["pkgconfig:nope".into()]).unwrap_err();
        assert!(matches!(e, Error::PkgconfigClosure(_)), "{e:?}");
    }
}
