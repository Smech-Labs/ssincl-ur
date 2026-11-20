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

    fn curl_chain() -> RepoIndex {
        let mut index = RepoIndex::new();
        index.insert(m("curl", "dev", &[pc("libidn2"), pc("zlib")], &[pc("libcurl")]));
        index.insert(m("libidn2", "dev", &[pc("libunistring")], &[pc("libidn2")]));
        index.insert(m("libunistring", "dev", &[], &[pc("libunistring")]));
        index.insert(m("zlib", "dev", &[], &[pc("zlib")]));
        index.insert(m("xz", "dev", &[], &[pc("liblzma")]));
        index
    }

    fn names(ids: &[PackageId]) -> Vec<String> {
        ids.iter().map(|id| format!("{}/{}", id.name, id.subpkg)).collect()
    }

    fn reqs(modules: &[&str]) -> Vec<String> {
        modules.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn closure_follows_the_pc_chain_transitively() {
        let got = pkgconfig_closure(curl_chain(), &[], &reqs(&["pkgconfig:libcurl"])).unwrap();
        assert_eq!(names(&got), ["curl/dev", "libidn2/dev", "libunistring/dev", "zlib/dev"]);
    }

    #[test]
    fn closure_stops_at_a_module_already_staged() {
        let staged = vec![m("zlib", "dev", &[], &[pc("zlib")])];
        let got = pkgconfig_closure(curl_chain(), &staged, &reqs(&["pkgconfig:libcurl"])).unwrap();
        assert_eq!(names(&got), ["curl/dev", "libidn2/dev", "libunistring/dev"]);
    }

    #[test]
    fn closure_is_satisfied_by_staged_alone() {
        let staged = vec![m("zlib", "dev", &[], &[pc("zlib")])];
        let got = pkgconfig_closure(RepoIndex::new(), &staged, &reqs(&["pkgconfig:zlib"])).unwrap();
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    fn closure_never_walks_requires_reachable_only_from_staged() {
        let elfutils = m("elfutils", "dev", &[pc("liblzma")], &[pc("libelf")]);
        let mut index = curl_chain();
        index.insert(elfutils.clone());
        let got = pkgconfig_closure(index, &[elfutils], &reqs(&["pkgconfig:zlib"])).unwrap();
        assert_eq!(names(&got), ["zlib/dev"]);
    }

    #[test]
    fn closure_walks_a_reached_staged_providers_requires() {
        let elfutils = m("elfutils", "dev", &[pc("liblzma")], &[pc("libelf")]);
        let mut index = curl_chain();
        index.insert(elfutils.clone());
        let got = pkgconfig_closure(index, &[elfutils], &reqs(&["pkgconfig:libelf"])).unwrap();
        assert_eq!(names(&got), ["xz/dev"]);
    }

    #[test]
    fn closure_follows_non_pkgconfig_requires_of_a_provider() {
        let mut index = RepoIndex::new();
        index.insert(m(
            "libidn2",
            "dev",
            &[Capability::package("libidn2/lib")],
            &[pc("libidn2")],
        ));
        index.insert(m("libidn2", "lib", &[], &[]));
        let got = pkgconfig_closure(index, &[], &reqs(&["pkgconfig:libidn2"])).unwrap();
        assert_eq!(names(&got), ["libidn2/dev", "libidn2/lib"]);
    }

    #[test]
    fn closure_terminates_on_a_pc_cycle() {
        let mut index = RepoIndex::new();
        index.insert(m("a", "dev", &[pc("b")], &[pc("a")]));
        index.insert(m("b", "dev", &[pc("a")], &[pc("b")]));
        let got = pkgconfig_closure(index, &[], &reqs(&["pkgconfig:a"])).unwrap();
        assert_eq!(names(&got), ["a/dev", "b/dev"]);
    }

    #[test]
    fn closure_takes_a_bare_module_as_well_as_a_prefixed_one() {
        let bare = pkgconfig_closure(curl_chain(), &[], &reqs(&["liblzma"])).unwrap();
        let prefixed = pkgconfig_closure(curl_chain(), &[], &reqs(&["pkgconfig:liblzma"])).unwrap();
        assert_eq!(names(&bare), ["xz/dev"]);
        assert_eq!(bare, prefixed);
    }

    #[test]
    fn closure_never_returns_the_synthetic_goal() {
        let got = pkgconfig_closure(curl_chain(), &[], &reqs(&["pkgconfig:zlib"])).unwrap();
        assert!(got.iter().all(|id| id.name != SYNTH_NAME), "{got:?}");
        assert_eq!(names(&got), ["zlib/dev"]);
    }

    #[test]
    fn closure_fails_on_an_unprovided_module_and_names_it() {
        let e = pkgconfig_closure(curl_chain(), &[], &reqs(&["pkgconfig:nope-1.0"])).unwrap_err();
        assert!(matches!(e, Error::PkgconfigClosure(_)), "{e:?}");
        assert!(e.to_string().contains("nope-1.0"), "{e}");
    }

    #[test]
    fn closure_fails_when_a_providers_own_pc_chain_is_broken() {
        let mut index = RepoIndex::new();
        index.insert(m("gtk3", "dev", &[pc("atk")], &[pc("gtk+-3.0")]));
        let e = pkgconfig_closure(index, &[], &reqs(&["pkgconfig:gtk+-3.0"])).unwrap_err();
        assert!(e.to_string().contains("atk"), "{e}");
    }

    #[test]
    fn inherited_output_is_sorted_whatever_the_input_order() {
        let a = m("a", "dev", &[pc("zz"), pc("aa"), pc("mm")], &[]);
        assert_eq!(
            inherited_pkgconfig_reqs(std::slice::from_ref(&a), std::slice::from_ref(&a)),
            vec!["pkgconfig:aa", "pkgconfig:mm", "pkgconfig:zz"]
        );
    }

    #[test]
    fn inherited_does_not_subtract_by_package_name() {
        let gdk = m("gdk-pixbuf", "dev", &[pc("libjpeg")], &[]);
        let jpeg_lib = m("libjpeg-turbo", "lib", &[], &[Capability::soname("libjpeg.so.8")]);
        assert_eq!(
            inherited_pkgconfig_reqs(std::slice::from_ref(&gdk), &[gdk.clone(), jpeg_lib]),
            vec!["pkgconfig:libjpeg"]
        );
    }

    #[test]
    fn synthetic_goal_requires_exactly_the_modules() {
        let g = synthetic_goal(&reqs(&["pkgconfig:a", "b"]));
        let got: Vec<String> = g.deps.requires.keys().map(|c| c.to_string()).collect();
        assert_eq!(got, ["pkgconfig:a", "pkgconfig:b"]);
        assert!(g.deps.provides.is_empty());
        assert_eq!(g.package.name, SYNTH_NAME);
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;
        use std::collections::{BTreeMap, BTreeSet};

        // Package i provides module mi and requires a random set of modules;
        // cycles are allowed. Each module has one provider, so the expected
        // closure is the walk from the wanted modules, minus what is staged:
        // a reached staged provider's own .pc requires are still needed.
        fn graph() -> impl Strategy<Value = (Vec<BTreeSet<usize>>, BTreeSet<usize>, BTreeSet<usize>)> {
            (1usize..10).prop_flat_map(|n| {
                (
                    proptest::collection::vec(proptest::collection::btree_set(0..n, 0..4), n),
                    proptest::collection::btree_set(0..n, 0..n),
                    proptest::collection::btree_set(0..n, 0..n),
                )
            })
        }

        fn pkg(i: usize, req: &BTreeSet<usize>) -> Manifest {
            let r: Vec<Capability> = req.iter().map(|j| pc(&format!("m{j}"))).collect();
            m(&format!("p{i}"), "dev", &r, &[pc(&format!("m{i}"))])
        }

        fn expected(req: &[BTreeSet<usize>], staged: &BTreeSet<usize>, want: &BTreeSet<usize>) -> Vec<PackageId> {
            let mut seen = BTreeSet::new();
            let mut todo: Vec<usize> = want.iter().copied().collect();
            while let Some(i) = todo.pop() {
                if !seen.insert(i) {
                    continue;
                }
                todo.extend(req[i].iter().copied());
            }
            let ids: BTreeSet<PackageId> = seen.difference(staged).map(|i| PackageId::new(format!("p{i}"), "dev")).collect();
            ids.into_iter().collect()
        }

        proptest! {
            #[test]
            fn closure_is_exactly_the_unstaged_pc_walk((req, staged, want) in graph()) {
                let mut index = RepoIndex::new();
                for (i, r) in req.iter().enumerate() {
                    index.insert(pkg(i, r));
                }
                let staged_m: Vec<Manifest> = staged.iter().map(|i| pkg(*i, &req[*i])).collect();
                let modules: Vec<String> = want.iter().map(|i| format!("pkgconfig:m{i}")).collect();
                let got = pkgconfig_closure(index, &staged_m, &modules).unwrap();
                prop_assert_eq!(&got, &expected(&req, &staged, &want));
                let staged_ids: BTreeSet<PackageId> = staged_m.iter().map(PackageId::from_manifest).collect();
                prop_assert!(got.iter().all(|id| !staged_ids.contains(id)));
                let provided: BTreeMap<String, ()> = got
                    .iter()
                    .map(|id| id.name[1..].parse::<usize>().unwrap())
                    .chain(staged.iter().copied())
                    .map(|i| (format!("m{i}"), ()))
                    .collect();
                for id in &got {
                    let i: usize = id.name[1..].parse().unwrap();
                    for j in &req[i] {
                        prop_assert!(provided.contains_key(&format!("m{j}")), "p{} needs m{}", i, j);
                    }
                }
            }

            #[test]
            fn inherited_is_declared_requires_minus_staged_provides(
                (req, staged, declared) in graph()
            ) {
                let declared_m: Vec<Manifest> = declared.iter().map(|i| pkg(*i, &req[*i])).collect();
                let staged_m: Vec<Manifest> = staged.iter().map(|i| pkg(*i, &req[*i])).collect();
                let want: BTreeSet<String> = declared
                    .iter()
                    .flat_map(|i| req[*i].iter().copied())
                    .filter(|j| !staged.contains(j))
                    .map(|j| format!("pkgconfig:m{j}"))
                    .collect();
                prop_assert_eq!(
                    inherited_pkgconfig_reqs(&declared_m, &staged_m),
                    want.into_iter().collect::<Vec<_>>()
                );
            }
        }
    }
}
