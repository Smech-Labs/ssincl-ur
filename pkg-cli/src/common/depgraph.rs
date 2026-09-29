//! Forward reachability over the installed capability graph.
//!
//! What a selection root explains is not what it names -- it is what it
//! names plus everything that came in behind it. `+xorg` never listed
//! libX11; libX11 is on the machine because xorg-server requires
//! `soname:libX11.so.6` and libX11/lib provides it. Answering "is this row
//! explained" from declared membership alone leaves every such library in
//! the residue, where it reads as unaccounted-for.
//!
//! State-local by construction: the edges come from the installed manifests,
//! never the chain index. The listing must work on a machine with no repo
//! reachable at all.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::Manifest;
use pkg_resolve::PackageId;

/// Capability namespaces that describe a runtime edge. `pkgconfig:` and the
/// other build-time namespaces are deliberately not here: a dev subpkg
/// nothing runtime pulls in is exactly the sort of row the collapse must
/// keep showing.
pub fn is_runtime_namespace(ns: &str) -> bool {
    ns == "soname" || ns == "package"
}

/// Every runtime capability `m` answers: its declared provides plus the
/// `package:name/subpkg` coordinate, which no manifest declares but every
/// `package:` require in `extra_requires` and bin -> data names.
pub fn runtime_provides(m: &Manifest) -> impl Iterator<Item = String> + '_ {
    m.deps
        .provides
        .keys()
        .filter(|c| is_runtime_namespace(c.namespace.as_str()))
        .map(|c| c.to_string())
        .chain(std::iter::once(format!("package:{}/{}", m.package.name, m.package.subpkg)))
}

pub fn runtime_requires(m: &Manifest) -> impl Iterator<Item = String> + '_ {
    m.deps
        .requires
        .keys()
        .filter(|c| is_runtime_namespace(c.namespace.as_str()))
        .map(|c| c.to_string())
}

/// The installed set as a capability graph: who provides what, and who
/// requires what.
///
/// Keyed on the resolver's `name/subpkg` id, so the several manifests a
/// multi-installable name holds share one node. Coverage is a question about
/// a name, not about which of two coexisting kernels answered it.
pub struct DepGraph {
    providers: BTreeMap<String, Vec<PackageId>>,
    requires: BTreeMap<PackageId, Vec<String>>,
}

impl DepGraph {
    pub fn of<'a>(manifests: impl Iterator<Item = (PackageId, &'a Manifest)>) -> Self {
        let mut providers: BTreeMap<String, Vec<PackageId>> = BTreeMap::new();
        let mut requires: BTreeMap<PackageId, Vec<String>> = BTreeMap::new();
        for (id, m) in manifests {
            for c in runtime_provides(m) {
                providers.entry(c).or_default().push(id.clone());
            }
            // extend rather than insert: a multi-installable name holds several
            // manifests under one id, and every one of their edges is real.
            requires.entry(id).or_default().extend(runtime_requires(m));
        }
        DepGraph { providers, requires }
    }

    /// Everything reachable from `seed`, `seed` included.
    ///
    /// Version ranges on the require are ignored and every installed provider
    /// of a capability is followed. The resolver picks one provider; this
    /// picks all of them, which can only over-credit a root -- and
    /// over-crediting hides a row that something on this machine really does
    /// need, where under-crediting would report a needed library as
    /// unexplained. On an installed set the two agree anyway: a capability
    /// with two live providers is the rare case, not the shape.
    /// The direct edges out of `id`: every package providing a capability it
    /// requires, deduplicated, `id` itself dropped.
    ///
    /// The single-hop form of [`reachable`](Self::reachable), and it follows
    /// every provider for the same reason. A self-edge is real in the graph
    /// -- a package can require a capability it also provides -- and means
    /// nothing to a consumer asking what this package depends on.
    pub fn edges(&self, id: &PackageId) -> BTreeSet<PackageId> {
        let mut out = BTreeSet::new();
        for cap in self.requires.get(id).into_iter().flatten() {
            for p in self.providers.get(cap).into_iter().flatten() {
                if p != id {
                    out.insert(p.clone());
                }
            }
        }
        out
    }

    pub fn reachable(&self, seed: &BTreeSet<PackageId>) -> BTreeSet<PackageId> {
        let mut seen = seed.clone();
        let mut queue: Vec<PackageId> = seed.iter().cloned().collect();
        while let Some(id) = queue.pop() {
            for cap in self.requires.get(&id).into_iter().flatten() {
                for p in self.providers.get(cap).into_iter().flatten() {
                    if seen.insert(p.clone()) {
                        queue.push(p.clone());
                    }
                }
            }
        }
        seen
    }
}

#[cfg(test)]
impl DepGraph {
    /// A graph built straight from capability strings, for tests that are
    /// about what reachability *means* rather than about reading it out of a
    /// manifest. The manifest path is covered by this module's own tests.
    pub fn from_edges(edges: &[(&str, &str, &[&str], &[&str])]) -> Self {
        let mut providers: BTreeMap<String, Vec<PackageId>> = BTreeMap::new();
        let mut requires: BTreeMap<PackageId, Vec<String>> = BTreeMap::new();
        for (name, subpkg, provides, reqs) in edges {
            let id = PackageId::new(*name, *subpkg);
            for p in *provides {
                providers.entry((*p).to_string()).or_default().push(id.clone());
            }
            requires
                .entry(id)
                .or_default()
                .extend(reqs.iter().map(|r| (*r).to_string()));
        }
        DepGraph { providers, requires }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges_are_one_hop_and_drop_the_self_edge() {
        let g = DepGraph::from_edges(&[
            ("app", "bin", &[], &["soname:libssl.so.3"]),
            ("openssl", "lib", &["soname:libssl.so.3"], &["soname:libc.so.6"]),
            ("glibc", "lib", &["soname:libc.so.6"], &["soname:libc.so.6"]),
        ]);
        assert_eq!(
            g.edges(&PackageId::new("app", "bin")),
            [PackageId::new("openssl", "lib")].into_iter().collect()
        );
        // One hop only: glibc is reachable from app, but not an edge of it.
        assert!(!g.edges(&PackageId::new("app", "bin")).contains(&PackageId::new("glibc", "lib")));
        // glibc requires what it provides; that is not a dependency.
        assert!(g.edges(&PackageId::new("glibc", "lib")).is_empty());
        // Nothing requires app, and an unknown id has no edges rather than panicking.
        assert!(g.edges(&PackageId::new("nosuch", "bin")).is_empty());
    }
    use pkg_format::{
        Capability, Deps, Drops, License, Manifest, MultiInstallable, Namespace, PackageHeader,
        PayloadRef, ProvideAttrs, Signature,
    };

    fn manifest(name: &str, provides: &[&str], requires: &[&str]) -> (PackageId, Manifest) {
        let cap = |s: &str| {
            let (ns, n) = s.split_once(':').unwrap();
            Capability::new(Namespace::new(ns).unwrap(), n)
        };
        let mut deps = Deps::default();
        for p in provides {
            deps.provides.insert(cap(p), ProvideAttrs::default());
        }
        for r in requires {
            deps.requires.insert(cap(r), "*".into());
        }
        (
            PackageId::new(name, "lib"),
            Manifest {
                meta: Default::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: "lib".into(),
                    version: "1.0".into(),
                    release: 1,
                    arch: "x86_64".into(),
                },
                payload: PayloadRef {
                    algorithm: "tar.zst".into(),
                    sha256: "00".repeat(32),
                    size: 0,
                },
                deps,
                multi_installable: MultiInstallable { enabled: false },
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: Vec::new() },
                files: Vec::new(),
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "00".repeat(32),
                    value: "00".repeat(64),
                },
            },
        )
    }

    fn graph(ms: &[(PackageId, Manifest)]) -> DepGraph {
        DepGraph::of(ms.iter().map(|(id, m)| (id.clone(), m)))
    }

    fn seed(names: &[&str]) -> BTreeSet<PackageId> {
        names.iter().map(|n| PackageId::new(*n, "lib")).collect()
    }

    fn names(ids: &BTreeSet<PackageId>) -> Vec<String> {
        ids.iter().map(|id| id.name.clone()).collect()
    }

    // The libX11 case: the root names xorg-server, and the library it links
    // arrives transitively through libxcb.
    #[test]
    fn reaches_transitively() {
        let ms = vec![
            manifest("xorg-server", &[], &["soname:libX11.so.6"]),
            manifest("libX11", &["soname:libX11.so.6"], &["soname:libxcb.so.1"]),
            manifest("libxcb", &["soname:libxcb.so.1"], &[]),
            manifest("htop", &[], &[]),
        ];
        assert_eq!(names(&graph(&ms).reachable(&seed(&["xorg-server"]))), [
            "libX11", "libxcb", "xorg-server"
        ]);
    }

    #[test]
    fn a_cycle_terminates() {
        let ms = vec![
            manifest("a", &["soname:a.so"], &["soname:b.so"]),
            manifest("b", &["soname:b.so"], &["soname:a.so"]),
        ];
        assert_eq!(names(&graph(&ms).reachable(&seed(&["a"]))), ["a", "b"]);
    }

    // Build-time namespaces are not runtime edges: a dev subpkg reached only
    // through pkgconfig: stays unexplained, which is what keeps it on a row.
    #[test]
    fn build_time_namespaces_are_not_followed() {
        let ms = vec![
            manifest("app", &[], &["pkgconfig:zlib"]),
            manifest("zlib", &["pkgconfig:zlib"], &[]),
        ];
        assert_eq!(names(&graph(&ms).reachable(&seed(&["app"]))), ["app"]);
    }

    #[test]
    fn an_unsatisfied_require_reaches_nothing() {
        let ms = vec![manifest("app", &[], &["soname:libghost.so.1"])];
        assert_eq!(names(&graph(&ms).reachable(&seed(&["app"]))), ["app"]);
    }

    // Both providers are credited rather than one being guessed at.
    #[test]
    fn every_provider_of_a_capability_is_followed() {
        let ms = vec![
            manifest("app", &[], &["package:libc"]),
            manifest("glibc", &["package:libc"], &[]),
            manifest("musl", &["package:libc"], &[]),
        ];
        assert_eq!(names(&graph(&ms).reachable(&seed(&["app"]))), ["app", "glibc", "musl"]);
    }

    #[test]
    fn a_package_coordinate_require_reaches_that_subpkg() {
        let ms = vec![manifest("app", &[], &["package:attr/lib"]), manifest("attr", &[], &[])];
        let g = graph(&ms);
        assert_eq!(names(&g.reachable(&seed(&["app"]))), ["app", "attr"]);
        assert_eq!(g.edges(&PackageId::new("app", "lib")), seed(&["attr"]));
    }

    #[test]
    fn an_empty_seed_reaches_nothing() {
        let ms = vec![manifest("a", &["soname:a.so"], &[])];
        assert!(graph(&ms).reachable(&BTreeSet::new()).is_empty());
    }
}
