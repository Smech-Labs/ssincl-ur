#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, Signature,
};

use autobuilder_rebuild::{
    AbiCap, PackageName, RecipeName, ReverseDepIndex,
};

/// Build a minimal `pkg_format::Manifest` with the given name,
/// version and soname provides. All other fields are stubbed
/// with the smallest legal values needed for diff_abi's purposes.
pub fn mk_manifest(
    name: &str,
    version: &str,
    provides_sonames: &[&str],
    requires_sonames: &[&str],
) -> Manifest {
    let mut provides: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for s in provides_sonames {
        provides.insert(Capability::soname(*s), ProvideAttrs::default());
    }
    let mut requires: BTreeMap<Capability, String> = BTreeMap::new();
    for s in requires_sonames {
        requires.insert(Capability::soname(*s), String::new());
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.to_string(),
            subpkg: "bin".to_string(),
            version: version.to_string(),
            release: 1,
            arch: "x86_64".to_string(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256:
                "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            size: 0,
        },
        deps: Deps {
            requires,
            provides,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License {
            spdx: "MIT".to_string(),
            files: Vec::new(),
        },
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".to_string(),
            public_key: "0".repeat(64),
            value: "0".repeat(128),
        },
    }
}

/// In-memory `ReverseDepIndex` impl for tests. Each entry maps a
/// package to (recipe-name, [sonames-it-requires]).
pub struct StubIndex {
    pub packages: Vec<(PackageName, RecipeName, Vec<AbiCap>)>,
}

impl StubIndex {
    pub fn new() -> Self {
        Self {
            packages: Vec::new(),
        }
    }

    pub fn insert(
        &mut self,
        pkg: &str,
        recipe: &str,
        requires: &[&str],
    ) -> &mut Self {
        let caps = requires
            .iter()
            .map(|s| AbiCap::soname(s))
            .collect::<Vec<_>>();
        self.packages.push((
            PackageName::from(pkg),
            RecipeName::from(recipe),
            caps,
        ));
        self
    }

    pub fn insert_caps(
        &mut self,
        pkg: &str,
        recipe: &str,
        requires: &[AbiCap],
    ) -> &mut Self {
        self.packages.push((
            PackageName::from(pkg),
            RecipeName::from(recipe),
            requires.to_vec(),
        ));
        self
    }
}

impl ReverseDepIndex for StubIndex {
    fn consumers_of(&self, cap: &AbiCap) -> Vec<PackageName> {
        let mut out: BTreeSet<PackageName> = BTreeSet::new();
        for (pkg, _recipe, requires) in &self.packages {
            if requires.contains(cap) {
                out.insert(pkg.clone());
            }
        }
        out.into_iter().collect()
    }

    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName> {
        self.packages
            .iter()
            .find(|(p, _, _)| p == pkg)
            .map(|(_, r, _)| r.clone())
    }
}
