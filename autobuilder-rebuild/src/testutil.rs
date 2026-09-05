use std::collections::BTreeMap;

use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};

pub(crate) fn manifest(
    provides: Vec<(Capability, ProvideAttrs)>,
    requires: Vec<(Capability, String)>,
) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "x".into(),
            subpkg: "lib".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "0".repeat(64),
            size: 0,
        },
        deps: Deps {
            requires: requires.into_iter().collect(),
            provides: provides.into_iter().collect(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "0".repeat(64),
            value: "0".repeat(128),
        },
    }
}

pub(crate) fn soname_manifest(provides: &[&str], requires: &[&str]) -> Manifest {
    manifest(
        provides
            .iter()
            .map(|s| (Capability::soname(*s), ProvideAttrs::default()))
            .collect(),
        requires
            .iter()
            .map(|s| (Capability::soname(*s), String::new()))
            .collect(),
    )
}
