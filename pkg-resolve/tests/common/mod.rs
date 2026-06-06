#![allow(dead_code)]

use std::collections::BTreeMap;

use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};
use pkg_resolve::{PackageId, Selected};

pub fn sel(name: &str, sub: &str, version: &str) -> Selected {
    Selected::new(PackageId::new(name, sub), version)
}

pub fn manifest(
    name: &str,
    sub: &str,
    version: &str,
    requires: &[(&str, &str)],
    provides: &[&str],
    conflicts: &[(&str, &str)],
    multi: bool,
) -> Manifest {
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for (k, v) in requires {
        req.insert(Capability::package(*k), (*v).to_string());
    }
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for k in provides {
        prov.insert(Capability::package(*k), ProvideAttrs::default());
    }
    let mut conf: BTreeMap<Capability, String> = BTreeMap::new();
    for (k, v) in conflicts {
        conf.insert(Capability::package(*k), (*v).to_string());
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: sub.into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps { requires: req, provides: prov, conflicts: conf },
        multi_installable: MultiInstallable { enabled: multi },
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

pub fn simple(name: &str, sub: &str, version: &str) -> Manifest {
    manifest(name, sub, version, &[], &[], &[], false)
}
