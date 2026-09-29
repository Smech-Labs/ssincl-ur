#![allow(dead_code)]

pub mod graph;

use std::collections::BTreeMap;

use pkg_format::{
    Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};
use pkg_resolve::{PackageId, Selected};

/// A distinct payload digest per (name, sub, version, release). Selected now
/// keys identity on content, so fixtures must not share one hardcoded sha or
/// every fixture package collapses into a single artifact.
pub fn digest_for(name: &str, sub: &str, version: &str, release: u32) -> String {
    let label = format!("{name}/{sub}@{version}-{release}");
    let mut out: String = label.bytes().map(|b| format!("{b:02x}")).collect();
    out.truncate(64);
    while out.len() < 64 {
        out.push('0');
    }
    out
}

pub fn sel(name: &str, sub: &str, version: &str) -> Selected {
    Selected::new(
        PackageId::new(name, sub),
        version,
        1,
        digest_for(name, sub, version, 1),
    )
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
            sha256: digest_for(name, sub, version, 1),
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

/// A manifest with an explicit release and payload digest, for fixtures that
/// need two distinct builds sharing one N-V-R (the same package published by
/// two repos in a consume stack) or one digest spanning two releases (a
/// release bump that reproduced identical bytes).
pub fn build_at(
    name: &str,
    sub: &str,
    version: &str,
    release: u32,
    digest: &str,
) -> Manifest {
    let mut m = manifest(name, sub, version, &[], &[], &[], false);
    m.package.release = release;
    m.payload.sha256 = digest.into();
    m
}
