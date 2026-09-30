use std::collections::BTreeMap;
use std::path::Path;

use pkg_format::{
    Capability, Deps, Drops, License, Manifest, Meta, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, Signature,
};

pub fn manifest(
    name: &str,
    subpkg: &str,
    version: &str,
    release: u32,
    provides: &[&str],
    requires: &[&str],
) -> Manifest {
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for s in provides {
        prov.insert(Capability::soname(*s), ProvideAttrs::default());
    }
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for s in requires {
        req.insert(Capability::soname(*s), String::new());
    }
    Manifest {
        meta: Meta::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "0".repeat(64),
            size: 0,
        },
        deps: Deps { requires: req, provides: prov, conflicts: BTreeMap::new() },
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: Vec::new() },
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "9c8084eb4024ab2dc503a3d5b2098095a76fd2093df045dc20ca3073b16ef704".into(),
            value: "84e9f0fdae5a416ccb00c1856d68a2436d1851b2a4d1e0c14a33900fe3786170\
                    db2441e91e635797b2ea41152de5f502fce378bf46eaeef8968335a2e94dbe09"
                .into(),
        },
    }
}

pub fn write_pkg(root: &Path, m: &Manifest) {
    let dir = root
        .join("pkgs")
        .join(&m.package.name)
        .join(&m.package.subpkg)
        .join(&m.package.version)
        .join(m.package.release.to_string())
        .join(&m.package.arch);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), pkg_format::write(m)).unwrap();
}
