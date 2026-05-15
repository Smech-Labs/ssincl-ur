use std::path::Path;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};

pub fn pkg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pkg")
}

pub fn fixture_manifest(name: &str, version: &str) -> Manifest {
    Manifest {
        package: PackageHeader {
            name: name.into(),
            subpkg: "main".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{}/marker", name),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> std::path::PathBuf {
    let bytes = pkg_format::canonical_bytes(m);
    let p = dir.join(format!("{}-{}.toml", m.package.name, m.package.version));
    std::fs::write(&p, bytes).unwrap();
    p
}
