use pkg_format::{
    Deps, Drops, FileEntry, License, LicenseFileEntry, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, RegularFile, Signature as MfSignature, SymlinkEntry,
};

pub fn base() -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "gcc".into(),
            subpkg: "lib".into(),
            version: "13.2.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "0".repeat(64),
            size: 12345678,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "GPL-3.0-or-later".into(),
            files: vec![],
        },
        files: vec![],
        signature: MfSignature {
            algorithm: "ed25519".into(),
            public_key: String::new(),
            value: String::new(),
        },
    }
}

pub fn variant(idx: usize) -> Manifest {
    let mut m = base();
    match idx {
        0 => {}
        1 => {
            m.package.name = "glibc".into();
            m.package.subpkg = "bin".into();
            m.package.version = "2.39".into();
        }
        2 => {
            m.payload.algorithm = "tar.gz".into();
            m.payload.size = 1;
            m.payload.sha256 = "f".repeat(64);
        }
        3 => {
            m.deps
                .requires
                .insert(pkg_format::Capability::package("glibc/lib"), ">=2.38".into());
            m.deps
                .requires
                .insert(pkg_format::Capability::package("libzstd/lib"), ">=1.5".into());
            m.deps
                .provides
                .insert(pkg_format::Capability::soname("libgcc_s.so.1"), ProvideAttrs::default());
        }
        4 => {
            m.multi_installable.enabled = true;
        }
        5 => {
            m.drops.sysusers.insert("foo.conf".into(), "u foo - -".into());
            m.drops
                .tmpfiles
                .insert("bar.conf".into(), "d /run/foo 0755 root root -".into());
            m.drops
                .preset
                .insert("baz.preset".into(), "enable foo.service".into());
        }
        6 => {
            m.license.spdx = "MIT AND Apache-2.0".into();
            m.license.files.push(LicenseFileEntry {
                path: "/usr/share/doc/foo/COPYING".into(),
                spdx: "MIT".into(),
            });
        }
        7 => {
            m.files.push(FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libgcc_s.so.1".into(),
                mode: 0o755,
                sha256: "a".repeat(64),
                size: 123456,
                uid: 0,
                gid: 0,
                build_id: None,
            }));
            m.files.push(FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib64/libgcc_s.so".into(),
                target: "libgcc_s.so.1".into(),
                uid: 0,
                gid: 0,
            }));
        }
        8 => {
            m.package.arch = "aarch64".into();
            m.package.release = 42;
        }
        9 => {
            for i in 0..16 {
                m.files.push(FileEntry::Regular(RegularFile {
                    path: format!("/usr/lib64/file{i}.so"),
                    mode: 0o644,
                    sha256: format!("{i:064x}"),
                    size: i as u64 * 1024,
                    uid: 0,
                    gid: 0,
                    build_id: None,
                }));
            }
            m.deps
                .conflicts
                .insert(pkg_format::Capability::package("legacy-pkg/bin"), "<1.0".into());
        }
        10 => {
            m.package.subpkg = "with-special_chars-123".into();
            m.license.files.push(LicenseFileEntry {
                path: "/usr/share/license with spaces".into(),
                spdx: "BSD-3-Clause".into(),
            });
        }
        11 => {
            m.files.push(FileEntry::Regular(RegularFile {
                path: "/usr/bin/tool".into(),
                mode: 0o4755,
                sha256: "b".repeat(64),
                size: 8192,
                uid: 0,
                gid: 0,
                build_id: None,
            }));
        }
        _ => {}
    }
    m
}

pub fn count() -> usize {
    12
}
