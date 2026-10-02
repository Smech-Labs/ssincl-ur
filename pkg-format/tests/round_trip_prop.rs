//! `parse(write(m)) == m` over generated manifests, not just the corpus.

use std::collections::BTreeMap;

use pkg_format::{
    Capability, Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest, Meta,
    MultiInstallable, Namespace, PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
    SymlinkEntry,
};
use proptest::prelude::*;

fn hex(len: usize) -> impl Strategy<Value = String> {
    proptest::string::string_regex(&format!("[0-9a-f]{{{len}}}")).unwrap()
}

// Anything printable, including the characters the writer has to escape.
fn text() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r#"[a-zA-Z0-9 ._+@:=#'"\\\[\]{},\u{e9}\u{2603}-]{1,12}"#)
        .unwrap()
}

// For the fields that carry free text: every control character too.
fn raw_text() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r#"([a-z"\\ \u{e9}]|[\u{0}-\u{1f}\u{7f}\u{85}]){1,8}"#).unwrap()
}

fn component() -> impl Strategy<Value = String> {
    text().prop_filter("a whole component may not be . or ..", |c| {
        c != "." && c != ".." && !c.contains('/')
    })
}

fn path() -> impl Strategy<Value = String> {
    proptest::collection::vec(component(), 1..4).prop_map(|c| format!("/{}", c.join("/")))
}

fn entry() -> impl Strategy<Value = FileEntry> {
    let ids = (0u32..70000, 0u32..70000);
    prop_oneof![
        (
            path(),
            0u32..0o10000,
            hex(64),
            0u64..=i64::MAX as u64,
            ids.clone(),
            proptest::option::of((1usize..20).prop_flat_map(|n| hex(2 * n)))
        )
            .prop_map(|(path, mode, sha256, size, (uid, gid), build_id)| {
                FileEntry::Regular(RegularFile {
                    path,
                    mode,
                    sha256,
                    size,
                    uid,
                    gid,
                    build_id,
                })
            }),
        (path(), text(), ids.clone()).prop_map(|(path, target, (uid, gid))| FileEntry::Symlink(
            SymlinkEntry {
                path,
                target,
                uid,
                gid
            }
        )),
        (path(), 0u32..0o10000, ids).prop_map(|(path, mode, (uid, gid))| FileEntry::Directory(
            DirectoryEntry {
                path,
                mode,
                uid,
                gid
            }
        )),
    ]
}

fn namespace() -> impl Strategy<Value = Namespace> {
    proptest::string::string_regex("[a-z][a-z0-9_]{0,8}")
        .unwrap()
        .prop_map(|n| Namespace::new(n).unwrap())
}

fn caps<V: std::fmt::Debug + Clone>(
    value: impl Strategy<Value = V>,
) -> impl Strategy<Value = BTreeMap<Capability, V>> {
    proptest::collection::btree_map(
        (namespace(), raw_text()).prop_map(|(n, c)| Capability::new(n, c)),
        value,
        0..4,
    )
}

fn spdx() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "MIT",
        "GPL-2.0-or-later WITH GCC-exception-3.1",
        "(MIT OR Apache-2.0) AND BSD-3-Clause",
        "LicenseRef-custom.txt",
        "DocumentRef-x:LicenseRef-y",
    ])
    .prop_map(String::from)
}

fn manifest() -> impl Strategy<Value = Manifest> {
    let package = (
        proptest::string::string_regex("[a-z0-9][a-z0-9._+-]{0,12}").unwrap(),
        prop::sample::select(vec![
            "main",
            "bin",
            "lib",
            "lang/en@boldquot",
            "a b/c\u{e9}",
        ]),
        proptest::string::string_regex("[0-9a-z~^+-][0-9a-z.~^+-]{0,9}").unwrap(),
        any::<u32>(),
        prop::sample::select(pkg_format::SUPPORTED_ARCHES.to_vec()),
    )
        .prop_map(|(name, subpkg, version, release, arch)| PackageHeader {
            name,
            subpkg: subpkg.into(),
            version,
            release,
            arch: arch.into(),
        });
    let deps = (
        caps(raw_text()),
        caps(proptest::option::of(raw_text())),
        caps(raw_text()),
    )
        .prop_map(|(requires, provides, conflicts)| Deps {
            requires,
            provides: provides
                .into_iter()
                .map(|(c, abi)| (c, ProvideAttrs { abi }))
                .collect(),
            conflicts,
        });
    let drop_map = || proptest::collection::btree_map(raw_text(), raw_text(), 0..3);
    let drops =
        (drop_map(), drop_map(), drop_map()).prop_map(|(sysusers, tmpfiles, preset)| Drops {
            sysusers,
            tmpfiles,
            preset,
        });
    let license = (
        spdx(),
        proptest::collection::btree_map(path(), spdx(), 0..3),
    )
        .prop_map(|(spdx, files)| License {
            spdx,
            files: files
                .into_iter()
                .map(|(path, spdx)| LicenseFileEntry { path, spdx })
                .collect(),
        });
    let meta = (
        proptest::string::string_regex("[ -~]{0,20}").unwrap(),
        prop::sample::select(vec!["", "https://example.org/x", "http://h"]),
        proptest::string::string_regex("([ -~]|\n){0,30}").unwrap(),
    )
        .prop_map(|(description, homepage, summary)| Meta {
            description,
            homepage: homepage.into(),
            summary,
        });
    let files = proptest::collection::vec(entry(), 0..6).prop_map(|v| {
        let mut by_path = BTreeMap::new();
        for e in v {
            by_path.entry(e.path().to_string()).or_insert(e);
        }
        by_path.into_values().collect::<Vec<_>>()
    });
    (
        package,
        hex(64),
        any::<u64>(),
        deps,
        any::<bool>(),
        drops,
        license,
        meta,
        files,
        hex(64),
        hex(128),
    )
        .prop_map(
            |(
                package,
                sha256,
                size,
                deps,
                enabled,
                drops,
                license,
                meta,
                files,
                public_key,
                value,
            )| {
                Manifest {
                    package,
                    payload: PayloadRef {
                        algorithm: "tar.zst".into(),
                        sha256,
                        size: size >> 1,
                    },
                    deps,
                    multi_installable: MultiInstallable { enabled },
                    drops,
                    license,
                    meta,
                    files,
                    signature: Signature {
                        algorithm: "ed25519".into(),
                        public_key,
                        value,
                    },
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_written_manifest_parses_back_to_itself(m in manifest()) {
        let written = pkg_format::write(&m);
        let parsed = pkg_format::parse(&written);
        prop_assert!(parsed.is_ok(), "{:?}\n{}", parsed, String::from_utf8_lossy(&written));
        let parsed = parsed.unwrap();
        prop_assert_eq!(&parsed, &m);
        prop_assert_eq!(pkg_format::write(&parsed), written.clone());
        prop_assert_eq!(pkg_format::canonical_bytes(&parsed), written);
    }
}
