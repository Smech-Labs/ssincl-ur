//! The on-disk index encoding. It is a cache, so the only thing that matters
//! is that what comes back is exactly what went in -- and that anything else
//! comes back as nothing at all.

use pkg_cli::common::index_codec;
use pkg_format::{
    Capability, Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest, Meta,
    MultiInstallable, PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
    SymlinkEntry,
};
use std::collections::BTreeMap;

/// Everything the encoding has a case for, in one manifest: all three file
/// kinds, an optional field present and absent, every capability namespace
/// shape, non-ASCII and escaped text, all three drop tables.
fn kitchen_sink() -> Manifest {
    let mut requires = BTreeMap::new();
    requires.insert(Capability::soname("libc.so.6"), String::new());
    requires.insert(Capability::package("glibc/lib"), ">=2.43".into());
    requires.insert(Capability::interp("/usr/bin/sh"), String::new());
    requires.insert(Capability::perl("XML::Parser"), String::new());
    requires.insert(Capability::pkgconfig("zlib"), String::new());

    let mut provides = BTreeMap::new();
    provides.insert(Capability::soname("libfoo.so.1"), ProvideAttrs::default());
    provides.insert(
        Capability::rustlib("serde"),
        ProvideAttrs { abi: Some("deadbeef".into()) },
    );

    let mut conflicts = BTreeMap::new();
    conflicts.insert(Capability::package("oldfoo/bin"), "<2".into());

    let mut sysusers = BTreeMap::new();
    sysusers.insert("foo.conf".into(), "u foo - - -".into());
    let mut tmpfiles = BTreeMap::new();
    tmpfiles.insert("foo.conf".into(), "d /run/foo 0755 foo foo".into());
    let mut preset = BTreeMap::new();
    preset.insert("50-foo.preset".into(), "enable foo.service".into());

    Manifest {
        package: PackageHeader {
            name: "foo".into(),
            // A locale subpkg with a modifier, since that is the shape that
            // has already caught one bug elsewhere.
            subpkg: "lang/be@latin".into(),
            version: "1.2.3~rc1".into(),
            release: 4_000_000_000,
            arch: "noarch".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "ab".repeat(32),
            size: u64::MAX,
        },
        deps: Deps { requires, provides, conflicts },
        multi_installable: MultiInstallable { enabled: true },
        drops: Drops { sysusers, tmpfiles, preset },
        license: License {
            spdx: "GPL-2.0-or-later AND MIT".into(),
            files: vec![
                LicenseFileEntry { path: "/usr/share/pkg-licenses/foo/COPYING".into(), spdx: "GPL-2.0-only".into() },
                LicenseFileEntry { path: "/usr/share/pkg-licenses/foo/MIT".into(), spdx: "MIT".into() },
            ],
        },
        meta: Meta {
            description: "A package with \"quotes\", a backslash \\, and \u{e9}\u{4e2d}\u{6587}.".into(),
            homepage: "https://example.invalid/foo".into(),
            summary: "line one\nline two\ttabbed\n".into(),
        },
        files: vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/foo".into(),
                mode: 0o4755,
                sha256: "cd".repeat(32),
                size: 123456789,
                uid: 65534,
                gid: 65534,
                build_id: Some("0123456789abcdef".into()),
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libfoo.so.1.2.3".into(),
                mode: 0o644,
                sha256: "ef".repeat(32),
                size: 0,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib64/libfoo.so.1".into(),
                target: "libfoo.so.1.2.3".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/share/locale/be@latin".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
        ],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "01".repeat(32),
            value: "02".repeat(64),
        },
    }
}

fn minimal() -> Manifest {
    Manifest {
        package: PackageHeader {
            name: "bare".into(),
            subpkg: "bin".into(),
            version: "0".into(),
            release: 0,
            arch: "x86_64".into(),
        },
        payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "00".repeat(32), size: 0 },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: Vec::new() },
        meta: Meta::default(),
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

#[test]
fn round_trips_every_field_shape() {
    let want = vec![kitchen_sink(), minimal()];
    let got = index_codec::decode(&index_codec::encode(&want)).expect("decodes");
    assert_eq!(got, want);
}

#[test]
fn an_empty_index_round_trips() {
    let want: Vec<Manifest> = Vec::new();
    assert_eq!(index_codec::decode(&index_codec::encode(&want)).unwrap(), want);
}

#[test]
fn encodes_from_references_too() {
    let m = kitchen_sink();
    let refs = vec![&m];
    assert_eq!(index_codec::encode(&refs), index_codec::encode(&[m]));
}

/// A cache entry is a file on disk, so every way it can be wrong has to be a
/// miss rather than a wrong manifest.
#[test]
fn anything_but_the_exact_bytes_decodes_to_nothing() {
    let good = index_codec::encode(&[kitchen_sink(), minimal()]);
    assert!(index_codec::decode(&good).is_some());

    assert!(index_codec::decode(b"").is_none(), "empty");
    assert!(index_codec::decode(b"not an index at all").is_none(), "wrong magic");

    let mut wrong_version = good.clone();
    wrong_version[8] = wrong_version[8].wrapping_add(1);
    assert!(index_codec::decode(&wrong_version).is_none(), "version");

    let mut trailing = good.clone();
    trailing.push(0);
    assert!(index_codec::decode(&trailing).is_none(), "trailing bytes");

    for cut in 1..good.len() {
        assert!(
            index_codec::decode(&good[..cut]).is_none(),
            "truncated at {cut} decoded to something"
        );
    }
}

/// Length prefixes come from the file, so they must never be trusted to size
/// an allocation or to reach past the end.
#[test]
fn a_lying_length_prefix_is_refused_not_allocated() {
    let mut b = index_codec::encode(&[minimal()]);
    // The manifest count sits right after the 8-byte magic and 2-byte version.
    b[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(index_codec::decode(&b).is_none());
}

/// Every single-byte corruption must be a miss, never a different manifest.
/// Framing alone does not give this -- flipping a bit inside a string turns
/// `bare` into `care` and decodes perfectly -- so it is the body digest being
/// tested here. Exhaustive over a small blob.
#[test]
fn no_single_byte_flip_decodes_to_a_different_index() {
    let want = vec![minimal()];
    let good = index_codec::encode(&want);
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[i] ^= 1 << bit;
            if let Some(got) = index_codec::decode(&bad) {
                assert_eq!(
                    got, want,
                    "byte {i} bit {bit}: decoded to a DIFFERENT index instead of failing"
                );
            }
        }
    }
}

/// The codec against a real repo: encode every head the loader produces,
/// decode it back, and require equality manifest for manifest. Ignored; needs
/// a repo on disk.
///
///   PKG_CLI_SOAK_REPOS=/data/repo/Common:/data/repo/Base \
///     cargo test -p pkg-cli --test index_codec -- --ignored --nocapture
#[test]
#[ignore]
fn soak_a_published_repo() {
    use pkg_cli::common::repo::{self, Facet};

    let roots: Vec<std::path::PathBuf> = std::env::var("PKG_CLI_SOAK_REPOS")
        .expect("set PKG_CLI_SOAK_REPOS")
        .split(':')
        .map(std::path::PathBuf::from)
        .collect();

    let mut total = 0usize;
    for root in &roots {
        for facet in [Facet::Resolve, Facet::Full] {
            let idx = repo::load_current_tiered(root, false, facet)
                .unwrap_or_else(|e| panic!("{}: {e}", root.display()))
                .index;
            let want: Vec<&Manifest> = idx.manifests().collect();
            let t = std::time::Instant::now();
            let bytes = index_codec::encode(&want);
            let encoded = t.elapsed();
            let t = std::time::Instant::now();
            let got = index_codec::decode(&bytes).expect("decodes");
            let decoded = t.elapsed();
            assert_eq!(got.len(), want.len(), "{}: count changed", root.display());
            for (g, w) in got.iter().zip(&want) {
                assert_eq!(&g, w, "{}: manifest changed through the codec", root.display());
            }
            println!(
                "{} {facet:?}: {} manifests, {:.1} MiB, encode {:.3}s decode {:.3}s",
                root.display(),
                want.len(),
                bytes.len() as f64 / 1048576.0,
                encoded.as_secs_f64(),
                decoded.as_secs_f64(),
            );
            total += want.len();
        }
    }
    assert!(total > 0);
}
