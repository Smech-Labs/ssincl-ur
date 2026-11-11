//! The published resolution index format. It is hash-pinned in signed
//! metadata and fetched by every client, so two things matter beyond a clean
//! round trip: identical input must give byte-identical output, and anything
//! that is not exactly the bytes we wrote must decode to nothing.

use pkg_format::index;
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
            // Deliberately NOT u64::MAX: this fixture also goes through
            // write -> parse, and TOML integers are i64, so a payload size
            // above i64::MAX writes but will not parse back. See
            // `extreme_integers_survive_the_codec` for the codec's own range.
            size: i64::MAX as u64,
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
        // Schema-valid: this fixture also goes through write -> parse, and
        // [meta].description is single-line printable ASCII by rule. The
        // codec's own tolerance for exotic bytes is covered separately.
        meta: Meta {
            description: "A package with \"quotes\" and a backslash \\.".into(),
            homepage: "https://example.invalid/foo".into(),
            summary: "line one\nline two, newlines allowed here\n".into(),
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
    assert_eq!(index::decode(&index::encode(&want)).expect("decodes"), want);
}

#[test]
fn an_empty_index_round_trips() {
    let want: Vec<Manifest> = Vec::new();
    assert_eq!(index::decode(&index::encode(&want)).unwrap(), want);
}

/// The artifact is hash-pinned, so the same current set has to produce the
/// same bytes -- otherwise every roll churns the hash and every client
/// re-fetches an index that did not change.
#[test]
fn identical_input_gives_identical_bytes() {
    let a = vec![kitchen_sink(), minimal()];
    let b = vec![kitchen_sink(), minimal()];
    assert_eq!(index::encode(&a), index::encode(&b));
}

/// Order is the caller's and encode must not quietly impose one: a client
/// cache stores its own build order, and re-ordering a candidate list is a
/// behaviour change.
#[test]
fn order_is_preserved_not_imposed() {
    let (a, b) = (kitchen_sink(), minimal());
    let one = index::decode(&index::encode(&[a.clone(), b.clone()])).unwrap();
    let two = index::decode(&index::encode(&[b.clone(), a.clone()])).unwrap();
    assert_eq!(one, vec![a.clone(), b.clone()]);
    assert_eq!(two, vec![b, a]);
}

/// What a publisher must call first, so its bytes are a pure function of the
/// set rather than of the order it happened to walk in.
#[test]
fn canonical_order_is_independent_of_input_order() {
    let mut ms = vec![kitchen_sink(), minimal()];
    index::canonical_order(&mut ms);
    let mut reversed = vec![minimal(), kitchen_sink()];
    index::canonical_order(&mut reversed);
    assert_eq!(index::encode(&ms), index::encode(&reversed));
    let names: Vec<&str> = ms.iter().map(|m| m.package.name.as_str()).collect();
    assert_eq!(names, vec!["bare", "foo"]);
}

/// It has to be the order a client walking `targets.json` builds, not merely
/// *a* deterministic order: TUF target maps are keyed by the target-key
/// string, so a client iterating them inserts in byte order. Sorting by the
/// component tuple would put release 9 after 10.
#[test]
fn canonical_order_is_target_key_order() {
    let coords = [
        ("pkg", "bin", "1.0", 9u32, "x86_64"),
        ("pkg", "bin", "1.0", 10, "x86_64"),
        ("pkg", "lang/de", "1.0", 1, "noarch"),
        ("pkg", "bin", "1.0", 1, "noarch"),
        ("apkg", "bin", "1.0", 1, "x86_64"),
    ];
    let mut ms: Vec<Manifest> = coords
        .iter()
        .map(|(n, s, v, r, a)| {
            let mut m = minimal();
            m.package.name = (*n).into();
            m.package.subpkg = (*s).into();
            m.package.version = (*v).into();
            m.package.release = *r;
            m.package.arch = (*a).into();
            m
        })
        .collect();
    index::canonical_order(&mut ms);

    let mut want: Vec<String> = coords
        .iter()
        .map(|(n, s, v, r, a)| repo_layout::pkgs_target_key(n, s, v, u64::from(*r), a).unwrap())
        .collect();
    want.sort();
    let got: Vec<String> = ms
        .iter()
        .map(|m| {
            repo_layout::pkgs_target_key(
                &m.package.name,
                &m.package.subpkg,
                &m.package.version,
                m.package.release.into(),
                &m.package.arch,
            )
            .unwrap()
        })
        .collect();
    assert_eq!(got, want);
}

/// The codec carries bytes, not a schema: it must round-trip strings the
/// manifest validator would reject, because it is also the on-disk form of a
/// client cache and must never be the thing that changes a value.
#[test]
fn exotic_strings_survive_the_codec() {
    let mut m = minimal();
    m.meta.description = "non-ascii \u{e9} \u{4e2d}\u{6587}, newline\n, tab\t, nul\u{0}".into();
    m.license.spdx = "\u{1f600} not a licence".into();
    m.files = vec![FileEntry::Symlink(SymlinkEntry {
        path: "/usr/share/odd/a\"b\\c".into(),
        target: "\u{c5}\u{a8}".into(),
        uid: 0,
        gid: 0,
    })];
    assert_eq!(index::decode(&index::encode(&[m.clone()])).unwrap(), vec![m]);
}

/// The codec is not TOML and has no i64 ceiling; it must carry the full range
/// of the types it encodes even where `canonical_bytes` could not express it.
#[test]
fn extreme_integers_survive_the_codec() {
    let mut m = minimal();
    m.payload.size = u64::MAX;
    m.package.release = u32::MAX;
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/bin/big".into(),
        mode: 0o7777,
        sha256: "ff".repeat(32),
        size: u64::MAX,
        uid: u32::MAX,
        gid: u32::MAX,
        build_id: None,
    })];
    assert_eq!(index::decode(&index::encode(&[m.clone()])).unwrap(), vec![m]);
}

#[test]
fn encodes_from_references_too() {
    let m = kitchen_sink();
    assert_eq!(index::encode(&[&m]), index::encode(std::slice::from_ref(&m)));
}

#[test]
fn compression_earns_its_place() {
    // 200 near-identical manifests, which is what a repo looks like.
    let ms: Vec<Manifest> = (0..200)
        .map(|i| {
            let mut m = kitchen_sink();
            m.package.name = format!("pkg{i:04}");
            m
        })
        .collect();
    let encoded = index::encode(&ms);
    let raw: usize = ms.len() * 2000;
    assert!(
        encoded.len() * 4 < raw,
        "expected the frame to be well under a quarter of the raw size, got {}",
        encoded.len()
    );
    assert_eq!(index::decode(&encoded).unwrap(), ms);
}

/// The whole point of the facet: a published entry keeps what resolution
/// reads and drops the bulk.
#[test]
fn the_facet_keeps_interp_paths_and_drops_the_rest() {
    let mut m = kitchen_sink();
    m.deps.provides.clear();
    let bytes = pkg_format::write(&m);
    let entry = index::facet(&bytes).expect("facet");
    let kept: Vec<&str> = entry.files.iter().map(FileEntry::path).collect();
    assert_eq!(kept, vec!["/usr/bin/foo"]);
    // And everything outside [[files]] is untouched.
    let mut want = m.clone();
    want.files = entry.files.clone();
    assert_eq!(entry, want);
}

#[test]
fn retains_file_is_the_canonical_path_dirs_only() {
    assert!(index::retains_file("/usr/bin/python3"));
    assert!(index::retains_file("/usr/sbin/nologin"));
    assert!(!index::retains_file("/usr/bin/nested/thing"));
    assert!(!index::retains_file("/usr/libexec/helper"));
    assert!(!index::retains_file("/opt/thing/bin/lua"));
}

/// A soname realname is retained whatever `retains_file` says, because
/// dropping it makes a provider look bare and a bare provider satisfies any
/// interface floor -- a silent yes rather than a loud no.
#[test]
fn the_facet_keeps_a_soname_realname_outside_the_bindirs() {
    let m = kitchen_sink();
    assert!(m.deps.provides.contains_key(&Capability::soname("libfoo.so.1")));
    let entry = index::facet(&pkg_format::write(&m)).expect("facet");
    assert_eq!(
        pkg_format::provided_abi_token(&entry, "libfoo.so.1"),
        pkg_format::provided_abi_token(&m, "libfoo.so.1")
    );
    assert!(entry.files.iter().any(|f| f.path() == "/usr/lib64/libfoo.so.1.2.3"));
}

#[test]
fn anything_but_the_exact_bytes_decodes_to_nothing() {
    let good = index::encode(&[kitchen_sink(), minimal()]);
    assert!(index::decode(&good).is_some());

    assert!(index::decode(b"").is_none(), "empty");
    assert!(index::decode(b"not an index at all, really not").is_none(), "wrong magic");

    let mut wrong_version = good.clone();
    wrong_version[8] = wrong_version[8].wrapping_add(1);
    assert!(index::decode(&wrong_version).is_none(), "version");

    let mut trailing = good.clone();
    trailing.push(0);
    assert!(index::decode(&trailing).is_none(), "trailing bytes");

    for cut in 1..good.len() {
        assert!(index::decode(&good[..cut]).is_none(), "truncated at {cut}");
    }
}

/// A compressed frame hides corruption from the framing, so the digest is the
/// only thing standing between a flipped bit and a different valid manifest.
#[test]
fn no_single_byte_flip_decodes_to_a_different_index() {
    let want = vec![minimal()];
    let good = index::encode(&want);
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[i] ^= 1 << bit;
            if let Some(got) = index::decode(&bad) {
                assert_eq!(got, want, "byte {i} bit {bit}: decoded to a DIFFERENT index");
            }
        }
    }
}

/// A count out of the file must not be trusted to size an allocation. Uses
/// the stored frame so the count is at a known offset: magic (8) + version
/// (2) + frame (1).
#[test]
fn a_lying_length_prefix_is_refused_not_allocated() {
    let good = index::encode_uncompressed(&[minimal()]);
    let mut body = good[..good.len() - 32].to_vec();
    assert_eq!(&body[11..15], &1u32.to_le_bytes(), "count is where we think");
    body[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&body);
    body.extend_from_slice(&digest);
    assert!(index::decode(&body).is_none());
}

/// Both frames are readable without being told which, and a cache that skips
/// compression gets the same manifests back as the wire form.
#[test]
fn either_frame_decodes() {
    let want = vec![kitchen_sink(), minimal()];
    let wire = index::encode(&want);
    let cache = index::encode_uncompressed(&want);
    assert_ne!(wire, cache, "the frames should differ");
    assert!(wire.len() < cache.len(), "the wire form should be the smaller one");
    assert_eq!(index::decode(&wire).unwrap(), want);
    assert_eq!(index::decode(&cache).unwrap(), want);
}

/// An unknown frame is a miss, not a panic or a guess -- not even when its
/// body would inflate as zstd.
#[test]
fn an_unknown_frame_is_refused() {
    for good in [index::encode_uncompressed(&[minimal()]), index::encode(&[minimal()])] {
        let mut body = good[..good.len() - 32].to_vec();
        body[10] = 9;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&body);
        body.extend_from_slice(&digest);
        assert!(index::decode(&body).is_none());
    }
}

/// The published format against a real repo: build the index the publisher
/// would, and require it to decode back manifest for manifest -- plus report
/// what a client would actually download. Ignored; needs a repo on disk.
///
///   PKG_FORMAT_SOAK_REPO=/data/repo/Common \
///     cargo test -p pkg-format --test index -- --ignored --nocapture
#[test]
#[ignore]
fn soak_a_published_repo() {
    use std::path::PathBuf;

    let root = PathBuf::from(std::env::var("PKG_FORMAT_SOAK_REPO").expect("PKG_FORMAT_SOAK_REPO"));
    let targets: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("metadata/targets.json")).unwrap()).unwrap();
    let keys: Vec<String> = targets["signed"]["targets"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta"))
        .cloned()
        .collect();

    let mut raw = 0u64;
    let mut entries = Vec::new();
    for k in &keys {
        let Ok(bytes) = std::fs::read(root.join(k)) else { continue };
        raw += bytes.len() as u64;
        match index::facet(&bytes) {
            Ok(m) => entries.push(m),
            Err(e) => panic!("{k}: {e}"),
        }
    }
    index::canonical_order(&mut entries);

    let t = std::time::Instant::now();
    let blob = index::encode(&entries);
    let encoded = t.elapsed();
    let t = std::time::Instant::now();
    let back = index::decode(&blob).expect("decodes");
    let decoded = t.elapsed();
    assert_eq!(back, entries, "the index changed through the codec");

    // Determinism is what lets the artifact be hash-pinned.
    assert_eq!(index::encode(&entries), blob, "encoding is not deterministic");

    println!(
        "{} manifests: {:.1} MiB of pkg-meta -> {:.2} MiB index ({:.1}x), \
         encode {:.2}s decode {:.3}s",
        entries.len(),
        raw as f64 / 1048576.0,
        blob.len() as f64 / 1048576.0,
        raw as f64 / blob.len() as f64,
        encoded.as_secs_f64(),
        decoded.as_secs_f64(),
    );
    assert!(!entries.is_empty());
}
#[test]
#[ignore]
fn soak_zstd_levels() {
    use std::path::PathBuf;
    let root = PathBuf::from(std::env::var("PKG_FORMAT_SOAK_REPO").expect("PKG_FORMAT_SOAK_REPO"));
    let targets: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("metadata/targets.json")).unwrap()).unwrap();
    let keys: Vec<String> = targets["signed"]["targets"].as_object().unwrap().keys()
        .filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta")).cloned().collect();
    let mut entries = Vec::new();
    for k in &keys {
        if let Ok(b) = std::fs::read(root.join(k)) {
            if let Ok(m) = index::facet(&b) { entries.push(m); }
        }
    }
    index::canonical_order(&mut entries);
    let raw = index::encode_uncompressed(&entries);
    println!("uncompressed {:.2} MiB, {} manifests", raw.len() as f64 / 1048576.0, entries.len());
    for lvl in [1, 3, 6, 9, 12, 19] {
        let t = std::time::Instant::now();
        let z = zstd::encode_all(&raw[..], lvl).unwrap();
        let enc = t.elapsed();
        let t = std::time::Instant::now();
        let _ = zstd::decode_all(&z[..]).unwrap();
        println!("  -{lvl:<2}  {:.2} MiB  encode {:.2}s  decode {:.3}s",
            z.len() as f64 / 1048576.0, enc.as_secs_f64(), t.elapsed().as_secs_f64());
    }
}

#[test]
fn v2_round_trips_every_field_shape_in_order() {
    let want = vec![kitchen_sink(), minimal()];
    for bytes in [index::encode_v2(&want), index::encode_v2_uncompressed(&want)] {
        let got = index::decode_v2(&bytes).expect("decodes");
        assert_eq!(got.manifests, want);
        assert!(got.stubs.is_empty());
    }
    let reversed: Vec<Manifest> = want.iter().rev().cloned().collect();
    assert_eq!(index::decode_v2(&index::encode_v2(&reversed)).unwrap().manifests, reversed);
}

#[test]
fn v2_is_byte_identical_for_identical_input() {
    assert_eq!(index::encode_v2(&[kitchen_sink(), minimal()]), index::encode_v2(&[kitchen_sink(), minimal()]));
}

// A client picks the container by target name; a blob of the other version
// must never be read as this one.
#[test]
fn the_containers_never_read_each_other() {
    let ms = [kitchen_sink(), minimal()];
    assert!(index::decode(&index::encode_v2(&ms)).is_none());
    assert!(index::decode_v2(&index::encode(&ms)).is_none());
    assert!(index::decode(&index::encode_v2_uncompressed(&ms)).is_none());
    assert!(index::decode_v2(&index::encode_uncompressed(&ms)).is_none());
}

#[test]
fn anything_but_the_exact_v2_bytes_decodes_to_nothing() {
    let good = index::encode_v2(&[kitchen_sink(), minimal()]);
    assert!(index::decode_v2(&good).is_some());
    assert!(index::decode_v2(b"").is_none());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(index::decode_v2(&trailing).is_none(), "trailing bytes");
    for cut in 1..good.len() {
        assert!(index::decode_v2(&good[..cut]).is_none(), "truncated at {cut}");
    }
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 1;
    assert!(index::decode_v2(&flipped).is_none(), "bit flip");
}
