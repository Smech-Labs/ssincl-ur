use pkg_format::{
    Capability, Deps, DirectoryEntry, Drops, FileEntry, License, LicenseFileEntry, Manifest,
    MultiInstallable, Namespace, PackageHeader, PayloadRef, ProvideAttrs, RegularFile, Signature,
    SymlinkEntry,
};
use std::collections::BTreeMap;

fn sample_manifest() -> Manifest {
    let mut requires = BTreeMap::new();
    requires.insert(Capability::package("glibc/lib"), ">=2.38".into());
    requires.insert(Capability::package("libzstd/lib"), ">=1.5".into());

    let mut provides = BTreeMap::new();
    provides.insert(Capability::soname("libgcc_s.so.1"), ProvideAttrs::default());
    provides.insert(Capability::soname("libstdc++.so.6"), ProvideAttrs::default());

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
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            size: 12345678,
        },
        deps: Deps {
            requires,
            provides,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "GPL-3.0-or-later WITH GCC-exception-3.1".into(),
            files: vec![LicenseFileEntry {
                path: "/usr/lib64/libgcc_s.so.1".into(),
                spdx: "GPL-3.0-or-later WITH GCC-exception-3.1".into(),
            }],
        },
        files: vec![
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib64/libgcc_s.so".into(),
                target: "libgcc_s.so.1".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libgcc_s.so.1".into(),
                mode: 0o755,
                sha256: "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999"
                    .into(),
                size: 123456,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/share/doc/libgcc".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
        ],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "0011223344556677889900112233445566778899001122334455667788990011"
                .into(),
            value: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into(),
        },
    }
}

#[test]
fn round_trip_constructed_manifest() {
    let m = sample_manifest();
    let bytes = pkg_format::write(&m);
    let parsed = pkg_format::parse(&bytes).expect("parses");
    assert_eq!(m, parsed);
}

#[test]
fn write_is_byte_idempotent() {
    let m = sample_manifest();
    let a = pkg_format::write(&m);
    let parsed = pkg_format::parse(&a).expect("parses");
    let b = pkg_format::write(&parsed);
    assert_eq!(a, b);
}

#[test]
fn canonical_bytes_equal_write() {
    let m = sample_manifest();
    assert_eq!(pkg_format::write(&m), pkg_format::canonical_bytes(&m));
}

#[test]
fn parse_rejects_non_utf8() {
    let bad = b"\xff\xff\xff".to_vec();
    let err = pkg_format::parse(&bad).expect_err("must fail");
    assert!(err.to_string().contains("UTF-8"), "got: {err}");
}

#[test]
fn special_characters_are_escaped_in_strings() {
    let mut m = sample_manifest();
    m.drops
        .sysusers
        .insert("test.conf".to_string(), "weird \"quoted\" \\ \n line".to_string());
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).expect("utf-8");
    assert!(
        s.contains(r#""test.conf" = "weird \"quoted\" \\ \n line""#),
        "bad escape; got: {s}"
    );
    let parsed = pkg_format::parse(&bytes).expect("re-parses");
    assert_eq!(m.drops.sysusers, parsed.drops.sysusers);
}

#[test]
fn key_quoting_for_paths_with_slash() {
    let m = sample_manifest();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    assert!(s.contains("\"glibc/lib\" = \">=2.38\""));
    assert!(s.contains("\"libgcc_s.so.1\" = {}"));
}

#[test]
fn provides_emitted_as_empty_inline_tables() {
    let m = sample_manifest();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    assert!(s.contains("\"libgcc_s.so.1\" = {}\n"));
    assert!(s.contains("\"libstdc++.so.6\" = {}\n"));
}

#[test]
fn provide_abi_token_round_trips_and_emits_inline() {
    let mut m = sample_manifest();
    m.deps.provides.insert(
        Capability::soname("libgpg-error.so.0"),
        ProvideAttrs {
            abi: Some("42.1".into()),
        },
    );
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(
        s.contains("\"libgpg-error.so.0\" = { abi = \"42.1\" }\n"),
        "got: {s}"
    );
    let parsed = pkg_format::parse(&bytes).expect("re-parses");
    assert_eq!(m, parsed);
    // abi-less provides in the same manifest still emit the bare table.
    assert!(s.contains("\"libgcc_s.so.1\" = {}\n"));
}

#[test]
fn rustlib_capability_round_trips_with_hash_abi_token() {
    // A crate package provides rustlib:<crate> carrying the rustc metadata
    // hash in the abi attr; a consumer requires it at that exact hash. Both
    // sides must survive canonical write -> parse unchanged, under the
    // generic [deps.<rel>.rustlib] grouping (no format change for a new ns).
    let mut m = sample_manifest();
    m.deps.provides.insert(
        Capability::rustlib("serde"),
        ProvideAttrs {
            abi: Some("8e10780bb61636e1".into()),
        },
    );
    m.deps.requires.insert(
        Capability::rustlib("cfg-if"),
        "3c0f1a2b4d5e6f70".into(),
    );
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(s.contains("[deps.provides.rustlib]"), "got: {s}");
    assert!(
        s.contains("serde = { abi = \"8e10780bb61636e1\" }\n"),
        "got: {s}"
    );
    assert!(s.contains("[deps.requires.rustlib]"), "got: {s}");
    assert!(s.contains("cfg-if = \"3c0f1a2b4d5e6f70\"\n"), "got: {s}");
    let parsed = pkg_format::parse(&bytes).expect("re-parses");
    assert_eq!(m, parsed);
}

#[test]
fn abi_absent_is_byte_identical_to_pre_abi_form() {
    // A provide with no abi serializes exactly as before (`= {}`), so existing
    // manifests and golden vectors stay byte-identical.
    let mut provides = BTreeMap::new();
    provides.insert(Capability::soname("libc.so.6"), ProvideAttrs::default());
    let with_default = pkg_format::write(&{
        let mut m = sample_manifest();
        m.deps.provides = provides.clone();
        m
    });
    let with_explicit_none = pkg_format::write(&{
        let mut m = sample_manifest();
        let mut p = BTreeMap::new();
        p.insert(
            Capability::soname("libc.so.6"),
            ProvideAttrs { abi: None },
        );
        m.deps.provides = p;
        m
    });
    assert_eq!(with_default, with_explicit_none);
    let s = String::from_utf8(with_default).unwrap();
    assert!(s.contains("\"libc.so.6\" = {}\n"), "got: {s}");
}

#[test]
fn provided_abi_token_prefers_attr_then_realname_then_none() {
    use pkg_format::provided_abi_token;
    let mut m = sample_manifest();
    // Explicit attr wins.
    m.deps.provides.insert(
        Capability::soname("libgpg-error.so.0"),
        ProvideAttrs { abi: Some("42.1".into()) },
    );
    assert_eq!(
        provided_abi_token(&m, "libgpg-error.so.0").as_deref(),
        Some("42.1")
    );
    // Attr absent -> recover from the realname regular file.
    m.deps.provides.insert(
        Capability::soname("libexpat.so.1"),
        ProvideAttrs::default(),
    );
    m.files.push(FileEntry::Regular(RegularFile {
        path: "/usr/lib64/libexpat.so.1.12.1".into(),
        ..Default::default()
    }));
    assert_eq!(
        provided_abi_token(&m, "libexpat.so.1").as_deref(),
        Some("12.1")
    );
    // Bare soname (realname == soname) -> no token.
    m.deps.provides.insert(
        Capability::soname("libssl.so.3"),
        ProvideAttrs::default(),
    );
    m.files.push(FileEntry::Regular(RegularFile {
        path: "/usr/lib64/libssl.so.3".into(),
        ..Default::default()
    }));
    assert_eq!(provided_abi_token(&m, "libssl.so.3"), None);
}

#[test]
fn provided_abi_token_recovers_from_symlink_target() {
    use pkg_format::provided_abi_token;
    let mut m = sample_manifest();
    m.deps.provides.insert(
        Capability::soname("libfoo.so.1"),
        ProvideAttrs::default(),
    );
    m.files.push(FileEntry::Symlink(SymlinkEntry {
        path: "/usr/lib64/libfoo.so.1".into(),
        target: "libfoo.so.1.2.3".into(),
        uid: 0,
        gid: 0,
    }));
    assert_eq!(
        provided_abi_token(&m, "libfoo.so.1").as_deref(),
        Some("2.3")
    );
}

#[test]
fn provide_rejects_unknown_attr() {
    let m = sample_manifest();
    let bytes = pkg_format::write(&m);
    let s = String::from_utf8(bytes).unwrap();
    let tampered = s.replace("\"libgcc_s.so.1\" = {}", "\"libgcc_s.so.1\" = { junk = 1 }");
    let err = pkg_format::parse(tampered.as_bytes()).expect_err("unknown attr must fail");
    assert!(err.to_string().to_lowercase().contains("junk"), "got: {err}");
}

#[test]
fn mode_round_trip_preserves_high_bits() {
    let mut m = sample_manifest();
    for f in &mut m.files {
        if let FileEntry::Regular(r) = f {
            r.mode = 0o4755;
        }
    }
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(s.contains(r#"mode = "4755""#), "got: {s}");
    let parsed = pkg_format::parse(&bytes).expect("parses");
    let got_mode = parsed.files.iter().find_map(|f| {
        if let FileEntry::Regular(r) = f {
            if r.path == "/usr/lib64/libgcc_s.so.1" {
                return Some(r.mode);
            }
        }
        None
    });
    assert_eq!(got_mode, Some(0o4755));
}

#[test]
fn empty_drops_emit_only_section_headers() {
    let m = sample_manifest();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    let stack = "[drops.sysusers]\n[drops.tmpfiles]\n[drops.preset]\n";
    assert!(
        s.contains(stack),
        "expected stacked empty drop headers; got slice from output:\n{s}"
    );
}

#[test]
fn populated_drops_emit_filename_to_content_pairs() {
    let mut m = sample_manifest();
    m.drops.sysusers.insert(
        "zoo.conf".into(),
        "u zookeeper - 'zk' /var/lib/zookeeper".into(),
    );
    m.drops
        .tmpfiles
        .insert("aardvark.conf".into(), "d /run/aardvark 0755 root root -".into());
    let bytes = pkg_format::write(&m);
    let parsed = pkg_format::parse(&bytes).expect("re-parses");
    assert_eq!(
        parsed.drops.sysusers.get("zoo.conf").map(String::as_str),
        Some("u zookeeper - 'zk' /var/lib/zookeeper")
    );
    assert_eq!(
        parsed.drops.tmpfiles.get("aardvark.conf").map(String::as_str),
        Some("d /run/aardvark 0755 root root -")
    );
}

#[test]
fn license_files_emitted_as_inline_table_array() {
    let m = sample_manifest();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    assert!(
        s.contains("files = [\n    { path = \"/usr/lib64/libgcc_s.so.1\", spdx = \"GPL-3.0-or-later WITH GCC-exception-3.1\" },\n]"),
        "license.files inline-table array malformed; got: {s}"
    );
}

#[test]
fn empty_license_files_renders_as_empty_array() {
    let mut m = sample_manifest();
    m.license.files.clear();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    assert!(s.contains("files = []\n"));
    assert!(!s.contains("files = [\n"));
}

#[test]
fn duplicate_files_rejected_at_parse() {
    let bytes = include_bytes!("../../test-corpus/manifests/malformed/10-duplicate-file-path.toml");
    let err = pkg_format::parse(bytes).expect_err("must reject");
    assert!(err.to_string().contains("duplicate"), "got: {err}");
}

#[test]
fn line_column_reported_for_invalid_toml() {
    let bytes = include_bytes!("../../test-corpus/manifests/malformed/13-truncated.toml");
    let err = pkg_format::parse(bytes).expect_err("must reject");
    let msg = err.to_string();
    assert!(
        msg.contains("line") && msg.contains("column"),
        "expected line/column in error, got: {msg}"
    );
}

#[test]
fn file_entry_path_accessor_matches_variant() {
    let f1 = FileEntry::Regular(RegularFile {
        path: "/a".into(),
        mode: 0o644,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    });
    let f2 = FileEntry::Symlink(SymlinkEntry {
        path: "/b".into(),
        target: "x".into(),
        uid: 0,
        gid: 0,
    });
    let f3 = FileEntry::Directory(DirectoryEntry {
        path: "/c".into(),
        mode: 0o755,
        uid: 0,
        gid: 0,
    });
    assert_eq!(f1.path(), "/a");
    assert_eq!(f2.path(), "/b");
    assert_eq!(f3.path(), "/c");
}

#[test]
fn file_entry_uid_gid_default_zero_when_absent_in_toml() {
    // Back-compat: pkg-meta written before the uid/gid fields
    // existed must still parse, defaulting to 0:0.
    let bytes = include_bytes!("../../test-corpus/manifests/happy/02-single-regular-file.toml");
    let m = pkg_format::parse(bytes).expect("must parse");
    let r = match &m.files[0] {
        FileEntry::Regular(r) => r,
        _ => panic!("expected Regular"),
    };
    assert_eq!(r.uid, 0);
    assert_eq!(r.gid, 0);
}

#[test]
fn file_entry_uid_gid_round_trip_through_canonical() {
    let mut m = sample_manifest();
    m.files.push(FileEntry::Regular(RegularFile {
        path: "/var/spool/mail/marker".into(),
        mode: 0o600,
        sha256: "11".repeat(32),
        size: 0,
        uid: 8,
        gid: 8,
        build_id: None,
    }));
    m.files.push(FileEntry::Directory(DirectoryEntry {
        path: "/var/spool/mail".into(),
        mode: 0o775,
        uid: 8,
        gid: 8,
    }));
    m.files.push(FileEntry::Symlink(SymlinkEntry {
        path: "/var/spool/mail-link".into(),
        target: "/var/spool/mail".into(),
        uid: 8,
        gid: 8,
    }));
    let bytes = pkg_format::write(&m);
    let m2 = pkg_format::parse(&bytes).expect("round-trip parse");
    // pkg_format::write canonicalizes by sorting [[files]] entries
    // alphabetically by path; compare sorted-by-path on both sides.
    let mut left: Vec<_> = m.files.iter().collect();
    let mut right: Vec<_> = m2.files.iter().collect();
    left.sort_by(|a, b| a.path().cmp(b.path()));
    right.sort_by(|a, b| a.path().cmp(b.path()));
    assert_eq!(left, right);
}

#[test]
fn build_id_absent_parses_to_none_and_is_omitted_from_canonical() {
    let mut m = sample_manifest();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/bin/foo".into(),
        mode: 0o755,
        sha256: "a".repeat(64),
        size: 100,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(!s.contains("build_id"), "absent build_id must not be emitted");
    let m2 = pkg_format::parse(&bytes).expect("round-trip parse");
    match &m2.files[0] {
        FileEntry::Regular(r) => assert_eq!(r.build_id, None),
        _ => panic!("expected Regular"),
    }
}

#[test]
fn build_id_present_round_trips_and_sorts_before_gid() {
    let mut m = sample_manifest();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/bin/foo".into(),
        mode: 0o755,
        sha256: "a".repeat(64),
        size: 100,
        uid: 5,
        gid: 7,
        build_id: Some("abcdef0123456789".into()),
    })];
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    let build_id_pos = s.find("build_id = ").expect("build_id emitted");
    let gid_pos = s.find("gid = ").expect("gid emitted");
    assert!(build_id_pos < gid_pos, "build_id must precede gid");
    let m2 = pkg_format::parse(&bytes).expect("round-trip parse");
    match &m2.files[0] {
        FileEntry::Regular(r) => assert_eq!(r.build_id.as_deref(), Some("abcdef0123456789")),
        _ => panic!("expected Regular"),
    }
}

#[test]
fn build_id_rejects_empty_uppercase_nonhex_and_odd_length() {
    let base = |bid: &str| {
        format!(
            r#"
[package]
name = "x"
subpkg = "bin"
version = "1"
release = 1
arch = "x86_64"
[payload]
algorithm = "tar.zst"
sha256 = "{h}"
size = 1
[license]
spdx = "MIT"
[[files]]
type = "regular"
path = "/usr/bin/foo"
mode = "0755"
sha256 = "{h}"
size = 1
build_id = "{bid}"
[signature]
algorithm = "ed25519"
public_key = "{pk}"
value = "{v}"
"#,
            h = "a".repeat(64),
            pk = "0".repeat(64),
            v = "0".repeat(128),
            bid = bid,
        )
    };
    for bad in ["", "ABCD", "abcg", "abc"] {
        let err = pkg_format::parse(base(bad).as_bytes()).expect_err("must reject");
        assert!(
            matches!(err, pkg_format::Error::InvalidBuildId { .. }),
            "expected InvalidBuildId for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn build_id_accepts_valid_lowercase_hex() {
    let mut m = sample_manifest();
    if let FileEntry::Regular(r) = &mut m.files[1] {
        r.build_id = Some("00ff20deadbeef".into());
    }
    let bytes = pkg_format::write(&m);
    pkg_format::parse(&bytes).expect("valid build_id must parse");
}

#[test]
fn canonical_bytes_emit_gid_before_mode_and_uid_after_type() {
    let mut m = sample_manifest();
    m.files.clear();
    m.files.push(FileEntry::Regular(RegularFile {
        path: "/usr/bin/foo".into(),
        mode: 0o755,
        sha256: "a".repeat(64),
        size: 100,
        uid: 5,
        gid: 7,
        build_id: None,
    }));
    let bytes = pkg_format::canonical_bytes(&m);
    let s = std::str::from_utf8(&bytes).unwrap();
    // gid line precedes mode; uid follows type.
    let gid_pos = s.find("gid = 7").expect("gid emitted");
    let mode_pos = s.find("mode = ").expect("mode emitted");
    let type_pos = s.find("type = ").expect("type emitted");
    let uid_pos = s.find("uid = 5").expect("uid emitted");
    assert!(gid_pos < mode_pos, "gid must precede mode");
    assert!(type_pos < uid_pos, "uid must follow type");
}

#[test]
fn arch_must_be_in_supported_list() {
    let mut m = sample_manifest();
    m.package.arch = "vax".into();
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("vax is not supported");
    assert!(err.to_string().contains("arch"), "got: {err}");
}

#[test]
fn signature_pubkey_too_short_rejected() {
    let mut m = sample_manifest();
    m.signature.public_key = "0".repeat(63);
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject");
    let msg = err.to_string();
    assert!(msg.contains("public_key"), "got: {msg}");
    assert!(msg.contains("expected 64"), "got: {msg}");
}

#[test]
fn signature_pubkey_too_long_rejected() {
    let mut m = sample_manifest();
    m.signature.public_key = "0".repeat(65);
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject");
    assert!(err.to_string().contains("public_key"));
}

#[test]
fn signature_value_too_short_rejected() {
    let mut m = sample_manifest();
    m.signature.value = "0".repeat(127);
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject");
    let msg = err.to_string();
    assert!(msg.contains("value"));
    assert!(msg.contains("expected 128"), "got: {msg}");
}

#[test]
fn signature_pubkey_uppercase_hex_rejected() {
    let mut m = sample_manifest();
    m.signature.public_key =
        "D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A".into();
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject uppercase hex");
    let msg = err.to_string();
    assert!(msg.contains("lowercase hex"), "got: {msg}");
}

#[test]
fn signature_value_non_hex_chars_rejected() {
    let mut m = sample_manifest();
    let mut bad = String::from("g");
    bad.push_str(&"0".repeat(127));
    m.signature.value = bad;
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject 'g'");
    let msg = err.to_string();
    assert!(msg.contains("lowercase hex"), "got: {msg}");
}

#[test]
fn unknown_signature_algorithm_errors_before_shape_check() {
    // Shape check must not run for unsupported algorithms; the algorithm
    // error wins regardless of pubkey/value content.
    let mut m = sample_manifest();
    m.signature.algorithm = "rsa-sha256".into();
    m.signature.public_key = "00".into();
    m.signature.value = "00".into();
    let bytes = pkg_format::write(&m);
    let err = pkg_format::parse(&bytes).expect_err("must reject algorithm first");
    let msg = err.to_string();
    assert!(msg.contains("ed25519"), "got: {msg}");
    assert!(!msg.contains("expected 64"), "shape error leaked through: {msg}");
}

fn parse_with(mutate: impl FnOnce(&mut Manifest)) -> pkg_format::Error {
    let mut m = sample_manifest();
    mutate(&mut m);
    let bytes = pkg_format::write(&m);
    pkg_format::parse(&bytes).expect_err("must reject")
}

#[test]
fn package_name_empty_rejected() {
    let err = parse_with(|m| m.package.name = String::new());
    assert!(err.to_string().contains("name"), "got: {err}");
}

#[test]
fn package_name_disallowed_char_rejected() {
    let err = parse_with(|m| m.package.name = "gcc!".into());
    assert!(err.to_string().contains("name"), "got: {err}");
}

#[test]
fn subpkg_empty_rejected() {
    let err = parse_with(|m| m.package.subpkg = String::new());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn subpkg_leading_slash_rejected() {
    let err = parse_with(|m| m.package.subpkg = "/lib".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn subpkg_trailing_slash_rejected() {
    let err = parse_with(|m| m.package.subpkg = "libs/".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn subpkg_double_slash_rejected() {
    let err = parse_with(|m| m.package.subpkg = "libs//inner".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn subpkg_accepts_posix_locale_logical_names() {
    // Validation polices the *logical* name shape only -- path safety
    // is repo-layout's job via encode_subpkg_path. So gettext/POSIX
    // locale subpackages round-trip through the manifest as-is.
    for raw in &[
        "lang/en@boldquot",
        "lang/en@quot",
        "lang/en_US.UTF-8",
        "lang/en_US.UTF-8@boldquot",
        "lang/zh_CN.GB18030",
    ] {
        let mut m = sample_manifest();
        m.package.subpkg = raw.to_string();
        let bytes = pkg_format::write(&m);
        let parsed = pkg_format::parse(&bytes)
            .unwrap_or_else(|e| panic!("subpkg {raw:?} should parse: {e}"));
        assert_eq!(parsed.package.subpkg, *raw);
    }
}

#[test]
fn subpkg_rejects_dot_and_dotdot_path_components() {
    // Path-traversal hygiene at the logical-name layer: `.` and `..`
    // are not legitimate subpackage namespace labels.
    let err = parse_with(|m| m.package.subpkg = "lang/..".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
    let err = parse_with(|m| m.package.subpkg = "../escape".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
    let err = parse_with(|m| m.package.subpkg = "lang/.".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn dot_names_versions_and_subpkg_segments_rejected() {
    for bad in [".", "..", ".x", ".hidden-pkg"] {
        let err = parse_with(|m| m.package.name = bad.into());
        assert!(err.to_string().contains("name"), "name {bad:?}: {err}");
    }
    for bad in [".", "..", ".1", "..1.2"] {
        let err = parse_with(|m| m.package.version = bad.into());
        assert!(err.to_string().contains("version"), "version {bad:?}: {err}");
    }
    for bad in [
        ".", "..", ".x", "lang/.x", "lang/.", "a/../b", "../x", ".hidden/lib",
    ] {
        let err = parse_with(|m| m.package.subpkg = bad.into());
        assert!(err.to_string().contains("subpkg"), "subpkg {bad:?}: {err}");
    }
}

#[test]
fn interior_dots_still_accepted() {
    let mut m = sample_manifest();
    m.package.name = "python3.12".into();
    m.package.version = "1.2..3".into();
    m.package.subpkg = "lang/en_US.UTF-8".into();
    let bytes = pkg_format::write(&m);
    let parsed = pkg_format::parse(&bytes).expect("interior dots parse");
    assert_eq!(parsed.package.name, "python3.12");
    assert_eq!(parsed.package.version, "1.2..3");
}

#[test]
fn subpkg_rejects_control_chars_and_nul() {
    let err = parse_with(|m| m.package.subpkg = "lang/with\nnewline".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
    let err = parse_with(|m| m.package.subpkg = "lang/with\0nul".into());
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn subpkg_rejects_oversized_name() {
    let huge = "a".repeat(257);
    let err = parse_with(|m| m.package.subpkg = huge);
    assert!(err.to_string().contains("subpkg"), "got: {err}");
}

#[test]
fn version_whitespace_rejected() {
    let err = parse_with(|m| m.package.version = "13 2 0".into());
    assert!(err.to_string().contains("version"), "got: {err}");
}

#[test]
fn version_control_char_rejected() {
    let err = parse_with(|m| m.package.version = "13.2\u{01}0".into());
    assert!(err.to_string().contains("version"), "got: {err}");
}

#[test]
fn version_slash_rejected() {
    let err = parse_with(|m| m.package.version = "13.2/0".into());
    assert!(err.to_string().contains("version"), "got: {err}");
}

#[test]
fn symlink_target_empty_rejected() {
    let err = parse_with(|m| {
        for f in &mut m.files {
            if let FileEntry::Symlink(s) = f {
                s.target.clear();
            }
        }
    });
    let msg = err.to_string();
    assert!(msg.contains("target") || msg.contains("path"), "got: {msg}");
}

#[test]
fn invalid_spdx_token_rejected() {
    // is_license_id rejects identifiers with disallowed characters.
    let err = parse_with(|m| m.license.spdx = "GPL!3.0".into());
    assert!(err.to_string().contains("spdx"), "got: {err}");
}

#[test]
fn spdx_deeply_nested_but_within_limit_accepted() {
    // 16 levels of paren nesting is the documented ceiling -- depth > 16
    // errors, depth == 16 is fine. Verifies the boundary doesn't shift.
    let mut m = sample_manifest();
    let n = 16;
    m.license.spdx = format!("{}{}{}", "(".repeat(n), "BSD-3-Clause", ")".repeat(n));
    let bytes = pkg_format::write(&m);
    pkg_format::parse(&bytes).expect("16 levels of nesting must parse");
}

#[test]
fn spdx_overly_nested_rejected() {
    // Beyond 16 levels of paren nesting must error. Defends the depth
    // increment in parse_atom: without `depth + 1` the limit never trips.
    let n = 18;
    let err = parse_with(|m| {
        m.license.spdx = format!("{}{}{}", "(".repeat(n), "BSD-3-Clause", ")".repeat(n));
    });
    let msg = err.to_string();
    assert!(msg.contains("spdx") && msg.contains("deep"), "got: {msg}");
}

#[test]
fn canonical_string_escapes_all_control_chars() {
    let mut m = sample_manifest();
    m.drops.sysusers.insert(
        "ctrl.conf".into(),
        "tab=\t bs=\u{08} ff=\u{0c} cr=\r low=\u{01} del=\u{7f}".into(),
    );
    let bytes = pkg_format::write(&m);
    let s = std::str::from_utf8(&bytes).expect("utf-8");
    for needle in ["\\t", "\\b", "\\f", "\\r", "\\u0001", "\\u007F"] {
        assert!(s.contains(needle), "missing escape {needle:?} in: {s}");
    }
    let parsed = pkg_format::parse(&bytes).expect("re-parses");
    assert_eq!(m.drops.sysusers, parsed.drops.sysusers);
}

fn full_meta() -> pkg_format::Meta {
    pkg_format::Meta {
        description: "GNU Compiler Collection".into(),
        homepage: "https://gcc.gnu.org/".into(),
        summary: "The GNU Compiler Collection includes front ends for\nC, C++, Fortran, Ada, Go, and D.\n".into(),
    }
}

#[test]
fn meta_full_round_trips_byte_identically() {
    let mut m = sample_manifest();
    m.meta = full_meta();
    let a = pkg_format::canonical_bytes(&m);
    let parsed = pkg_format::parse(&a).expect("parses");
    assert_eq!(m, parsed);
    assert_eq!(a, pkg_format::canonical_bytes(&parsed));
}

#[test]
fn meta_partial_emits_only_nonempty_keys() {
    let mut m = sample_manifest();
    m.meta.homepage = "https://gcc.gnu.org/".into();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    assert!(s.contains("[meta]\nhomepage = \"https://gcc.gnu.org/\"\n"), "got: {s}");
    assert!(!s.contains("description"), "empty description must be omitted: {s}");
    assert!(!s.contains("summary"), "empty summary must be omitted: {s}");
    let parsed = pkg_format::parse(s.as_bytes()).expect("parses");
    assert_eq!(m, parsed);
}

#[test]
fn meta_empty_emits_no_meta_bytes() {
    let with = sample_manifest();
    let s = String::from_utf8(pkg_format::write(&with)).unwrap();
    assert!(!s.contains("[meta]"), "all-empty meta must omit the table: {s}");
}

#[test]
fn meta_emitted_between_license_and_files() {
    let mut m = sample_manifest();
    m.meta = full_meta();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    let lic = s.find("[license]").expect("license section");
    let meta = s.find("[meta]").expect("meta section");
    let files = s.find("[[files]]").expect("files section");
    assert!(lic < meta && meta < files, "section order wrong: {s}");
}

#[test]
fn meta_keys_in_fixed_order() {
    let mut m = sample_manifest();
    m.meta = full_meta();
    let s = String::from_utf8(pkg_format::write(&m)).unwrap();
    let d = s.find("description = ").unwrap();
    let h = s.find("homepage = ").unwrap();
    let su = s.find("summary = ").unwrap();
    assert!(d < h && h < su, "meta key order wrong: {s}");
}

#[test]
fn meta_absent_table_parses_to_empty_defaults() {
    let bytes = pkg_format::write(&sample_manifest());
    let parsed = pkg_format::parse(&bytes).expect("parses");
    assert!(parsed.meta.is_empty());
    assert_eq!(parsed.meta, pkg_format::Meta::default());
}

#[test]
fn meta_description_rejects_newline() {
    let err = parse_with(|m| m.meta.description = "two\nlines".into());
    let msg = err.to_string();
    assert!(msg.contains("meta field description"), "got: {msg}");
}

#[test]
fn meta_description_rejects_non_ascii() {
    let err = parse_with(|m| m.meta.description = "caf\u{e9}".into());
    assert!(err.to_string().contains("meta field description"), "got: {err}");
}

#[test]
fn meta_homepage_rejects_non_http_scheme() {
    let err = parse_with(|m| m.meta.homepage = "ftp://example.org/".into());
    assert!(err.to_string().contains("meta field homepage"), "got: {err}");
}

#[test]
fn meta_homepage_rejects_bare_scheme() {
    for bad in ["https://", "http://"] {
        let err = parse_with(|m| m.meta.homepage = bad.into());
        assert!(err.to_string().contains("meta field homepage"), "got: {err}");
    }
}

#[test]
fn meta_homepage_rejects_whitespace() {
    let err = parse_with(|m| m.meta.homepage = "https://example.org/a b".into());
    assert!(err.to_string().contains("meta field homepage"), "got: {err}");
}

#[test]
fn meta_homepage_accepts_http_and_https() {
    for ok in ["http://example.org/", "https://gcc.gnu.org/"] {
        let mut m = sample_manifest();
        m.meta.homepage = ok.into();
        let bytes = pkg_format::write(&m);
        let parsed = pkg_format::parse(&bytes).expect("parses");
        assert_eq!(parsed.meta.homepage, ok);
    }
}

#[test]
fn meta_summary_allows_newlines_rejects_other_controls() {
    let mut m = sample_manifest();
    m.meta.summary = "line one\nline two\n".into();
    let parsed = pkg_format::parse(&pkg_format::write(&m)).expect("parses");
    assert_eq!(parsed.meta.summary, m.meta.summary);

    let err = parse_with(|m| m.meta.summary = "tabs\tare out".into());
    assert!(err.to_string().contains("meta field summary"), "got: {err}");
}

#[test]
fn meta_summary_rejects_non_ascii() {
    let err = parse_with(|m| m.meta.summary = "smart \u{2019} quote".into());
    assert!(err.to_string().contains("meta field summary"), "got: {err}");
}

// check_meta_homepage's printable-ASCII loop is `!ascii || control || ' '`.
// The whitespace case above pins the space clause; these pin the other
// two so the disjunction can't collapse to && without a test noticing.
#[test]
fn meta_homepage_rejects_control_char() {
    let err = parse_with(|m| m.meta.homepage = "https://example.org/a\u{01}b".into());
    assert!(err.to_string().contains("meta field homepage"), "got: {err}");
}

#[test]
fn meta_homepage_rejects_non_ascii() {
    let err = parse_with(|m| m.meta.homepage = "https://examp\u{e9}le.org/".into());
    assert!(err.to_string().contains("meta field homepage"), "got: {err}");
}

// ---------- subpkg length boundary ----------
// subpkg_rejects_oversized_name pins 257 (reject); this pins 256 (accept)
// so the `> 256` length cap can't drift to `>= 256`.
#[test]
fn subpkg_accepts_exactly_256_bytes() {
    let mut m = sample_manifest();
    m.package.subpkg = "a".repeat(256);
    let bytes = pkg_format::write(&m);
    pkg_format::parse(&bytes).expect("subpkg of exactly 256 bytes must parse");
}

// ---------- capability namespace + name validation ----------
// check_namespace (whole body and its [a-z][a-z0-9_]* char disjunction)
// and check_capability_name (empty-name guard) survived mutation because
// no test drove a malformed namespace or an empty capability name.

#[test]
fn namespace_accepts_lowercase_digits_and_underscore() {
    // Covers the all-lowercase, has-digit, and has-underscore cases so
    // collapsing any `||` in the char check to `&&` -- or flipping the
    // `c == '_'` arm -- rejects one of these and trips the test.
    for ok in ["soname", "package", "a", "x9", "my_ns", "a1_b2"] {
        Namespace::new(ok).unwrap_or_else(|e| panic!("{ok:?} must be a valid namespace: {e}"));
    }
}

#[test]
fn namespace_rejects_malformed_shapes() {
    // First char [a-z], later chars [a-z0-9_], nothing else. Pins that
    // check_namespace actually rejects (kills the whole-body -> Ok(())).
    for bad in ["", "Bad", "9ns", "_ns", "a-b", "a.b", "a b", "ns!"] {
        assert!(
            matches!(Namespace::new(bad), Err(pkg_format::Error::InvalidNamespace(_))),
            "{bad:?} must be rejected as InvalidNamespace"
        );
    }
}

#[test]
fn empty_capability_name_rejected() {
    // An empty name under a valid namespace must fail at parse, not be
    // silently accepted (kills check_capability_name -> Ok(())).
    let err = parse_with(|m| {
        m.deps.requires.insert(Capability::package(""), ">=1".into());
    });
    assert!(err.to_string().contains("empty capability name"), "got: {err}");
}

// ---------- SPDX DocumentRef:LicenseRef conjunction ----------
// is_license_ref accepts `DocumentRef-<id>:LicenseRef-<id>` only when BOTH
// halves are well-formed; the `&&` joining them survived mutation to `||`
// because no test fed a half-malformed pair.
#[test]
fn spdx_documentref_requires_both_halves_wellformed() {
    for bad in ["DocumentRef-foo:bar", "DocumentRef-foo:LicenseRef-", "doc:LicenseRef-bar"] {
        let err = parse_with(|m| m.license.spdx = bad.into());
        assert!(err.to_string().contains("spdx"), "{bad:?} must be rejected, got: {err}");
    }
}

#[test]
fn spdx_documentref_licenseref_pair_accepted() {
    let mut m = sample_manifest();
    m.license.spdx = "DocumentRef-spdx-tool:LicenseRef-MyLicense".into();
    let bytes = pkg_format::write(&m);
    pkg_format::parse(&bytes).expect("a well-formed DocumentRef:LicenseRef pair must parse");
}

// ---------- strict-validation rejection branches ----------

fn parse_edited(edit: impl FnOnce(String) -> String) -> pkg_format::Error {
    let text = String::from_utf8(pkg_format::write(&sample_manifest())).unwrap();
    pkg_format::parse(edit(text).as_bytes()).expect_err("must reject")
}

fn set_regular(m: &mut Manifest, f: impl FnOnce(&mut RegularFile)) {
    match &mut m.files[1] {
        FileEntry::Regular(r) => f(r),
        _ => panic!("sample file 1 is regular"),
    }
}

#[test]
fn a_full_length_sha256_that_is_not_lowercase_hex_is_rejected() {
    for bad in ["A".repeat(64), "g".repeat(64)] {
        let err = parse_with(|m| set_regular(m, |r| r.sha256 = bad.clone()));
        assert!(matches!(err, pkg_format::Error::InvalidSha256 { .. }), "file {bad}: {err:?}");
        let err = parse_with(|m| m.payload.sha256 = bad.clone());
        assert!(matches!(err, pkg_format::Error::InvalidSha256 { .. }), "payload {bad}: {err:?}");
    }
}

#[test]
fn a_four_digit_mode_with_a_non_octal_digit_is_rejected() {
    let err = parse_edited(|t| t.replacen("mode = \"0755\"", "mode = \"0789\"", 1));
    assert!(matches!(err, pkg_format::Error::InvalidMode { ref value, .. } if value == "0789"), "{err:?}");
}

#[test]
fn a_nul_in_a_path_is_rejected() {
    let err = parse_with(|m| set_regular(m, |r| r.path = "/usr/bin/a\0b".into()));
    assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "{err:?}");
}

#[test]
fn an_empty_version_or_arch_is_rejected() {
    let err = parse_with(|m| m.package.version = String::new());
    assert!(matches!(err, pkg_format::Error::InvalidPackageField { field: "version", .. }), "{err:?}");
    let err = parse_with(|m| m.package.arch = String::new());
    assert!(matches!(err, pkg_format::Error::InvalidPackageField { field: "arch", .. }), "{err:?}");
}

#[test]
fn an_invalid_per_file_license_spdx_is_rejected_under_its_own_field() {
    let err = parse_with(|m| m.license.files[0].spdx = "NOT A LICENSE (".into());
    assert!(
        matches!(err, pkg_format::Error::InvalidPackageField { field: "license.files.spdx", .. }),
        "{err:?}"
    );
}

#[test]
fn a_license_file_listed_twice_is_rejected() {
    let err = parse_with(|m| {
        let dup = m.license.files[0].clone();
        m.license.files.push(dup);
    });
    assert!(
        matches!(err, pkg_format::Error::DuplicateFile(ref p) if p == "/usr/lib64/libgcc_s.so.1"),
        "{err:?}"
    );
}

#[test]
fn a_path_that_is_not_in_canonical_form_is_rejected() {
    for bad in [
        "/",
        "/usr/../etc/shadow",
        "/usr/lib64/./libfoo.so",
        "/usr/lib64/libfoo.so/",
        "/usr//bin/x",
        "/..",
        "usr/bin/x",
        "",
    ] {
        let err = parse_with(|m| set_regular(m, |r| r.path = bad.into()));
        assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "{bad:?}: {err:?}");
        let err = parse_with(|m| m.license.files[0].path = bad.into());
        assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "license {bad:?}: {err:?}");
    }
}

#[test]
fn only_a_directory_may_stand_at_the_root() {
    let mut m = sample_manifest();
    m.files.push(FileEntry::Directory(DirectoryEntry {
        path: "/".into(),
        mode: 0o755,
        uid: 0,
        gid: 0,
    }));
    pkg_format::parse(&pkg_format::write(&m)).expect("a filesystem package owns /");
    let err = parse_with(|m| match &mut m.files[0] {
        FileEntry::Symlink(s) => s.path = "/".into(),
        _ => panic!("sample file 0 is a symlink"),
    });
    assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "{err:?}");
}

#[test]
fn dots_inside_a_component_are_an_ordinary_name() {
    let mut m = sample_manifest();
    set_regular(&mut m, |r| r.path = "/usr/lib64/..hidden/.x/a..b".into());
    pkg_format::parse(&pkg_format::write(&m)).expect("only whole '.' and '..' components are refused");
}

// A name that carries a newline or an escape sequence forges rows in every
// operator-facing listing of the manifest.
#[test]
fn a_control_character_in_a_path_or_symlink_target_is_rejected() {
    for bad in ["\n", "\r", "\x1b[2K", "\t", "\x7f", "\u{85}"] {
        let err = parse_with(|m| set_regular(m, |r| r.path = format!("/usr/bin/a{bad}b")));
        assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "path {bad:?}: {err:?}");
        let err = parse_with(|m| match &mut m.files[0] {
            FileEntry::Symlink(s) => s.target = format!("libgcc{bad}.so.1"),
            _ => panic!("sample file 0 is a symlink"),
        });
        assert!(matches!(err, pkg_format::Error::InvalidPath { .. }), "target {bad:?}: {err:?}");
    }
}
