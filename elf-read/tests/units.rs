mod common;

use std::io::Read;

use common::{Fixture, build};
use elf_read::{
    DebugLink, DynInfo, Error, build_id, dlopen_notes, dynamic_deps, dynamic_deps_file,
    gnu_debuglink, is_elf, is_elf_file,
};

#[test]
fn is_elf_accepts_magic_prefix() {
    assert!(is_elf(b"\x7fELF"));
    assert!(is_elf(b"\x7fELF\x02\x01trailing"));
}

#[test]
fn is_elf_rejects_non_elf_and_short() {
    assert!(!is_elf(b""));
    assert!(!is_elf(b"\x7f"));
    assert!(!is_elf(b"\x7fEL"));
    assert!(!is_elf(b"#!/bin/sh\n"));
    assert!(!is_elf(b"ELF\x7f"));
}

#[test]
fn is_elf_file_true_and_leaves_cursor_after_magic() {
    let bytes = build(&Fixture {
        soname: Some("libx.so.1"),
        ..Fixture::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, &bytes).unwrap();

    let mut f = std::fs::File::open(&path).unwrap();
    assert!(is_elf_file(&mut f).unwrap());
    let mut rest = Vec::new();
    f.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, bytes[4..]);
}

#[test]
fn is_elf_file_false_for_non_elf() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("script.sh");
    std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
    let mut f = std::fs::File::open(&path).unwrap();
    assert!(!is_elf_file(&mut f).unwrap());
}

#[test]
fn is_elf_file_false_for_short_files() {
    let dir = tempfile::tempdir().unwrap();
    for body in [&b""[..], &b"\x7f"[..], &b"\x7fEL"[..]] {
        let path = dir.path().join("short");
        std::fs::write(&path, body).unwrap();
        let mut f = std::fs::File::open(&path).unwrap();
        assert!(!is_elf_file(&mut f).unwrap());
    }
}

#[test]
fn is_elf_file_propagates_non_eof_read_errors() {
    // A directory opened as a File reads with IsADirectory, not
    // UnexpectedEof: the error must propagate, not be swallowed as Ok(false).
    let dir = tempfile::tempdir().unwrap();
    let mut f = std::fs::File::open(dir.path()).unwrap();
    let err = is_elf_file(&mut f).unwrap_err();
    assert_ne!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn dynamic_deps_elf64_le() {
    let bytes = build(&Fixture {
        soname: Some("libfoo.so.2"),
        needed: &["libc.so.6", "libm.so.6"],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
    assert_eq!(deps.needed, vec!["libc.so.6", "libm.so.6"]);
}

#[test]
fn dynamic_deps_elf32_le() {
    let bytes = build(&Fixture {
        elf64: false,
        soname: Some("libfoo.so.2"),
        needed: &["libc.so.6"],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libfoo.so.2"));
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}

#[test]
fn dynamic_deps_elf64_be() {
    let bytes = build(&Fixture {
        big_endian: true,
        soname: Some("libbe.so.1"),
        needed: &["libc.so.6"],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libbe.so.1"));
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}

#[test]
fn dynamic_deps_elf32_be() {
    let bytes = build(&Fixture {
        elf64: false,
        big_endian: true,
        soname: Some("libbe32.so.1"),
        needed: &["libc.so.6"],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libbe32.so.1"));
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}

#[test]
fn dynamic_deps_without_soname() {
    let bytes = build(&Fixture {
        needed: &["libc.so.6"],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert!(deps.soname.is_none());
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}

#[test]
fn dynamic_deps_no_dynamic_section_is_empty() {
    let bytes = build(&Fixture {
        dynamic: false,
        ..Fixture::default()
    });
    assert_eq!(dynamic_deps(&bytes).unwrap(), DynInfo::default());
}

#[test]
fn dynamic_deps_empty_dynamic_section_is_empty() {
    let bytes = build(&Fixture::default());
    assert_eq!(dynamic_deps(&bytes).unwrap(), DynInfo::default());
}

#[test]
fn dynamic_deps_skips_unrelated_tags() {
    let bytes = build(&Fixture {
        soname: Some("libtagged.so.1"),
        needed: &["libc.so.6"],
        extra_dyn: &[(0x4, 0)],
        ..Fixture::default()
    });
    let deps = dynamic_deps(&bytes).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libtagged.so.1"));
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}

#[test]
fn dynamic_deps_stops_at_dt_null() {
    let bytes = build(&Fixture {
        soname: Some("libafter.so.1"),
        needed: &["libc.so.6"],
        extra_dyn: &[(0x0, 0)],
        ..Fixture::default()
    });
    assert_eq!(dynamic_deps(&bytes).unwrap(), DynInfo::default());
}

#[test]
fn dynamic_deps_d_val_above_u32_is_malformed_not_truncated() {
    for tag in [0x1, 0xe] {
        let bytes = build(&Fixture {
            needed: &["libc.so.6"],
            extra_dyn: &[(tag, 0x1_0000_0001)],
            ..Fixture::default()
        });
        let err = dynamic_deps(&bytes).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "tag {tag}: {err}");
        assert!(format!("{err}").contains("0x100000001"), "tag {tag}: {err}");
    }
}

#[test]
fn dynamic_deps_offset_past_strtab_is_malformed() {
    for (elf64, tag, name) in [
        (true, 0x1, "DT_NEEDED"),
        (true, 0xe, "DT_SONAME"),
        (false, 0x1, "DT_NEEDED"),
        (false, 0xe, "DT_SONAME"),
    ] {
        let bytes = build(&Fixture {
            elf64,
            needed: &["libc.so.6"],
            extra_dyn: &[(tag, 0x1000)],
            ..Fixture::default()
        });
        let err = dynamic_deps(&bytes).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{name}: {err}");
        assert!(format!("{err}").contains(name), "{name}: {err}");
    }
}

#[test]
fn dynamic_deps_non_elf_is_not_elf_error() {
    assert!(matches!(dynamic_deps(b"#!/bin/sh\n"), Err(Error::NotElf)));
    assert!(matches!(dynamic_deps(b""), Err(Error::NotElf)));
}

#[test]
fn dynamic_deps_only_magic_is_malformed() {
    let err = dynamic_deps(b"\x7fELF").unwrap_err();
    assert!(format!("{err}").contains("truncated ident"));
}

#[test]
fn dynamic_deps_unknown_class_is_malformed() {
    let mut bytes = vec![0x7f, b'E', b'L', b'F', 99, 1, 1];
    bytes.extend_from_slice(&[0u8; 16]);
    let err = dynamic_deps(&bytes).unwrap_err();
    assert!(format!("{err}").contains("unknown ELF class 99"));
}

#[test]
fn dynamic_deps_truncated_header_errors_without_panic() {
    assert!(dynamic_deps(b"\x7fELF\x02\x01\x01").is_err());
    let mut data = b"\x7fELF\x02".to_vec();
    data.extend(std::iter::repeat_n(0u8, 8));
    assert!(dynamic_deps(&data).is_err());
}

#[test]
fn build_id_elf64_le() {
    let id = [0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89];
    let bytes = build(&Fixture {
        build_id: Some(&id),
        ..Fixture::default()
    });
    assert_eq!(build_id(&bytes).unwrap().as_deref(), Some(&id[..]));
}

#[test]
fn build_id_elf32_le() {
    let id = [0x01, 0x02, 0x03, 0x04, 0x05];
    let bytes = build(&Fixture {
        elf64: false,
        build_id: Some(&id),
        ..Fixture::default()
    });
    assert_eq!(build_id(&bytes).unwrap().as_deref(), Some(&id[..]));
}

#[test]
fn build_id_elf64_be() {
    let id = [0xde, 0xad, 0xbe, 0xef];
    let bytes = build(&Fixture {
        big_endian: true,
        build_id: Some(&id),
        ..Fixture::default()
    });
    assert_eq!(build_id(&bytes).unwrap().as_deref(), Some(&id[..]));
}

#[test]
fn build_id_absent_is_none() {
    let bytes = build(&Fixture {
        soname: Some("libx.so.1"),
        ..Fixture::default()
    });
    assert_eq!(build_id(&bytes).unwrap(), None);
}

#[test]
fn build_id_coexists_with_dynamic_section() {
    let id = [0x11, 0x22, 0x33, 0x44];
    let bytes = build(&Fixture {
        soname: Some("libboth.so.1"),
        needed: &["libc.so.6"],
        build_id: Some(&id),
        ..Fixture::default()
    });
    assert_eq!(build_id(&bytes).unwrap().as_deref(), Some(&id[..]));
    assert_eq!(
        dynamic_deps(&bytes).unwrap().soname.as_deref(),
        Some("libboth.so.1")
    );
}

#[test]
fn build_id_non_elf_is_not_elf_error() {
    assert!(matches!(build_id(b"plain text"), Err(Error::NotElf)));
}

#[test]
fn build_id_malformed_errors_without_panic() {
    let mut data = b"\x7fELF\x02".to_vec();
    data.extend(std::iter::repeat_n(0u8, 8));
    assert!(build_id(&data).is_err());
}

#[test]
fn build_id_unknown_class_is_malformed() {
    assert!(matches!(
        build_id(b"\x7fELF\x09junk"),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn every_truncation_of_a_full_fixture_returns_without_panic() {
    let id = [0xaa; 20];
    let bytes = build(&Fixture {
        soname: Some("libtrunc.so.1"),
        needed: &["libc.so.6", "libm.so.6"],
        build_id: Some(&id),
        debuglink: Some(("libtrunc.so.1.debug", 0x1234_5678)),
        notes: &[("FDO", DLOPEN, br#"[{"soname":["libz.so.1"]}]"#)],
        ..Fixture::default()
    });
    for len in 0..bytes.len() {
        let prefix = &bytes[..len];
        let _ = dynamic_deps(prefix);
        let _ = build_id(prefix);
        let _ = gnu_debuglink(prefix);
        let _ = dlopen_notes(prefix);
    }
}

#[test]
fn gnu_debuglink_elf64_le() {
    let bytes = build(&Fixture {
        debuglink: Some(("foo.debug", 0x1234_5678)),
        ..Fixture::default()
    });
    assert_eq!(
        gnu_debuglink(&bytes).unwrap(),
        Some(DebugLink {
            name: "foo.debug".into(),
            crc: 0x1234_5678
        })
    );
}

#[test]
fn gnu_debuglink_elf32_be_reads_crc_in_image_byte_order() {
    // The CRC is stored in the image's own endianness, so a big-endian
    // image must not be read little-endian (0x12345678 vs 0x78563412).
    let bytes = build(&Fixture {
        elf64: false,
        big_endian: true,
        debuglink: Some(("bar.debug", 0x1234_5678)),
        ..Fixture::default()
    });
    assert_eq!(gnu_debuglink(&bytes).unwrap().unwrap().crc, 0x1234_5678);
}

/// The name is padded to the next 4-byte boundary before the CRC, and a name
/// whose length is already a multiple of 4 still gets a full padding word --
/// an off-by-one in the alignment reads the CRC from the wrong offset.
#[test]
fn gnu_debuglink_name_lengths_around_the_alignment_boundary() {
    for name in ["a.debug", "ab.debug", "abc.debug", "abcd.debug"] {
        let bytes = build(&Fixture {
            debuglink: Some((name, 0xdead_beef)),
            ..Fixture::default()
        });
        assert_eq!(
            gnu_debuglink(&bytes).unwrap(),
            Some(DebugLink {
                name: name.into(),
                crc: 0xdead_beef
            }),
            "name {name}"
        );
    }
}

#[test]
fn gnu_debuglink_absent_is_none() {
    let bytes = build(&Fixture::default());
    assert_eq!(gnu_debuglink(&bytes).unwrap(), None);
}

#[test]
fn gnu_debuglink_non_elf_is_not_elf_error() {
    assert!(matches!(gnu_debuglink(b"plain text"), Err(Error::NotElf)));
}

#[test]
fn gnu_debuglink_unknown_class_is_malformed() {
    assert!(matches!(
        gnu_debuglink(b"\x7fELF\x09junkjunkjunk"),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn gnu_debuglink_malformed_sections_are_errors() {
    for (raw, want) in [
        (&b"foo.debug"[..], "not NUL-terminated"),
        (&b"\xff\xfe.debug\0\x01\x02\x03\x04"[..], "not utf-8"),
        (&b"foo\0"[..], "truncated before its CRC"),
        (&b"foo.debug\0\0\0\x01\x02"[..], "truncated before its CRC"),
    ] {
        for elf64 in [true, false] {
            let bytes = build(&Fixture {
                elf64,
                debuglink_raw: Some(raw),
                ..Fixture::default()
            });
            let err = gnu_debuglink(&bytes).unwrap_err();
            assert!(matches!(err, Error::Malformed(_)), "{raw:?}: {err}");
            assert!(format!("{err}").contains(want), "{raw:?}: {err}");
        }
    }
}

#[test]
fn reads_real_linker_output() {
    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    assert!(is_elf(&exe));
    let deps = dynamic_deps(&exe).unwrap();
    if cfg!(all(target_os = "linux", target_env = "gnu")) {
        assert!(deps.needed.iter().any(|n| n.starts_with("libc.so")), "{deps:?}");
    }
    build_id(&exe).unwrap();
    gnu_debuglink(&exe).unwrap();

    let Ok(ls) = std::fs::read("/usr/bin/ls") else {
        return;
    };
    if !is_elf(&ls) {
        return;
    }
    dynamic_deps(&ls).unwrap();
    build_id(&ls).unwrap();
    gnu_debuglink(&ls).unwrap();
    dlopen_notes(&ls).unwrap();
}

const DLOPEN: u32 = 0x407c_0c0a;

#[test]
fn dlopen_notes_in_file_order_with_trailing_nuls_trimmed() {
    let a = br#"[{"soname":["libseccomp.so.2"],"priority":"recommended"}]"#;
    let mut b = br#"[{"soname":["libz.so.1"]}]"#.to_vec();
    b.extend_from_slice(b"\0\0");
    let bytes = build(&Fixture {
        notes: &[("FDO", DLOPEN, a), ("FDO", DLOPEN, &b)],
        ..Fixture::default()
    });
    assert_eq!(
        dlopen_notes(&bytes).unwrap(),
        vec![
            String::from_utf8(a.to_vec()).unwrap(),
            r#"[{"soname":["libz.so.1"]}]"#.to_string()
        ]
    );
}

#[test]
fn dlopen_notes_every_class_and_byte_order() {
    let json = br#"[{"soname":["libacl.so.1"]}]"#;
    for (elf64, big_endian) in [(true, false), (false, false), (true, true), (false, true)] {
        let bytes = build(&Fixture {
            elf64,
            big_endian,
            notes: &[("FDO", DLOPEN, json)],
            ..Fixture::default()
        });
        assert_eq!(
            dlopen_notes(&bytes).unwrap(),
            vec![r#"[{"soname":["libacl.so.1"]}]"#.to_string()],
            "elf64={elf64} be={big_endian}"
        );
    }
}

#[test]
fn dlopen_notes_skip_other_owners_and_types() {
    let bytes = build(&Fixture {
        notes: &[
            ("GNU", DLOPEN, b"[]"),
            ("FDO", 0xcafe_1a7e, b"{}"),
            ("FDOX", DLOPEN, b"[]"),
            ("FDO", DLOPEN, b"[1]"),
        ],
        build_id: Some(&[1, 2, 3, 4]),
        ..Fixture::default()
    });
    assert_eq!(dlopen_notes(&bytes).unwrap(), vec!["[1]".to_string()]);
}

#[test]
fn dlopen_notes_absent_is_empty() {
    let bytes = build(&Fixture {
        soname: Some("libx.so.1"),
        build_id: Some(&[9; 8]),
        ..Fixture::default()
    });
    assert!(dlopen_notes(&bytes).unwrap().is_empty());
}

#[test]
fn dlopen_notes_non_utf8_is_malformed() {
    let bytes = build(&Fixture {
        notes: &[("FDO", DLOPEN, &[0xff, 0xfe, b'['])],
        ..Fixture::default()
    });
    let err = dlopen_notes(&bytes).unwrap_err();
    assert!(matches!(err, Error::Malformed(ref m) if m.contains("utf-8")), "{err}");
}

#[test]
fn dlopen_notes_non_elf_and_bad_class() {
    assert!(matches!(dlopen_notes(b"plain text"), Err(Error::NotElf)));
    let mut data = b"\x7fELF\x09".to_vec();
    data.extend(std::iter::repeat_n(0u8, 60));
    assert!(matches!(dlopen_notes(&data), Err(Error::Malformed(_))));
}

#[test]
fn dlopen_notes_reads_systemd_when_installed() {
    let Ok(lib) = std::fs::read("/usr/lib/systemd/systemd") else {
        return;
    };
    let notes = dlopen_notes(&lib).unwrap();
    if !notes.is_empty() {
        assert!(notes.iter().all(|n| n.starts_with('[')), "{notes:?}");
    }
}

#[cfg(feature = "fixtures")]
#[test]
fn dlopen_fixture_round_trips() {
    let payloads = ["[1]", "[12]", r#"[{"soname":["libz.so.1"]}]"#];
    let bytes = elf_read::fixtures::build_elf64_dlopen(&payloads);
    assert_eq!(dlopen_notes(&bytes).unwrap(), payloads);
}

#[cfg(feature = "fixtures")]
#[test]
fn dynamic_fixtures_round_trip_at_both_widths() {
    use elf_read::fixtures::{build_elf32, build_elf64};
    for build in [build_elf64, build_elf32] {
        let bytes = build(Some("libfoo.so.1"), &["libc.so.6", "libm.so.6"]);
        let info = dynamic_deps(&bytes).unwrap();
        assert_eq!(info.soname.as_deref(), Some("libfoo.so.1"));
        assert_eq!(info.needed, ["libc.so.6", "libm.so.6"]);
        let bare = dynamic_deps(&build(None, &["libz.so.1"])).unwrap();
        assert_eq!((bare.soname, bare.needed), (None, vec!["libz.so.1".to_string()]));
    }
}

/// `bytes` as a file, and what `dynamic_deps_file` makes of it.
fn deps_of_file(bytes: &[u8]) -> Result<DynInfo, Error> {
    let mut f = tempfile::tempfile().unwrap();
    std::io::Write::write_all(&mut f, bytes).unwrap();
    dynamic_deps_file(&f)
}

/// The two readers agree: same answer, or the same kind of error.
fn assert_same_verdict(bytes: &[u8], what: &str) {
    match (dynamic_deps(bytes), deps_of_file(bytes)) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "{what}"),
        (Err(Error::NotElf), Err(Error::NotElf)) => {}
        (Err(Error::Malformed(_)), Err(Error::Malformed(_))) => {}
        (a, b) => panic!("{what}: in memory {a:?}, from the file {b:?}"),
    }
}

#[test]
fn dynamic_deps_file_answers_as_the_image_in_memory_does() {
    let fixtures = [
        Fixture {
            soname: Some("libfoo.so.2"),
            needed: &["libc.so.6", "libm.so.6"],
            ..Fixture::default()
        },
        Fixture {
            elf64: false,
            soname: Some("libfoo.so.2"),
            needed: &["libc.so.6"],
            ..Fixture::default()
        },
        Fixture {
            big_endian: true,
            soname: Some("libbe.so.1"),
            needed: &["libc.so.6"],
            ..Fixture::default()
        },
        Fixture { elf64: false, big_endian: true, needed: &["libc.so.6"], ..Fixture::default() },
        Fixture { dynamic: false, ..Fixture::default() },
        Fixture::default(),
        Fixture { needed: &["libc.so.6"], extra_dyn: &[(0x4, 0)], ..Fixture::default() },
    ];
    for (i, fx) in fixtures.iter().enumerate() {
        let bytes = build(fx);
        let deps = deps_of_file(&bytes).unwrap();
        assert_eq!(deps, dynamic_deps(&bytes).unwrap(), "fixture {i}");
    }
    let first = deps_of_file(&build(&fixtures[0])).unwrap();
    assert_eq!(first.needed, vec!["libc.so.6", "libm.so.6"]);
}

#[test]
fn dynamic_deps_file_agrees_on_every_truncation_and_on_junk() {
    let bytes = build(&Fixture {
        soname: Some("libtrunc.so.1"),
        needed: &["libc.so.6", "libm.so.6"],
        ..Fixture::default()
    });
    for len in 0..=bytes.len() {
        assert_same_verdict(&bytes[..len], &format!("first {len} byte(s)"));
    }
    assert_same_verdict(b"", "an empty file");
    assert_same_verdict(b"#!/bin/sh\n", "a script");
    assert_same_verdict(b"\x7fELF\x09junk", "an unknown class");
    let out_of_range = build(&Fixture {
        needed: &["libc.so.6"],
        extra_dyn: &[(1, 0xffff)],
        ..Fixture::default()
    });
    assert_same_verdict(&out_of_range, "a DT_NEEDED outside .dynstr");
}

#[test]
fn dynamic_deps_file_does_not_need_the_bytes_past_what_it_reads() {
    // A file as large as a browser's libxul: the image at its start, then a
    // 256 MiB hole. The answer comes from the headers, `.dynamic` and
    // `.dynstr` alone, so the length past them changes nothing.
    let image = build(&Fixture {
        soname: Some("libbig.so.1"),
        needed: &["libc.so.6"],
        ..Fixture::default()
    });
    let f = tempfile::tempfile().unwrap();
    f.set_len(256 << 20).unwrap();
    std::io::Write::write_all(&mut &f, &image).unwrap();
    let deps = dynamic_deps_file(&f).unwrap();
    assert_eq!(deps.soname.as_deref(), Some("libbig.so.1"));
    assert_eq!(deps.needed, vec!["libc.so.6"]);
}
