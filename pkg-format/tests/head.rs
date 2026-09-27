use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::{
    Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, ProvideAttrs, RegularFile, Signature, SymlinkEntry,
};
use std::collections::BTreeMap;

fn keep_none(_: &str) -> bool {
    false
}

fn keep_all(_: &str) -> bool {
    true
}

fn corpus_dir(category: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("test-corpus")
        .join("manifests")
        .join(category)
}

fn corpus_manifests(category: &str) -> Vec<(String, Vec<u8>)> {
    let dir = corpus_dir(category);
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("entry").path();
        let name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) if n != "index.toml" && n != "README.md" => n.to_string(),
            _ => continue,
        };
        out.push((name, fs::read(&path).expect("read fixture")));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// A manifest whose file list is the interesting shape: a soname realname, the
/// symlink standing at the soname, a binary, and bulk nobody resolves against.
fn sample() -> Manifest {
    let mut provides = BTreeMap::new();
    provides.insert(Capability::soname("libfoo.so.1"), ProvideAttrs::default());
    Manifest {
        package: PackageHeader {
            name: "foo".into(),
            subpkg: "lib".into(),
            version: "1.2.3".into(),
            release: 4,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "0".repeat(64),
            size: 99,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        meta: Default::default(),
        files: vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libfoo.so.1.2.3".into(),
                mode: 0o755,
                sha256: "a".repeat(64),
                size: 10,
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
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/foo".into(),
                mode: 0o755,
                sha256: "b".repeat(64),
                size: 20,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/share/doc/foo/README".into(),
                mode: 0o644,
                sha256: "c".repeat(64),
                size: 30,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "1".repeat(64),
            value: "2".repeat(128),
        },
    }
}

fn paths(m: &Manifest) -> Vec<&str> {
    m.files.iter().map(FileEntry::path).collect()
}

#[test]
fn keep_all_reproduces_the_full_parse() {
    for (name, bytes) in corpus_manifests("happy")
        .into_iter()
        .chain(corpus_manifests("canonical"))
    {
        let full = match pkg_format::parse(&bytes) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let head = pkg_format::parse_head(&bytes, &keep_all)
            .unwrap_or_else(|e| panic!("{name}: head parse failed: {e}"));
        assert_eq!(full, head, "{name}: keep-all head diverged from full parse");
    }
}

#[test]
fn keep_none_changes_nothing_but_the_file_list() {
    for (name, bytes) in corpus_manifests("happy")
        .into_iter()
        .chain(corpus_manifests("canonical"))
    {
        let Ok(full) = pkg_format::parse(&bytes) else {
            continue;
        };
        let head = pkg_format::parse_head(&bytes, &keep_none)
            .unwrap_or_else(|e| panic!("{name}: head parse failed: {e}"));
        let mut stripped = full.clone();
        stripped.files = head.files.clone();
        assert_eq!(stripped, head, "{name}: head changed a non-file section");
        assert!(
            head.files.len() <= full.files.len(),
            "{name}: head invented file entries"
        );
    }
}

/// The invariant the elision rests on: a provider whose realname lives only in
/// the file list must still report its ABI token, or resolution silently
/// treats it as bare and satisfies any interface floor.
#[test]
fn abi_token_survives_elision() {
    for (name, bytes) in corpus_manifests("happy")
        .into_iter()
        .chain(corpus_manifests("canonical"))
    {
        let Ok(full) = pkg_format::parse(&bytes) else {
            continue;
        };
        let head = pkg_format::parse_head(&bytes, &keep_none).expect("head parse");
        for cap in full.deps.provides.keys() {
            if cap.namespace.as_str() != "soname" {
                continue;
            }
            assert_eq!(
                pkg_format::provided_abi_token(&full, &cap.name),
                pkg_format::provided_abi_token(&head, &cap.name),
                "{name}: abi token for {} changed under elision",
                cap.name
            );
        }
    }
}

#[test]
fn abi_realname_and_soname_symlink_are_retained() {
    let bytes = pkg_format::write(&sample());
    let head = pkg_format::parse_head(&bytes, &keep_none).expect("head parse");
    assert_eq!(
        paths(&head),
        vec!["/usr/lib64/libfoo.so.1", "/usr/lib64/libfoo.so.1.2.3"],
        "only the two entries provided_abi_token reads should survive"
    );
    assert_eq!(
        pkg_format::provided_abi_token(&head, "libfoo.so.1").as_deref(),
        Some("2.3")
    );
}

/// A declared `abi` attribute is the whole answer, so the file list carries
/// nothing resolution needs and goes entirely.
#[test]
fn declared_abi_attribute_needs_no_files() {
    let mut m = sample();
    m.deps.provides.insert(
        Capability::soname("libfoo.so.1"),
        ProvideAttrs {
            abi: Some("2.3".into()),
        },
    );
    let bytes = pkg_format::write(&m);
    let head = pkg_format::parse_head(&bytes, &keep_none).expect("head parse");
    assert!(head.files.is_empty(), "got {:?}", paths(&head));
    assert_eq!(
        pkg_format::provided_abi_token(&head, "libfoo.so.1").as_deref(),
        Some("2.3")
    );
}

#[test]
fn keep_predicate_selects_by_path() {
    let bytes = pkg_format::write(&sample());
    let head = pkg_format::parse_head(&bytes, &|p| p.starts_with("/usr/bin/")).expect("head parse");
    assert!(paths(&head).contains(&"/usr/bin/foo"));
    assert!(!paths(&head).contains(&"/usr/share/doc/foo/README"));
}

#[test]
fn kept_entries_keep_every_field() {
    let bytes = pkg_format::write(&sample());
    let head = pkg_format::parse_head(&bytes, &|p| p == "/usr/bin/foo").expect("head parse");
    let full = pkg_format::parse(&bytes).expect("full parse");
    let pick = |m: &Manifest| {
        m.files
            .iter()
            .find(|f| f.path() == "/usr/bin/foo")
            .cloned()
            .expect("entry present")
    };
    assert_eq!(pick(&head), pick(&full));
}

#[test]
fn a_manifest_with_no_files_still_parses() {
    let mut m = sample();
    m.files.clear();
    m.deps.provides.clear();
    let bytes = pkg_format::write(&m);
    assert_eq!(
        pkg_format::parse_head(&bytes, &keep_none).expect("head parse"),
        m
    );
}

#[test]
fn escaped_path_reaches_the_predicate_decoded() {
    let mut m = sample();
    m.deps.provides.clear();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: "/usr/share/odd/a\"b\\c".into(),
        mode: 0o644,
        sha256: "d".repeat(64),
        size: 1,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    let bytes = pkg_format::write(&m);
    let seen = std::cell::RefCell::new(Vec::new());
    let head = pkg_format::parse_head(&bytes, &|p| {
        seen.borrow_mut().push(p.to_string());
        false
    })
    .expect("head parse");
    assert!(head.files.is_empty());
    assert_eq!(
        seen.into_inner(),
        vec!["/usr/share/odd/a\"b\\c".to_string()]
    );
}

/// Every escape the canonical writer can emit, decoded before the predicate
/// sees it. A wrong decode does not fail loudly: it hands `keep` a path that
/// is not the entry's path, and the wrong entries are elided.
#[test]
fn every_canonical_escape_decodes_before_the_predicate() {
    let odd = "/usr/share/odd/b\u{8}t\tn\nf\u{c}r\rc\u{1}q\"s\\\\";
    let mut m = sample();
    m.deps.provides.clear();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: odd.into(),
        mode: 0o644,
        sha256: "d".repeat(64),
        size: 1,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    let bytes = pkg_format::write(&m);
    let text = std::str::from_utf8(&bytes).expect("utf-8");
    for esc in ["\\b", "\\t", "\\n", "\\f", "\\r", "\\u0001", "\\\"", "\\\\"] {
        assert!(text.contains(esc), "writer did not emit {esc}");
    }

    let seen = std::cell::RefCell::new(Vec::new());
    let head = pkg_format::parse_head(&bytes, &|p| {
        seen.borrow_mut().push(p.to_string());
        false
    })
    .expect("head parse");
    assert!(head.files.is_empty());
    assert_eq!(seen.into_inner(), vec![odd.to_string()]);
}

/// `\U` is unreachable from the canonical writer, which escapes only control
/// characters, but a hand-written manifest may carry one and the two parses
/// still have to agree on what the path is.
#[test]
fn an_eight_digit_escape_decodes_like_the_full_parse() {
    let mut m = sample();
    m.deps.provides.clear();
    m.files.truncate(1);
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let text = text.replace("/usr/lib64/libfoo.so.1.2.3", "/usr/share/odd/\\U0001F600");
    let full = pkg_format::parse(text.as_bytes()).expect("full parse");

    let seen = std::cell::RefCell::new(Vec::new());
    pkg_format::parse_head(text.as_bytes(), &|p| {
        seen.borrow_mut().push(p.to_string());
        false
    })
    .expect("head parse");
    assert_eq!(seen.into_inner(), vec![full.files[0].path().to_string()]);
}

/// An entry whose path cannot be read is kept, so the full parse reports it.
/// The failure this guards is the opposite: reading past the newline finds
/// some later field's quote, invents a path, and elides the entry into
/// silence.
#[test]
fn an_unreadable_path_is_kept_rather_than_elided() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let broken = text.replace(
        "path = \"/usr/share/doc/foo/README\"",
        "path = \"/usr/share/doc/foo/README",
    );
    assert!(pkg_format::parse(broken.as_bytes()).is_err());
    assert!(
        pkg_format::parse_head(broken.as_bytes(), &keep_none).is_err(),
        "an entry with an unterminated path must reach the strict parse"
    );
}

/// The blank line between sections is the canonical writer's habit, not part
/// of the framing contract: the offsets have to land on the `[` of the
/// header, not one byte either side of it.
#[test]
fn framing_does_not_depend_on_blank_lines_between_sections() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let tight = text.replace("\n\n[", "\n[");
    assert!(!tight.contains("\n\n"), "no blank line survives");
    let full = pkg_format::parse(tight.as_bytes()).expect("full parse");
    assert_eq!(
        pkg_format::parse_head(tight.as_bytes(), &keep_all).expect("head parse"),
        full
    );
    let head =
        pkg_format::parse_head(tight.as_bytes(), &|p| p == "/usr/bin/foo").expect("head parse");
    assert_eq!(
        paths(&head),
        vec![
            "/usr/bin/foo",
            "/usr/lib64/libfoo.so.1",
            "/usr/lib64/libfoo.so.1.2.3"
        ]
    );
}

/// Truncated bytes reach `parse_head` whenever a fetch or a cache entry is
/// short; every prefix has to come back as an error, never a panic.
#[test]
fn every_truncation_errors_instead_of_panicking() {
    let bytes = pkg_format::write(&sample());
    for n in 0..bytes.len() {
        let prefix = &bytes[..n];
        assert_eq!(
            pkg_format::parse_head(prefix, &keep_all).ok(),
            pkg_format::parse(prefix).ok(),
            "a {n}-byte prefix disagreed with the full parse"
        );
    }
    for probe in [
        &b"\n[[files]]\n"[..],
        &b"\n[signature]\n"[..],
        &b"\n[[files]]\n\n[signature]\n"[..],
        &b"[[files]]"[..],
    ] {
        assert!(pkg_format::parse_head(probe, &keep_none).is_err());
    }
}

/// Non-canonical framing (a section after `[[files]]` that is not
/// `[signature]`) must not be spliced away; the fallback is a full parse.
#[test]
fn non_canonical_framing_falls_back_to_a_full_parse() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let (before, after) = text.split_once("[signature]").expect("signature section");
    let reordered = format!("{before}[meta]\ndescription = \"moved\"\n\n[signature]{after}");
    let head = pkg_format::parse_head(reordered.as_bytes(), &keep_none).expect("head parse");
    let full = pkg_format::parse(reordered.as_bytes()).expect("full parse");
    assert_eq!(head, full);
    assert_eq!(head.files.len(), 4, "no entry may be dropped on fallback");
}

#[test]
fn head_errors_are_the_full_parse_errors() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let broken = text.replace("release = 4", "release = \"four\"");
    let head = pkg_format::parse_head(broken.as_bytes(), &keep_none).expect_err("must fail");
    let full = pkg_format::parse(broken.as_bytes()).expect_err("must fail");
    assert_eq!(head, full);
}

#[test]
fn a_broken_entry_that_is_kept_still_errors() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let broken = text.replace(
        &format!("sha256 = \"{}\"", "b".repeat(64)),
        "sha256 = \"nope\"",
    );
    assert!(pkg_format::parse_head(broken.as_bytes(), &|p| p == "/usr/bin/foo").is_err());
}

/// The documented cost of eliding: entries nobody kept are not validated, so a
/// manifest the full parse rejects can pass a head parse. Nothing installs off
/// a head parse, which is what makes that acceptable.
#[test]
fn elided_entries_are_not_validated() {
    let m = sample();
    let text = String::from_utf8(pkg_format::write(&m)).expect("utf-8");
    let broken = text.replace(
        &format!("sha256 = \"{}\"", "c".repeat(64)),
        "sha256 = \"nope\"",
    );
    assert!(pkg_format::parse(broken.as_bytes()).is_err());
    assert!(pkg_format::parse_head(broken.as_bytes(), &keep_none).is_ok());
}

#[test]
fn malformed_corpus_is_rejected_by_both_parses() {
    for (name, bytes) in corpus_manifests("malformed") {
        if pkg_format::parse(&bytes).is_ok() {
            continue;
        }
        // keep_all reproduces the full parse, so a rejection there is exact.
        assert!(
            pkg_format::parse_head(&bytes, &keep_all).is_err(),
            "{name}: keep-all head accepted what the full parse rejected"
        );
    }
}

/// Soak the elision against a real published repo. Ignored by default (it
/// needs a repo on disk); the synthetic vectors above are the CI gate.
///
///   PKG_FORMAT_SOAK_REPO=/data/repo/Common \
///     cargo test -p pkg-format --test head -- --ignored --nocapture
#[test]
#[ignore]
fn soak_a_published_repo() {
    let Ok(root) = std::env::var("PKG_FORMAT_SOAK_REPO") else {
        panic!("set PKG_FORMAT_SOAK_REPO to a repo root");
    };
    let mut stack = vec![PathBuf::from(&root).join("pkgs")];
    let (mut n, mut elided, mut kept, mut full_bytes, mut head_bytes) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.file_name().and_then(|s| s.to_str()) != Some("pkg-meta") {
                continue;
            }
            let bytes = fs::read(&path).expect("read");
            let Ok(full) = pkg_format::parse(&bytes) else {
                continue;
            };
            n += 1;
            full_bytes += bytes.len() as u64;
            let head = pkg_format::parse_head(&bytes, &keep_none)
                .unwrap_or_else(|e| panic!("{}: head parse failed: {e}", path.display()));
            head_bytes += pkg_format::write(&head).len() as u64;
            let mut stripped = full.clone();
            stripped.files = head.files.clone();
            assert_eq!(stripped, head, "{}: head changed a section", path.display());
            for cap in full.deps.provides.keys() {
                if cap.namespace.as_str() != "soname" {
                    continue;
                }
                assert_eq!(
                    pkg_format::provided_abi_token(&full, &cap.name),
                    pkg_format::provided_abi_token(&head, &cap.name),
                    "{}: abi token for {} changed",
                    path.display(),
                    cap.name
                );
            }
            elided += (full.files.len() - head.files.len()) as u64;
            kept += head.files.len() as u64;
            assert_eq!(
                pkg_format::parse_head(&bytes, &keep_all).expect("keep-all"),
                full,
                "{}: keep-all diverged",
                path.display()
            );
        }
    }
    println!(
        "{n} manifests, {full_bytes} bytes -> {head_bytes} head bytes ({:.1}%), \
         {kept} entries kept, {elided} elided",
        100.0 * head_bytes as f64 / full_bytes as f64
    );
    assert!(n > 0, "no manifests found under {root}");
}

/// What the elision is worth, on the same corpus. Ignored; timing, not a gate.
#[test]
#[ignore]
fn soak_timing() {
    let root = std::env::var("PKG_FORMAT_SOAK_REPO").expect("PKG_FORMAT_SOAK_REPO");
    let mut stack = vec![PathBuf::from(&root).join("pkgs")];
    let mut blobs = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
                blobs.push(fs::read(&path).expect("read"));
            }
        }
    }
    let total: usize = blobs.iter().map(Vec::len).sum();
    let t = std::time::Instant::now();
    let n = blobs
        .iter()
        .filter(|b| pkg_format::parse(b).is_ok())
        .count();
    let full = t.elapsed();
    let t = std::time::Instant::now();
    let m = blobs
        .iter()
        .filter(|b| pkg_format::parse_head(b, &keep_none).is_ok())
        .count();
    let head = t.elapsed();
    println!(
        "{} manifests, {:.1} MiB\n  parse      {:>8.3}s\n  parse_head {:>8.3}s  ({:.1}x)",
        blobs.len(),
        total as f64 / 1048576.0,
        full.as_secs_f64(),
        head.as_secs_f64(),
        full.as_secs_f64() / head.as_secs_f64()
    );
    assert_eq!(
        n, m,
        "head parse accepted a different set than the full parse"
    );
}

/// A multi-line string can hold a newline followed by `[[files]]`, which the
/// byte framing would otherwise split into an entry the full parse never saw.
#[test]
fn a_multi_line_string_cannot_smuggle_in_a_file_entry() {
    let bytes = fs::read(corpus_dir("happy").join("03-symlink.toml")).expect("fixture");
    let canonical = pkg_format::write(&pkg_format::parse(&bytes).expect("fixture parses"));
    let text = String::from_utf8(canonical).expect("utf-8");
    let usr_bin = |p: &str| p.starts_with("/usr/bin/");
    for (open, close) in [("\"\"\"", "\"\"\""), ("'''", "'''")] {
        for tail in [" #", ""] {
            let smuggled = format!(
                "{open}x\n[[files]]\npath = \"/usr/bin/evil\"\ntarget = \"/bin/sh\"{tail}{close}"
            );
            let forged = text.replacen("\"libfoo.so.2\"\n", &format!("{smuggled}\n"), 1);
            assert_ne!(forged, text, "the target must have been replaced");
            let head = pkg_format::parse_head(forged.as_bytes(), &usr_bin);
            let full = pkg_format::parse(forged.as_bytes());
            assert_eq!(head.is_ok(), full.is_ok(), "{open}{tail}: head {head:?} full {full:?}");
            if let (Ok(h), Ok(f)) = (head, full) {
                assert!(h.files.iter().all(|e| f.files.contains(e)), "{open}{tail}");
            }
        }
    }
}
