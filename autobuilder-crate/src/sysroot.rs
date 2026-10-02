//! Discovering already-built dependency crates from a staged sysroot, and
//! the target-triple / rustlib-path conventions the probe and the pipeline
//! autodep both need. A staged crate's ident and token ride in its `.rlib`
//! filename (`lib<ident>-<token>.rlib`), so the available dependency set is
//! recovered by reading the rustlib lib directory -- no pkg-meta parse.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::single::DepArtifact;

/// The rustc target triple for an Ur Project arch. x86_64 only today; aarch64 is
/// deferred (see the aarch64 note), so anything else falls through to the
/// GNU/Linux convention rather than erroring.
pub fn target_triple(arch: &str) -> String {
    format!("{arch}-unknown-linux-gnu")
}

/// The rustlib library directory relative to a `/usr` root:
/// `usr/lib/rustlib/<triple>/lib`. Rust's std sysroot layout is always under
/// `/usr/lib/rustlib` (not the arch libdir), matching the `rustlib` classify
/// rule (see docs/design/rust-packaging.md).
pub fn rustlib_lib_dir(usr_root: &Path, triple: &str) -> PathBuf {
    usr_root.join("usr/lib/rustlib").join(triple).join("lib")
}

/// The in-sandbox rustlib lib dir (`/usr/lib/rustlib/<triple>/lib`): where
/// rustc reads staged dependency `.rlib`s via `-L`/`--extern`.
pub fn insandbox_rustlib_lib_dir(triple: &str) -> String {
    format!("/usr/lib/rustlib/{triple}/lib")
}

/// Parse a crate artifact filename into its ident and token. Handles a library
/// crate's `.rlib`/`.rmeta` and a **proc-macro** crate's `.so` (proc-macros
/// compile to a host dylib, not an rlib): `lib<ident>-<token>.<ext>` ->
/// `DepArtifact { ident, token }`. An ident is `[a-z0-9_]` (rustc-normalized,
/// no hyphens), so the *last* `-` separates it from the token. Returns `None`
/// for anything not shaped like a token-stamped crate artifact.
pub fn parse_rlib_filename(fname: &str) -> Option<DepArtifact> {
    let proc_macro = fname.ends_with(".so");
    let stem = fname
        .strip_suffix(".rlib")
        .or_else(|| fname.strip_suffix(".rmeta"))
        .or_else(|| fname.strip_suffix(".so"))?;
    let rest = stem.strip_prefix("lib")?;
    let (ident, token) = rest.rsplit_once('-')?;
    if ident.is_empty() || token.is_empty() {
        return None;
    }
    // A hyphenated non-crate file must not masquerade as an artifact.
    if !token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(DepArtifact {
        ident: ident.to_string(),
        token: token.to_string(),
        proc_macro,
    })
}

/// Scan a rustlib lib directory for staged dependency crates, keyed by ident.
/// Missing/unreadable directory -> empty (a leaf crate with no deps, or a
/// stage without a rustlib tree). Only the LINK artifacts are considered --
/// `.rlib` (library) and `.so` (proc-macro); the `.rmeta` is skipped, since it
/// rides alongside and would otherwise mis-set the proc-macro flag (a
/// proc-macro ships `.so` + `.rmeta`).
pub fn scan_staged_deps(rustlib_lib_dir: &Path) -> BTreeMap<String, DepArtifact> {
    let mut out: BTreeMap<String, (DepArtifact, bool)> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(rustlib_lib_dir) else {
        return BTreeMap::new();
    };
    // Sorted, so which artifact wins never depends on readdir order.
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();

    for name in names {
        if name.ends_with(".rmeta") {
            continue;
        }
        let Some(art) = parse_rlib_filename(&name) else {
            continue;
        };
        let linkable = rlib_is_linkable(&rustlib_lib_dir.join(&name));
        // A linkable artifact displaces a metadata stub; nothing displaces a linkable one.
        match out.get(&art.ident) {
            Some((_, prev_linkable)) if *prev_linkable || !linkable => {}
            _ => {
                out.insert(art.ident.clone(), (art, linkable));
            }
        }
    }
    out.into_iter().map(|(k, (art, _))| (k, art)).collect()
}

/// Not one of the toolchain's `-Zembed-metadata=no` stubs (larger sibling
/// `.rmeta`, measured on object/libc/memchr/hashbrown) and carries an object.
fn rlib_is_linkable(path: &Path) -> bool {
    !rmeta_holds_the_metadata(path) && rlib_carries_objects(path)
}

fn rmeta_holds_the_metadata(path: &Path) -> bool {
    let (Ok(rlib), Ok(rmeta)) = (
        std::fs::metadata(path),
        std::fs::metadata(path.with_extension("rmeta")),
    ) else {
        return false;
    };
    rmeta.len() > rlib.len()
}

/// A proc-macro `.so` is not an archive and is always linkable; an unreadable
/// or malformed file is treated as linkable so this can only ever break a tie,
/// never drop an artifact.
fn rlib_carries_objects(path: &Path) -> bool {
    use std::io::Read;

    let Ok(mut f) = std::fs::File::open(path) else {
        return true;
    };
    let mut magic = [0u8; 8];
    if f.read_exact(&mut magic).is_err() || &magic != b"!<arch>\n" {
        return true;
    }
    // ar member header: 16B name, 12B mtime, 6B uid, 6B gid, 8B mode,
    // 10B size, 2B terminator.
    let mut header = [0u8; 60];
    let mut long_names = Vec::new();
    loop {
        match read_full(&mut f, &mut header) {
            Some(0) => break,
            Some(60) => {}
            _ => return true,
        }
        let raw = String::from_utf8_lossy(&header[0..16])
            .trim_end()
            .to_string();
        let Ok(size) = String::from_utf8_lossy(&header[48..58])
            .trim()
            .parse::<u64>()
        else {
            return true;
        };
        // Members are padded to an even offset.
        let skip = size + (size % 2);
        // rustc's member names run well past ar's 16-byte name field, so GNU ar
        // parks them in the `//` string table and the header carries `/<offset>`
        // into it. Reading only the header field sees no `.o` for ANY real
        // rlib -- which is how eefa36ff's member scan came to pass its
        // short-name tests and still decide nothing in a live sysroot.
        if raw == "//" {
            long_names.clear();
            match f.by_ref().take(size).read_to_end(&mut long_names) {
                Ok(n) if n as u64 == size => {}
                _ => return true,
            }
            if size % 2 == 1 && f.read_exact(&mut [0u8; 1]).is_err() {
                return true;
            }
            continue;
        }
        let name = match raw.strip_prefix('/').and_then(|r| r.parse::<usize>().ok()) {
            Some(off) if off >= long_names.len() => return true,
            Some(off) => String::from_utf8_lossy(&long_names[off..])
                .split(['/', '\n'])
                .next()
                .unwrap_or("")
                .to_string(),
            None => raw.trim_end_matches('/').to_string(),
        };
        if name.ends_with(".o") {
            return true;
        }
        match std::io::copy(&mut f.by_ref().take(skip), &mut std::io::sink()) {
            Ok(n) if n >= size => {}
            _ => return true,
        }
    }
    false
}

// Bytes read before EOF, or None on an I/O error.
fn read_full(f: &mut impl std::io::Read, buf: &mut [u8]) -> Option<usize> {
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(got)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn triple_maps_x86_64_and_falls_through() {
        assert_eq!(target_triple("x86_64"), "x86_64-unknown-linux-gnu");
        assert_eq!(target_triple("riscv64"), "riscv64-unknown-linux-gnu");
    }

    #[test]
    fn parses_token_stamped_rlib_and_rmeta() {
        assert_eq!(
            parse_rlib_filename("libserde_derive-8e10780bb61636e1.rlib"),
            Some(DepArtifact {
                ident: "serde_derive".into(),
                token: "8e10780bb61636e1".into(),
                proc_macro: false,
            })
        );
        assert_eq!(
            parse_rlib_filename("libcfg_if-deadbeef.rmeta"),
            Some(DepArtifact {
                ident: "cfg_if".into(),
                token: "deadbeef".into(),
                proc_macro: false
            })
        );
        // A proc-macro crate's host dylib -> proc_macro = true.
        assert_eq!(
            parse_rlib_filename("libpaste-2037430dc7c7660e.so"),
            Some(DepArtifact {
                ident: "paste".into(),
                token: "2037430dc7c7660e".into(),
                proc_macro: true,
            })
        );
    }

    #[test]
    fn rejects_non_artifact_names() {
        assert_eq!(parse_rlib_filename("Cargo.toml"), None);
        assert_eq!(parse_rlib_filename("notalib.rlib"), None); // no lib prefix
        assert_eq!(parse_rlib_filename("lib-abc.rlib"), None); // empty ident
        // A non-hex "token" (a hyphenated name with no real token) is rejected.
        assert_eq!(parse_rlib_filename("libsome_thing.rlib"), None); // no '-'
        assert_eq!(parse_rlib_filename("libserde-AAAA1111.rlib"), None);
    }

    #[test]
    fn scans_a_rustlib_dir_keyed_by_ident() {
        let td = TempDir::new().unwrap();
        let dir = td.path();
        fs::write(dir.join("libserde-aaaa1111.rlib"), b"").unwrap();
        fs::write(dir.join("libserde-aaaa1111.rmeta"), b"").unwrap();
        fs::write(dir.join("libcfg_if-bbbb2222.rlib"), b"").unwrap();
        fs::write(dir.join("README"), b"").unwrap();
        let deps = scan_staged_deps(dir);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps["serde"].token, "aaaa1111");
        assert_eq!(deps["cfg_if"].token, "bbbb2222");
    }

    /// Build an `ar` archive with the given member names, so a test can make
    /// a real metadata stub (`lib.rmeta` only) and a real linkable rlib
    /// (carrying a `.o`) without shipping binary fixtures.
    fn ar_with_members(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, body) in members {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                format!("{name}/"),
                0,
                0,
                0,
                100644,
                body.len()
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    /// GNU ar parks any member name past 16 bytes in a `//` string table and
    /// leaves `/<offset>` in the header. Every name rustc emits is that long,
    /// so a scan that reads only the header field is the shape that matters.
    fn ar_with_long_named_members(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut table = String::new();
        let mut offsets = Vec::new();
        for (name, _) in members {
            offsets.push(table.len());
            table.push_str(name);
            table.push_str("/\n");
        }
        if table.len() % 2 == 1 {
            table.push('\n');
        }
        let mut out = b"!<arch>\n".to_vec();
        let header = |name: String, len: usize| {
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name, 0, 0, 0, 100644, len
            )
        };
        out.extend_from_slice(header("//".into(), table.len()).as_bytes());
        out.extend_from_slice(table.as_bytes());
        for ((_, body), off) in members.iter().zip(offsets) {
            out.extend_from_slice(header(format!("/{off}"), body.len()).as_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    #[test]
    fn linkable_rlib_wins_over_a_metadata_stub() {
        // Base's rust toolchain stages its own private std-build copy of a
        // crate beside Common's real one. Before this, which one a build drew
        // was readdir order -- a coin flip that failed the job with "only
        // metadata stub found for rlib dependency libc".
        let td = TempDir::new().unwrap();
        let dir = td.path();
        let stub = ar_with_members(&[("lib.rmeta", b"stub")]);
        let full = ar_with_members(&[("libc.o", b"\x7fELF-ish"), ("lib.rmeta", b"real")]);
        fs::write(dir.join("liblibc-f477184450659c12.rlib"), &stub).unwrap();
        fs::write(dir.join("liblibc-29d1d38ea8b0ad4d.rlib"), &full).unwrap();

        let deps = scan_staged_deps(dir);
        assert_eq!(deps.len(), 1);
        assert_eq!(
            deps["libc"].token, "29d1d38ea8b0ad4d",
            "the crate carrying objects wins, whichever order the names sort in"
        );
    }

    #[test]
    fn stub_carrying_an_object_still_loses_to_the_real_crate() {
        // The shape that broke pkg 0.0.15, in the encoding rustc actually
        // emits. Two things defeated the member scan at once: the toolchain's
        // `object` stub does carry a `.rcgu.o`, and every real member name is
        // long enough to live in the `//` table, so neither archive looked
        // like it held an object. Sorted order then handed the tie to the
        // stub, and 110445ef sorts ahead of 2abcdbb8.
        let td = TempDir::new().unwrap();
        let dir = td.path();
        let stub = ar_with_long_named_members(&[
            (
                "object-110445ef6c41ac6e.object.e3c14f2842eaa460-cgu.0.rcgu.o",
                b"tiny",
            ),
            ("lib.rmeta", b"stub"),
        ]);
        let full = ar_with_long_named_members(&[
            (
                "object-2abcdbb8e53b0cf0.object.657b48565b43e228-cgu.0.rcgu.o",
                b"objects",
            ),
            ("lib.rmeta", b"real"),
        ]);
        assert!(
            rlib_carries_objects_of(&stub),
            "long member names must resolve"
        );
        fs::write(dir.join("libobject-110445ef6c41ac6e.rlib"), &stub).unwrap();
        fs::write(
            dir.join("libobject-110445ef6c41ac6e.rmeta"),
            vec![0u8; 4096],
        )
        .unwrap();
        fs::write(dir.join("libobject-2abcdbb8e53b0cf0.rlib"), &full).unwrap();
        fs::write(dir.join("libobject-2abcdbb8e53b0cf0.rmeta"), b"small").unwrap();

        let deps = scan_staged_deps(dir);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps["object"].token, "2abcdbb8e53b0cf0");
    }

    fn rlib_carries_objects_of(bytes: &[u8]) -> bool {
        let td = TempDir::new().unwrap();
        let p = td.path().join("x.rlib");
        fs::write(&p, bytes).unwrap();
        rlib_carries_objects(&p)
    }

    #[test]
    fn stub_only_ident_is_still_reported() {
        // A tie can only ever be broken, never turned into a dropped dep: an
        // ident whose sole artifact is a stub still shows up, so the failure
        // stays rustc's clear message rather than an unexplained missing
        // --extern.
        let td = TempDir::new().unwrap();
        let dir = td.path();
        let stub = ar_with_members(&[("lib.rmeta", b"stub")]);
        fs::write(dir.join("liblibc-f477184450659c12.rlib"), &stub).unwrap();
        let deps = scan_staged_deps(dir);
        assert_eq!(deps["libc"].token, "f477184450659c12");
    }

    #[test]
    fn scan_is_stable_across_equivalent_dirs() {
        // Two same-ident artifacts that are both linkable: the winner is
        // decided by sorted filename, not by whatever order the filesystem
        // hands back.
        let full = ar_with_members(&[("x.o", b"objects")]);
        let mut seen = Vec::new();
        for order in [[0usize, 1usize], [1, 0]] {
            let td = TempDir::new().unwrap();
            let names = ["libserde-aaaa1111.rlib", "libserde-bbbb2222.rlib"];
            for i in order {
                fs::write(td.path().join(names[i]), &full).unwrap();
            }
            seen.push(scan_staged_deps(td.path())["serde"].token.clone());
        }
        assert_eq!(seen[0], seen[1]);
    }

    #[test]
    fn stub_without_objects_carries_none() {
        assert!(!rlib_carries_objects_of(&ar_with_members(&[("lib.rmeta", b"stub")])));
        assert!(!rlib_carries_objects_of(&ar_with_long_named_members(&[(
            "a-very-long-member-name.rmeta",
            b"stub"
        )])));
        assert!(!rlib_carries_objects_of(b"!<arch>\n"));
        assert!(rlib_carries_objects_of(b"not an archive"));
        assert!(rlib_carries_objects(Path::new("/no/such/file.rlib")));
    }

    fn raw_header(name: &str, size: &str) -> String {
        format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", name, 0, 0, 0, 100644, size)
    }

    #[test]
    fn oversize_long_name_table_is_linkable_without_allocating() {
        let mut ar = b"!<arch>\n".to_vec();
        ar.extend_from_slice(raw_header("//", "9999999999").as_bytes());
        ar.extend_from_slice(b"short");
        assert!(rlib_carries_objects_of(&ar));
    }

    #[test]
    fn malformed_archives_are_linkable() {
        let mut truncated = ar_with_members(&[("lib.rmeta", b"stub")]);
        truncated.extend_from_slice(&raw_header("lib.rmeta/", "4").as_bytes()[..30]);
        assert!(rlib_carries_objects_of(&truncated));

        let mut bad_size = b"!<arch>\n".to_vec();
        bad_size.extend_from_slice(raw_header("lib.rmeta/", "12x").as_bytes());
        assert!(rlib_carries_objects_of(&bad_size));

        let mut short_body = b"!<arch>\n".to_vec();
        short_body.extend_from_slice(raw_header("lib.rmeta/", "100").as_bytes());
        short_body.extend_from_slice(b"stub");
        assert!(rlib_carries_objects_of(&short_body));

        let mut bad_offset = ar_with_long_named_members(&[("lib.rmeta", b"stub")]);
        bad_offset.extend_from_slice(raw_header("/999999", "4").as_bytes());
        bad_offset.extend_from_slice(b"stub");
        assert!(rlib_carries_objects_of(&bad_offset));
    }

    #[test]
    fn of_two_stubs_the_first_sorted_name_stays() {
        let td = TempDir::new().unwrap();
        let stub = ar_with_members(&[("lib.rmeta", b"stub")]);
        fs::write(td.path().join("liblibc-aaaa1111aaaa1111.rlib"), &stub).unwrap();
        fs::write(td.path().join("liblibc-bbbb2222bbbb2222.rlib"), &stub).unwrap();
        assert_eq!(scan_staged_deps(td.path())["libc"].token, "aaaa1111aaaa1111");
    }

    #[test]
    fn an_equal_sized_rmeta_does_not_mark_a_stub() {
        let td = TempDir::new().unwrap();
        let full = ar_with_members(&[("x.o", b"objects")]);
        let p = td.path().join("libx-aaaa1111aaaa1111.rlib");
        fs::write(&p, &full).unwrap();
        fs::write(p.with_extension("rmeta"), vec![0u8; full.len()]).unwrap();
        assert!(rlib_is_linkable(&p));
        fs::write(p.with_extension("rmeta"), vec![0u8; full.len() + 1]).unwrap();
        assert!(!rlib_is_linkable(&p));
    }

    #[test]
    fn eight_bytes_of_non_archive_are_linkable() {
        assert!(rlib_carries_objects_of(b"12345678"));
    }

    #[test]
    fn odd_sized_members_are_padded_to_the_next_header() {
        assert!(!rlib_carries_objects_of(&ar_with_members(&[
            ("lib.rmeta", b"abcde"),
            ("other.rmeta", b"x"),
        ])));
        assert!(rlib_carries_objects_of(&ar_with_members(&[("lib.rmeta", b"abcde"), ("x.o", b"x")])));
    }

    #[test]
    fn an_odd_sized_long_name_table_is_padded() {
        let mut ar = b"!<arch>\n".to_vec();
        ar.extend_from_slice(raw_header("//", "11").as_bytes());
        ar.extend_from_slice(b"lib.rmeta/\n\n");
        ar.extend_from_slice(raw_header("/0", "4").as_bytes());
        ar.extend_from_slice(b"stub");
        assert!(!rlib_carries_objects_of(&ar));
    }

    #[test]
    fn a_truncated_even_long_name_table_is_linkable() {
        let mut ar = b"!<arch>\n".to_vec();
        ar.extend_from_slice(raw_header("//", "100").as_bytes());
        ar.extend_from_slice(b"short");
        assert!(rlib_carries_objects_of(&ar));
    }

    struct Flaky(Vec<std::io::Result<u8>>);

    impl std::io::Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            self.0.remove(0).map(|b| {
                buf[0] = b;
                1
            })
        }
    }

    #[test]
    fn read_full_retries_interrupted_and_fails_on_other_errors() {
        let interrupted = || Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
        let mut buf = [0u8; 2];
        let mut r = Flaky(vec![Ok(b'a'), interrupted(), Ok(b'b')]);
        assert_eq!(read_full(&mut r, &mut buf), Some(2));
        assert_eq!(&buf, b"ab");
        let mut r = Flaky(vec![Err(std::io::Error::other("x")), Ok(b'a'), Ok(b'b')]);
        assert_eq!(read_full(&mut r, &mut buf), None);
        let mut r = Flaky(vec![Ok(b'z')]);
        assert_eq!(read_full(&mut r, &mut buf), Some(1));
    }

    #[test]
    fn rustlib_dirs_are_exact() {
        assert_eq!(
            rustlib_lib_dir(Path::new("/stage"), "x86_64-unknown-linux-gnu"),
            PathBuf::from("/stage/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib")
        );
        assert_eq!(
            insandbox_rustlib_lib_dir("x86_64-unknown-linux-gnu"),
            "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib"
        );
    }

    #[test]
    fn missing_dir_is_empty_not_error() {
        assert!(scan_staged_deps(Path::new("/no/such/dir/at/all")).is_empty());
    }
}
