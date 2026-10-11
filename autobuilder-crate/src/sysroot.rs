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

/// The rustlib artifact a recipe's **declared** build-dep package provides for
/// one crate ident: the ABI token its `rustlib:<ident>` provide carries, plus
/// the package coordinates a mismatch should name. Two semver lines of one
/// crate coexist in a build sysroot whenever a consumer compiled against the
/// older line (nix 0.29 arrives through rtnetlink's rustlib requires while the
/// recipe declared nix 0.30), and an ident-keyed filename scan cannot tell them
/// apart -- so the recipe's own declaration decides which one binds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredDep {
    pub token: String,
    pub package: String,
    pub version: String,
}

/// The dependency crates staged in a sysroot's rustlib dir: every link
/// artifact, ranked per crate ident, plus the declared-package tokens that
/// pick between same-ident lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedDeps {
    by_ident: BTreeMap<String, Vec<DepArtifact>>,
    declared: BTreeMap<String, DeclaredDep>,
}

/// Why no staged artifact could be bound for an ident.
pub(crate) enum Unbound<'a> {
    /// The ident has no staged artifact at all.
    Missing,
    /// The ident is staged, but no candidate carries the declared token.
    Mismatch {
        declared: &'a DeclaredDep,
        staged: &'a [DepArtifact],
    },
}

impl StagedDeps {
    /// Attach the recipe-declared artifact per ident (`[build_deps]` resolved
    /// to the packages' `rustlib:` provides).
    pub fn with_declared(mut self, declared: BTreeMap<String, DeclaredDep>) -> Self {
        self.declared = declared;
        self
    }

    /// How many distinct crate idents are staged.
    pub fn len(&self) -> usize {
        self.by_ident.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ident.is_empty()
    }

    /// Every staged artifact for `ident`, best-ranked first.
    pub fn candidates(&self, ident: &str) -> &[DepArtifact] {
        self.by_ident.get(ident).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The artifact to link for `ident`, or `None` when nothing binds.
    pub fn get(&self, ident: &str) -> Option<&DepArtifact> {
        self.bind(ident).ok()
    }

    pub(crate) fn bind(&self, ident: &str) -> Result<&DepArtifact, Unbound<'_>> {
        let staged = self.by_ident.get(ident).map(Vec::as_slice).unwrap_or(&[]);
        let Some(first) = staged.first() else {
            return Err(Unbound::Missing);
        };
        let Some(declared) = self.declared.get(ident) else {
            return Ok(first);
        };
        staged
            .iter()
            .find(|a| a.token == declared.token)
            .ok_or(Unbound::Mismatch { declared, staged })
    }
}

impl From<BTreeMap<String, DepArtifact>> for StagedDeps {
    fn from(map: BTreeMap<String, DepArtifact>) -> Self {
        StagedDeps {
            by_ident: map.into_iter().map(|(k, v)| (k, vec![v])).collect(),
            declared: BTreeMap::new(),
        }
    }
}

impl std::ops::Index<&str> for StagedDeps {
    type Output = DepArtifact;

    fn index(&self, ident: &str) -> &DepArtifact {
        self.get(ident).expect("ident staged")
    }
}

/// Scan a rustlib lib directory for staged dependency crates, keyed by ident.
/// Missing/unreadable directory -> empty (a leaf crate with no deps, or a
/// stage without a rustlib tree). Only the LINK artifacts are considered --
/// `.rlib` (library) and `.so` (proc-macro); the `.rmeta` is skipped, since it
/// rides alongside and would otherwise mis-set the proc-macro flag (a
/// proc-macro ships `.so` + `.rmeta`).
///
/// Every artifact an ident has is kept, ranked: a linkable one outranks a
/// metadata stub, and filename order breaks the remaining ties. The top of the
/// ranking is what binds unless a declared dep names another token -- so a
/// single-artifact ident, which is almost every ident, is decided exactly as
/// it was before same-ident lines were addressable.
pub fn scan_staged_deps(rustlib_lib_dir: &Path) -> StagedDeps {
    let Ok(entries) = std::fs::read_dir(rustlib_lib_dir) else {
        return StagedDeps::default();
    };
    // Sorted, so the ranking never depends on readdir order.
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();

    let mut ranked: BTreeMap<String, Vec<(bool, DepArtifact)>> = BTreeMap::new();
    for name in names {
        if name.ends_with(".rmeta") {
            continue;
        }
        let Some(art) = parse_rlib_filename(&name) else {
            continue;
        };
        let linkable = rlib_is_linkable(&rustlib_lib_dir.join(&name));
        ranked
            .entry(art.ident.clone())
            .or_default()
            .push((linkable, art));
    }
    let by_ident = ranked
        .into_iter()
        .map(|(ident, mut cands)| {
            cands.sort_by_key(|(linkable, _)| !*linkable);
            (ident, cands.into_iter().map(|(_, art)| art).collect())
        })
        .collect();
    StagedDeps {
        by_ident,
        declared: BTreeMap::new(),
    }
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
        let mut r = Flaky(vec![Ok(b'c'), Ok(b'd'), Ok(b'e')]);
        assert_eq!(read_full(&mut r, &mut buf), Some(2), "a full buffer stops reading");
        assert_eq!(&buf, b"cd");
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

    /// Two linkable artifacts of one ident, both real crates: nix 0.30.1 (the
    /// line rust-mozim declared, the only one with the `time` feature) and nix
    /// 0.29.0, which rtnetlink and the netlink-* crates were compiled against
    /// and which their rustlib requires therefore drag in. Before the declared
    /// artifact decided, the lexicographically first filename won -- 209876a8
    /// over b7e0f5c1 -- so mozim compiled against 0.29 and failed with "the
    /// item is gated behind the `time` feature".
    fn two_nix_lines() -> (TempDir, String) {
        let td = TempDir::new().unwrap();
        let full = ar_with_members(&[("nix.o", b"objects")]);
        for token in ["209876a8bc3ae8fe", "b7e0f5c1a2d34e60"] {
            fs::write(td.path().join(format!("libnix-{token}.rlib")), &full).unwrap();
        }
        let src = "[package]\nname = \"mozim\"\nversion = \"0.3.1\"\n\n[dependencies]\nnix = \"0.30\"\n";
        (td, src.to_string())
    }

    fn nix_0_30() -> BTreeMap<String, DeclaredDep> {
        [(
            "nix".to_string(),
            DeclaredDep {
                token: "b7e0f5c1a2d34e60".to_string(),
                package: "rust-nix-0_30".to_string(),
                version: "0.30.1".to_string(),
            },
        )]
        .into()
    }

    fn plan_externs(staged: &StagedDeps, manifest_src: &str) -> Vec<String> {
        let m = crate::single::parse_manifest(manifest_src).unwrap();
        let opts = crate::plan::PlanOptions {
            lib_dir: "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib".into(),
            remap_prefix: "/build=.".into(),
        };
        crate::single::plan_single_crate(&m, staged, "1.99.0-1", None, &[], true, &opts)
            .map(|p| p.args)
            .unwrap()
    }

    #[test]
    fn the_declared_line_binds_when_two_coexist() {
        let (td, src) = two_nix_lines();
        let staged = scan_staged_deps(td.path());
        assert_eq!(staged.candidates("nix").len(), 2, "both lines are staged");
        assert_eq!(staged.len(), 1);
        assert!(!staged.is_empty());
        // Unconstrained, the ranking's top -- the first sorted filename, which
        // is what every build bound before this.
        assert_eq!(staged["nix"].token, "209876a8bc3ae8fe");
        let staged = staged.with_declared(nix_0_30());
        assert_eq!(staged["nix"].token, "b7e0f5c1a2d34e60");
        assert!(
            plan_externs(&staged, &src).contains(
                &"nix=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libnix-b7e0f5c1a2d34e60.rlib"
                    .to_string()
            ),
            "the extern binds the declared package's artifact"
        );
    }

    #[test]
    fn one_staged_line_binds_the_same_either_way() {
        let td = TempDir::new().unwrap();
        let full = ar_with_members(&[("nix.o", b"objects")]);
        fs::write(td.path().join("libnix-b7e0f5c1a2d34e60.rlib"), &full).unwrap();
        let src = "[package]\nname = \"mozim\"\nversion = \"0.3.1\"\n\n[dependencies]\nnix = \"0.30\"\n";
        let bare = scan_staged_deps(td.path());
        let declared = scan_staged_deps(td.path()).with_declared(nix_0_30());
        assert_eq!(bare["nix"], declared["nix"]);
        assert_eq!(plan_externs(&bare, src), plan_externs(&declared, src));
    }

    #[test]
    fn a_declared_line_that_is_not_staged_names_the_package() {
        let td = TempDir::new().unwrap();
        let full = ar_with_members(&[("nix.o", b"objects")]);
        fs::write(td.path().join("libnix-209876a8bc3ae8fe.rlib"), &full).unwrap();
        let staged = scan_staged_deps(td.path()).with_declared(nix_0_30());
        let m = crate::single::parse_manifest(
            "[package]\nname = \"mozim\"\nversion = \"0.3.1\"\n\n[dependencies]\nnix = \"0.30\"\n",
        )
        .unwrap();
        let opts = crate::plan::PlanOptions {
            lib_dir: "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib".into(),
            remap_prefix: "/build=.".into(),
        };
        let err =
            crate::single::plan_single_crate(&m, &staged, "1.99.0-1", None, &[], true, &opts)
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            "dependency \"nix\" of crate \"mozim\" is staged in the sysroot at token(s) \
             209876a8bc3ae8fe, but the recipe declared rust-nix-0_30 0.30.1 \
             (rustlib:nix token b7e0f5c1a2d34e60) -- that artifact is not staged"
        );
        // A genuinely unstaged dep keeps the plain not-staged error.
        let bare = StagedDeps::default().with_declared(nix_0_30());
        let err = crate::single::plan_single_crate(&m, &bare, "1.99.0-1", None, &[], true, &opts)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "dependency \"nix\" of crate \"mozim\" is not staged in the sysroot"
        );
    }
}
