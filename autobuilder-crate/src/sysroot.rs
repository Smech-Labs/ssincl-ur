//! Discovering already-built dependency crates from a staged sysroot, and
//! the target-triple / rustlib-path conventions the probe and the pipeline
//! autodep both need. A staged crate's ident and token ride in its `.rlib`
//! filename (`lib<ident>-<token>.rlib`), so the available dependency set is
//! recovered by reading the rustlib lib directory -- no pkg-meta parse.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::single::DepArtifact;

/// The rustc target triple for a urlinux arch. x86_64 only today; aarch64 is
/// deferred (see the aarch64 note), so anything else falls through to the
/// GNU/Linux convention rather than erroring.
pub fn target_triple(arch: &str) -> String {
    match arch {
        "x86_64" => "x86_64-unknown-linux-gnu".to_string(),
        other => format!("{other}-unknown-linux-gnu"),
    }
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
    // A token is a lowercase-hex metadata hash; reject anything else so a
    // hyphenated non-crate file can't masquerade as an artifact.
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(DepArtifact { ident: ident.to_string(), token: token.to_string(), proc_macro })
}

/// Scan a rustlib lib directory for staged dependency crates, keyed by ident.
/// Missing/unreadable directory -> empty (a leaf crate with no deps, or a
/// stage without a rustlib tree). Only the LINK artifacts are considered --
/// `.rlib` (library) and `.so` (proc-macro); the `.rmeta` is skipped, since it
/// rides alongside and would otherwise mis-set the proc-macro flag (a
/// proc-macro ships `.so` + `.rmeta`).
pub fn scan_staged_deps(rustlib_lib_dir: &Path) -> BTreeMap<String, DepArtifact> {
    let mut out: BTreeMap<String, DepArtifact> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(rustlib_lib_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(".rmeta") {
            continue;
        }
        if let Some(art) = parse_rlib_filename(name) {
            out.entry(art.ident.clone()).or_insert(art);
        }
    }
    out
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
            Some(DepArtifact { ident: "cfg_if".into(), token: "deadbeef".into(), proc_macro: false })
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

    #[test]
    fn missing_dir_is_empty_not_error() {
        assert!(scan_staged_deps(Path::new("/no/such/dir/at/all")).is_empty());
    }
}
