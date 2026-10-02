//! Post-build autodep for the `pkgconfig` namespace -- the soname/rustlib
//! analogue for pkg-config modules (SYS-SYSTEMDEPS mechanism).
//!
//! A package that ships a `<module>.pc` under a pkgconfig dir
//! (`/usr/lib*/pkgconfig/`, `/usr/share/pkgconfig/`) provides
//! `pkgconfig:<module>`. The `.pc`'s own `Requires:`/`Requires.private:`
//! modules become `pkgconfig:<dep>` requires on that same subpackage, so the
//! transitive `.pc` chain (cairo.pc -> freetype2/fontconfig/pixman-1, ...)
//! resolves the way soname autodep chains shared libraries -- no hand-listed
//! dependency set. A Rust `-sys` crate build then requires the top module and
//! the build closure stages the provider's `dev` (the `.pc` + headers).
//!
//! Build-provenance: honored only by the `-sys` crate build-sysroot pass
//! (`pkg_resolve::ResolveMode::SysBuild`), skipped by both the install resolver
//! and the buildroot runtime-requires closure. Best-effort -- a package with no
//! `.pc` files is untouched, and an unreadable `.pc` yields a provide with no
//! requires.

use std::collections::BTreeSet;
use std::path::Path;

use pkg_format::{Capability, Manifest, ProvideAttrs};

/// Stamp `pkgconfig:` provides AND consumer requires onto the emitted
/// manifests.
///
/// Provider side: every shipped `<module>.pc` provides `pkgconfig:<module>`.
/// Consumer side: each `.pc`'s own `Requires:`/`Requires.private:` modules
/// become `pkgconfig:<dep>` requires on that same subpackage (version
/// constraints stripped), except modules the subpackage itself provides -- a
/// self-require is redundant (cairo-gobject.pc Requires cairo, both in
/// cairo/dev). The transitive `.pc` chain then resolves the way soname autodep
/// chains shared libraries.
///
/// These requires are build-provenance honored only in the `-sys` build-sysroot
/// pass (`ResolveMode::SysBuild`): the buildroot runtime-requires closure
/// (`ResolveMode::Build`) and the install resolver skip them, so a stamped
/// `pkgconfig:` require never leaks into a buildroot -- the `elfutils/dev ->
/// pkgconfig:liblzma` wedge that motivated deferring this edge stays closed.
/// `staging_root` is where the `.pc` bodies are read from to parse `Requires:`.
pub fn apply_pkgconfig_autodep(manifests: &mut [Manifest], staging_root: &Path) {
    for m in manifests.iter_mut() {
        // Provider pass: stamp provides and collect each shipped `.pc`'s
        // (module, absolute-install-path) so the consumer pass can read bodies.
        let mut pc_files: Vec<(String, String)> = Vec::new();
        for f in &m.files {
            if let Some(module) = pkgconfig_module_from_path(f.path()) {
                m.deps
                    .provides
                    .entry(Capability::pkgconfig(&module))
                    .or_insert_with(ProvideAttrs::default);
                pc_files.push((module, f.path().to_string()));
            }
        }
        // Consumer pass: parse each `.pc`'s Requires and stamp them, skipping
        // modules this same subpackage provides.
        let self_provided: BTreeSet<&str> =
            pc_files.iter().map(|(module, _)| module.as_str()).collect();
        for (_module, install_path) in &pc_files {
            let staged = staging_root.join(install_path.trim_start_matches('/'));
            let Ok(text) = std::fs::read_to_string(&staged) else {
                continue;
            };
            for dep in pkgconfig_requires(&text) {
                if self_provided.contains(dep.as_str()) {
                    continue;
                }
                m.deps
                    .requires
                    .entry(Capability::pkgconfig(&dep))
                    .or_insert_with(String::new);
            }
        }
    }
}

/// The pkg-config module a path publishes, or `None` when the path is not a
/// `.pc` directly inside `/usr/lib*/pkgconfig` or `/usr/share/pkgconfig`.
/// A private copy elsewhere (`/usr/lib/<app>/pkgconfig`) is not on the
/// default search path, so it provides nothing.
fn pkgconfig_module_from_path(path: &str) -> Option<String> {
    let (dir, file) = path.rsplit_once('/')?;
    let seg = dir.strip_prefix("/usr/")?.strip_suffix("/pkgconfig")?;
    if seg != "share" && !(seg.starts_with("lib") && !seg.contains('/')) {
        return None;
    }
    let stem = file.strip_suffix(".pc")?;
    if stem.is_empty() {
        return None;
    }
    Some(stem.to_string())
}

/// The pkg-config modules named on a `.pc`'s `Requires:` and
/// `Requires.private:` lines, version constraints stripped. Drives the consumer
/// edge in [`apply_pkgconfig_autodep`].
fn pkgconfig_requires(pc_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut logical = String::new();
    for raw in pc_text.lines() {
        if let Some(head) = raw.strip_suffix('\\') {
            logical.push_str(head);
            logical.push(' ');
            continue;
        }
        logical.push_str(raw);
        let line = std::mem::take(&mut logical);
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if matches!(key.trim(), "Requires" | "Requires.private") {
            out.extend(split_pc_modules(rest));
        }
    }
    out
}

/// Split a `Requires:` value into bare module names. Modules are separated by
/// commas and/or whitespace and may carry a version constraint
/// (`glib-2.0 >= 2.56`, or glued `glib-2.0>=2.56`). A module name starts with
/// an ASCII letter; version numbers (start with a digit) and unresolved
/// `${var}` references are dropped.
fn split_pc_modules(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || matches!(c, ',' | '>' | '<' | '=' | '!'))
        .filter(|t| t.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, FileEntry, License, MultiInstallable, PackageHeader, PayloadRef, RegularFile,
        Signature,
    };
    use tempfile::TempDir;

    fn manifest(subpkg: &str, files: &[&str]) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "cairo".into(),
                subpkg: subpkg.into(),
                version: "1.18.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "LGPL-2.1-or-later".into(),
                files: vec![],
            },
            files: files
                .iter()
                .map(|p| {
                    FileEntry::Regular(RegularFile {
                        path: p.to_string(),
                        ..Default::default()
                    })
                })
                .collect(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    fn write_pc(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn module_path_detection() {
        assert_eq!(
            pkgconfig_module_from_path("/usr/lib/pkgconfig/glib-2.0.pc").as_deref(),
            Some("glib-2.0")
        );
        assert_eq!(
            pkgconfig_module_from_path("/usr/lib64/pkgconfig/cairo.pc").as_deref(),
            Some("cairo")
        );
        assert_eq!(
            pkgconfig_module_from_path("/usr/share/pkgconfig/wayland-protocols.pc").as_deref(),
            Some("wayland-protocols")
        );
        // Not a .pc, not in a pkgconfig dir, or empty stem.
        assert_eq!(
            pkgconfig_module_from_path("/usr/lib/pkgconfig/glib-2.0.so"),
            None
        );
        assert_eq!(pkgconfig_module_from_path("/usr/lib/foo/cairo.pc"), None);
        assert_eq!(pkgconfig_module_from_path("/usr/lib/pkgconfig/.pc"), None);
    }

    #[test]
    fn module_path_outside_the_search_dirs_is_not_a_module() {
        for p in [
            "/opt/x/pkgconfig/foo.pc",
            "/usr/lib/gnome-boxes/pkgconfig/govf-0.1.pc",
            "/usr/lib64/x/pkgconfig/foo.pc",
            "/usr/local/lib/pkgconfig/foo.pc",
            "/usr/share/x/pkgconfig/foo.pc",
            "/usr/pkgconfig/foo.pc",
            "/usr/lib/pkgconfig/sub/foo.pc",
            "/pkgconfig/foo.pc",
        ] {
            assert_eq!(pkgconfig_module_from_path(p), None, "{p}");
        }
        assert_eq!(
            pkgconfig_module_from_path("/usr/lib32/pkgconfig/foo.pc").as_deref(),
            Some("foo")
        );
        let staging = TempDir::new().unwrap();
        let mut manifests = vec![manifest("data", &["/opt/x/pkgconfig/foo.pc"])];
        apply_pkgconfig_autodep(&mut manifests, staging.path());
        assert!(manifests[0].deps.provides.is_empty());
    }

    #[test]
    fn requires_parsing_joins_continuations_and_tolerates_space_before_colon() {
        let pc = "Name: x\nRequires: glib-2.0 \\\n  gio-2.0 >= 2.0\nRequires.private : zlib\nDescription: a: b\n";
        assert_eq!(pkgconfig_requires(pc), vec!["glib-2.0", "gio-2.0", "zlib"]);
    }

    #[test]
    fn requires_parsing_strips_versions_commas_and_vars() {
        let pc = "\
Name: cairo
Version: 1.18.0
Requires.private: freetype2 >= 2.0, fontconfig >= 2.2.95, libpng
Requires: gobject-2.0>=2.14, pixman-1 ${extra}
Libs: -lcairo
";
        let mut got = pkgconfig_requires(pc);
        got.sort();
        assert_eq!(
            got,
            vec![
                "fontconfig".to_string(),
                "freetype2".to_string(),
                "gobject-2.0".to_string(),
                "libpng".to_string(),
                "pixman-1".to_string(),
            ]
        );
    }

    #[test]
    fn provides_and_requires_from_pc_body() {
        // Provider side stamps the module; consumer side stamps the `.pc`'s
        // Requires:/Requires.private: modules (versions stripped) on the same
        // subpackage.
        let staging = TempDir::new().unwrap();
        write_pc(
            staging.path(),
            "usr/lib/pkgconfig/cairo.pc",
            "Name: cairo\nVersion: 1.18.0\nRequires.private: freetype2 >= 2.0, fontconfig\nLibs: -lcairo\n",
        );
        let mut manifests = vec![
            manifest("dev", &["/usr/lib/pkgconfig/cairo.pc"]),
            manifest("lib", &["/usr/lib/libcairo.so.2"]),
        ];
        apply_pkgconfig_autodep(&mut manifests, staging.path());

        let dev = &manifests[0];
        assert!(dev.deps.provides.contains_key(&Capability::pkgconfig("cairo")));
        assert!(
            dev.deps.requires.contains_key(&Capability::pkgconfig("freetype2")),
            "consumer edge stamps Requires.private: {:?}",
            dev.deps.requires
        );
        assert!(dev.deps.requires.contains_key(&Capability::pkgconfig("fontconfig")));
        // Requires carry no version floor (module presence is the contract).
        assert_eq!(dev.deps.requires[&Capability::pkgconfig("freetype2")], "");
        // The lib subpkg ships no .pc -> untouched.
        assert!(manifests[1].deps.provides.is_empty());
        assert!(manifests[1].deps.requires.is_empty());
    }

    #[test]
    fn self_provided_module_is_not_required() {
        // cairo-gobject.pc Requires cairo, but the same dev subpkg provides
        // cairo -- a self-require is redundant and must be filtered. cairo.pc
        // additionally Requires an external module (freetype2), which IS
        // stamped, so the filter is not just "requires stay empty".
        let staging = TempDir::new().unwrap();
        write_pc(
            staging.path(),
            "usr/lib/pkgconfig/cairo.pc",
            "Name: cairo\nVersion: 1.18.0\nRequires.private: freetype2\n",
        );
        write_pc(
            staging.path(),
            "usr/lib/pkgconfig/cairo-gobject.pc",
            "Name: cairo-gobject\nVersion: 1.18.0\nRequires: cairo\n",
        );
        let mut manifests = vec![manifest(
            "dev",
            &[
                "/usr/lib/pkgconfig/cairo.pc",
                "/usr/lib/pkgconfig/cairo-gobject.pc",
            ],
        )];
        apply_pkgconfig_autodep(&mut manifests, staging.path());
        let dev = &manifests[0];
        assert!(dev.deps.provides.contains_key(&Capability::pkgconfig("cairo")));
        assert!(dev.deps.provides.contains_key(&Capability::pkgconfig("cairo-gobject")));
        // Self-provided `cairo` filtered; external `freetype2` stamped.
        assert!(!dev.deps.requires.contains_key(&Capability::pkgconfig("cairo")), "self-require must be filtered");
        assert!(!dev.deps.requires.contains_key(&Capability::pkgconfig("cairo-gobject")));
        assert!(dev.deps.requires.contains_key(&Capability::pkgconfig("freetype2")));
    }

    #[test]
    fn no_pc_files_is_a_no_op() {
        let staging = TempDir::new().unwrap();
        let mut manifests = vec![manifest("lib", &["/usr/lib/libcairo.so.2"])];
        apply_pkgconfig_autodep(&mut manifests, staging.path());
        assert!(manifests[0].deps.provides.is_empty());
        assert!(manifests[0].deps.requires.is_empty());
    }

    #[test]
    fn missing_pc_body_yields_provide_only() {
        // The manifest lists a .pc but staging has no file (unreadable):
        // provide from the path, requires empty.
        let staging = TempDir::new().unwrap();
        let mut manifests = vec![manifest("dev", &["/usr/lib/pkgconfig/glib-2.0.pc"])];
        apply_pkgconfig_autodep(&mut manifests, staging.path());
        assert!(
            manifests[0]
                .deps
                .provides
                .contains_key(&Capability::pkgconfig("glib-2.0"))
        );
        assert!(manifests[0].deps.requires.is_empty());
    }
}
