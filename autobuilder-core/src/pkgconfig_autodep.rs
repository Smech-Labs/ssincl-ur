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
//! Build-provenance: honored by the build-dep closure, skipped by the install
//! resolver. Best-effort -- a package with no `.pc` files is untouched, and an
//! unreadable `.pc` yields a provide with no requires.

use std::path::Path;

use pkg_format::{Capability, Manifest, ProvideAttrs};

/// Stamp `pkgconfig:` provides/requires onto the emitted manifests.
///
/// `staging_root` is the build's staging directory (the packaged filesystem
/// root): each manifest file path is resolved under it to read the `.pc`
/// body for its `Requires:` lines.
pub fn apply_pkgconfig_autodep(manifests: &mut [Manifest], staging_root: &Path) {
    for m in manifests.iter_mut() {
        let mut provides: Vec<Capability> = Vec::new();
        let mut requires: Vec<Capability> = Vec::new();
        for f in &m.files {
            let path = f.path();
            let Some(module) = pkgconfig_module_from_path(path) else {
                continue;
            };
            provides.push(Capability::pkgconfig(&module));
            let disk = staging_root.join(path.trim_start_matches('/'));
            if let Ok(text) = std::fs::read_to_string(&disk) {
                for dep in pkgconfig_requires(&text) {
                    requires.push(Capability::pkgconfig(dep));
                }
            }
        }
        if provides.is_empty() {
            continue;
        }
        for cap in provides {
            m.deps
                .provides
                .entry(cap)
                .or_insert_with(ProvideAttrs::default);
        }
        for cap in requires {
            // A module this same subpackage provides is not a require of it
            // (cairo ships both cairo.pc and cairo-gobject.pc, the latter
            // Requires the former).
            if m.deps.provides.contains_key(&cap) {
                continue;
            }
            // Unconstrained: the `.pc` version gate lives on the -sys crate's
            // declared requirement, not the topology edge.
            m.deps.requires.entry(cap).or_insert_with(String::new);
        }
    }
}

/// The pkg-config module a path publishes, or `None` when the path is not a
/// `.pc` directly inside a pkgconfig dir. `/usr/lib/pkgconfig/glib-2.0.pc` ->
/// `glib-2.0`; a `.pc` elsewhere, or a non-`.pc` file, is not a module.
fn pkgconfig_module_from_path(path: &str) -> Option<String> {
    let (dir, file) = path.rsplit_once('/')?;
    if !dir.ends_with("/pkgconfig") {
        return None;
    }
    let stem = file.strip_suffix(".pc")?;
    if stem.is_empty() {
        return None;
    }
    Some(stem.to_string())
}

/// The pkg-config modules named on a `.pc`'s `Requires:` and
/// `Requires.private:` lines, version constraints stripped.
fn pkgconfig_requires(pc_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in pc_text.lines() {
        let line = line.trim();
        let rest = line
            .strip_prefix("Requires:")
            .or_else(|| line.strip_prefix("Requires.private:"));
        let Some(rest) = rest else {
            continue;
        };
        out.extend(split_pc_modules(rest));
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
    fn provides_module_and_requires_from_pc_body() {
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
        assert!(
            dev.deps
                .provides
                .contains_key(&Capability::pkgconfig("cairo"))
        );
        assert!(
            dev.deps
                .requires
                .contains_key(&Capability::pkgconfig("freetype2"))
        );
        assert!(
            dev.deps
                .requires
                .contains_key(&Capability::pkgconfig("fontconfig"))
        );
        // The lib subpkg ships no .pc -> untouched.
        assert!(manifests[1].deps.provides.is_empty());
        assert!(manifests[1].deps.requires.is_empty());
    }

    #[test]
    fn self_provided_module_is_not_a_require() {
        // cairo-gobject.pc Requires cairo; both ship in the same dev subpkg,
        // so the edge is internal and must not become a require.
        let staging = TempDir::new().unwrap();
        write_pc(
            staging.path(),
            "usr/lib/pkgconfig/cairo.pc",
            "Name: cairo\nVersion: 1.18.0\n",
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
        assert!(
            dev.deps
                .provides
                .contains_key(&Capability::pkgconfig("cairo"))
        );
        assert!(
            dev.deps
                .provides
                .contains_key(&Capability::pkgconfig("cairo-gobject"))
        );
        assert!(
            !dev.deps
                .requires
                .contains_key(&Capability::pkgconfig("cairo")),
            "a self-provided module must not be a require"
        );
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
