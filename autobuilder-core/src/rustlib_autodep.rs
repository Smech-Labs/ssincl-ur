//! Post-build autodep for the `rustlib` namespace -- the soname-autodep
//! analogue for compiled Rust crate packages (docs/design/rustlib-capability.md).
//!
//! After manifests are emitted, this stamps:
//! - **provides** `rustlib:<ident>` (abi = the metadata token) onto whichever
//!   subpackage ships each `/usr/lib/rustlib/.../lib<ident>-<token>.rlib`,
//!   derived from the artifact filename alone; and
//! - **requires** `rustlib:<dep>` (at each dep's exact token) onto that same
//!   subpackage, computed from the crate's `Cargo.toml` and the dependency
//!   crates staged in the sysroot.
//!
//! Best-effort: a manifest with no rustlib artifact is untouched, and a
//! missing/unparseable `Cargo.toml` yields provides-only. Without this pass a
//! crate package carries no `rustlib:` capabilities, so the drift machinery
//! (bump-watcher) and the build closure cannot see it.

use std::path::Path;

use autobuilder_crate::{
    DeclaredDep, PlanOptions, find_workspace_package, insandbox_rustlib_lib_dir,
    parse_manifest_in_workspace, parse_rlib_filename, plan_single_crate, rustlib_lib_dir,
    scan_staged_deps, target_triple,
};
use pkg_format::{Capability, Manifest, ProvideAttrs};

/// Stamp `rustlib:` provides/requires onto the crate-package manifests.
///
/// `requested`/`default_features` are the recipe's feature selection -- they
/// must match the actual build so the derived requires cover exactly the
/// optional deps that were linked. `declared` must likewise be the map the
/// build plan bound its `--extern`s with, or a crate with two staged semver
/// lines of a dependency would record a require on the line it did not link.
pub fn apply_rustlib_autodep(
    manifests: &mut [Manifest],
    source_root: &Path,
    sysroot: Option<&Path>,
    arch: &str,
    requested: &[String],
    default_features: bool,
    declared: &std::collections::BTreeMap<String, DeclaredDep>,
) {
    let triple = target_triple(arch);
    let requires =
        compute_requires(source_root, sysroot, &triple, arch, requested, default_features, declared);

    let mut stamped_provide = false;
    for m in manifests.iter_mut() {
        let provides: Vec<(Capability, ProvideAttrs)> = m
            .files
            .iter()
            .filter_map(|f| rustlib_provide_from_path(f.path()))
            .collect();
        if provides.is_empty() {
            continue;
        }
        stamped_provide = true;
        for (cap, attrs) in provides {
            m.deps.provides.insert(cap, attrs);
        }
        // This subpackage ships crate artifacts -> it is the one that links
        // the dependency crates, so its build-provenance requires go here.
        for (cap, tok) in &requires {
            m.deps.requires.entry(cap.clone()).or_insert_with(|| tok.clone());
        }
    }

    // Binary crate (an Ur Project tool): no rustlib artifact provides anything, so
    // the compiled-in requires attach to the subpackage shipping the crate's
    // /usr/bin executable instead (build-provenance -- the install resolver
    // skips them; the binary is statically linked).
    if !stamped_provide && !requires.is_empty() {
        let bin_paths: Vec<String> = crate_bin_names(source_root)
            .iter()
            .map(|n| format!("/usr/bin/{n}"))
            .collect();
        for m in manifests.iter_mut() {
            if m.files.iter().any(|f| bin_paths.iter().any(|p| p == f.path())) {
                for (cap, tok) in &requires {
                    m.deps.requires.entry(cap.clone()).or_insert_with(|| tok.clone());
                }
                break;
            }
        }
    }
}

/// The crate's executable basenames: every `[[bin]]` target plus the bins
/// cargo discovers on the tree, else the package name. Empty
/// when the manifest is missing/unparseable.
///
/// The `[[bin]]` names are what matter, not the package name: pkg-cli installs
/// `/usr/bin/pkg`, and a multi-bin crate installs one path per target, so
/// matching on the package name alone found no manifest and silently dropped
/// the provenance requires.
fn crate_bin_names(source_root: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(source_root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let ws = find_workspace_package(source_root);
    match parse_manifest_in_workspace(&text, ws.as_ref()) {
        Ok(m) => m.discover_bins(source_root).bin_targets().into_iter().map(|(n, _)| n).collect(),
        Err(_) => Vec::new(),
    }
}

/// A `rustlib:` provide from a staged artifact path, or `None` if the path is
/// not a token-stamped crate link artifact under the rustlib tree -- a library
/// crate's `.rlib` or a proc-macro crate's `.so` (proc-macros compile to a host
/// dylib). The `.rmeta` is skipped: the `.rlib`/`.so` carries the same ident +
/// token, so matching it too would just re-insert the identical provide.
fn rustlib_provide_from_path(path: &str) -> Option<(Capability, ProvideAttrs)> {
    let is_artifact = path.ends_with(".rlib") || path.ends_with(".so");
    if !path.contains("/lib/rustlib/") || !is_artifact {
        return None;
    }
    let fname = path.rsplit('/').next()?;
    let art = parse_rlib_filename(fname)?;
    Some((Capability::rustlib(&art.ident), ProvideAttrs { abi: Some(art.token) }))
}

/// The crate's `rustlib:` requires: its `Cargo.toml` deps resolved to the
/// tokens staged in the sysroot. Best-effort (empty on any failure).
#[allow(clippy::too_many_arguments)]
fn compute_requires(
    source_root: &Path,
    sysroot: Option<&Path>,
    triple: &str,
    arch: &str,
    requested: &[String],
    default_features: bool,
    declared: &std::collections::BTreeMap<String, DeclaredDep>,
) -> Vec<(Capability, String)> {
    let Ok(text) = std::fs::read_to_string(source_root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let ws = find_workspace_package(source_root);
    let Ok(manifest) = parse_manifest_in_workspace(&text, ws.as_ref()) else {
        return Vec::new();
    };
    let manifest = manifest.resolve_target(arch);
    let available = sysroot
        .map(|s| scan_staged_deps(&rustlib_lib_dir(s, triple)))
        .unwrap_or_default()
        .with_declared(declared.clone());
    let opts = PlanOptions {
        lib_dir: insandbox_rustlib_lib_dir(triple),
        remap_prefix: "/build=.".to_string(),
    };
    match plan_single_crate(&manifest, &available, "", None, requested, default_features, &opts) {
        Ok(p) => p.requires,
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use pkg_format::{
        Deps, Drops, FileEntry, License, MultiInstallable, PackageHeader, PayloadRef, RegularFile,
        Signature,
    };
    use tempfile::TempDir;

    use super::*;

    fn manifest(subpkg: &str, files: &[&str]) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "serde".into(),
                subpkg: subpkg.into(),
                version: "1.0.200".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: files
                .iter()
                .map(|p| FileEntry::Regular(RegularFile { path: p.to_string(), ..Default::default() }))
                .collect(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    #[test]
    fn stamps_provide_from_rlib_and_requires_from_cargo_toml() {
        // Source tree with a Cargo.toml depending on serde_derive.
        let src = TempDir::new().unwrap();
        std::fs::write(
            src.path().join("Cargo.toml"),
            "[package]\nname=\"serde\"\nversion=\"1.0.200\"\n\n[dependencies]\nserde_derive=\"1\"\n",
        )
        .unwrap();
        // Sysroot staging the dep crate.
        let sysroot = TempDir::new().unwrap();
        let rl = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        std::fs::create_dir_all(&rl).unwrap();
        std::fs::write(rl.join("libserde_derive-bbbb2222bbbb2222.rlib"), b"").unwrap();

        // The rustlib subpackage ships serde's own compiled rlib.
        let mut manifests = vec![
            manifest(
                "rustlib",
                &["/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-aaaa1111aaaa1111.rlib"],
            ),
            manifest("data", &["/usr/share/doc/serde/README"]),
        ];
        apply_rustlib_autodep(&mut manifests, src.path(), Some(sysroot.path()), "x86_64", &[], true, &Default::default());

        // rustlib subpkg: provide serde@its-token + require serde_derive@dep-token.
        let rustlib = &manifests[0];
        assert_eq!(
            rustlib.deps.provides.get(&Capability::rustlib("serde")).and_then(|a| a.abi.as_deref()),
            Some("aaaa1111aaaa1111")
        );
        assert_eq!(
            rustlib.deps.requires.get(&Capability::rustlib("serde_derive")).map(String::as_str),
            Some("bbbb2222bbbb2222")
        );
        // The data subpkg is untouched.
        assert!(manifests[1].deps.provides.is_empty());
        assert!(manifests[1].deps.requires.is_empty());
    }

    #[test]
    fn proc_macro_so_emits_a_rustlib_provide() {
        // A proc-macro crate compiles to lib<ident>-<token>.so (a host dylib),
        // not an .rlib; it must still provide rustlib:<crate>.
        let src = TempDir::new().unwrap();
        let mut manifests = vec![manifest(
            "rustlib",
            &["/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libpaste-2037430dc7c7660e.so"],
        )];
        apply_rustlib_autodep(&mut manifests, src.path(), None, "x86_64", &[], true, &Default::default());
        assert_eq!(
            manifests[0].deps.provides.get(&Capability::rustlib("paste")).and_then(|a| a.abi.as_deref()),
            Some("2037430dc7c7660e")
        );
    }

    #[test]
    fn bin_crate_requires_stamped_on_the_usr_bin_subpkg() {
        // A tool crate (bin) links serde_derive; no rustlib artifact is
        // produced, so the build-provenance require attaches to the subpkg
        // shipping /usr/bin/<name>.
        let src = TempDir::new().unwrap();
        std::fs::write(
            src.path().join("Cargo.toml"),
            "[package]\nname=\"my-tool\"\nversion=\"0.1.0\"\n\n[dependencies]\nserde_derive=\"1\"\n",
        )
        .unwrap();
        let sysroot = TempDir::new().unwrap();
        let rl = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        std::fs::create_dir_all(&rl).unwrap();
        std::fs::write(rl.join("libserde_derive-bbbb2222bbbb2222.rlib"), b"").unwrap();

        // The bin subpkg ships the executable; a data subpkg ships a doc.
        let mut manifests =
            vec![manifest("bin", &["/usr/bin/my-tool"]), manifest("data", &["/usr/share/doc/x"])];
        apply_rustlib_autodep(&mut manifests, src.path(), Some(sysroot.path()), "x86_64", &[], true, &Default::default());

        // No provides (it's a bin); the require lands on the bin subpkg only.
        assert!(manifests[0].deps.provides.is_empty());
        assert_eq!(
            manifests[0].deps.requires.get(&Capability::rustlib("serde_derive")).map(String::as_str),
            Some("bbbb2222bbbb2222")
        );
        assert!(manifests[1].deps.requires.is_empty());
    }

    #[test]
    fn bin_requires_follow_the_bin_target_names_not_the_package_name() {
        // pkg-cli installs /usr/bin/pkg and designer installs three
        // executables, none of them named for their package. Matching the
        // package name alone found no manifest, so the provenance requires
        // were silently dropped.
        let src = TempDir::new().unwrap();
        std::fs::write(
            src.path().join("Cargo.toml"),
            "[package]\nname=\"pkg-cli\"\nversion=\"0.1.0\"\n\n[[bin]]\nname=\"pkg\"\npath=\"src/main.rs\"\n\n[dependencies]\nserde_derive=\"1\"\n",
        )
        .unwrap();
        let sysroot = TempDir::new().unwrap();
        let rl = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        std::fs::create_dir_all(&rl).unwrap();
        std::fs::write(rl.join("libserde_derive-bbbb2222bbbb2222.rlib"), b"").unwrap();

        let mut manifests =
            vec![manifest("data", &["/usr/share/doc/x"]), manifest("bin", &["/usr/bin/pkg"])];
        apply_rustlib_autodep(&mut manifests, src.path(), Some(sysroot.path()), "x86_64", &[], true, &Default::default());

        assert!(manifests[0].deps.requires.is_empty());
        assert_eq!(
            manifests[1].deps.requires.get(&Capability::rustlib("serde_derive")).map(String::as_str),
            Some("bbbb2222bbbb2222")
        );
    }

    #[test]
    fn bin_requires_reach_a_discovered_src_bin_executable() {
        let src = TempDir::new().unwrap();
        std::fs::write(
            src.path().join("Cargo.toml"),
            "[package]\nname=\"tools\"\nversion=\"0.1.0\"\nedition=\"2021\"\n\n[dependencies]\nserde_derive=\"1\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(src.path().join("src/bin")).unwrap();
        std::fs::write(src.path().join("src/bin/helper.rs"), "fn main() {}\n").unwrap();
        let sysroot = TempDir::new().unwrap();
        let rl = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        std::fs::create_dir_all(&rl).unwrap();
        std::fs::write(rl.join("libserde_derive-bbbb2222bbbb2222.rlib"), b"").unwrap();

        let mut manifests = vec![manifest("bin", &["/usr/bin/helper"])];
        apply_rustlib_autodep(&mut manifests, src.path(), Some(sysroot.path()), "x86_64", &[], true, &Default::default());
        assert_eq!(
            manifests[0].deps.requires.get(&Capability::rustlib("serde_derive")).map(String::as_str),
            Some("bbbb2222bbbb2222")
        );
    }

    #[test]
    fn no_rustlib_files_is_a_no_op() {
        let src = TempDir::new().unwrap();
        let mut manifests = vec![manifest("bin", &["/usr/bin/tool"])];
        apply_rustlib_autodep(&mut manifests, src.path(), None, "x86_64", &[], true, &Default::default());
        assert!(manifests[0].deps.provides.is_empty());
        assert!(manifests[0].deps.requires.is_empty());
    }

    #[test]
    fn provide_without_cargo_toml_still_emitted_requires_empty() {
        // No Cargo.toml (source_root empty) -> provides from the artifact,
        // requires empty.
        let src = TempDir::new().unwrap();
        let mut manifests = vec![manifest(
            "rustlib",
            &["/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-deadbeefdeadbeef.rlib"],
        )];
        apply_rustlib_autodep(&mut manifests, src.path(), None, "x86_64", &[], true, &Default::default());
        assert_eq!(
            manifests[0].deps.provides.get(&Capability::rustlib("cfg_if")).and_then(|a| a.abi.as_deref()),
            Some("deadbeefdeadbeef")
        );
        assert!(manifests[0].deps.requires.is_empty());
    }

    #[test]
    fn a_library_crate_keeps_its_requires_off_the_bin_subpkg() {
        let src = TempDir::new().unwrap();
        std::fs::write(
            src.path().join("Cargo.toml"),
            "[package]\nname=\"serde\"\nversion=\"1.0.200\"\n\n[[bin]]\nname=\"serde\"\npath=\"src/main.rs\"\n\n[dependencies]\nserde_derive=\"1\"\n",
        )
        .unwrap();
        let sysroot = TempDir::new().unwrap();
        let rl = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        std::fs::create_dir_all(&rl).unwrap();
        std::fs::write(rl.join("libserde_derive-bbbb2222bbbb2222.rlib"), b"").unwrap();

        let mut manifests = vec![
            manifest(
                "rustlib",
                &["/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-aaaa1111aaaa1111.rlib"],
            ),
            manifest("bin", &["/usr/bin/serde"]),
        ];
        apply_rustlib_autodep(&mut manifests, src.path(), Some(sysroot.path()), "x86_64", &[], true, &Default::default());
        assert_eq!(manifests[0].deps.requires.len(), 1);
        assert!(manifests[1].deps.requires.is_empty());
    }

    #[test]
    fn a_provide_needs_both_the_rustlib_tree_and_an_artifact_suffix() {
        let lib = "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib";
        assert!(rustlib_provide_from_path(&format!("{lib}/libserde-aaaa1111aaaa1111.rlib")).is_some());
        assert!(rustlib_provide_from_path(&format!("{lib}/libserde-aaaa1111aaaa1111.rmeta")).is_none());
        assert!(rustlib_provide_from_path("/usr/lib/libserde-aaaa1111aaaa1111.rlib").is_none());
        assert!(rustlib_provide_from_path("/usr/lib/libserde-aaaa1111aaaa1111.so").is_none());
    }
}
