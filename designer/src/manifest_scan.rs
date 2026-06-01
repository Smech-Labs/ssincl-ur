//! Post-build manifest scanning: extract `[deps.requires]` package
//! names from a published `pkg-meta` so designer can seed
//! `seed_suggestions` rows for the transitive dependencies of a
//! successful build.
//!
//! This is the read-only complement to [`crate::recipe_gen`]: where
//! recipe_gen *writes* a stub before a build, this *reads* the
//! manifest the dispatcher published after a build.

use std::path::{Path, PathBuf};

use autobuilder_api::ArtifactRef;

use crate::error::Error;

/// Compute the `pkg-meta` path the dispatcher's publisher writes for
/// a given artifact. Mirror of `dispatcher::worker_pipeline::pkg_meta_path`
/// (designer doesn't link the dispatcher crate).
pub fn pkg_meta_path(stage_repo_root: &Path, artifact: &ArtifactRef) -> PathBuf {
    stage_repo_root
        .join("pkgs")
        .join(&artifact.name)
        .join(&artifact.subpkg)
        .join(&artifact.version)
        .join(artifact.release.to_string())
        .join(&artifact.arch)
        .join("pkg-meta")
}

/// Parse a pkg-meta file and return the package names listed in
/// `[deps.requires.package]`. Package-namespace keys are `name/subpkg`;
/// we strip the subpkg suffix and dedup. Non-`package` capabilities
/// (sonames, ...) are not package names and are skipped. Ordering is
/// `BTreeMap`-stable so the output is deterministic.
pub fn parse_requires_names(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let manifest = pkg_format::parse(bytes).map_err(|e| Error::ConfigInvalid {
        field: "pkg_meta.deps.requires",
        reason: format!("parse: {e}"),
    })?;
    let mut out: Vec<String> = manifest
        .deps
        .requires
        .keys()
        .filter(|k| k.namespace.as_str() == "package")
        .filter_map(|k| k.name.split('/').next().map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobuilder_api::ArtifactRef;

    fn artifact(name: &str, subpkg: &str, ver: &str, rel: u64, arch: &str) -> ArtifactRef {
        ArtifactRef {
            name: name.into(),
            subpkg: subpkg.into(),
            version: ver.into(),
            release: rel,
            arch: arch.into(),
            sha256: "0".repeat(64),
        }
    }

    #[test]
    fn pkg_meta_path_layout_matches_dispatcher() {
        let root = Path::new("/srv/stage-dev");
        let a = artifact("m4", "main", "1.4.19", 1, "x86_64");
        let p = pkg_meta_path(root, &a);
        assert_eq!(
            p,
            PathBuf::from("/srv/stage-dev/pkgs/m4/main/1.4.19/1/x86_64/pkg-meta")
        );
    }

    /// Minimal valid pkg-meta TOML bytes, sufficient for
    /// `pkg_format::parse`. Shape mirrors
    /// `test-corpus/manifests/happy/01-minimal.toml`.
    fn manifest_toml_with_requires(reqs: &[(&str, &str)]) -> Vec<u8> {
        let mut s = String::new();
        s.push_str(
            r#"[package]
name    = "demo"
subpkg  = "main"
version = "1.0.0"
release = 1
arch    = "x86_64"

[payload]
sha256    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
size      = 0
algorithm = "tar.zst"

[deps.requires.package]
"#,
        );
        for (k, v) in reqs {
            s.push_str(&format!("{k:?} = {v:?}\n"));
        }
        s.push_str(
            r#"
[deps.provides]

[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]

[drops.tmpfiles]

[drops.preset]

[license]
spdx  = "MIT"
files = []

[signature]
algorithm  = "ed25519"
public_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
value      = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
"#,
        );
        s.into_bytes()
    }

    #[test]
    fn parse_requires_extracts_unique_names_in_order() {
        let bytes = manifest_toml_with_requires(&[
            ("readline/main", "*"),
            ("ncurses/devel", "*"),
            ("readline/devel", "*"), // duplicate name part -> dedup
        ]);
        let names = parse_requires_names(&bytes).unwrap();
        assert_eq!(names, vec!["ncurses".to_string(), "readline".into()]);
    }

    #[test]
    fn parse_requires_empty_map_returns_empty_vec() {
        let bytes = manifest_toml_with_requires(&[]);
        let names = parse_requires_names(&bytes).unwrap();
        assert!(names.is_empty());
    }

    #[test]
    fn parse_requires_surfaces_malformed_toml_as_config_invalid() {
        let err = parse_requires_names(b"this is = not [ valid toml").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("pkg_meta.deps.requires"), "{msg}");
    }
}
