//! Locate a published `pkg-meta` for a built artifact, the layout the
//! dispatcher writes into a stage repo.

use std::path::{Path, PathBuf};

use autobuilder_api::ArtifactRef;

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
        let a = artifact("m4", "bin", "1.4.19", 1, "x86_64");
        let p = pkg_meta_path(root, &a);
        assert_eq!(
            p,
            PathBuf::from("/srv/stage-dev/pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta")
        );
    }

}
