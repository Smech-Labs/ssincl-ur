//! Per-job worker pipeline body.
//!
//! Invoked by the [`worker`] subcommand for each per-recipe job a
//! [`SubprocessWorkerHarness`] spawns. v0 is a **demo pipeline**:
//! synthesises a deterministic payload + minimal pkg-meta TOML from
//! the recipe metadata and publishes through the real
//! [`FilesystemPublisher`]. The full pipeline (sources fetch from
//! `sources.toml` URLs, `pkg-sandbox` setup, `autobuilder-core` phase
//! runner, reproducibility gate, classification, license discovery,
//! pkg-format canonical-bytes manifest, real signing via the
//! [`SigningService`]) lands in subsequent chunks. None of those
//! gates require this scaffolding to change.
//!
//! [`worker`]: crate::main
//! [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
//! [`FilesystemPublisher`]: crate::publisher_fs::FilesystemPublisher
//! [`SigningService`]: crate::signing::SigningService

use std::path::{Path, PathBuf};

use autobuilder_api::{ArtifactRef, JobId};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::config::load_config;
use crate::publisher::{PublishItem, StageRepoPublisher};
use crate::publisher_fs::FilesystemPublisher;
use crate::state::StateStore;
use crate::state_sqlite::SqliteStateStore;

/// Inputs for [`run_demo_worker`]. Mirrors the arg shape exposed by
/// `main.rs`'s `worker` subcommand.
#[derive(Debug, Clone)]
pub struct DemoWorkerArgs {
    pub job_id: String,
    pub config_path: PathBuf,
}

/// Run the v0 demo build pipeline for one job. Returns Ok on
/// successful publish; any failure (job not found, registry
/// missing, recipe missing, publish refusal) surfaces as an
/// [`Error`].
///
/// The function takes a path-shaped input so tests can exercise it
/// without spawning a subprocess.
pub fn run_demo_worker(args: DemoWorkerArgs) -> Result<(), Error> {
    let cfg = load_config(&args.config_path)?;
    let store = SqliteStateStore::open(&cfg.state_dir)?;

    let job_id = JobId::from(args.job_id.as_str());
    let job = store
        .get_job(&job_id)?
        .ok_or_else(|| Error::JobNotFound(args.job_id.clone()))?;
    let run = store
        .get_run(&job.run_id)?
        .ok_or_else(|| Error::RunNotFound(job.run_id.as_str().to_string()))?;

    let registry_cfg = cfg
        .registries
        .iter()
        .find(|r| r.name == run.registry.as_str())
        .ok_or_else(|| Error::RegistryUnknown(run.registry.as_str().to_string()))?;

    let registry = autobuilder_deps::load(&registry_cfg.local_path)?;
    let recipe_name = autobuilder_deps::RecipeName::from(job.recipe.as_str());
    let recipe_ref = registry.recipes.get(&recipe_name).ok_or_else(|| {
        Error::Publish {
            message: format!(
                "recipe '{}' not in registry '{}'",
                job.recipe.as_str(),
                run.registry.as_str()
            ),
        }
    })?;

    eprintln!(
        "worker: building {}/{} for job {} -> stage-repo {}",
        recipe_ref.name.as_str(),
        recipe_ref.version,
        args.job_id,
        run.stage_repo.as_str()
    );

    let (artifact, manifest_bytes, payload_bytes) = synthesize_artifact(
        recipe_ref.name.as_str(),
        &recipe_ref.version,
    );

    // v0 stand-in for the reproducibility gate: synthesize twice
    // and assert byte-equality. Deterministic by construction; this
    // exercises the gate-shape without doing any real work.
    let (_a2, m2, p2) = synthesize_artifact(recipe_ref.name.as_str(), &recipe_ref.version);
    if manifest_bytes != m2 || payload_bytes != p2 {
        return Err(Error::Publish {
            message: "reproducibility gate (v0 demo) saw byte divergence -- bug".into(),
        });
    }

    let publisher = FilesystemPublisher::from_stage_repo_configs(&cfg.stage_repos)
        .with_tuf_signers_from_configs(&cfg.stage_repos)?;
    let item = PublishItem {
        manifest_bytes,
        payload_bytes,
        artifact,
    };
    let outcome = publisher.publish_layer(&run.stage_repo, &[item], &job.run_id)?;
    eprintln!("worker: publish outcome = {outcome:?}");

    Ok(())
}

/// Synthesise a deterministic (artifact_ref, manifest_bytes,
/// payload_bytes) triple from a recipe name + version. The full
/// pipeline replaces this with real autobuilder-core build output.
fn synthesize_artifact(name: &str, version: &str) -> (ArtifactRef, Vec<u8>, Vec<u8>) {
    let payload_bytes = format!("urlinux-demo-build:{name}/{version}\n").into_bytes();
    let sha256 = sha256_hex(&payload_bytes);

    let artifact = ArtifactRef {
        name: name.to_string(),
        subpkg: "main".to_string(),
        version: version.to_string(),
        release: 1,
        arch: "x86_64".to_string(),
        sha256: sha256.clone(),
    };

    // Minimal TOML conforming to docs/design/format.md's manifest
    // sketch. The publisher byte-stores this without parsing; real
    // pkg-meta canonicalisation lands when pkg-format is wired in.
    let manifest_bytes = format!(
        r#"[package]
name        = "{name}"
subpkg      = "main"
version     = "{version}"
release     = 1
arch        = "x86_64"

[payload]
sha256      = "{sha256}"
size        = {size}
algorithm   = "tar.zst"

[demo]
generator   = "pr-autobuilder-runner v0 demo worker"
note        = "synthetic artifact; not a real build"
"#,
        size = payload_bytes.len(),
    )
    .into_bytes();

    (artifact, manifest_bytes, payload_bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Compute the data-blob path the publisher writes for a given sha.
/// Useful for tests that want to assert on the on-disk layout
/// without re-implementing the shard math.
pub fn data_blob_path(stage_repo_root: &Path, sha256: &str) -> PathBuf {
    stage_repo_root
        .join("data")
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256)
}

/// Compute the pkg-meta path the publisher writes for a given
/// artifact.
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

    #[test]
    fn synthesize_is_deterministic() {
        let (a1, m1, p1) = synthesize_artifact("m4", "1.4.21");
        let (a2, m2, p2) = synthesize_artifact("m4", "1.4.21");
        assert_eq!(a1, a2);
        assert_eq!(m1, m2);
        assert_eq!(p1, p2);
    }

    #[test]
    fn synthesize_differs_across_recipes() {
        let (a1, _, _) = synthesize_artifact("m4", "1.4.21");
        let (a2, _, _) = synthesize_artifact("make", "4.4.1");
        assert_ne!(a1.sha256, a2.sha256);
    }

    #[test]
    fn data_blob_path_uses_sha_shards() {
        let p = data_blob_path(
            Path::new("/srv/stage"),
            "abcdef1234567890",
        );
        assert!(p.to_string_lossy().ends_with("data/ab/cd/abcdef1234567890"));
    }

}
