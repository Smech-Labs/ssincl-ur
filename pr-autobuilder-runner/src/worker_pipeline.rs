//! Per-job worker pipeline body.
//!
//! Invoked by the [`worker`] subcommand for each per-recipe job a
//! [`SubprocessWorkerHarness`] spawns.
//!
//! Status: incremental cross-component build-out. Today's pipeline:
//!
//! 1. Read config + state (SqliteStateStore); look up the job, run,
//!    registry, stage repo, recipe.
//! 2. Build a **real** [`pkg_format::Manifest`] from the recipe
//!    metadata plus a synthesised payload. The payload is still a
//!    deterministic byte-string ("urlinux-demo-build:<name>/<ver>");
//!    the manifest is the real wire format.
//! 3. Sign the manifest via [`pkg_sign::sign`] using the stage
//!    repo's `signing_key_seed_hex`. The signature is embedded
//!    in `manifest.signature.value`; the manifest is serialised
//!    to canonical bytes via [`pkg_format::canonical_bytes`].
//! 4. Hand `(canonical_manifest_bytes, payload_bytes, artifact_ref)`
//!    to [`FilesystemPublisher`]; publish_layer writes
//!    pkgs/<...>/pkg-meta + data/<sha> + rolls TUF forward.
//!
//! With `worker_run_pipeline = true`, the worker invokes
//! [`autobuilder_core::pipeline::run`] with the
//! [`default_probes`] set (all 11 build-system probes:
//! autotools, cmake, meson, cargo, go, setuptools, pep517, npm,
//! yarn, maven, gradle). The pipeline runs the whole fetch +
//! unpack + patches + dispatch + build + classify + license +
//! manifest emit + signing chain internally; the runner converts
//! each emitted (manifest, payload) pair into a `PublishItem` and
//! hands them to the [`FilesystemPublisher`]. If no probe
//! applies, the worker falls back to the synthesise path
//! documented above.
//!
//! What's left for the full real pipeline (each a follow-up chunk):
//!
//! - Real reproducibility gate (build twice + byte-compare). The
//!   v0 gate around the synthesise path is a placeholder; the real
//!   pipeline path doesn't gate yet.
//!
//! [`worker`]: crate::main
//! [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
//! [`FilesystemPublisher`]: crate::publisher_fs::FilesystemPublisher
//! [`SigningService`]: crate::signing::SigningService

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use autobuilder_api::{ArtifactRef, JobId};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::config::{StageRepoConfig, load_config};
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

    // Optionally HTTP-fetch the recipe's sources and unpack them
    // into a working directory under <state_dir>/work/<job-id>/. The
    // fetched tree isn't consumed yet (the build phase is a future
    // chunk); turning this on is the on-ramp for that work. Demo
    // tests leave worker_fetch_sources = false so fixture recipes
    // with placeholder URLs don't try to hit the network.
    if cfg.worker_fetch_sources {
        let work_dir = cfg
            .state_dir
            .join("work")
            .join(&args.job_id);
        std::fs::create_dir_all(&work_dir).map_err(|e| Error::Publish {
            message: format!("mkdir {}: {e}", work_dir.display()),
        })?;
        let fetched = crate::sources_fetch::fetch_all(&recipe_ref.tree, &work_dir)?;
        eprintln!(
            "worker: fetched {} source(s) into {}",
            fetched.len(),
            work_dir.display()
        );
    }

    // Find the stage repo config to pull its signing key.
    let stage_cfg = cfg
        .stage_repos
        .iter()
        .find(|s| s.name == run.stage_repo.as_str())
        .ok_or_else(|| {
            Error::StageRepoUnknown(run.stage_repo.as_str().to_string())
        })?;

    // If the real autobuilder-core pipeline is enabled, run it and
    // publish every (manifest, payload) the build emits. Falls
    // through to the synthesise path below if the run produces no
    // manifests -- documented behaviour while the probe set ramps
    // up.
    if cfg.worker_run_pipeline {
        let published = run_real_pipeline(
            &cfg.state_dir,
            &args.job_id,
            recipe_ref,
            stage_cfg,
            &cfg.stage_repos,
            &run.stage_repo,
            &job.run_id,
        )?;
        if published > 0 {
            eprintln!("worker: real pipeline published {published} artefacts");
            return Ok(());
        }
        eprintln!(
            "worker: real pipeline produced 0 artefacts \
             (no probes apply yet); falling back to demo synthesis"
        );
    }

    let (artifact, manifest_bytes, payload_bytes) = build_manifest_and_payload(
        recipe_ref.name.as_str(),
        &recipe_ref.version,
        stage_cfg,
    )?;

    // v0 stand-in for the reproducibility gate: build twice and
    // assert byte-equality. Deterministic by construction
    // (canonical_bytes + Ed25519 over the same input -> same bytes);
    // this exercises the gate-shape without doing a real build.
    let (_a2, m2, p2) = build_manifest_and_payload(
        recipe_ref.name.as_str(),
        &recipe_ref.version,
        stage_cfg,
    )?;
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

/// Build a (artifact_ref, canonical_manifest_bytes, payload_bytes)
/// triple for a recipe. The payload is still a synthesised byte-
/// string (real sources-fetch is the next chunk); the manifest is
/// the real [`pkg_format::Manifest`] wire format, signed with the
/// stage repo's signing key via [`pkg_sign::sign`].
///
/// Errors:
/// - [`Error::ConfigInvalid`] if the stage repo has no
///   `signing_key_seed_hex` (manifest signing is mandatory for the
///   real pkg-format path; v0 demos must opt in).
/// - [`Error::ConfigInvalid`] if the seed isn't valid hex / 32 bytes.
fn build_manifest_and_payload(
    name: &str,
    version: &str,
    stage_cfg: &StageRepoConfig,
) -> Result<(ArtifactRef, Vec<u8>, Vec<u8>), Error> {
    let seed_hex = stage_cfg
        .signing_key_seed_hex
        .as_ref()
        .ok_or_else(|| Error::ConfigInvalid {
            message: format!(
                "stage repo '{}' has no signing_key_seed_hex; \
                 worker manifest signing requires one",
                stage_cfg.name
            ),
        })?;
    let (privkey, pubkey_hex) = privkey_from_seed_hex(seed_hex)?;

    let payload_bytes = format!("urlinux-demo-build:{name}/{version}\n").into_bytes();
    let payload_sha256 = sha256_hex(&payload_bytes);

    let mut manifest = pkg_format::Manifest {
        package: pkg_format::PackageHeader {
            name: name.to_string(),
            subpkg: "main".to_string(),
            version: version.to_string(),
            release: 1,
            arch: "x86_64".to_string(),
        },
        payload: pkg_format::PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256: payload_sha256.clone(),
            size: payload_bytes.len() as u64,
        },
        deps: pkg_format::Deps {
            requires: BTreeMap::new(),
            provides: BTreeMap::new(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: pkg_format::MultiInstallable { enabled: false },
        drops: pkg_format::Drops::default(),
        license: pkg_format::License {
            // 0BSD: trivially permissive placeholder. Real
            // autobuilder-license discovery replaces this.
            spdx: "0BSD".to_string(),
            files: Vec::new(),
        },
        files: Vec::new(),
        signature: pkg_format::Signature {
            algorithm: pkg_sign::ALGORITHM.to_string(),
            public_key: pubkey_hex,
            // Placeholder; pkg_sign::signing_bytes clears this field
            // before signing, and we overwrite with the real hex
            // immediately below.
            value: "0".repeat(128),
        },
    };

    let signature = pkg_sign::sign(&privkey, &manifest);
    manifest.signature.value = signature.to_hex();

    let manifest_bytes = pkg_format::canonical_bytes(&manifest);

    let artifact = ArtifactRef {
        name: name.to_string(),
        subpkg: "main".to_string(),
        version: version.to_string(),
        release: 1,
        arch: "x86_64".to_string(),
        sha256: payload_sha256,
    };

    Ok((artifact, manifest_bytes, payload_bytes))
}

/// Invoke `autobuilder_core::pipeline::run` end-to-end against the
/// recipe's UpstreamTree. Returns the number of artefacts published.
///
/// v0 caveats:
///
/// - Probe list is empty. Real probes (autobuilder-probe-autotools,
///   -cmake, -meson, etc.) wire in as their own follow-up chunk; the
///   call site here doesn't change.
/// - One pipeline call per job; pipeline::run handles fetch + unpack
///   + patches + dispatch + build + classify + license + manifest
///   internally.
/// - The signing key threaded in here is also the stage repo's TUF
///   signing key. A separate "per-manifest signing key" lands when
///   the trust-domain split lands.
fn run_real_pipeline(
    state_dir: &Path,
    job_id: &str,
    recipe: &autobuilder_deps::RecipeRef,
    stage_cfg: &StageRepoConfig,
    stage_repos: &[StageRepoConfig],
    stage_repo_name: &autobuilder_api::StageRepoName,
    run_id: &autobuilder_api::RunId,
) -> Result<usize, Error> {
    let seed_hex = stage_cfg
        .signing_key_seed_hex
        .as_ref()
        .ok_or_else(|| Error::ConfigInvalid {
            message: format!(
                "stage repo '{}' has no signing_key_seed_hex; \
                 autobuilder-core pipeline requires one",
                stage_cfg.name
            ),
        })?;
    let (privkey, _pubkey_hex) = privkey_from_seed_hex(seed_hex)?;

    let work_root = state_dir.join("work").join(job_id);
    let cache_root = state_dir.join("cache");
    std::fs::create_dir_all(&work_root).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", work_root.display()),
    })?;
    std::fs::create_dir_all(&cache_root).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", cache_root.display()),
    })?;

    let config = autobuilder_core::RunConfig {
        work_root,
        cache_root,
    };
    let probes = default_probes();

    let result =
        autobuilder_core::run(&recipe.tree, &probes, &config, Some(&privkey))?;

    for warning in &result.warnings {
        eprintln!(
            "worker: pipeline warning [{}]: {}",
            warning.kind, warning.message
        );
    }

    if result.manifests.is_empty() {
        return Ok(0);
    }

    let publisher = crate::publisher_fs::FilesystemPublisher::from_stage_repo_configs(
        stage_repos,
    )
    .with_tuf_signers_from_configs(stage_repos)?;

    let mut items = Vec::with_capacity(result.manifests.len());
    for (manifest, (_payload_path, payload_bytes)) in
        result.manifests.iter().zip(result.payloads.iter())
    {
        let artifact = autobuilder_api::ArtifactRef {
            name: manifest.package.name.clone(),
            subpkg: manifest.package.subpkg.clone(),
            version: manifest.package.version.clone(),
            release: manifest.package.release as u64,
            arch: manifest.package.arch.clone(),
            sha256: manifest.payload.sha256.clone(),
        };
        let manifest_bytes = pkg_format::canonical_bytes(manifest);
        items.push(crate::publisher::PublishItem {
            manifest_bytes,
            payload_bytes: payload_bytes.clone(),
            artifact,
        });
    }
    let count = items.len();
    let _outcome = publisher
        .publish_layer(stage_repo_name, &items, run_id)
        .map_err(|e| Error::Publish {
            message: format!("real-pipeline publish_layer: {e}"),
        })?;
    Ok(count)
}

/// The probe set the runner hands to
/// [`autobuilder_core::pipeline::run`] when `worker_run_pipeline` is
/// enabled. Each probe constructor returns a value; the runner boxes
/// it at composition time.
///
/// All 11 build-system probes are wired:
///   autotools, cmake, meson, cargo, go, setuptools, pep517,
///   npm, yarn, maven, gradle.
///
/// autobuilder-core's overlap check (`Error::ProbeOverlap`) catches
/// any cross-probe `owned_files()` collision at run time, so growing
/// the list is safe even if a specific upstream happens to look
/// detectable to two probes. Detection precedence is handled by each
/// probe's `applies()`; the order here is presentation-only.
pub fn default_probes() -> Vec<Box<dyn autobuilder_core::Probe>> {
    vec![
        Box::new(autobuilder_probe_autotools::probe()),
        Box::new(autobuilder_probe_cmake::probe()),
        Box::new(autobuilder_probe_meson::probe()),
        Box::new(autobuilder_probe_cargo::probe()),
        Box::new(autobuilder_probe_go::probe()),
        Box::new(autobuilder_probe_setuptools::probe()),
        Box::new(autobuilder_probe_pep517::probe()),
        Box::new(autobuilder_probe_npm::probe()),
        Box::new(autobuilder_probe_yarn::probe()),
        Box::new(autobuilder_probe_maven::probe()),
        Box::new(autobuilder_probe_gradle::probe()),
    ]
}

fn privkey_from_seed_hex(hex_str: &str) -> Result<(pkg_sign::PrivateKey, String), Error> {
    let bytes = hex::decode(hex_str).map_err(|e| Error::ConfigInvalid {
        message: format!("signing_key_seed_hex is not valid hex: {e}"),
    })?;
    if bytes.len() != 32 {
        return Err(Error::ConfigInvalid {
            message: format!(
                "signing_key_seed_hex must decode to 32 bytes; got {}",
                bytes.len()
            ),
        });
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let privkey = pkg_sign::PrivateKey::from_bytes(seed);
    let pubkey = privkey.public_key();
    let pubkey_hex = pkg_sign::encode_pubkey(&pubkey);
    Ok((privkey, pubkey_hex))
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

    fn test_stage_cfg(seed: &str) -> StageRepoConfig {
        StageRepoConfig {
            name: "test".into(),
            root: PathBuf::from("/tmp/stub"),
            trust_root_path: PathBuf::from("/tmp/stub/metadata/1.root.json"),
            retention_days: 30,
            signing_key_seed_hex: Some(seed.to_string()),
        }
    }

    #[test]
    fn build_is_deterministic() {
        let cfg = test_stage_cfg(&"11".repeat(32));
        let (a1, m1, p1) = build_manifest_and_payload("m4", "1.4.21", &cfg).unwrap();
        let (a2, m2, p2) = build_manifest_and_payload("m4", "1.4.21", &cfg).unwrap();
        assert_eq!(a1, a2);
        assert_eq!(m1, m2);
        assert_eq!(p1, p2);
    }

    #[test]
    fn build_differs_across_recipes() {
        let cfg = test_stage_cfg(&"11".repeat(32));
        let (a1, _, _) = build_manifest_and_payload("m4", "1.4.21", &cfg).unwrap();
        let (a2, _, _) = build_manifest_and_payload("make", "4.4.1", &cfg).unwrap();
        assert_ne!(a1.sha256, a2.sha256);
    }

    #[test]
    fn build_rejects_missing_signing_key() {
        let mut cfg = test_stage_cfg(&"11".repeat(32));
        cfg.signing_key_seed_hex = None;
        let err =
            build_manifest_and_payload("m4", "1.4.21", &cfg).expect_err("missing key");
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn build_rejects_bad_seed_hex() {
        let cfg = test_stage_cfg("not-hex");
        let err = build_manifest_and_payload("m4", "1.4.21", &cfg).expect_err("bad");
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn manifest_parses_via_pkg_format() {
        let cfg = test_stage_cfg(&"11".repeat(32));
        let (_, manifest_bytes, _) =
            build_manifest_and_payload("m4", "1.4.21", &cfg).unwrap();
        let parsed = pkg_format::parse(&manifest_bytes).expect("pkg-format parses");
        assert_eq!(parsed.package.name, "m4");
        assert_eq!(parsed.package.subpkg, "main");
        assert_eq!(parsed.package.version, "1.4.21");
        assert_eq!(parsed.package.release, 1);
        assert_eq!(parsed.package.arch, "x86_64");
        assert_eq!(parsed.payload.algorithm, "tar.zst");
        assert!(parsed.files.is_empty());
    }

    #[test]
    fn manifest_signature_verifies() {
        let seed = "11".repeat(32);
        let cfg = test_stage_cfg(&seed);
        let (_, manifest_bytes, _) =
            build_manifest_and_payload("m4", "1.4.21", &cfg).unwrap();
        let parsed = pkg_format::parse(&manifest_bytes).unwrap();
        let pubkey =
            pkg_sign::decode_pubkey(&parsed.signature.public_key).unwrap();
        let sig = pkg_sign::Signature::from_hex(&parsed.signature.value).unwrap();
        pkg_sign::verify(&pubkey, &parsed, &sig).expect("signature verifies");
    }

    #[test]
    fn data_blob_path_uses_sha_shards() {
        let p = data_blob_path(Path::new("/srv/stage"), "abcdef1234567890");
        assert!(p.to_string_lossy().ends_with("data/ab/cd/abcdef1234567890"));
    }
}
