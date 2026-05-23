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
//! When the first pipeline run produces non-empty manifests, the
//! worker runs a second pipeline pass in a fresh work_root and
//! requires byte-for-byte equality of canonical manifests +
//! payload bytes. Any divergence surfaces as
//! [`Error::ReproGate`]; the gate runs before publish so a
//! non-reproducible build never reaches the stage repo.
//!
//! [`worker`]: crate::main
//! [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
//! [`FilesystemPublisher`]: crate::publisher_fs::FilesystemPublisher
//! [`SigningService`]: crate::signing::SigningService

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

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

    // Two paths into the worker -- both yield an owned RecipeRef:
    //
    //   (A) Registry dispatch: run.recipe_path is None. Load the
    //       configured registry, take ownership of the named recipe.
    //
    //   (B) Scratch dispatch: run.recipe_path is Some. Build a
    //       RecipeRef directly from the recipe directory
    //       (recipe.toml + sources.toml + overrides.toml). No
    //       registry walk, no closure expansion. The run's
    //       `registry` field carries the sentinel value `_scratch`.
    let recipe_owned: autobuilder_deps::RecipeRef = match &run.recipe_path {
        None => {
            let registry_cfg = cfg
                .registries
                .iter()
                .find(|r| r.name == run.registry.as_str())
                .ok_or_else(|| Error::RegistryUnknown(run.registry.as_str().to_string()))?;
            let mut registry = autobuilder_deps::load(&registry_cfg.local_path)?;
            let recipe_name = autobuilder_deps::RecipeName::from(job.recipe.as_str());
            registry.recipes.remove(&recipe_name).ok_or_else(|| {
                Error::Publish {
                    message: format!(
                        "recipe '{}' not in registry '{}'",
                        job.recipe.as_str(),
                        run.registry.as_str()
                    ),
                }
            })?
        }
        Some(recipe_path) => {
            build_scratch_recipe_ref(&std::path::PathBuf::from(recipe_path))?
        }
    };
    let recipe_ref = &recipe_owned;

    eprintln!(
        "worker: building {}/{} for job {} -> stage-repo {}",
        recipe_ref.name.as_str(),
        recipe_ref.version,
        args.job_id,
        run.stage_repo.as_str()
    );

    // Find the stage repo config to pull its signing key.
    let stage_cfg = cfg
        .stage_repos
        .iter()
        .find(|s| s.name == run.stage_repo.as_str())
        .ok_or_else(|| {
            Error::StageRepoUnknown(run.stage_repo.as_str().to_string())
        })?;

    // Scratch builds (designer attempts -- `run.recipe_path.is_some()`,
    // registry sentinel `_scratch`) must never write to the canonical
    // stage repo or sign TUF metadata; their output lives in a
    // per-attempt directory so the developer can inspect the build
    // products. Parallel scratch proposals of the same n-v-r cannot
    // collide because each lives under its own job-id namespace.
    let scratch = run.recipe_path.is_some();
    let (publisher, publish_target) = make_publish_target(
        &cfg,
        &args.job_id,
        &run.stage_repo,
        scratch,
    )?;

    // If the real autobuilder-core pipeline is enabled, run it and
    // publish every (manifest, payload) the build emits. A run
    // that produces 0 artefacts is a hard error: it almost always
    // means no probe matched the recipe's source tree, and
    // pretending it succeeded by emitting a synthesized empty
    // manifest masked real bugs (recipes silently building empty
    // pkg-meta). If a future test needs the synthesis path, it
    // sets `worker_run_pipeline = false` explicitly.
    if cfg.worker_run_pipeline {
        let published = run_real_pipeline(
            &cfg.state_dir,
            &args.job_id,
            recipe_ref,
            stage_cfg,
            &cfg.stage_repos,
            &publisher,
            &publish_target,
            &job.run_id,
        )?;
        if !published.is_empty() {
            eprintln!(
                "worker: real pipeline published {} artefact(s) to {}:",
                published.len(),
                publish_target.as_str(),
            );
            for a in &published {
                eprintln!(
                    "worker:   published {}/{} {}-{}.{} (sha256 {})",
                    a.name,
                    a.subpkg,
                    a.version,
                    a.release,
                    a.arch,
                    &a.sha256[..16],
                );
            }
            store.update_job_artifacts(&job_id, &published)?;
            return Ok(());
        }
        return Err(Error::Publish {
            message: format!(
                "no probe applied to {} source tree -- pipeline produced 0 artefacts. \
                 The recipe needs a build-system marker that one of the registered \
                 probes recognizes (Makefile, configure, CMakeLists.txt, meson.build, \
                 Cargo.toml, etc.). See docs/components/autobuilder-probes.md.",
                recipe_ref.name.as_str()
            ),
        });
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

    let item = PublishItem {
        manifest_bytes,
        payload_bytes,
        artifact: artifact.clone(),
    };
    let outcome = publisher.publish_layer(&publish_target, &[item], &job.run_id)?;
    eprintln!(
        "worker: publish outcome = {outcome:?} (target {})",
        publish_target.as_str(),
    );
    publish_outcome_to_count("synthesis-path", outcome, 1)?;
    store.update_job_artifacts(&job_id, std::slice::from_ref(&artifact))?;

    Ok(())
}

/// Construct the publisher + target StageRepoName for one job.
///
/// Canonical (registry) builds publish through a
/// [`FilesystemPublisher`] wired with TUF signers from every
/// configured stage repo, into the run's declared `stage_repo`.
/// This is the path that signs targets.json / snapshot.json /
/// timestamp.json and enforces stage-repo path immutability.
///
/// Scratch builds (designer attempts) publish through an ad-hoc
/// [`FilesystemPublisher`] whose single root is
/// `<scratch_repo_root>/<job-id>/`, with no TUF signer attached.
/// The synthesised stage-repo name (`scratch:<job-id>`) is unique
/// per job, so two parallel scratch proposals of the same n-v-r
/// land in separate directories and never collide. Each scratch
/// attempt's bytes are independent and inspectable; no signed
/// metadata is rolled.
fn make_publish_target(
    cfg: &crate::config::Config,
    job_id: &str,
    canonical_stage_repo: &autobuilder_api::StageRepoName,
    scratch: bool,
) -> Result<(FilesystemPublisher, autobuilder_api::StageRepoName), Error> {
    if scratch {
        let scratch_root = cfg.resolved_scratch_repo_root().join(job_id);
        let target = autobuilder_api::StageRepoName::from(format!("scratch:{job_id}"));
        let publisher = FilesystemPublisher::new(std::iter::once((
            target.as_str().to_string(),
            scratch_root,
        )));
        return Ok((publisher, target));
    }
    let publisher = FilesystemPublisher::from_stage_repo_configs(&cfg.stage_repos)
        .with_tuf_signers_from_configs(&cfg.stage_repos)?;
    Ok((publisher, canonical_stage_repo.clone()))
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

/// Build an owned `RecipeRef` for scratch dispatch from a recipe
/// directory on disk. Reads `recipe.toml` for identity + build_deps
/// + stage, and `autobuilder_core::UpstreamTree::load` for the
/// source tree the pipeline consumes.
///
/// No cross-checks against a registry pin (there is no registry
/// in the scratch path). The recipe must declare its own n-v-r in
/// `recipe.toml`; everything else flows from there.
fn build_scratch_recipe_ref(
    recipe_dir: &Path,
) -> Result<autobuilder_deps::RecipeRef, Error> {
    use autobuilder_deps::{RecipeName, RecipeRef, Stage, read_recipe_toml};

    let recipe_toml = read_recipe_toml(recipe_dir).map_err(|e| Error::Publish {
        message: format!("scratch: {e}"),
    })?;

    let tree = autobuilder_core::UpstreamTree::load(recipe_dir).map_err(|e| {
        Error::Publish {
            message: format!("scratch: load UpstreamTree at {}: {e}", recipe_dir.display()),
        }
    })?;
    if tree.sources.sources.is_empty() {
        return Err(Error::Publish {
            message: format!(
                "scratch: recipe at {} declares no sources",
                recipe_dir.display()
            ),
        });
    }
    let primary_sha = tree.sources.sources[0].sha256.clone();

    let stage_min = recipe_toml
        .stage
        .min
        .as_deref()
        .map(|s| s.parse::<Stage>())
        .transpose()
        .map_err(|e| Error::Publish {
            message: format!("scratch: stage.min parse: {e}"),
        })?
        .unwrap_or(Stage::MIN_DEFAULT);
    let stage_max = recipe_toml
        .stage
        .max
        .as_deref()
        .map(|s| s.parse::<Stage>())
        .transpose()
        .map_err(|e| Error::Publish {
            message: format!("scratch: stage.max parse: {e}"),
        })?
        .unwrap_or(Stage::MAX_DEFAULT);

    Ok(RecipeRef {
        name: RecipeName::from(recipe_toml.recipe.name.as_str()),
        version: recipe_toml.recipe.version,
        release: recipe_toml.recipe.release,
        sha256: primary_sha,
        tree,
        build_deps_needed: recipe_toml
            .build_deps
            .needed
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect(),
        build_deps_host_only: recipe_toml
            .build_deps
            .host_only
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect(),
        stage_min,
        stage_max,
        abi: recipe_toml.abi,
    })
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
    publisher: &FilesystemPublisher,
    publish_target: &autobuilder_api::StageRepoName,
    run_id: &autobuilder_api::RunId,
) -> Result<Vec<ArtifactRef>, Error> {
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

    let job_work = state_dir.join("work").join(job_id);
    let cache_root = state_dir.join("cache");
    std::fs::create_dir_all(&cache_root).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", cache_root.display()),
    })?;

    let probes = default_probes();

    let sysroot = assemble_sysroot_if_needed(state_dir, job_id, &job_work, recipe, stage_repos)?;

    // Defense-in-depth alongside pkg-sandbox's pivot_root /build:
    // keep the host bind-source path string stable across the
    // gate's two attempts by routing both through a single
    // <job>/build symlink that switches between build-1 and
    // build-2. Inside the sandbox both attempts already pivot
    // /build; this pins /proc/self/mountinfo's source string to
    // <job>/build as well, so any tool that captures the bind
    // source (e.g. via mountinfo) sees the same bytes across
    // attempts.
    let first_target = job_work.join("build-1");
    std::fs::create_dir_all(&first_target).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", first_target.display()),
    })?;
    let build_link = job_work.join("build");
    point_build_symlink(&build_link, &first_target)?;
    let identity_hint = Some(autobuilder_core::PackageIdentity {
        name: recipe.name.as_str().to_string(),
        version: recipe.version.clone(),
        release: u32::try_from(recipe.release).map_err(|_| Error::Publish {
            message: format!(
                "recipe release {} exceeds u32; refusing to truncate",
                recipe.release
            ),
        })?,
        arch: "x86_64".to_string(),
    });
    let first_started = Instant::now();
    let first = autobuilder_core::run(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root: cache_root.clone(),
            sysroot: sysroot.clone(),
            identity_hint: identity_hint.clone(),
        },
        Some(&privkey),
    )?;
    let first_elapsed_ms = first_started.elapsed().as_millis();

    for warning in &first.warnings {
        eprintln!(
            "worker: pipeline warning [{}]: {}",
            warning.kind, warning.message
        );
    }

    if first.manifests.is_empty() {
        return Ok(Vec::new());
    }

    eprintln!(
        "worker: first build produced {} subpackage(s) in {} ms:",
        first.manifests.len(),
        first_elapsed_ms,
    );
    for (manifest, (_payload_path, payload_bytes)) in
        first.manifests.iter().zip(first.payloads.iter())
    {
        eprintln!(
            "worker:   {}/{} {}-{}.{} ({} payload bytes)",
            manifest.package.name,
            manifest.package.subpkg,
            manifest.package.version,
            manifest.package.release,
            manifest.package.arch,
            payload_bytes.len(),
        );
    }

    // Reproducibility gate: re-run the pipeline in a fresh
    // work_root and require byte-for-byte equality of canonical
    // manifests + payload bytes. cache_root is shared (content-
    // addressed; the second fetch is a hash-verified cache hit),
    // but unpack + patches + build replay from scratch. Always-on
    // for symmetry with the v0 synthesise path's gate; a config
    // flag to opt out lands when the doubled cost actually bites.
    let second_target = job_work.join("build-2");
    std::fs::create_dir_all(&second_target).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", second_target.display()),
    })?;
    point_build_symlink(&build_link, &second_target)?;
    eprintln!("worker: starting reproducibility re-build");
    let second_started = Instant::now();
    let second = autobuilder_core::run(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root,
            sysroot: sysroot.clone(),
            identity_hint: identity_hint.clone(),
        },
        Some(&privkey),
    )?;
    let second_elapsed_ms = second_started.elapsed().as_millis();
    assert_reproducible(&first, &second)?;
    eprintln!(
        "worker: reproducibility gate passed ({} manifest(s)) in {} ms",
        first.manifests.len(),
        second_elapsed_ms,
    );
    let result = first;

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
    let outcome = publisher
        .publish_layer(publish_target, &items, run_id)
        .map_err(|e| Error::Publish {
            message: format!("real-pipeline publish_layer: {e}"),
        })?;
    publish_outcome_to_count("real-pipeline", outcome, count)?;
    Ok(items.into_iter().map(|i| i.artifact).collect())
}

/// Convert a `PublishOutcome` into a count / error pair that the
/// worker can return.
///
/// Worker bug history: prior to 2026-05-20 both callsites bound
/// the outcome to `_outcome` and discarded it, so a
/// `PublishOutcome::Rejected` (path-immutability violation) was
/// silently treated as a successful publish. The job log claimed
/// "published N artefacts" while nothing landed on disk. This
/// helper is the single chokepoint so future callers can't repeat
/// the mistake.
fn publish_outcome_to_count(
    context: &str,
    outcome: crate::publisher::PublishOutcome,
    count: usize,
) -> Result<usize, Error> {
    match outcome {
        crate::publisher::PublishOutcome::Committed { .. }
        | crate::publisher::PublishOutcome::NoOp => Ok(count),
        crate::publisher::PublishOutcome::Rejected { reason } => Err(Error::Publish {
            message: format!(
                "{context} publish refused: {reason} -- bump the recipe's `release` and resubmit",
            ),
        }),
    }
}

/// Reproducibility gate: assert that two pipeline runs produced
/// byte-identical canonical manifests and identical payload bytes,
/// in the same order. Returns `Error::ReproGate` with a precise
/// message on divergence -- the message names the diverging
/// manifest/payload (by index and, where available, package name)
/// so an operator can drill in fast.
///
/// Equality semantics:
///
/// - Manifest comparison is over [`pkg_format::canonical_bytes`] of
///   each manifest (the wire form, including the signature -- Ed25519
///   is deterministic, so identical inputs + signing key produce
///   identical signatures).
/// - Payload comparison is over the raw bytes; payload paths under
///   the work_root are expected to differ by their parent dir (the
///   pipeline writes into per-run staging trees) and are not part of
///   the gate.
/// Decide whether this build needs a pre-assembled sysroot and, if
/// so, populate one under `<job_work>/sysroot` from the configured
/// parent stage repo.
///
/// v0 policy: if the recipe declares `build_deps.needed` and a stage
/// repo named `"stage0"` is configured, assemble the requested
/// packages from `stage0` into `<job_work>/sysroot` and hand the path
/// to `autobuilder-core` as `RunConfig.sysroot`. Otherwise return
/// `None` and the build runs against the host's toolchain (the only
/// route available pre-stage0, and the route stage0 recipes
/// themselves take).
///
/// Both reproducibility runs share the same sysroot directory --
/// content extracted from a stage repo's signed manifests is itself
/// reproducible, and re-extracting per-run would only add noise.
///
/// More principled stage-aware selection (look up the recipe's
/// `stage_min`, pick the stage repo for the previous stage,
/// etc.) lands when stage2+ does.
fn assemble_sysroot_if_needed(
    state_dir: &Path,
    job_id: &str,
    job_work: &Path,
    recipe: &autobuilder_deps::RecipeRef,
    stage_repos: &[StageRepoConfig],
) -> Result<Option<PathBuf>, Error> {
    // stage0 is the buildroot: every stage1 build's sysroot starts
    // as the full seed (all bootstrap-assets contents). This matches
    // Fedora mock's @buildsys-build idiom and eliminates the
    // recipe-side need to spell out transitive bootstrap-tooling
    // (glibc, libgcc, libselinux, ...). Recipe.toml's
    // `[build_deps].needed` only enumerates cross-recipe deps from
    // the dev registry (e.g., `filesystem`), which get layered on
    // top of the seed and shadow stage0 entries of the same name.
    //
    // Skip the assembly only when no stage0 is configured.
    let Some(stage0) = stage_repos.iter().find(|s| s.name == "stage0") else {
        return Ok(None);
    };
    let stage_dev = stage_repos.iter().find(|s| s.name == "stage-dev");

    let started = Instant::now();
    let cross_deps = collect_registry_closure(recipe);
    let cache_key = sysroot_cache_key(stage0, stage_dev, &cross_deps)?;
    let cache_root = state_dir.join("sysroot-cache");
    let cache_dir = cache_root.join(&cache_key);
    let sysroot_dir = job_work.join("sysroot");

    if cache_dir.is_dir() {
        // Don't gate the hit on a separate is_file() check: the
        // earlier two-step guard (is_dir + is_file then read) had a
        // TOCTOU when a parallel worker was rebuilding the legacy
        // entry. Try the read directly; on any error treat the
        // entry as unusable and fall through to repopulate.
        match read_sysroot_manifest(&cache_dir) {
            Ok(installed) => {
                eprintln!(
                    "worker: sysroot cache hit (key {})",
                    &cache_key[..16]
                );
                reflink_clone_dir(&cache_dir, &sysroot_dir)?;
                log_installed_packages(&installed);
                eprintln!(
                    "worker: sysroot ready via cache clone {} packages -> {} ({} ms)",
                    installed.len(),
                    sysroot_dir.display(),
                    started.elapsed().as_millis()
                );
                return Ok(Some(sysroot_dir));
            }
            Err(_) => {
                eprintln!(
                    "worker: sysroot cache entry unusable (key {}); rebuilding",
                    &cache_key[..16]
                );
                userns_remove_dir_all(&cache_dir)?;
            }
        }
    }

    eprintln!(
        "worker: sysroot cache miss (key {}); populating from stage0",
        &cache_key[..16]
    );
    std::fs::create_dir_all(&cache_root).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", cache_root.display()),
    })?;

    // Build into a job-private tmp dir, then atomic-rename onto the
    // canonical cache_dir. If another worker won the race, our
    // rename fails (ENOTEMPTY) and we discard the tmp. Either way
    // we then reflink-clone the (now-present) cache_dir into
    // job_work/sysroot, which is metadata-only on btrfs.
    let tmp_dir = cache_root.join(format!(".tmp.{job_id}"));
    let _ = userns_remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", tmp_dir.display()),
    })?;

    let (mut installed, total_bytes) =
        populate_sysroot(&tmp_dir, stage0, stage_dev, &cross_deps)?;
    installed.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.subpkg.cmp(&b.subpkg))
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.release.cmp(&b.release))
            .then_with(|| a.arch.cmp(&b.arch))
    });
    write_sysroot_manifest(&tmp_dir, &installed)?;

    match std::fs::rename(&tmp_dir, &cache_dir) {
        Ok(()) => {}
        Err(_) if cache_dir.is_dir() => {
            let _ = userns_remove_dir_all(&tmp_dir);
        }
        Err(e) => {
            return Err(Error::Publish {
                message: format!(
                    "rename {} -> {}: {e}",
                    tmp_dir.display(),
                    cache_dir.display()
                ),
            });
        }
    }

    reflink_clone_dir(&cache_dir, &sysroot_dir)?;
    log_installed_packages(&installed);
    eprintln!(
        "worker: sysroot populated cache + cloned {} packages, {} bytes (key {}) -> {} ({} ms)",
        installed.len(),
        total_bytes,
        &cache_key[..16],
        sysroot_dir.display(),
        started.elapsed().as_millis()
    );
    Ok(Some(sysroot_dir))
}

// Two-call assembly so each install set uses the right chain.
//
//   Pass 1: enumerate all of stage0, install with chain
//   `[stage0]`. Crucially this does NOT also try stage-dev,
//   so a dev-rebuilt package with the same name as a stage0
//   package is *not* considered here. Without this, the
//   sysroot would silently flip to the dev-built version for
//   any name that happens to exist in both repos -- which
//   becomes a recipe-test crater the moment dev's build of
//   that name has a manifest bug.
//
//   Pass 2: for each cross-recipe dep declared in the recipe's
//   `[build_deps].needed`, install every subpackage of that
//   name with chain `[stage-dev, stage0]`. Cross-recipe deps DO
//   want the dev-build shadow -- that's the whole point of
//   having `filesystem 0.1.0` win over the seed's `filesystem
//   3.18`.
//
// Accumulate pending chmods ACROSS both passes; apply once at the
// end. Within-pass deferral isn't enough -- pass 1's restrictive
// chmods (filesystem-3.18 declares `/usr/include` 0555, `/root`
// 0550, etc.) would lock down dirs that pass 2 needs to write
// into (libxcrypt-devel writes `/usr/include/crypt.h`).
fn populate_sysroot(
    sysroot_dir: &Path,
    stage0: &StageRepoConfig,
    stage_dev: Option<&StageRepoConfig>,
    cross_deps: &[String],
) -> Result<(Vec<pkg_sysroot::InstalledPackage>, u64), Error> {
    let mut all_pending: Vec<(PathBuf, u32)> = Vec::new();

    let stage0_install = enumerate_stage_repo_pkgs(&stage0.root)?;
    let chain_stage0: Vec<&Path> = vec![stage0.root.as_path()];
    let (mut summary0, pending0) = pkg_sysroot::assemble_deferred_dir_chmod(
        &pkg_sysroot::AssembleRequest {
            stage_repos: &chain_stage0,
            install: &stage0_install,
            sysroot: sysroot_dir,
        },
    )
    .map_err(|e| Error::Publish {
        message: format!("sysroot assembly (stage0 pass) failed: {e}"),
    })?;
    all_pending.extend(pending0);
    let mut installed = std::mem::take(&mut summary0.installed);
    let mut total_bytes = summary0.bytes_extracted;

    if let Some(dev) = stage_dev {
        let mut dev_install: Vec<String> = Vec::new();
        for name in cross_deps {
            for subpkg in subpackages_of(&dev.root, name)? {
                dev_install.push(format!("{name}/{subpkg}"));
            }
        }
        if !dev_install.is_empty() {
            let chain_dev: Vec<&Path> =
                vec![dev.root.as_path(), stage0.root.as_path()];
            let (mut summary1, pending1) = pkg_sysroot::assemble_deferred_dir_chmod(
                &pkg_sysroot::AssembleRequest {
                    stage_repos: &chain_dev,
                    install: &dev_install,
                    sysroot: sysroot_dir,
                },
            )
            .map_err(|e| Error::Publish {
                message: format!("sysroot assembly (cross-recipe pass) failed: {e}"),
            })?;
            all_pending.extend(pending1);
            installed.append(&mut summary1.installed);
            total_bytes += summary1.bytes_extracted;
        }
    }

    pkg_sysroot::apply_dir_chmod_pass(&all_pending, sysroot_dir).map_err(|e| {
        Error::Publish {
            message: format!("sysroot final chmod pass failed: {e}"),
        }
    })?;

    Ok((installed, total_bytes))
}

// Per-package log lines for the assembled sysroot. Emits one line
// per (name/subpkg version-release.arch). Drives the operator's
// "what got into my sysroot?" view; printed on both the cache-miss
// and the cache-hit path so the answer is the same shape either
// way.
fn log_installed_packages(installed: &[pkg_sysroot::InstalledPackage]) {
    for p in installed {
        eprintln!(
            "worker:   sysroot {}/{} {}-{}.{}",
            p.name, p.subpkg, p.version, p.release, p.arch
        );
    }
}

fn sysroot_manifest_path(root: &Path) -> PathBuf {
    root.join(".urlinux-sysroot-manifest")
}

// Persist the install set alongside the cached sysroot tree so a
// future cache hit can print the same per-package detail without
// re-walking the stage repos. Format: one line per package,
// `<name>/<subpkg>/<version>/<release>/<arch>`. The leading dot
// keeps the file out of pkg-sandbox's /usr and /etc bind mounts,
// so the build inside the sandbox never sees it.
fn write_sysroot_manifest(
    root: &Path,
    installed: &[pkg_sysroot::InstalledPackage],
) -> Result<(), Error> {
    let mut text = String::new();
    for p in installed {
        text.push_str(&format!(
            "{}/{}/{}/{}/{}\n",
            p.name, p.subpkg, p.version, p.release, p.arch
        ));
    }
    let path = sysroot_manifest_path(root);
    std::fs::write(&path, text.as_bytes()).map_err(|e| Error::Publish {
        message: format!("write {}: {e}", path.display()),
    })?;
    Ok(())
}

fn read_sysroot_manifest(
    root: &Path,
) -> Result<Vec<pkg_sysroot::InstalledPackage>, Error> {
    let path = sysroot_manifest_path(root);
    let text = std::fs::read_to_string(&path).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", path.display()),
    })?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.splitn(5, '/').collect();
        if parts.len() != 5 {
            return Err(Error::Publish {
                message: format!(
                    "malformed sysroot manifest line in {}: {line}",
                    path.display()
                ),
            });
        }
        let release: u32 = parts[3].parse().map_err(|e| Error::Publish {
            message: format!(
                "bad release '{}' in {}: {e}",
                parts[3],
                path.display()
            ),
        })?;
        out.push(pkg_sysroot::InstalledPackage {
            name: parts[0].to_string(),
            subpkg: parts[1].to_string(),
            version: parts[2].to_string(),
            release,
            arch: parts[4].to_string(),
            file_count: 0,
        });
    }
    Ok(out)
}

// Cache key for the assembled sysroot. Path-immutability on stage
// repos means a name/subpkg/version/release/arch path uniquely
// identifies its committed pkg-meta content; collecting and
// sorting those paths yields a deterministic fingerprint of the
// input set. New stage-dev releases produce new paths and thus a
// new key, evicting the cached entry the next time something else
// needs the old shape.
fn sysroot_cache_key(
    stage0: &StageRepoConfig,
    stage_dev: Option<&StageRepoConfig>,
    cross_deps: &[String],
) -> Result<String, Error> {
    let mut h = Sha256::new();
    let stage0_metas = list_pkg_meta_paths(&stage0.root)?;
    for m in &stage0_metas {
        h.update(b"stage0:");
        h.update(m.as_bytes());
        h.update(b"\n");
    }
    if let Some(dev) = stage_dev {
        let dev_metas = list_pkg_meta_paths_for_names(&dev.root, cross_deps)?;
        for m in &dev_metas {
            h.update(b"stage-dev:");
            h.update(m.as_bytes());
            h.update(b"\n");
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn list_pkg_meta_paths(stage_repo: &Path) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    let pkgs_root = stage_repo.join("pkgs");
    if !pkgs_root.is_dir() {
        return Ok(out);
    }
    let mut components: Vec<String> = Vec::new();
    visit_pkgs_tree(&pkgs_root, &mut components, &mut out)?;
    out.sort();
    Ok(out)
}

fn list_pkg_meta_paths_for_names(
    stage_repo: &Path,
    names: &[String],
) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    let pkgs_root = stage_repo.join("pkgs");
    for name in names {
        let name_dir = pkgs_root.join(name);
        if !name_dir.is_dir() {
            continue;
        }
        let mut components: Vec<String> = vec![name.clone()];
        visit_pkgs_tree(&name_dir, &mut components, &mut out)?;
    }
    out.sort();
    Ok(out)
}

fn visit_pkgs_tree(
    dir: &Path,
    components: &mut Vec<String>,
    out: &mut Vec<String>,
) -> Result<(), Error> {
    if components.len() == 5 {
        if dir.join("pkg-meta").is_file() {
            out.push(components.join("/"));
        }
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", dir.display()),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::Publish {
            message: format!("read {}: {e}", dir.display()),
        })?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        components.push(name);
        visit_pkgs_tree(&entry.path(), components, out)?;
        components.pop();
    }
    Ok(())
}

// Clone src into dst as cheaply as the filesystem allows. Uses
// `cp --reflink=auto -a`: CoW on btrfs/xfs-reflink/bcachefs
// (metadata-only, near-instant); plain copy fallback on ext4 and
// similar (~3 s for a 1.1 GB sysroot on warm cache, vs ~90 s for
// the tar.zst-extract path it replaces).
//
// The cp runs under `unshare --user --map-root-user` so it sees
// itself as uid 0 inside a user namespace. That gives it
// CAP_DAC_READ_SEARCH and CAP_DAC_OVERRIDE for inodes the host
// user owns, so it can read files like `/etc/shadow` and
// `/etc/gshadow` that pkg-payload extracts with mode 0000 (the
// host user owns the file but mode 0 denies even the owner).
// Without the userns, cp logs "Permission denied" on those files
// and the clone is silently incomplete.
//
// Hardlinks were considered and rejected: a build that writes to
// sysroot files (a `make install` without DESTDIR, an unsandboxed
// misstep) would corrupt the cache for every future job.
// Recursive delete that survives the restrictive modes
// pkg-payload extracts (mode 0550 on `/root`, 0555 on
// `/usr/include`, 0000 on `/etc/shadow`, etc.). std::fs's
// remove_dir_all can't unlink children of dirs the host user
// can't write to even though it owns them; running `rm -rf`
// under `unshare --user --map-root-user` gives CAP_DAC_OVERRIDE
// inside the namespace so the unlinks proceed. Returns Ok(()) if
// the path doesn't exist.
fn userns_remove_dir_all(path: &Path) -> Result<(), Error> {
    if !path.exists() {
        return Ok(());
    }
    let status = std::process::Command::new("unshare")
        .arg("--user")
        .arg("--map-root-user")
        .arg("rm")
        .arg("-rf")
        .arg(path)
        .status()
        .map_err(|e| Error::Publish {
            message: format!("spawn unshare rm: {e}"),
        })?;
    if !status.success() {
        return Err(Error::Publish {
            message: format!(
                "unshare --user --map-root-user rm -rf {} exited {}",
                path.display(),
                status
            ),
        });
    }
    Ok(())
}

fn reflink_clone_dir(src: &Path, dst: &Path) -> Result<(), Error> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::Publish {
            message: format!("mkdir {}: {e}", parent.display()),
        })?;
    }
    let _ = userns_remove_dir_all(dst);
    let status = std::process::Command::new("unshare")
        .arg("--user")
        .arg("--map-root-user")
        .arg("cp")
        .arg("--reflink=auto")
        .arg("-a")
        .arg(src)
        .arg(dst)
        .status()
        .map_err(|e| Error::Publish {
            message: format!("spawn unshare cp: {e}"),
        })?;
    if !status.success() {
        return Err(Error::Publish {
            message: format!(
                "unshare --user --map-root-user cp --reflink=auto -a {} {} exited {}",
                src.display(),
                dst.display(),
                status
            ),
        });
    }
    Ok(())
}

/// Enumerate every `name/subpkg` pair under a stage repo's pkgs/
/// directory. Used to build the "install everything in stage0"
/// part of the sysroot.
fn enumerate_stage_repo_pkgs(stage_repo: &Path) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    let pkgs_dir = stage_repo.join("pkgs");
    let entries = std::fs::read_dir(&pkgs_dir).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", pkgs_dir.display()),
    })?;
    for name_entry in entries {
        let name_entry = name_entry.map_err(|e| Error::Publish {
            message: format!("read {}: {e}", pkgs_dir.display()),
        })?;
        if !name_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = name_entry.file_name().to_string_lossy().into_owned();
        for sub in subpackages_of(stage_repo, &name)? {
            out.push(format!("{name}/{sub}"));
        }
    }
    out.sort();
    Ok(out)
}

/// List every subpackage directory under `<stage_repo>/pkgs/<name>/`.
/// Returns an empty Vec if the name dir is absent (the caller may
/// be probing for cross-recipe deps that haven't been built yet,
/// which is a closure-walk artifact, not an error).
fn subpackages_of(stage_repo: &Path, name: &str) -> Result<Vec<String>, Error> {
    let dir = stage_repo.join("pkgs").join(name);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    let entries = std::fs::read_dir(&dir).map_err(|e| Error::Publish {
        message: format!("read {}: {e}", dir.display()),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::Publish {
            message: format!("read {}: {e}", dir.display()),
        })?;
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    out.sort();
    Ok(out)
}

/// Collect the transitive closure of `recipe.build_deps_needed`
/// through the in-process RecipeRef. For our single-recipe
/// scratch / single-recipe registry path, this is just the
/// recipe's own declared needed list -- we don't have the rest of
/// the registry's recipes in scope here to walk further. Callers
/// that load the full registry can pass a smarter closure later;
/// for now, recipes' first-level needed is enough for the os-
/// release / filesystem class of cross-recipe relationships.
fn collect_registry_closure(recipe: &autobuilder_deps::RecipeRef) -> Vec<String> {
    let mut out: Vec<String> = recipe
        .build_deps_needed
        .iter()
        .map(|n| n.as_str().to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// - Warning lists are not compared. Warnings are advisory.
fn assert_reproducible(
    first: &autobuilder_core::BuildResult,
    second: &autobuilder_core::BuildResult,
) -> Result<(), Error> {
    if first.manifests.len() != second.manifests.len() {
        return Err(Error::ReproGate {
            message: format!(
                "manifest count diverged: first run emitted {}, second emitted {}",
                first.manifests.len(),
                second.manifests.len()
            ),
        });
    }
    for (idx, (m1, m2)) in first
        .manifests
        .iter()
        .zip(second.manifests.iter())
        .enumerate()
    {
        let b1 = pkg_format::canonical_bytes(m1);
        let b2 = pkg_format::canonical_bytes(m2);
        if b1 != b2 {
            return Err(Error::ReproGate {
                message: format!(
                    "manifest {} ({}/{}) diverged between runs",
                    idx, m1.package.name, m1.package.subpkg
                ),
            });
        }
    }
    if first.payloads.len() != second.payloads.len() {
        return Err(Error::ReproGate {
            message: format!(
                "payload count diverged: first run emitted {}, second emitted {}",
                first.payloads.len(),
                second.payloads.len()
            ),
        });
    }
    for (idx, ((_, p1), (_, p2))) in first
        .payloads
        .iter()
        .zip(second.payloads.iter())
        .enumerate()
    {
        if p1 != p2 {
            return Err(Error::ReproGate {
                message: format!(
                    "payload {} diverged between runs ({} bytes vs {} bytes)",
                    idx,
                    p1.len(),
                    p2.len()
                ),
            });
        }
    }
    Ok(())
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
        // make-probe is intentionally last: it backs off whenever
        // a more specific marker (configure / CMakeLists.txt /
        // meson.build / etc.) is present, so its absolute position
        // doesn't affect detection, but listing it after the
        // build-system-specific probes is the right mental model.
        Box::new(autobuilder_probe_make::probe()),
    ]
}

/// Atomically (re)point `<job>/build` at `target`. Used to keep
/// the bind-source path the pkg-sandbox launcher passes to
/// `mount(2)` the same across the repro gate's two attempts:
/// both attempts pass `<job>/build`, the kernel resolves through
/// the symlink to the actual `build-1` / `build-2` inode at
/// pivot time. Any tool that captures the bind-source path
/// (e.g. via `/proc/self/mountinfo`) sees identical bytes.
fn point_build_symlink(link: &Path, target: &Path) -> Result<(), Error> {
    // Atomic-swap pattern: write a tmp symlink, rename onto the
    // live link. No window where the link is missing.
    let tmp = link.with_extension("tmp-link");
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| Error::Publish {
        message: format!("symlink {} -> {}: {e}", tmp.display(), target.display()),
    })?;
    std::fs::rename(&tmp, link).map_err(|e| Error::Publish {
        message: format!("rename {} -> {}: {e}", tmp.display(), link.display()),
    })?;
    Ok(())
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
    fn publish_outcome_committed_returns_count() {
        use crate::publisher::PublishOutcome;
        let r = publish_outcome_to_count(
            "real-pipeline",
            PublishOutcome::Committed { artefacts: 5 },
            5,
        );
        assert_eq!(r.unwrap(), 5);
    }

    #[test]
    fn publish_outcome_noop_returns_count() {
        // NoOp is the "empty items" case; the worker doesn't pass
        // empty items today but the helper treats it as success
        // for forward-compatibility.
        use crate::publisher::PublishOutcome;
        let r = publish_outcome_to_count("real-pipeline", PublishOutcome::NoOp, 0);
        assert_eq!(r.unwrap(), 0);
    }

    #[test]
    fn publish_outcome_rejected_surfaces_publish_error_with_bump_hint() {
        use crate::publisher::PublishOutcome;
        let r = publish_outcome_to_count(
            "real-pipeline",
            PublishOutcome::Rejected {
                reason: "path-immutability violation at pkgs/libxcrypt/main/4.5.2/1/x86_64/pkg-meta".into(),
            },
            5,
        );
        match r.unwrap_err() {
            Error::Publish { message } => {
                assert!(
                    message.contains("publish refused"),
                    "want 'publish refused' in error message; got: {message}"
                );
                assert!(
                    message.contains("bump the recipe's `release`"),
                    "want bump-release hint; got: {message}"
                );
                assert!(
                    message.contains("path-immutability violation"),
                    "want original reason embedded; got: {message}"
                );
            }
            other => panic!("expected Error::Publish, got {other:?}"),
        }
    }

    #[test]
    fn publish_outcome_rejected_context_propagates() {
        // The synthesis-path call site labels its errors so an
        // operator reading logs can tell which worker path
        // produced the rejection.
        use crate::publisher::PublishOutcome;
        let r = publish_outcome_to_count(
            "synthesis-path",
            PublishOutcome::Rejected { reason: "whatever".into() },
            1,
        );
        match r.unwrap_err() {
            Error::Publish { message } => {
                assert!(message.starts_with("synthesis-path"), "got: {message}");
            }
            other => panic!("expected Error::Publish, got {other:?}"),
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

    fn manifest_for(name: &str, version: &str) -> pkg_format::Manifest {
        pkg_format::Manifest {
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: "main".into(),
                version: version.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: pkg_format::Deps {
                requires: BTreeMap::new(),
                provides: BTreeMap::new(),
                conflicts: BTreeMap::new(),
            },
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: pkg_format::Drops::default(),
            license: pkg_format::License {
                spdx: "0BSD".into(),
                files: Vec::new(),
            },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: pkg_sign::ALGORITHM.into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    fn build_result(
        manifests: Vec<pkg_format::Manifest>,
        payloads: Vec<Vec<u8>>,
    ) -> autobuilder_core::BuildResult {
        let pairs = payloads
            .into_iter()
            .enumerate()
            .map(|(i, p)| (PathBuf::from(format!("payload-{i}.tar.zst")), p))
            .collect();
        autobuilder_core::BuildResult {
            manifests,
            payloads: pairs,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn repro_gate_accepts_identical_runs() {
        let m = manifest_for("hello", "1.0");
        let a = build_result(vec![m.clone()], vec![b"hi".to_vec()]);
        let b = build_result(vec![m], vec![b"hi".to_vec()]);
        assert_reproducible(&a, &b).expect("identical runs reproduce");
    }

    #[test]
    fn repro_gate_rejects_diverging_manifest() {
        let a = build_result(
            vec![manifest_for("hello", "1.0")],
            vec![b"hi".to_vec()],
        );
        // Same payload, different manifest version field.
        let b = build_result(
            vec![manifest_for("hello", "1.1")],
            vec![b"hi".to_vec()],
        );
        let err = assert_reproducible(&a, &b).expect_err("manifest divergence");
        assert!(
            matches!(&err, Error::ReproGate { message }
                     if message.contains("manifest 0") && message.contains("hello/main")),
            "{err:?}"
        );
    }

    #[test]
    fn repro_gate_rejects_diverging_payload() {
        let m = manifest_for("hello", "1.0");
        let a = build_result(vec![m.clone()], vec![b"hi".to_vec()]);
        let b = build_result(vec![m], vec![b"bye".to_vec()]);
        let err = assert_reproducible(&a, &b).expect_err("payload divergence");
        assert!(
            matches!(&err, Error::ReproGate { message }
                     if message.contains("payload 0")),
            "{err:?}"
        );
    }

    #[test]
    fn repro_gate_rejects_diverging_manifest_count() {
        let m = manifest_for("hello", "1.0");
        let a = build_result(vec![m.clone()], vec![b"hi".to_vec()]);
        let b = build_result(vec![m.clone(), m], vec![b"hi".to_vec(), b"hi".to_vec()]);
        let err = assert_reproducible(&a, &b).expect_err("count divergence");
        assert!(
            matches!(&err, Error::ReproGate { message } if message.contains("manifest count")),
            "{err:?}"
        );
    }

    #[test]
    fn repro_gate_ignores_warnings() {
        // Two BuildResults with identical artifacts but different
        // warning vectors should still pass: warnings are advisory.
        let m = manifest_for("hello", "1.0");
        let mut a = build_result(vec![m.clone()], vec![b"hi".to_vec()]);
        let b = build_result(vec![m], vec![b"hi".to_vec()]);
        a.warnings.push(autobuilder_core::Warning::new("x", "y"));
        assert_reproducible(&a, &b).expect("warnings don't gate");
    }
}
