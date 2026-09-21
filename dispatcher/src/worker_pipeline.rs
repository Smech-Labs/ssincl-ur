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
//!    deterministic byte-string ("ur-demo-build:<name>/<ver>");
//!    the manifest is the real wire format.
//! 3. Sign the manifest via [`pkg_sign::sign`] using the stage
//!    repo's `signing_key_seed_hex`. The signature is embedded
//!    in `manifest.signature.value`; the manifest is serialised
//!    to canonical bytes via [`pkg_format::canonical_bytes`].
//! 4. Hand `(canonical_manifest_bytes, payload_path, artifact_ref)`
//!    to [`FilesystemPublisher`]; publish_layer streams the payload
//!    file into data/<sha>, writes pkgs/<...>/pkg-meta + rolls TUF
//!    forward.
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
use std::time::{Duration, Instant};

use autobuilder_api::{ArtifactRef, JobEvent, JobId};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::{RegistryConfig, StageRepoConfig, load_config};
use crate::publisher::{PublishItem, StageRepoPublisher};
use crate::publisher_fs::FilesystemPublisher;
use crate::state::StateStore;
use crate::state_sqlite::SqliteStateStore;

/// Inputs for [`run_demo_worker`]. Mirrors the arg shape exposed by
/// `main.rs`'s `worker` subcommand.
#[derive(Debug, Clone)]
pub struct DemoWorkerArgs {
    pub job_id: String,
    /// The deployment layout the worker re-reads its config from. A worker
    /// is a subprocess of the daemon, so it must resolve exactly what the
    /// daemon did -- passing the layout, not a path, is what guarantees it.
    pub layout: deploy_env::Layout,
}

/// Resolve the CVE journal -- the OSV index cve-watcher populates -- from
/// the same deployment layout cve-watcher and cve-mcp use, so the build
/// worker reads exactly what cve-watcher writes. Returns `None` when the
/// journal does not exist yet: the post-build CVE scan stays dormant until
/// the CVE infra is deployed, then activates automatically once
/// cve-watcher creates it. `explicit_cve_dir` overrides the resolution
/// (used as-is) -- used by tests.
fn resolve_cve_journal(explicit_cve_dir: Option<PathBuf>) -> Option<PathBuf> {
    let dir = explicit_cve_dir.unwrap_or_else(|| deploy_env::Layout::system().component("cve"));
    let journal = dir.join("journal.sqlite");
    journal.exists().then_some(journal)
}

/// Run the v0 demo build pipeline for one job. Returns Ok on
/// successful publish; any failure (job not found, registry
/// missing, recipe missing, publish refusal) surfaces as an
/// [`Error`].
///
/// The function takes a layout so tests can exercise it against a
/// re-rooted tree without spawning a subprocess.
/// The compose half of the worker: resolve, compose, publish, record.
///
/// Records the published build in `composition_builds` before returning, so
/// the drift sweep's next pass reads the new fingerprint and does not
/// immediately queue the same composition again.
fn run_compose(
    cfg: &crate::config::Config,
    job: &autobuilder_api::Job,
    run: &autobuilder_api::Run,
) -> Result<(), Error> {
    let seed_hex = crate::config::image_signing_seed(cfg.trust_key_dir.as_deref())?
        .ok_or_else(|| Error::Signing {
            message: format!(
                "no image signing key: expected a 0600 {}.seed under the gated \
                 trust key directory (dispatch init mints one)",
                crate::config::IMAGE_SIGNING_KEY
            ),
        })?;
    let bytes = hex::decode(&seed_hex).map_err(|e| Error::ConfigInvalid {
        message: format!("image signing seed: {e}"),
    })?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| Error::ConfigInvalid {
        message: "image signing seed must be 32 bytes (64 hex chars)".to_string(),
    })?;
    let signer = crate::signing_hot::HotSigningService::new().with_image_seed(seed);

    let published = crate::worker_compose::run_compose_job(cfg, job, run, &signer)?;

    let store = SqliteStateStore::open(&cfg.state_dir)?;
    store.record_composition_build(&crate::state::CompositionBuild {
        build_id: published.manifest.build_id.clone(),
        composition: published.manifest.composition.clone(),
        run_id: published.manifest.run_id.clone(),
        descriptor_sha256: published.manifest.composition_sha256.clone(),
        closure_fingerprint: published.closure_fingerprint.clone(),
        published_at: published.manifest.finished_at.clone(),
        artifact_sha256: published
            .manifest
            .files
            .first()
            .map(|f| f.sha256.clone())
            .unwrap_or_default(),
    })?;

    // Retention runs here rather than in the periodic GC sweep: the moment
    // a new build lands is when the old one stops being needed, and a disk
    // image is large enough that waiting for a timer is a real cost.
    let reaped = crate::publisher_images::ImagePublisher::new(cfg.images_root())
        .reap(&published.manifest.composition, cfg.compose.keep_builds)?;
    // The index must not outlive what it indexes: a row pointing at a
    // reaped build directory would have the drift check comparing against
    // an image nobody can fetch.
    let results = crate::image_tests::BlobStore::new(&cfg.test_results_root());
    for id in &reaped {
        store.forget_composition_build(id)?;
        // Test results live exactly as long as the build they describe.
        for sha in store.forget_image_test_build(&published.manifest.composition, id)? {
            if let Err(e) = results.remove(&sha) {
                eprintln!("worker: unlink test artifact {sha}: {e}");
            }
        }
    }

    eprintln!(
        "worker: published {} build {} ({} file(s), {}){}",
        published.manifest.composition,
        published.manifest.build_id,
        published.manifest.files.len(),
        crate::gc::fmt_bytes(published.manifest.total_bytes),
        if reaped.is_empty() {
            String::new()
        } else {
            format!(", reaped {}", reaped.join(", "))
        }
    );
    Ok(())
}

pub fn run_demo_worker(args: DemoWorkerArgs) -> Result<(), Error> {
    let cfg = load_config(&args.layout)?;
    let buildroot_cfg =
        crate::buildroot_config::BuildrootConfig::load(&args.layout.sysconf())?;
    let store = SqliteStateStore::open(&cfg.state_dir)?;

    let job_id = JobId::from(args.job_id.as_str());
    let job = store
        .get_job(&job_id)?
        .ok_or_else(|| Error::JobNotFound(args.job_id.clone()))?;
    let run = store
        .get_run(&job.run_id)?
        .ok_or_else(|| Error::RunNotFound(job.run_id.as_str().to_string()))?;

    // A compose job shares this entrypoint, the job row, the log file and
    // the exit-code contract with a build, and nothing below it. Branch
    // before any of the recipe machinery rather than threading a kind
    // through it.
    if job.kind == autobuilder_api::JobKind::Compose {
        return run_compose(&cfg, &job, &run);
    }

    // Two paths into the worker -- both yield an owned RecipeRef:
    //
    //   (A) Registry dispatch: run.recipe_path is None. Load the
    //       configured registry, take ownership of the named recipe.
    //
    //   (B) Scratch dispatch: run.recipe_path is Some. Build a
    //       RecipeRef directly from the recipe directory (a
    //       single recipe.toml plus optional sidecars). No
    //       registry walk, no closure expansion. The run's
    //       `registry` field carries the sentinel value `_scratch`.
    // Named-pointer build-dep pins. A canonical registry build pins every
    // dep to the registry's current N-V-R (the registry is the named
    // pointer); a scratch/closure build pins from the designer-stamped
    // <closure_store>/pins.toml (filled below). Either way the worker
    // selects the named build instead of max-over-available.
    let mut canonical_pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
    let recipe_owned: autobuilder_deps::RecipeRef = match &run.recipe_path {
        None => {
            let registry_cfg = cfg
                .registries
                .iter()
                .find(|r| r.name == run.registry.as_str())
                .ok_or_else(|| Error::RegistryUnknown(run.registry.as_str().to_string()))?;
            // Fold in named-pointer pins from consumed registries first, so
            // the build's own registry pointers below win on any shared name.
            // The runtime-requires closure needs these to find providers for a
            // host_only tool's downstack runtime libs (erofs-utils -> liblz4).
            canonical_pins.extend(consumed_registry_pins(
                &cfg.registries,
                &cfg.stage_repos,
                run.stage_repo.as_str(),
            ));
            let mut registry = autobuilder_deps::load(&registry_cfg.local_path)?;
            for (name, r) in &registry.recipes {
                canonical_pins.insert(name.as_str().to_string(), (r.version.clone(), r.release as u32));
            }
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

    // The buildroot repo for this build's sysroot floor: the target stage
    // repo's own `buildroot_repo` (a bootstrap round's stage1 leg names
    // `stage0`, its stage2 leg names `bootstrap-stage1`).
    let buildroot_repo_name = resolve_buildroot(
        stage_cfg.buildroot_repo.as_deref(),
        cfg.scratch_floor_repo(),
    );

    // Overlay closure: the repos this build's deps resolve against, layered
    // above the buildroot floor, highest precedence (nearest) first. This is
    // the target repo's transitive floor chain -- the single, authoritative
    // dependency substrate. (It replaced the registry `consumes` graph, which
    // was a coarser registry-level parallel: the floor chain is the same set
    // where the two agreed and a strict superset where the graph stopped short
    // -- `common -> base` alone vs the full `common -> base -> Buildroot-N`.
    // Nearest-first shadowing means the added deeper layers only broaden
    // availability at lowest precedence; nothing that resolved before shifts.)
    let consumed_repos: Vec<PathBuf> =
        crate::config::floor_chain_roots(&cfg.stage_repos, run.stage_repo.as_str());

    // A per-closure store (designer building one closure member against
    // earlier members not yet in stage-dev). When set, the build both
    // resolves its cross-recipe deps from this store -- ahead of
    // stage-dev -- and publishes its own output into it. Always a
    // scratch-class build (recipe_path is Some), so no TUF is rolled.
    let closure_store: Option<PathBuf> =
        store.run_closure_store(&job.run_id)?.map(PathBuf::from);

    // Resolve the build-dep pins: a scratch/closure build reads the
    // designer-stamped overlay from the closure store; a canonical build
    // uses the registry's own N-V-R pointers captured above. Canonical pins
    // are SOFT (fall back to max when the named N-V-R is not built yet, so a
    // bootstrap round's prior-stage fallback still works); scratch pins are
    // HARD (a missing in-flight build must not silently resolve elsewhere --
    // designer pre-blocks such dependents).
    let dep_pins: BTreeMap<String, (String, u32)> = if scratch {
        load_closure_pins(closure_store.as_deref())
    } else {
        canonical_pins
    };
    let pins_soft = !scratch;

    let (publisher, publish_target) = make_publish_target(
        &cfg,
        &args.job_id,
        &run.stage_repo,
        scratch,
        closure_store.as_deref(),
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
            &cfg.work_root(),
            &cfg.sandbox_scratch_root(),
            &args.job_id,
            recipe_ref,
            stage_cfg,
            &cfg.stage_repos,
            &buildroot_repo_name,
            run.registry.as_str(),
            &run.registry_sha,
            &publisher,
            &publish_target,
            &job.run_id,
            cfg.license_reference_dir.as_deref(),
            cfg.seccomp_deny_action,
            closure_store.as_deref(),
            &buildroot_cfg,
            &store,
            &dep_pins,
            pins_soft,
            &consumed_repos,
            &crate::base_sync::cache_root_for(&cfg.cache_dir),
        )
        .inspect_err(|e| {
            // Classify before propagating so the executor's
            // transition to JobState::Failed lands on a row
            // that already carries the failure_kind. Designer
            // reads this to distinguish FailRepro from
            // FailCompile.
            let kind = classify_pipeline_error(e);
            let _ = store.set_job_failure_kind(&job_id, kind);
        })?;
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

    // PublishItem now carries the payload as a file path (streamed into
    // the content-addressed blob). Spill the demo bytes to a scratch
    // file under state_dir, removed once publish_layer has read it.
    let payload_path = cfg
        .state_dir
        .join(format!("synth-payload-{}.pkg-data", job_id.as_str()));
    std::fs::write(&payload_path, &payload_bytes).map_err(|e| Error::Publish {
        message: format!("write synth payload {}: {e}", payload_path.display()),
    })?;
    let item = PublishItem {
        manifest_bytes,
        payload_path: payload_path.clone(),
        artifact: artifact.clone(),
    };
    let outcome = publisher.publish_layer(&publish_target, &[item], &job.run_id)?;
    let _ = std::fs::remove_file(&payload_path);
    publisher
        .publish_provisional_pins(&publish_target, &dep_pins, &published_nvrs(std::slice::from_ref(&artifact)))
        .map_err(|e| Error::Publish {
            message: format!("synth provisional pins: {e}"),
        })?;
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
    closure_store: Option<&Path>,
) -> Result<(FilesystemPublisher, autobuilder_api::StageRepoName), Error> {
    // A closure-store build publishes into the shared per-closure store
    // (keyed by N-V-R, the normal repo layout) rather than a per-job
    // scratch dir, so a later member can resolve this one as a
    // build_dep. No TUF signer -- scratch-class, like the per-job dir.
    if let Some(store) = closure_store {
        let target = autobuilder_api::StageRepoName::from("closure-store");
        let publisher = FilesystemPublisher::new(std::iter::once((
            target.as_str().to_string(),
            store.to_path_buf(),
        )));
        return Ok((publisher, target));
    }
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
        .with_floor_chain_edges(&cfg.stage_repos)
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
    let privkey = privkey_from_config(stage_cfg, seed_hex)?;
    let pubkey_hex = pkg_sign::encode_pubkey(&privkey.public_key());

    let payload_bytes = format!("ur-demo-build:{name}/{version}\n").into_bytes();
    let payload_sha256 = sha256_hex(&payload_bytes);

    let mut manifest = pkg_format::Manifest {
        meta: Default::default(),
        package: pkg_format::PackageHeader {
            name: name.to_string(),
            subpkg: "bin".to_string(),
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
        subpkg: "bin".to_string(),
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
    work_root: &Path,
    scratch_base: &Path,
    job_id: &str,
    recipe: &autobuilder_deps::RecipeRef,
    stage_cfg: &StageRepoConfig,
    stage_repos: &[StageRepoConfig],
    buildroot_name: &str,
    registry: &str,
    registry_sha: &str,
    publisher: &FilesystemPublisher,
    publish_target: &autobuilder_api::StageRepoName,
    run_id: &autobuilder_api::RunId,
    license_reference_dir: Option<&Path>,
    seccomp: pkg_build::SeccompDenyAction,
    closure_store: Option<&Path>,
    buildroot_cfg: &crate::buildroot_config::BuildrootConfig,
    store: &dyn StateStore,
    dep_pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
    consumed_repos: &[PathBuf],
    upstream_cache: &Path,
) -> Result<Vec<ArtifactRef>, Error> {
    // Coarse build-phase progress for the job-detail view. The worker
    // is the only place that sees these boundaries (the daemon spawns
    // it as a subprocess), so it appends the events to job_events via
    // its own store handle; the events SSE replays them. Best-effort:
    // a progress event must never fail the build, hence `let _ =`.
    let phase_jid = JobId::from(job_id);
    let phase_start = |phase: &str| {
        let _ = store.append_event(
            &phase_jid,
            &JobEvent::PhaseStart { ts: now_rfc3339(), phase: phase.to_string() },
        );
    };
    let phase_end = |phase: &str, duration_s: u64| {
        let _ = store.append_event(
            &phase_jid,
            &JobEvent::PhaseEnd { ts: now_rfc3339(), phase: phase.to_string(), duration_s },
        );
    };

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
    let privkey = privkey_from_config(stage_cfg, seed_hex)?;

    let job_work = work_root.join(job_id);
    let cache_root = state_dir.join("cache");
    std::fs::create_dir_all(&cache_root).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", cache_root.display()),
    })?;

    // Post-build CVE scan target (None until cve-watcher has created the
    // journal). Only the first build scans; the reproducibility re-run does
    // not -- the journal is already populated and the scan never affects
    // build output, so re-scanning would only double the journal writes.
    let cve_journal_path = resolve_cve_journal(None);
    if let Some(p) = &cve_journal_path {
        eprintln!("worker: CVE scan enabled against {}", p.display());
    }

    let probes = default_probes();

    // Detect the winning probe up front so the buildroot can provision
    // its build-system tool (cmake, meson, ...) into the sysroot. Inert
    // (no fetch/unpack) unless buildroot.toml maps probes to tools.
    let (winning_probes, probe_tools) =
        detect_probe_tools(&recipe.tree, &probes, &job_work, &cache_root, scratch_base, buildroot_cfg);

    phase_start("sysroot");
    let sysroot_started = Instant::now();
    let (sysroot, closure_manifests, buildroot_inputs) = match assemble_sysroot_if_needed(&job_work, &cache_root, recipe, stage_repos, buildroot_name, &stage_cfg.name, closure_store, WORKER_STRIP_POLICY, &probe_tools, &buildroot_cfg.floor.base, dep_pins, pins_soft, consumed_repos, upstream_cache)? {
        Some((dir, manifests, inputs)) => (Some(dir), manifests, inputs),
        None => (None, Vec::new(), Vec::new()),
    };
    phase_end("sysroot", sysroot_started.elapsed().as_secs());
    let eu_strip_present = sysroot
        .as_deref()
        .is_some_and(|s| s.join("usr/bin/eu-strip").exists());
    let run_strip = effective_strip(WORKER_STRIP_POLICY, eu_strip_present);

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
    // Fine-grained progress: the worker emits one PhaseStart/PhaseEnd
    // per configure/build/install the winning probe runs, suffixed `1`
    // for the first build pass and `2` for the reproducibility re-build,
    // so the job-detail diagram lights configure1/build1/install1 ...
    // configure2/build2/install2 individually instead of one coarse
    // "build"/"repro" cell. A probe without a configure phase (make,
    // cargo) simply never fires that label -- the diagram skips it.
    let first_started = Instant::now();
    let p1_start: std::cell::RefCell<Option<Instant>> = std::cell::RefCell::new(None);
    let on_phase_1 = |name: &str, b: autobuilder_core::PhaseBoundary| {
        let label = format!("{name}1");
        match b {
            autobuilder_core::PhaseBoundary::Start => {
                *p1_start.borrow_mut() = Some(Instant::now());
                phase_start(&label);
            }
            autobuilder_core::PhaseBoundary::End => {
                let secs = p1_start
                    .borrow_mut()
                    .take()
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(0);
                phase_end(&label, secs);
            }
        }
    };
    let first = autobuilder_core::run_with_progress(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root: cache_root.clone(),
            scratch_base: Some(scratch_base.to_path_buf()),
            sysroot: sysroot.clone(),
            identity_hint: identity_hint.clone(),
            closure_manifests: closure_manifests.clone(),
            strip: run_strip,
            license_reference_dir: license_reference_dir.map(Path::to_path_buf),
            seccomp,
            // Scan the built (name, version) against the OSV index, recording
            // a NeedsReview group and surfacing a warning. The hard block is
            // promotion_gate() before closure promotion (not yet wired here).
            cve_journal_path: cve_journal_path.clone(),
        },
        Some(&privkey),
        Some(&on_phase_1),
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
    for (manifest, (_rel, payload_path)) in
        first.manifests.iter().zip(first.payloads.iter())
    {
        let payload_bytes = std::fs::metadata(payload_path).map(|m| m.len()).unwrap_or(0);
        eprintln!(
            "worker:   {}/{} {}-{}.{} ({payload_bytes} payload bytes)",
            manifest.package.name,
            manifest.package.subpkg,
            manifest.package.version,
            manifest.package.release,
            manifest.package.arch,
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
    let p2_start: std::cell::RefCell<Option<Instant>> = std::cell::RefCell::new(None);
    let on_phase_2 = |name: &str, b: autobuilder_core::PhaseBoundary| {
        let label = format!("{name}2");
        match b {
            autobuilder_core::PhaseBoundary::Start => {
                *p2_start.borrow_mut() = Some(Instant::now());
                phase_start(&label);
            }
            autobuilder_core::PhaseBoundary::End => {
                let secs = p2_start
                    .borrow_mut()
                    .take()
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(0);
                phase_end(&label, secs);
            }
        }
    };
    let second = autobuilder_core::run_with_progress(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root: cache_root.clone(),
            scratch_base: Some(scratch_base.to_path_buf()),
            sysroot: sysroot.clone(),
            identity_hint: identity_hint.clone(),
            closure_manifests: closure_manifests.clone(),
            strip: run_strip,
            license_reference_dir: license_reference_dir.map(Path::to_path_buf),
            seccomp,
            // The reproducibility re-run does not re-scan: the first build
            // already recorded the result, and the scan does not affect the
            // build output the gate compares.
            cve_journal_path: None,
        },
        Some(&privkey),
        Some(&on_phase_2),
    )?;
    let second_elapsed_ms = second_started.elapsed().as_millis();
    phase_start("repocompare");
    let compare_started = Instant::now();
    assert_reproducible(&first, &second)?;
    phase_end("repocompare", compare_started.elapsed().as_secs());
    eprintln!(
        "worker: reproducibility gate passed ({} manifest(s)) in {} ms",
        first.manifests.len(),
        second_elapsed_ms,
    );
    let result = first;

    phase_start("publish");
    let publish_started = Instant::now();
    let mut items = Vec::with_capacity(result.manifests.len());
    for (manifest, (_rel, payload_path)) in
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
            payload_path: payload_path.clone(),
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
    // Advance the repo's current-version pointer (provisional_pins.json) by
    // what this roll published. The registry map supplies membership only: its
    // declared N-V-Rs move at recipe-commit time, so treating them as the
    // pointer evicts every name whose build has not landed yet.
    let rolled: Vec<autobuilder_api::ArtifactRef> =
        items.iter().map(|i| i.artifact.clone()).collect();
    publisher
        .publish_provisional_pins(publish_target, dep_pins, &published_nvrs(&rolled))
        .map_err(|e| Error::Publish {
            message: format!("real-pipeline provisional pins: {e}"),
        })?;
    phase_end("publish", publish_started.elapsed().as_secs());

    // Buildroot attestation: record exactly which input artifacts (by
    // content hash) formed this build's sysroot, plus the assembly facts
    // a third party needs to replay it. The record is signed with the
    // stage key, content-addressed into the repo's provenance/ store, and
    // a stub is written beside each output's pkg-meta pointing at it
    // (docs/design/buildroot-attestation.md).
    let outputs: Vec<pkg_format::provenance::OutputRef> = result
        .manifests
        .iter()
        .map(|m| pkg_format::provenance::OutputRef {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            payload_sha256: m.payload.sha256.clone(),
        })
        .collect();
    let winning_probe = winning_probes.join("+");
    // Pin the operator license-reference texts this build used (schema-2
    // [[license_ref]]) and publish their content-addressed blobs alongside
    // the record, so an offline verifier reproduces the [license] section
    // without being handed the corpus out-of-band.
    let license_ref: Vec<pkg_format::provenance::LicenseRef> = result
        .license_refs
        .iter()
        .map(|r| pkg_format::provenance::LicenseRef {
            spdx: r.spdx.clone(),
            sha256: r.sha256.clone(),
        })
        .collect();
    let license_ref_blobs: Vec<(&str, &[u8])> = result
        .license_refs
        .iter()
        .map(|r| (r.sha256.as_str(), r.text.as_slice()))
        .collect();
    // Publish the upstream source archives this build consumed, content-
    // addressed under sources/<sha>, and list them in the provenance record
    // so a consumer resolving a package can fetch the exact source it was
    // built from (offline repro, GPL corresponding-source). Only remote-
    // fetched sources have a cached blob; in-tree recipe files live in the
    // recipe tree, not the sources/ store, so they are excluded from both the
    // published blobs and the [[source]] list (keeps GC roots and served
    // blobs in lockstep).
    // The built package's license classifies the source's GC retention (see
    // repo-server GC): all subpackages share the recipe-level license, so the
    // first non-empty SPDX is the source's.
    let source_spdx = result
        .manifests
        .iter()
        .map(|m| m.license.spdx.as_str())
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    // Stamp each remote source with its pin-time signature attestation
    // from the dispatcher's content-addressed store, keyed by source
    // sha256. The store was seeded when a build job carried the fact
    // (designer's scratch builds), so this works for every build path --
    // including production round-driver builds that carry no journal. A
    // source with no stored attestation gets empty fields (skip-serialized
    // in the signed record); a store read error degrades to no attestation
    // rather than failing the build (advisory provenance). See
    // docs/design/upstream-signature-attestation.md.
    let source_entries: Vec<pkg_format::provenance::SourceEntry> = recipe
        .tree
        .sources
        .sources
        .iter()
        .filter(|s| s.remote_url().is_some())
        .map(|s| {
            let att = store.source_attestation(&s.sha256).ok().flatten();
            pkg_format::provenance::SourceEntry {
                name: s.name.clone(),
                sha256: s.sha256.clone(),
                spdx: source_spdx.clone(),
                verified_by: att.as_ref().map(|a| a.verified_by.clone()).unwrap_or_default(),
                key_fpr: att.as_ref().map(|a| a.key_fpr.clone()).unwrap_or_default(),
                sig_created: att.and_then(|a| a.sig_created),
            }
        })
        .collect();
    let source_blobs: Vec<(String, std::path::PathBuf)> = source_entries
        .iter()
        .filter_map(|e| {
            autobuilder_core::cache_path(&cache_root, &e.sha256)
                .ok()
                .map(|p| (e.sha256.clone(), p))
        })
        .collect();
    publisher.publish_sources(publish_target, &source_blobs)?;

    // Pin the recipe itself (schema 5): bundle the recipe tree deterministically,
    // store it content-addressed under recipes/<sha>, and record the sha so a
    // rebuild reconstructs the recipe from the record alone. Advisory like the
    // source attestation -- a bundle/publish error degrades to no pin (the
    // record is then rebuildable only with an explicit --recipe) rather than
    // failing the build.
    let recipe_bundle_sha256 = match recipe_bundle::create(&recipe.tree.root) {
        Ok(bytes) => {
            let sha = sha256_hex(&bytes);
            match publisher.publish_recipe_bundle(publish_target, &sha, &bytes) {
                Ok(()) => Some(sha),
                Err(e) => {
                    eprintln!("provenance: recipe bundle publish failed, no pin: {e}");
                    None
                }
            }
        }
        Err(e) => {
            eprintln!(
                "provenance: recipe bundle of {} failed, no pin: {e}",
                recipe.tree.root.display()
            );
            None
        }
    };

    let probe_policy_sha256 =
        pin_probe_policy(autobuilder_core::ProbePolicy::active(), |sha, bytes| {
            publisher.publish_probe_policy(publish_target, sha, bytes)
        });

    let mut record = build_provenance_record(
        job_id,
        registry,
        registry_sha,
        buildroot_name,
        &winning_probe,
        recipe,
        buildroot_inputs,
        outputs,
        source_entries,
        license_ref,
        recipe_bundle_sha256,
        probe_policy_sha256,
    );
    // Sign the canonical body with the stage key, then store body +
    // [signature] content-addressed by the blob's own sha256.
    let body = record.canonical_bytes();
    let sig = pkg_sign::sign_bytes(&privkey, &body);
    record.signature = Some(pkg_format::provenance::Signature {
        algorithm: "ed25519".to_string(),
        public_key: pkg_sign::encode_pubkey(&privkey.public_key()),
        value: sig.to_hex(),
    });
    let blob = record.signed_bytes();
    let record_sha = sha256_hex(&blob);
    let stub = pkg_format::provenance::stub_bytes(job_id, &format!("sha256:{record_sha}"));
    publisher.write_provenance_record(
        publish_target,
        &record_sha,
        &blob,
        &stub,
        &record.output,
        &license_ref_blobs,
    )?;
    eprintln!(
        "worker: buildroot provenance recorded ({} input(s), {} output(s), probe [{}]) -> provenance/{} (+{} stub(s))",
        record.input.len(),
        record.output.len(),
        winning_probe,
        record_sha,
        record.output.len(),
    );

    // Commit the publish before the advisory check runs. The artifacts are
    // already on disk (published above); recording them on the job row now is
    // the build's durable success milestone. The check is advisory and
    // non-fatal, so anything that kills the worker while it runs -- an
    // out-of-band cancel, a converger re-dispatch reset, a daemon restart, the
    // check's own timeout -- must not void an already-successful build. The
    // executor reads these artifacts on a post-publish Killed exit and lands
    // the job Succeeded, not Cancelled. Best-effort: a failed milestone write
    // must not fail the build (the caller re-records the same set on return).
    let published_artifacts: Vec<ArtifactRef> =
        items.iter().map(|i| i.artifact.clone()).collect();
    if !published_artifacts.is_empty() {
        if let Err(e) = store.update_job_artifacts(&phase_jid, &published_artifacts) {
            eprintln!("worker: could not record publish milestone before check: {e}");
        }
    }

    // Package check (Part 1, docs/design/package-testing.md): run the
    // recipe's own test suite ONCE, against the retained build-1 tree --
    // AFTER publish, so a slow, hung, or timed-out suite never blocks the
    // artifact from landing. Advisory: a failing/hung/timed-out/missing
    // suite is recorded, never a build failure. Wall-clock capped
    // (CHECK_TIMEOUT) and the sandbox kills the whole test process group on
    // overrun, so it cannot wedge the worker.
    if let Some(planned) = &result.check {
        phase_start("check");
        let check_started = Instant::now();
        // The check command's work_dir is the `build` symlink; the second
        // run left it pointing at build-2, so re-point it at build-1.
        if let Err(e) = point_build_symlink(&build_link, &first_target) {
            eprintln!("worker: check skipped, could not re-point build tree: {e}");
        } else {
            match autobuilder_core::run_check(planned, Some(CHECK_TIMEOUT)) {
                Ok(cr) => {
                    let counts = check_counts_from(&cr);
                    eprintln!(
                        "worker: check {} -- {} passed, {} failed, {} skipped",
                        counts.status, counts.passed, counts.failed, counts.skipped,
                    );
                    if let Err(e) = store.set_job_check_result(&phase_jid, &counts) {
                        eprintln!("worker: failed to record check result: {e}");
                    }
                }
                Err(e) => eprintln!("worker: check did not run: {e}"),
            }
        }
        phase_end("check", check_started.elapsed().as_secs());
    }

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
/// Fleet-wide strip switch for every build this worker dispatches. Fed to
/// the sysroot assembly (which provisions the eu-strip toolchain the pass
/// needs) and, via `effective_strip`, to each `RunConfig.strip`:
/// sysroot-assembled builds upgrade to `SeparateRequired` (missing
/// eu-strip hard-fails), host-toolchain builds stay best-effort
/// `Separate`. Flip to `Off` to disable stripping fleet-wide.
const WORKER_STRIP_POLICY: autobuilder_core::StripPolicy =
    autobuilder_core::StripPolicy::Separate;

/// Wall-clock cap for the advisory package-check run. The check is not the
/// build's 2h phase budget: a test suite that hangs (interactive pager,
/// blocked socket) must be killed quickly and recorded as timed-out, never
/// allowed to hold the worker. The sandbox kills the whole test process
/// group on overrun (pkg-sandbox), so this bounds slot occupancy.
const CHECK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Resolve the buildroot stage repo name for a build. Scratch/closure
/// designer attempts floor on `default_buildroot` (the config's
/// `scratch_buildroot_repo`). A registry build floors on the *target
/// repo's* `buildroot_repo` -- which is why the legs of one registry can
/// floor differently: `Buildroot-2.1` on `Buildroot-1.5`, `Buildroot-2.2`
/// on `Buildroot-2.1`. A bootstrap round's later legs are exactly targets
/// whose `buildroot_repo` names the prior round.
///
/// The floor lives on the repo alone; there is no registry-level default to
/// inherit. Validation requires a floor of any repo that realizes a
/// registry, so a registry build always finds one and the fallback here is
/// unreachable in practice -- it is kept only so a target that realizes
/// nothing cannot panic.
///
/// Scratch and closure-designer attempts are NOT a special case. They used
/// to ignore the target repo and floor on the scratch scalar, which
/// defaulted to `stage0` -- a name a federated consumer node never has. The
/// lookup then missed and the sysroot was silently skipped, so every
/// designer build ran against the host toolchain instead of signed floor
/// bytes. A scratch build targets a real stage repo like any other build,
/// so it floors on whatever that repo floors on.
fn resolve_buildroot(target_repo_buildroot: Option<&str>, default_buildroot: &str) -> String {
    target_repo_buildroot
        .map(str::to_string)
        .unwrap_or_else(|| default_buildroot.to_string())
}

/// Package that provides the strip toolchain (`/usr/bin/eu-strip`).
/// Injected into the build closure at the run level when stripping is
/// on, so no recipe has to declare it. See `docs/design/debuginfo.md`.
const STRIP_TOOLCHAIN_PKG: &str = "elfutils";

/// Layer the strip toolchain onto a build's cross-recipe deps when
/// stripping is on. The toolchain is a run-level concern (like the
/// compiler), not something recipes spell out -- mirroring how
/// `StripPolicy` itself is run-level. Pulling it from stage-dev is a
/// clean no-op until elfutils is published there (`subpackages_of`
/// returns empty for an absent name), so this is safe to land ahead of
/// elfutils reaching the dev repo.
fn with_strip_toolchain(
    mut deps: Vec<String>,
    strip: autobuilder_core::StripPolicy,
) -> Vec<String> {
    if strip.is_on() && !deps.iter().any(|d| d == STRIP_TOOLCHAIN_PKG) {
        deps.push(STRIP_TOOLCHAIN_PKG.to_string());
    }
    deps
}

/// The subset of the dev pass's staged manifests that may seed the
/// inherited-pkgconfig harvest.
///
/// The dev pass installs `with_strip_toolchain(genuine_deps, strip)`, so its
/// `installed` set covers the recipe's own `[build_deps]` closure AND the
/// injected strip toolchain. `inherited_pkgconfig_reqs` requires that only the
/// recipe's own deps reach it: elfutils/dev carries `pkgconfig:liblzma`, so
/// letting the injected copy through harvests liblzma as if the recipe had
/// named elfutils, and any build whose deps do not otherwise stage
/// `liblzma.pc` fails the `-sys` resolve outright. That wedged every base
/// build from the moment elfutils 0.196-1 -- the first release whose autodep
/// picked up that require -- reached the floor; builds before it passed
/// because 0.195-11 and earlier declare no pkgconfig requires at all.
///
/// A recipe that genuinely names elfutils keeps it, which is the documented
/// way to ask for liblzma's `.pc` chain.
fn dev_pass_declared(
    staged: &[pkg_format::Manifest],
    genuine_deps: &[String],
    strip: autobuilder_core::StripPolicy,
) -> Vec<pkg_format::Manifest> {
    let injected = strip.is_on() && !genuine_deps.iter().any(|d| d == STRIP_TOOLCHAIN_PKG);
    staged
        .iter()
        .filter(|m| !(injected && m.package.name == STRIP_TOOLCHAIN_PKG))
        .cloned()
        .collect()
}

/// Pins with the recipe's own **self-pin** and every **injected build tool**
/// dropped, so those names resolve to the newest available build (soft) instead
/// of hard-pinning to a bumped-but-unbuilt closure N-V-R.
///
/// Dispatcher-injected tools -- the strip toolchain (`elfutils`/debugedit) and a
/// probe's build-system tools (`autoconf`, `pkgconf`, `meson`, ...) -- are not
/// declared in the recipe, so designer does not model them in the closure graph
/// and cannot topo-order them ahead of the member. Hard-pinning one to a closure
/// peer that was release-bumped in the same wave (or to the tool building
/// itself) would wedge the member with `PinUnbacked`. A dropped name falls
/// through to the newest built tool, the resolution `hard_pin_unbacked` treats
/// as backed. A genuine `[build_deps]` on the same name keeps its hard pin in
/// the `needed` pass, since designer orders that build first.
fn injected_tool_pins(
    pins: &BTreeMap<String, (String, u32)>,
    recipe_name: &str,
    injected: &[String],
) -> BTreeMap<String, (String, u32)> {
    pins.iter()
        .filter(|(k, _)| k.as_str() != recipe_name)
        .filter(|(k, _)| !injected.iter().any(|t| t == k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Pins for the cross-recipe `needed` pass. The strip toolchain is injected onto
/// every build by `with_strip_toolchain` when stripping is on and the recipe
/// does not already declare it as a genuine build-dep; that injected case is the
/// only name dropped beyond the self-pin. See [`injected_tool_pins`].
fn needed_pass_pins(
    pins: &BTreeMap<String, (String, u32)>,
    recipe_name: &str,
    genuine_deps: &[String],
    strip: autobuilder_core::StripPolicy,
) -> BTreeMap<String, (String, u32)> {
    let injected: Vec<String> =
        if strip.is_on() && !genuine_deps.iter().any(|d| d == STRIP_TOOLCHAIN_PKG) {
            vec![STRIP_TOOLCHAIN_PKG.to_string()]
        } else {
            Vec::new()
        };
    injected_tool_pins(pins, recipe_name, &injected)
}

/// Per-build strip policy, conditioned on the strip toolchain actually
/// having been provisioned. `with_strip_toolchain` layers elfutils from
/// stage-dev into every sysroot once it exists there; when the assembled
/// sysroot carries `/usr/bin/eu-strip`, its absence mid-build would be a
/// regression -- hard-fail with `SeparateRequired`. When the sysroot
/// lacks eu-strip (bring-up before elfutils reaches stage-dev, and
/// elfutils' own self-bootstrap build) or there is no sysroot at all
/// (stage0 seed builds, `host_only` recipes), stay best-effort
/// `Separate`: the build ships unstripped rather than deadlocking the
/// bootstrap on the toolchain that does the stripping. The gate re-arms
/// by itself on the first sysroot assembled after elfutils lands.
/// `Off` stays off.
fn effective_strip(
    base: autobuilder_core::StripPolicy,
    eu_strip_in_sysroot: bool,
) -> autobuilder_core::StripPolicy {
    if !base.is_on() {
        autobuilder_core::StripPolicy::Off
    } else if eu_strip_in_sysroot {
        autobuilder_core::StripPolicy::SeparateRequired
    } else {
        autobuilder_core::StripPolicy::Separate
    }
}

/// Decide whether this build needs a pre-assembled sysroot and, if
/// so, populate one under `<job_work>/sysroot` from the configured
/// parent stage repos.
///
/// `buildroot_name` is the stage repo installed wholesale as the build
/// floor (pass 1); `overlay_name` is the stage repo whose native
/// rebuilds shadow the buildroot for this recipe's declared
/// cross-recipe deps (pass 2). For the live `dev` registry these are
/// `stage0` (the Fedora-derived seed) and `stage-dev` (its own
/// outputs) -- the historical hardwiring. A bootstrap round drives the
/// same machinery with `stage0`/`bootstrap-stage1` for the stage1 leg
/// and `bootstrap-stage1`/`bootstrap-stage2` for the stage2 leg, so
/// stage2 builds against stage1's complete output as its floor.
///
/// If `buildroot_name` is not among `stage_repos`, return `None` and
/// the build runs against the host's toolchain (the only route
/// available pre-stage0, and the route stage0 seed recipes take).
///
/// Both reproducibility runs share the same sysroot directory --
/// content extracted from a stage repo's signed manifests is itself
/// reproducible, and re-extracting per-run would only add noise.
/// Overlay repos for a build's sysroot, highest precedence first: the
/// per-closure store (only when populated -- the first closure member
/// builds against an empty/absent store, and pkg_sysroot errors on a
/// chain repo with no `pkgs/` dir), then this registry's stage-dev,
/// then the repos of its floor chain (each guarded on
/// `pkgs/` the same way). These sit above the buildroot floor, so a
/// dep provided by a lower registry resolves as an overlay rather than
/// being rebuilt in this closure.
fn assemble_overlay_repos<'a>(
    closure_store: Option<&'a Path>,
    stage_dev_root: Option<&'a Path>,
    consumed_repos: &'a [PathBuf],
) -> Vec<&'a Path> {
    let mut overlay_repos: Vec<&Path> = Vec::new();
    if let Some(store) = closure_store {
        if store.join("pkgs").is_dir() {
            overlay_repos.push(store);
        }
    }
    if let Some(dev) = stage_dev_root {
        overlay_repos.push(dev);
    }
    for repo in consumed_repos {
        if repo.join("pkgs").is_dir() {
            overlay_repos.push(repo.as_path());
        }
    }
    overlay_repos
}

/// Bring the payloads an install set needs from any `on-demand` federated
/// repo in `chain` into that repo's view, so pkg-sysroot finds them local.
fn fetch_on_demand(
    stage_repos: &[StageRepoConfig],
    upstream_cache: &Path,
    chain: &[&Path],
    install: &[String],
) -> Result<(), Error> {
    let got = crate::floor_fetch::ensure_payloads(stage_repos, upstream_cache, chain, install)?;
    if got.blobs > 0 {
        eprintln!(
            "worker: fetched {} payload(s), {} bytes, on demand from {}",
            got.blobs,
            got.bytes,
            got.repos.join(", ")
        );
    }
    Ok(())
}

fn assemble_sysroot_if_needed(
    job_work: &Path,
    cache_root: &Path,
    recipe: &autobuilder_deps::RecipeRef,
    stage_repos: &[StageRepoConfig],
    buildroot_name: &str,
    overlay_name: &str,
    closure_store: Option<&Path>,
    strip: autobuilder_core::StripPolicy,
    probe_tools: &[String],
    floor_base: &[String],
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
    consumed_repos: &[PathBuf],
    upstream_cache: &Path,
) -> Result<Option<(PathBuf, Vec<pkg_format::Manifest>, Vec<pkg_format::provenance::InputRef>)>, Error> {
    // The buildroot is installed wholesale: every build's sysroot
    // starts as the full prior-stage set (all of stage0's
    // bootstrap-assets for stage1, all of bootstrap-stage1 for
    // stage2). This matches Fedora mock's @buildsys-build idiom and
    // eliminates the recipe-side need to spell out transitive
    // bootstrap-tooling (glibc, libgcc, libselinux, ...). Recipe.toml's
    // `[build_deps].needed` only enumerates cross-recipe deps from
    // the registry (e.g., `filesystem`), which get layered on top of
    // the buildroot and shadow buildroot entries of the same name.
    //
    // `stage0`/`stage_dev` keep their names for diff stability: by
    // default they hold exactly stage0 and stage-dev, but they bind to
    // whatever `buildroot_name`/`overlay_name` resolve to.
    //
    // Fail CLOSED. A build whose floor cannot be assembled must not run:
    // without a sysroot the sandbox falls through to the host's /usr and
    // the build silently links against whatever the machine happens to
    // have, defeating hermeticity, reproducibility and the whole point of
    // building from signed floor bytes. This used to `return Ok(None)`.
    let Some(stage0) = stage_repos.iter().find(|s| s.name == buildroot_name) else {
        let known: Vec<&str> = stage_repos.iter().map(|s| s.name.as_str()).collect();
        return Err(Error::ConfigInvalid {
            message: format!(
                "buildroot repo {buildroot_name:?} is not configured (stage repos: {}); \
                 refusing to build without a floor -- the sysroot would fall through to \
                 the host toolchain",
                if known.is_empty() { "none".to_string() } else { known.join(", ") }
            ),
        });
    };
    let stage_dev = stage_repos.iter().find(|s| s.name == overlay_name);

    // Wholesale (seed) vs curated (native) floor -- keyed on the buildroot
    // repo's configured `kind`, not its name. The imported Fedora `Seed`
    // floors WHOLESALE (its Fedora package names don't match our
    // `[floor].base`); a native repo floors on the curated `[floor].base`.
    let wholesale_floor = matches!(stage0.kind, crate::config::StageRepoKind::Seed);

    // Enforce hard closure pins: a scratch/closure build (hard pins) whose
    // build-dep is pinned at an N-V-R no chain repo has built must fail loud
    // (pin ahead of artifact) rather than silently drop the dep. Skipped for a
    // wholesale seed floor -- there a needed dep is expected to resolve from
    // the wholesale-installed floor under Fedora names the pin does not match,
    // so an empty overlay resolution is normal, not a pin miss.
    let enforce_hard_pins = !pins_soft && !wholesale_floor;

    // The floor chain: the buildroot repo, then every repo it
    // transitively floors on, nearest-first. A bootstrap round's leg
    // floors on one complete prior leg and the chain is effectively that
    // one repo; a federated consumer node's buildroot is a partial layer
    // (`Common` carries none of `[floor].base` -- glibc, gcc, bash all
    // live further down in `Base`/`Buildroot-N.5`), and resolving pass 1
    // against the nearest member alone yields an EMPTY floor: every base
    // entry warn-and-skips and the sysroot has no `/etc/passwd`. Each
    // package's actual origin repo is named in the assembled-sysroot
    // listing below, so a fall-through to a lower layer stays visible.
    let floor_chain_lower = crate::config::floor_chain_roots(stage_repos, &stage0.name);
    let mut floor_chain: Vec<&Path> = vec![stage0.root.as_path()];
    for root in &floor_chain_lower {
        if !floor_chain.contains(&root.as_path()) {
            floor_chain.push(root.as_path());
        }
    }

    let started = Instant::now();
    eprintln!(
        "worker: assembling sysroot from {} (floor chain: {})",
        stage0.name,
        render_chain(&floor_chain)
    );

    let sysroot_dir = job_work.join("sysroot");
    std::fs::create_dir_all(&sysroot_dir).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", sysroot_dir.display()),
    })?;

    // Two-call assembly so each install set uses the right chain.
    //
    //   Pass 1: enumerate all of stage0, install with chain
    //   `[stage0]`. Crucially this does NOT also try stage-dev,
    //   so a dev-rebuilt package with the same name as a stage0
    //   package is *not* considered here. Without this, the
    //   sysroot would silently flip to the dev-built version for
    //   any name that happens to exist in both repos -- which
    //   becomes a recipe-test crater the moment dev's build of
    //   that name has a manifest bug (e.g., the autobuilder-
    //   license non-absolute path bug that bit m4 here).
    //
    //   Pass 2: for each cross-recipe dep declared in the
    //   recipe's `[build_deps].needed`, install every subpackage
    //   of that name, with chain `[stage-dev, stage0]`. Cross-
    //   recipe deps DO want the dev-build shadow -- that's the
    //   whole point of having `filesystem 0.1.0` win over the
    //   Fedora seed's `filesystem 3.18`.
    //
    // The first pass's deferred chmods get applied at its end;
    // the second pass needs only chmod operations on dirs (no
    // writes inside restrictive parents), so the order is safe.
    // Accumulate pending chmods ACROSS both passes; apply once at
    // the end. Within-pass deferral isn't enough -- pass 1's
    // restrictive chmods (filesystem-3.18 declares `/usr/include`
    // 0555, `/root` 0550, etc.) would lock down dirs that pass 2
    // needs to write into (libxcrypt-devel writes `/usr/include/
    // crypt.h`). The two-pass accumulator extends the deferral
    // model the same way pkg-sysroot extends pkg-payload's.
    let mut all_pending: Vec<(PathBuf, u32)> = Vec::new();

    // Origin-repo display names, by chain-repo root. Drives the
    // `repo:pkg` coordinate in the assembled-sysroot listing.
    let mut repo_labels: Vec<(&Path, &str)> = vec![(stage0.root.as_path(), stage0.name.as_str())];
    for repo in stage_repos {
        if floor_chain.contains(&repo.root.as_path())
            && !repo_labels.iter().any(|(r, _)| *r == repo.root.as_path())
        {
            repo_labels.push((repo.root.as_path(), repo.name.as_str()));
        }
    }
    if let Some(dev) = stage_dev {
        repo_labels.push((dev.root.as_path(), dev.name.as_str()));
    }
    if let Some(store) = closure_store {
        repo_labels.push((store, "closure"));
    }
    for repo in consumed_repos {
        if let Some(label) = repo.file_name().and_then(|n| n.to_str()) {
            repo_labels.push((repo.as_path(), label));
        }
    }

    // Pass 1 is byte-identical for every job built against this
    // buildroot in a round, so extract it once into a content-keyed
    // read-only template and reflink-clone it per job instead of
    // re-extracting 60k files each time. The deferred dir chmods come
    // back relative to the template; rejoin them onto this job's sysroot
    // and fold them into the accumulator so pass 2's writes still
    // precede pass 1's restrictive modes.
    // Curate only our-built buildroots. The stage0 seed is the externally
    // imported Fedora floor: already tiny (~255MB, stripped) and
    // Fedora-named (libtinfo lives in `ncurses-libs`, not our `ncurses`),
    // so an our-name [floor].base resolves incompletely against it -- a
    // curated seed floor silently loses libtinfo and the like, breaking
    // /bin/sh. Leave the seed wholesale; curation targets the huge native
    // floors (bootstrap-stage1's wholesale set was 27GB of unstripped
    // llvm + kernel source).
    let effective_base: &[String] = if wholesale_floor { &[] } else { floor_base };
    let stage0_install = resolve_floor_install(&floor_chain, effective_base)?;
    let floor = crate::floor_cache::ensure_floor(cache_root, &floor_chain, &stage0_install, &|| {
        fetch_on_demand(stage_repos, upstream_cache, &floor_chain, &stage0_install)
    })?;
    crate::floor_cache::clone_tree(&floor.tree, &sysroot_dir)?;
    // A lib-only native floor clones `/usr/lib64` as a symlink into `lib`;
    // reopen it as a real dir so the overlay passes below can extract a
    // still-lib64-split dep's `/usr/lib64/*` content. usrmerge_lib64 (after
    // all passes) re-collapses it into the canonical `/usr/lib64 -> lib`.
    crate::floor_cache::desymlink_lib64(&sysroot_dir)?;
    all_pending.extend(
        floor
            .pending
            .iter()
            .map(|(rel, mode)| (sysroot_dir.join(rel), *mode)),
    );
    let mut installed_pkgs: Vec<String> = floor
        .installed
        .iter()
        .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels)))
        .collect();
    // Structured input set for the buildroot-attestation record, tagged
    // by provisioning pass. Built alongside the human-readable listing.
    let mut inputs: Vec<pkg_format::provenance::InputRef> = floor
        .installed
        .iter()
        .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "floor"))
        .collect();
    let mut total_pkgs = floor.installed.len();
    let mut total_bytes = floor.bytes;

    // The declared build deps installed by the direct passes below (needed,
    // host_only, probe tools). Seeds for the runtime-requires closure pass:
    // a build tool needs its own runtime deps staged to run, and the floor
    // may not carry them (dejagnu -> expect -> tcl). The floor is assumed
    // self-closed, so it is not a seed.
    let mut seed_installed: Vec<pkg_sysroot::InstalledPackage> = Vec::new();

    // Closure manifests for the directory-ownership map (see
    // docs/design/autobuilder.md). Ownership is by package name, so
    // collecting both passes -- including a stage0 package later
    // shadowed by its dev rebuild of the same name -- is harmless.
    let mut closure_manifests = collect_closure_manifests(&floor.installed, &floor_chain);
    // Manifests staged for the recipe's OWN declared build-deps (the dev and
    // host_only passes below), kept apart from `closure_manifests`, which also
    // carries the floor, injected tools and the runtime closure. Only these
    // seed the inherited-pkgconfig harvest -- see `inherited_pkgconfig_reqs`.
    let mut declared_manifests: Vec<pkg_format::Manifest> = Vec::new();

    // Overlay repos for cross-recipe deps, highest priority first: the
    // per-closure store (an earlier closure member not yet promoted to
    // stage-dev) shadows stage-dev, which shadows stage0. Either
    // overlay may be absent -- closure_store during ordinary builds,
    // stage-dev during pre-stage-dev bring-up where the closure store
    // is the only cross-recipe source.
    let overlay_repos =
        assemble_overlay_repos(closure_store, stage_dev.map(|d| d.root.as_path()), consumed_repos);
    // Cross-recipe BUILD deps (`[build_deps].needed`, transitively): the
    // recipe COMPILES against these, so the floor needs their lib+dev. The
    // install chain is [overlay..., buildroot] (overlay shadows the prior
    // stage). Enumerate the install set from that SAME chain for a curated
    // native buildroot -- not the overlay alone. A needed dep the current
    // stage has not rebuilt yet must still contribute its `dev` (headers +
    // link stubs) from the buildroot, the same overlay-shadows-buildroot
    // fallback `[floor].base` and the host_only pass below already use.
    // Overlay-only enumeration made a needed dep's `dev` reach the floor IFF
    // it happened to build before its consumer in the same stage, so an
    // optional-feature probe (zstd autodetecting liblzma from xz/dev) flipped
    // on intra-stage build order and broke byte-reproducibility across cycles
    // (stage4 zstd built before xz -> no liblzma; stage5 after -> liblzma).
    // The wholesale seed floor (pass 1, when the buildroot kind is `seed`)
    // already installs every seed dev, so the seed buildroot keeps the
    // overlay-only enumeration -- widening it there would pull Fedora-named
    // subpkgs against our names and resolve incompletely.
    let genuine_deps = collect_registry_closure(recipe);
    let cross_deps = with_strip_toolchain(genuine_deps.clone(), strip);
    let mut chain: Vec<&Path> = overlay_repos.clone();
    chain.push(stage0.root.as_path());
    let enum_repos: Vec<&Path> = if wholesale_floor {
        overlay_repos.clone()
    } else {
        chain.clone()
    };
    // Resolve the INJECTED strip toolchain (and the self-pin) soft -- see
    // needed_pass_pins -- so a bumped-but-unbuilt elfutils N-V-R does not wedge
    // the member.
    let dev_pins = needed_pass_pins(pins, recipe.name.as_str(), &genuine_deps, strip);
    let dev_install = build_dep_install_specs(&cross_deps, &enum_repos, &dev_pins, pins_soft)?;
    if enforce_hard_pins {
        let unbacked = hard_pin_unbacked(&cross_deps, &enum_repos, &dev_pins)?;
        if !unbacked.is_empty() {
            return Err(Error::PinUnbacked {
                message: format!(
                    "cross-recipe build dep(s) pinned ahead of any built artifact: {}. \
                     Build the pinned N-V-R into the closure store or stage repo before \
                     this member.",
                    unbacked.join(", "),
                ),
            });
        }
    }
    if !dev_install.is_empty() {
        fetch_on_demand(stage_repos, upstream_cache, &chain, &dev_install)?;
        let (summary1, pending1) = pkg_sysroot::assemble_deferred_dir_chmod(
            &pkg_sysroot::AssembleRequest {
                stage_repos: &chain,
                install: &dev_install,
                sysroot: &sysroot_dir,
                // Same injected-tool/self-pin-dropped map the enumeration used,
                // so assembly resolves the strip toolchain to the newest built
                // elfutils instead of the unbuilt pinned N-V-R.
                pins: &dev_pins,
                soft_pins: pins_soft,
            },
        )
        .map_err(|e| Error::Publish {
            message: format!("sysroot assembly (cross-recipe pass) failed: {e}"),
        })?;
        all_pending.extend(pending1);
        installed_pkgs.extend(
            summary1
                .installed
                .iter()
                .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels))),
        );
        inputs.extend(
            summary1
                .installed
                .iter()
                .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "build_dep")),
        );
        total_pkgs += summary1.installed.len();
        total_bytes += summary1.bytes_extracted;
        seed_installed.extend(summary1.installed.iter().cloned());
        let staged1 = collect_closure_manifests(&summary1.installed, &chain);
        // `cross_deps` is `genuine_deps` plus the INJECTED strip toolchain, so
        // filter the latter back out before it can seed the inherited-pkgconfig
        // harvest -- see `dev_pass_declared`. `closure_manifests` still takes
        // the full set: the toolchain is genuinely staged, it just is not a
        // thing the recipe asked for.
        declared_manifests.extend(dev_pass_declared(&staged1, &genuine_deps, strip));
        closure_manifests.extend(staged1);
    }

    // Provision `[build_deps].host_only` tools: a host-only dep is a build
    // tool, not a link dep of this stage. Resolve it current-level-first
    // (the overlay -- this registry's own stage repo), falling back to the
    // buildroot (the prior stage) only when the current level has not built
    // it yet. So rust's host_only=["rust"] builds against stage2's rust
    // once stage2 has it, and against stage1's rust (the bootstrap
    // snapshot) before then -- while rust's needed=["llvm"] always comes
    // from the current level via the cross-recipe pass above. The chain
    // [overlay, buildroot] gives exactly that precedence: the overlay
    // shadows the buildroot, the same rule the cross-recipe pass uses.
    //
    // The wholesale floor carried host tools incidentally (pass 1 installs
    // the entire buildroot); a curated floor installs only [floor].base, so
    // a heavy prior-stage tool like rust must be provisioned here or it
    // vanishes. Host subpkg semantics -- bin/data/lib, never dev. Mirrors
    // the probe-tool pass below. Runs unconditionally: with an empty
    // overlay the chain is just the buildroot.
    let host_only_names: Vec<String> = recipe
        .build_deps_host_only
        .iter()
        .map(|n| n.as_str().to_string())
        .filter(|n| !is_pkgconfig_dep(n))
        .collect();
    if !host_only_names.is_empty() {
        let mut host_chain: Vec<&Path> = overlay_repos.clone();
        host_chain.push(stage0.root.as_path());
        // Drop the self-pin: a recipe that host_only-depends on itself (rust's
        // bootstrap snapshot) is stamped in pins.toml at its own target N-V-R,
        // which is exactly the build that does not exist yet. Honoring it makes
        // the exact-match pin resolve to nothing and defeats the fall-through
        // to the prior-stage seed -- the whole point of a self-bootstrapping
        // host_only. Other host_only names keep their legitimate pins.
        let host_pins: BTreeMap<String, (String, u32)> = pins
            .iter()
            .filter(|(k, _)| k.as_str() != recipe.name.as_str())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let host_install =
            install_specs_filtered(&host_only_names, &host_chain, host_subpkg, &host_pins, pins_soft)?;
        if enforce_hard_pins {
            let unbacked = hard_pin_unbacked(&host_only_names, &host_chain, &host_pins)?;
            if !unbacked.is_empty() {
                return Err(Error::PinUnbacked {
                    message: format!(
                        "host_only build tool(s) pinned ahead of any built artifact: {}. \
                         Build the pinned N-V-R into the closure store or stage repo before \
                         this member.",
                        unbacked.join(", "),
                    ),
                });
            }
        }
        if !host_install.is_empty() {
            fetch_on_demand(stage_repos, upstream_cache, &host_chain, &host_install)?;
            let (summary_host, pending_host) = pkg_sysroot::assemble_deferred_dir_chmod(
                &pkg_sysroot::AssembleRequest {
                    stage_repos: &host_chain,
                    install: &host_install,
                    sysroot: &sysroot_dir,
                    // Same self-pin-dropped map the enumeration used: with the
                    // full pins the assembler would re-resolve the recipe's own
                    // host_only at its unbuilt target N-V-R and fail hard.
                    pins: &host_pins,
                    soft_pins: pins_soft,
                },
            )
            .map_err(|e| Error::Publish {
                message: format!("sysroot assembly (host-only tool pass) failed: {e}"),
            })?;
            all_pending.extend(pending_host);
            installed_pkgs.extend(
                summary_host
                    .installed
                    .iter()
                    .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels))),
            );
            inputs.extend(
                summary_host
                    .installed
                    .iter()
                    .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "host_only")),
            );
            total_pkgs += summary_host.installed.len();
            total_bytes += summary_host.bytes_extracted;
            seed_installed.extend(summary_host.installed.iter().cloned());
            let staged_host = collect_closure_manifests(&summary_host.installed, &host_chain);
            declared_manifests.extend(staged_host.iter().cloned());
            closure_manifests.extend(staged_host);
        }
    }

    // Provision the winning probe's build-system tool(s) (cmake, meson,
    // autotools, ...) explicitly, resolved overlay-first then from the
    // buildroot. With today's wholesale floor these are already present
    // (an idempotent shadow); the point is forward-compatibility -- once
    // the floor is curated down to build essentials, the tool still lands
    // here from the buildroot instead of silently vanishing from builds
    // that need it. `probe_tools` is empty unless buildroot.toml maps the
    // detected probe to packages, so this is inert by default.
    if !probe_tools.is_empty() {
        let mut tool_chain: Vec<&Path> = overlay_repos.clone();
        tool_chain.push(stage0.root.as_path());
        // Host semantics: a build-system tool is run, not linked, so take
        // its bin/data/lib and never its dev.
        //
        // Probe tools are injected by the detected probe, not declared by the
        // recipe, so designer does not model them in the closure graph and
        // cannot topo-order them ahead of the member. Resolve them (and the
        // self-pin) soft so a bumped-but-unbuilt closure N-V-R -- e.g. pkgconf
        // release-bumped in the same wave, or the tool building itself -- falls
        // through to the newest built tool instead of failing PinUnbacked. Same
        // treatment the needed pass gives the injected strip toolchain.
        let tool_pins = injected_tool_pins(pins, recipe.name.as_str(), probe_tools);
        let tool_install =
            install_specs_filtered(probe_tools, &tool_chain, host_subpkg, &tool_pins, pins_soft)?;
        if enforce_hard_pins {
            let unbacked = hard_pin_unbacked(probe_tools, &tool_chain, &tool_pins)?;
            if !unbacked.is_empty() {
                return Err(Error::PinUnbacked {
                    message: format!(
                        "probe build tool(s) pinned ahead of any built artifact: {}. \
                         Build the pinned N-V-R into the closure store or stage repo before \
                         this member.",
                        unbacked.join(", "),
                    ),
                });
            }
        }
        if !tool_install.is_empty() {
            fetch_on_demand(stage_repos, upstream_cache, &tool_chain, &tool_install)?;
            let (summary_tools, pending_tools) = pkg_sysroot::assemble_deferred_dir_chmod(
                &pkg_sysroot::AssembleRequest {
                    stage_repos: &tool_chain,
                    install: &tool_install,
                    sysroot: &sysroot_dir,
                    pins: &tool_pins,
                    soft_pins: pins_soft,
                },
            )
            .map_err(|e| Error::Publish {
                message: format!("sysroot assembly (probe-tool pass) failed: {e}"),
            })?;
            all_pending.extend(pending_tools);
            installed_pkgs.extend(
                summary_tools
                    .installed
                    .iter()
                    .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels))),
            );
            inputs.extend(
                summary_tools
                    .installed
                    .iter()
                    .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "probe_tool")),
            );
            total_pkgs += summary_tools.installed.len();
            total_bytes += summary_tools.bytes_extracted;
            seed_installed.extend(summary_tools.installed.iter().cloned());
            closure_manifests
                .extend(collect_closure_manifests(&summary_tools.installed, &tool_chain));
        }
    }

    // Runtime-requires closure. The passes above stage the declared build-dep
    // *names*; a build tool also needs its own runtime deps present to run
    // (dejagnu -> expect -> soname:libtcl8.6.so -> tcl/lib). Close the seed
    // set under runtime Requires against the pinned chain snapshot and stage
    // any provider the floor does not already carry. Resolved overlay-first
    // then from the buildroot, the same chain and pins the direct passes use.
    // See docs/design/buildroot.md.
    {
        let mut closure_chain: Vec<&Path> = overlay_repos.clone();
        closure_chain.push(stage0.root.as_path());
        let extra_specs =
            runtime_closure_specs(&closure_manifests, &seed_installed, &closure_chain, pins, pins_soft)?;
        if !extra_specs.is_empty() {
            fetch_on_demand(stage_repos, upstream_cache, &closure_chain, &extra_specs)?;
            let (summary_rt, pending_rt) = pkg_sysroot::assemble_deferred_dir_chmod(
                &pkg_sysroot::AssembleRequest {
                    stage_repos: &closure_chain,
                    install: &extra_specs,
                    sysroot: &sysroot_dir,
                    pins,
                    soft_pins: pins_soft,
                },
            )
            .map_err(|e| Error::Publish {
                message: format!("sysroot assembly (runtime-closure pass) failed: {e}"),
            })?;
            all_pending.extend(pending_rt);
            installed_pkgs.extend(
                summary_rt
                    .installed
                    .iter()
                    .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels))),
            );
            inputs.extend(
                summary_rt
                    .installed
                    .iter()
                    .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "runtime_closure")),
            );
            total_pkgs += summary_rt.installed.len();
            total_bytes += summary_rt.bytes_extracted;
            closure_manifests
                .extend(collect_closure_manifests(&summary_rt.installed, &closure_chain));
        }
    }

    // pkgconfig build-sysroot pass. Two things feed it.
    //
    // Explicit `pkgconfig:<module>` build-deps: a dynamic pkg-config `-sys`
    // crate (glib-sys, ...) declares its native modules that way (rust_plan
    // derives them from `[package.metadata.system-deps]`), and they are
    // invisible to the name-based passes above.
    //
    // Inherited modules: a `.pc` file's own `Requires:` line is a build edge
    // too. `pkg-config --cflags gdk-pixbuf-2.0` fails outright unless
    // `libjpeg.pc` is also present, so a recipe naming `gdk-pixbuf` was
    // silently required to name libjpeg-turbo and libtiff as well. Harvest
    // those from the declared deps' manifests instead of asking every recipe
    // to restate a fact the `.pc` already records.
    //
    // Either way SysBuild stages the `.pc`-shipping subpackage plus its
    // transitive `.pc` chain into the compile sysroot. Inert when the recipe
    // has no `pkgconfig:` dep and its deps' `.pc` requires are all already
    // satisfied -- the overwhelmingly common case, in which the pass is
    // skipped entirely.
    {
        let mut pkgconfig_reqs = collect_pkgconfig_reqs(recipe);
        pkgconfig_reqs.extend(inherited_pkgconfig_reqs(
            &declared_manifests,
            &closure_manifests,
        ));
        pkgconfig_reqs.sort();
        pkgconfig_reqs.dedup();
        let mut sys_chain: Vec<&Path> = overlay_repos.clone();
        sys_chain.push(stage0.root.as_path());
        let sys_specs =
            sysbuild_pkgconfig_specs(&closure_manifests, &pkgconfig_reqs, &sys_chain, pins, pins_soft)?;
        if !sys_specs.is_empty() {
            fetch_on_demand(stage_repos, upstream_cache, &sys_chain, &sys_specs)?;
            let (summary_sys, pending_sys) = pkg_sysroot::assemble_deferred_dir_chmod(
                &pkg_sysroot::AssembleRequest {
                    stage_repos: &sys_chain,
                    install: &sys_specs,
                    sysroot: &sysroot_dir,
                    pins,
                    soft_pins: pins_soft,
                },
            )
            .map_err(|e| Error::Publish {
                message: format!("sysroot assembly (-sys pkgconfig pass) failed: {e}"),
            })?;
            all_pending.extend(pending_sys);
            installed_pkgs.extend(
                summary_sys
                    .installed
                    .iter()
                    .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels))),
            );
            inputs.extend(
                summary_sys
                    .installed
                    .iter()
                    .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "sys_pkgconfig")),
            );
            total_pkgs += summary_sys.installed.len();
            total_bytes += summary_sys.bytes_extracted;
            closure_manifests
                .extend(collect_closure_manifests(&summary_sys.installed, &sys_chain));
        }
    }

    // Collapse a lib64 seed sysroot to single-libdir (`/usr/lib`, with
    // `/usr/lib64 -> lib`) so a lib-only toolchain builds against it
    // without per-library bridging: `detect_libdir` reads it as lib-only
    // and the seed's lib64 gcc still resolves through the symlink. Done
    // after both extraction passes -- pkg-sysroot refuses to extract
    // through the symlink -- but BEFORE the deferred chmods, while the
    // restrictive dirs are still writable for the rename; the chmod
    // targets are then remapped onto their merged `/usr/lib` paths. A
    // no-op once `/usr/lib64` is already a symlink (any lib-only stage),
    // so a self-hosting chain passes through unchanged.
    crate::floor_cache::usrmerge_lib64(&sysroot_dir)?;
    for (p, _) in all_pending.iter_mut() {
        if let Some(np) = p
            .strip_prefix(&sysroot_dir)
            .ok()
            .and_then(|rel| rel.strip_prefix("usr/lib64").ok())
            .map(|rest| sysroot_dir.join("usr/lib").join(rest))
        {
            *p = np;
        }
    }

    pkg_sysroot::apply_dir_chmod_pass(&all_pending, &sysroot_dir).map_err(|e| {
        Error::Publish {
            message: format!("sysroot final chmod pass failed: {e}"),
        }
    })?;

    // Materialize /etc/{passwd,group,shadow,gshadow} from the floor's
    // own sysusers.d snippets. Without this the bind-mounted sysroot
    // /etc has no group table, so name-based install steps (util-linux's
    // `chgrp tty wall`) fail; the Fedora stage0 seed's /etc/group used
    // to mask it. Runs on the host, outside the sandbox.
    materialize_sysusers(&sysroot_dir)?;

    // sysusers.d snippets are static, per-package data baked at
    // recipe-authoring time -- they can declare system/service accounts,
    // but never the build operator's own uid/gid, which isn't known until
    // this very process is running. Configure/Build/Check/Lua phases
    // identity-map the sandboxed uid 1:1 onto this worker's real uid (see
    // pkg_build::uid::current_user_identity), so any program that calls
    // getpwuid(getuid()) as a startup self-check (openssh, gpg-error's
    // t-argparse, ...) hits an empty NSS lookup and fatal-exits before its
    // own test code runs. Append a synthetic passwd/group row for it.
    ensure_build_operator_passwd_entry(&sysroot_dir)?;

    eprintln!(
        "worker: assembled sysroot {} packages, {} bytes -> {} ({} ms):",
        total_pkgs,
        total_bytes,
        sysroot_dir.display(),
        started.elapsed().as_millis()
    );
    for line in &installed_pkgs {
        eprintln!("  {line}");
    }
    Ok(Some((sysroot_dir, closure_manifests, inputs)))
}

/// Run `systemd-sysusers --root=<sysroot>` so the assembled floor gets
/// `/etc/{passwd,group,shadow,gshadow}` generated from its own
/// `usr/lib/sysusers.d/*.conf`. The sandbox bind-mounts `<sysroot>/etc`
/// over `/etc`, so without a group table any name-based install step
/// (e.g. util-linux `chgrp tty wall`) fails. Runs on the host, outside
/// the sandbox; `--root` prefixes all of systemd-sysusers' config search
/// and output paths, so it reads the floor's own snippets and writes the
/// floor's own tables. Idempotent and additive -- safe to run on a floor
/// that already carries an `/etc/group`. Override the binary via
/// `UR_SYSUSERS_BIN`; absence is a hard host-setup error.
fn materialize_sysusers(sysroot: &Path) -> Result<(), Error> {
    let bin =
        std::env::var("UR_SYSUSERS_BIN").unwrap_or_else(|_| "systemd-sysusers".to_string());
    run_sysusers(&bin, sysroot)
}

/// A self-hosted floor ships `/etc/{shadow,gshadow}` at mode 0000.
/// systemd-sysusers must open them to merge new entries, but an
/// unprivileged owner cannot open a 0000 file -- only CAP_DAC_OVERRIDE
/// bypasses the permission bits. Run the host tool in a user namespace
/// that maps the build user to root (`unshare --map-root-user`), so the
/// open succeeds; sysusers rewrites the tables back at 0000 itself. The
/// host binary is used deliberately -- the floor need not ship systemd
/// at all -- so this stays outside the sandbox, reusing the same userns
/// primitive pkg-sandbox relies on.
fn run_sysusers(bin: &str, sysroot: &Path) -> Result<(), Error> {
    let root_arg = format!("--root={}", sysroot.display());
    let out = std::process::Command::new("unshare")
        .arg("--map-root-user")
        .arg(bin)
        .arg(&root_arg)
        .output()
        .map_err(|e| Error::Publish {
            message: format!(
                "running unshare --map-root-user {bin} {root_arg}: {e} \
                 (build host must provide util-linux unshare and systemd-sysusers)"
            ),
        })?;
    if !out.status.success() {
        return Err(Error::Publish {
            message: format!(
                "unshare --map-root-user {bin} {root_arg} failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}

/// Append a passwd/group row for this process's real uid/gid to the
/// floor's synthesized NSS tables, unless one already exists for that id.
/// Runs after `materialize_sysusers` so it never fights systemd-sysusers'
/// own rewrite of those files.
fn ensure_build_operator_passwd_entry(sysroot: &Path) -> Result<(), Error> {
    let (uid, gid) = current_uid_gid()?;
    append_row_if_id_absent(
        &sysroot.join("etc/passwd"),
        uid,
        &format!("build-operator:x:{uid}:{gid}:hermetic build sandbox operator:/build:/bin/false\n"),
    )?;
    append_row_if_id_absent(
        &sysroot.join("etc/group"),
        gid,
        &format!("build-operator:x:{gid}:\n"),
    )
}

/// Real uid/gid of this process, read from `/proc/self/status` rather than
/// a libc dependency dispatcher doesn't otherwise need. Matches exactly
/// what `pkg_build::uid::current_user_identity` maps into the sandbox,
/// since both run inside the same `dispatch worker` process.
fn current_uid_gid() -> Result<(u32, u32), Error> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| Error::Publish {
        message: format!("reading /proc/self/status: {e}"),
    })?;
    let field = |prefix: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| Error::Publish {
                message: format!("could not parse {prefix} from /proc/self/status"),
            })
    };
    Ok((field("Uid:")?, field("Gid:")?))
}

/// passwd and group rows both carry their id as the third colon-delimited
/// field; skip the append if a row for `id` is already present (idempotent,
/// and avoids a duplicate-id row if the operator's uid/gid happens to
/// collide with a declared sysusers.d account).
fn append_row_if_id_absent(path: &Path, id: u32, row: &str) -> Result<(), Error> {
    use std::io::Write;
    let existing = std::fs::read_to_string(path).map_err(|e| Error::Publish {
        message: format!("reading {}: {e}", path.display()),
    })?;
    let id_str = id.to_string();
    if existing.lines().any(|l| l.split(':').nth(2) == Some(id_str.as_str())) {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(row.as_bytes()))
        .map_err(|e| Error::Publish {
            message: format!("appending build-operator row to {}: {e}", path.display()),
        })
}

/// Detect the recipe's winning probe and map it to the build-system
/// tool packages the buildroot should provision. Returns empty (and does
/// no work) when buildroot.toml maps no probes -- the default, so this
/// adds zero cost until floor curation is configured. Detection reuses
/// autobuilder-core's exact selection path, so the tool injected here
/// matches the probe the build then runs. Fetch/unpack happen into a
/// throwaway `<job>/detect` tree, removed afterward; a detection failure
/// is non-fatal (the wholesale floor still carries the tool today).
/// Detect the winning probe(s) for `tree` and the build-system tool
/// packages they require in the floor. Returns `(winners, tools)`: the
/// winning probe name(s) (for the buildroot-attestation record's
/// `winning_probe`) and the tool packages to provision (`probe_tools`
/// in buildroot.toml). When buildroot.toml carries no probe-tool policy
/// the tool list is empty, but the winners are still reported.
fn detect_probe_tools(
    tree: &autobuilder_core::UpstreamTree,
    probes: &[Box<dyn autobuilder_core::Probe>],
    job_work: &Path,
    cache_root: &Path,
    scratch_base: &Path,
    buildroot_cfg: &crate::buildroot_config::BuildrootConfig,
) -> (Vec<String>, Vec<String>) {
    let detect_work = job_work.join("detect");
    let cfg = autobuilder_core::RunConfig {
        work_root: detect_work.clone(),
        cache_root: cache_root.to_path_buf(),
        scratch_base: Some(scratch_base.to_path_buf()),
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        strip: autobuilder_core::StripPolicy::Off,
        // Probe detection runs no build phases; the deny action is inert here.
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let (winners, tools) = match autobuilder_core::detect(tree, probes, &cfg) {
        Ok(winners) => {
            // tools_for needs the policy; with no policy it is empty, but
            // the winners still feed the provenance record.
            let tools = if buildroot_cfg.is_empty() {
                Vec::new()
            } else {
                buildroot_cfg.tools_for(&winners)
            };
            eprintln!(
                "worker: probe detect -> [{}]; injecting build tool(s) [{}]",
                winners.join(", "),
                tools.join(", ")
            );
            (winners, tools)
        }
        Err(e) => {
            eprintln!("worker: probe detection failed ({e}); skipping build-tool injection");
            (Vec::new(), Vec::new())
        }
    };
    let _ = std::fs::remove_dir_all(&detect_work);
    (winners, tools)
}

/// Read and parse the pkg-meta of each installed package, searching
/// the given stage-repo roots in priority order. Powers the
/// directory-ownership map: only package name + `[[files]]` Directory
/// entries matter downstream, so a pkg-meta that fails to read or
/// parse is skipped (best-effort -- a malformed dep manifest must not
/// fail the build; at worst its directories aren't recognized as
/// owned). See `docs/design/autobuilder.md` "Directory ownership and
/// derived requires".
fn collect_closure_manifests(
    installed: &[pkg_sysroot::InstalledPackage],
    repos: &[&Path],
) -> Vec<pkg_format::Manifest> {
    let mut out = Vec::with_capacity(installed.len());
    for pkg in installed {
        for repo in repos {
            let meta = repo_layout::pkgs_path(
                repo,
                &pkg.name,
                &pkg.subpkg,
                &pkg.version,
                pkg.release as u64,
                &pkg.arch,
            );
            match std::fs::read(&meta) {
                Ok(bytes) => {
                    if let Ok(m) = pkg_format::parse(&bytes) {
                        out.push(m);
                    }
                    break; // found in this (highest-priority) repo
                }
                Err(_) => continue, // try the next repo in the chain
            }
        }
    }
    out
}

/// Load every `pkg-meta` under a name's subpackage at exactly the pinned
/// `(version, release)` from one repo -- one manifest per arch dir. Used
/// to build the pinned candidate snapshot the runtime-closure resolver
/// selects from; unreadable/unparseable metas are skipped (the resolver
/// then reports the missing provider loudly rather than silently drifting).
fn load_pinned_manifests(
    repo: &Path,
    name: &str,
    subpkg: &str,
    pin: &(String, u32),
) -> Vec<pkg_format::Manifest> {
    let dir = repo
        .join("pkgs")
        .join(name)
        .join(repo_layout::encode_subpkg_path(subpkg))
        .join(&pin.0)
        .join(pin.1.to_string());
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return out;
    };
    for arch in rd.flatten() {
        let meta = arch.path().join("pkg-meta");
        if let Ok(bytes) = std::fs::read(&meta) {
            if let Ok(m) = pkg_format::parse(&bytes) {
                out.push(m);
            }
        }
    }
    out
}

/// Compute the runtime-`Requires` closure of the declared build deps and
/// return the `name/subpkg` install specs for every provider not already
/// staged.
///
/// The direct passes install the *names* a recipe declares in
/// `[build_deps]`; a build tool also needs its own runtime dependencies
/// present to execute (dejagnu -> expect -> `soname:libtcl8.6.so` ->
/// tcl/lib). This closes the installed build-dep set under runtime
/// `Requires` -- the build-dependency closure `docs/design/buildroot.md`
/// mandates -- resolving `package:` coordinates and `soname:` capabilities
/// via `pkg-resolve`.
///
/// `staged` (the floor plus the direct passes) is the resolver's
/// already-installed state, so anything the floor provides is satisfied
/// and never restaged. The candidate repo is the *pinned* chain snapshot:
/// for each name in `pins`, its subpackages at exactly the named-pointer
/// N-V-R, first chain repo wins. One candidate per coordinate means the
/// resolver cannot pick a superseded higher build -- the same named-pointer
/// discipline the direct passes use (docs/design/closure-resolution.md), so
/// the closure is reproducible.
fn runtime_closure_specs(
    staged: &[pkg_format::Manifest],
    seeds: &[pkg_sysroot::InstalledPackage],
    chain: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
) -> Result<Vec<String>, Error> {
    use pkg_resolve::{Goal, PackageId, PackageSpec, Resolver, StateView};

    if seeds.is_empty() {
        return Ok(Vec::new());
    }

    let state = StateView::from_manifests(staged.iter().cloned());

    let index = build_pinned_candidate_index(chain, pins, pins_soft)?;

    let goals: Vec<Goal> = seeds
        .iter()
        .map(|p| {
            Goal::Install(PackageSpec::exact(
                PackageId::new(p.name.clone(), p.subpkg.clone()),
                p.version.clone(),
            ))
        })
        .collect();

    // Build-time sysroot assembly: honor build-provenance requires (rustlib:)
    // so a Rust consumer's crate .rlibs are staged for the compile. The
    // install/runtime resolver skips them (statically-linked binaries).
    let resolver =
        Resolver::from_both(&index, &state).with_mode(pkg_resolve::ResolveMode::Build);
    let closure = resolver.resolve(&goals).map_err(|e| Error::Publish {
        message: format!(
            "buildroot runtime-requires closure failed: {}",
            resolver.explain_failure(&e)
        ),
    })?;

    let mut specs: Vec<String> = closure
        .install
        .iter()
        .map(|s| format!("{}/{}", s.id.name, s.id.subpkg))
        .collect();
    specs.sort();
    specs.dedup();
    Ok(specs)
}

/// The candidate provider index for a build-sysroot resolve: every subpackage
/// carried by the pinned chain snapshot, pinned at its named-pointer N-V-R
/// (first chain repo wins), plus a fallback for any transitive name that is
/// not itself a pinned closure member (resolved only when a sole distinct
/// N-V-R exists -- docs/design/downgrades.md). Shared by the runtime-requires
/// closure (`Build`) and the pkgconfig SysBuild pass so both resolve against
/// the identical reproducible snapshot.
fn build_pinned_candidate_index(
    chain: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
) -> Result<pkg_resolve::RepoIndex, Error> {
    let mut index = pkg_resolve::RepoIndex::new();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    for (name, pin) in pins {
        let mut backed = false;
        for repo in chain {
            let subs = subpackages_of(repo, name, Some(pin))?;
            if subs.is_empty() {
                continue;
            }
            backed = true;
            for sub in &subs {
                if !seen.insert((name.clone(), sub.clone())) {
                    continue;
                }
                for m in load_pinned_manifests(repo, name, sub, pin) {
                    index.insert(m);
                }
            }
            break; // first chain repo carrying this name at the pin wins
        }
        // Chain-level SOFT miss: the pinned N-V-R exists in no repo of the
        // chain, so fall back to max-over-available -- the rule
        // docs/design/closure-resolution.md "Hard vs soft pins" states for a
        // canonical registry build. Without it a canonical round's bumped pin
        // removes the name from the index outright (not "an older build is
        // available" but no candidate at all), and a consumer fails with "no
        // installed or candidate package provides soname:X" while the floor
        // carries a perfectly good provider. That is what wedged Buildroot-6.1:
        // the release bump that starts a wave moved every pin ahead of the
        // floor, gcc pinned 16.2.0-4 against a floor holding 16.2.0-2, and
        // every recipe needing libgcc_s.so.1 blocked. The direct build-dep
        // passes already resolve soft here (needed_pass_pins, "so a
        // bumped-but-unbuilt elfutils N-V-R does not wedge the member"); this
        // pass has to agree with them.
        //
        // Chain-level, never per-repo: `backed` is only false once every repo
        // has been tried, so a present named build can never be shadowed by a
        // higher one in a later repo. Hard pins (scratch/closure builds) keep
        // the strict miss -- designer pre-blocks such dependents on purpose --
        // and a name with no pin at all keeps the stricter never-guess rule
        // below, which exists because that arm also sees multi-version-
        // retaining repos.
        if !backed && pins_soft {
            for repo in chain {
                let Some(nvr) = max_available_nvr(repo, name)? else {
                    continue;
                };
                let subs = subpackages_of(repo, name, Some(&nvr))?;
                if subs.is_empty() {
                    continue;
                }
                for sub in &subs {
                    if !seen.insert((name.clone(), sub.clone())) {
                        continue;
                    }
                    for m in load_pinned_manifests(repo, name, sub, &nvr) {
                        index.insert(m);
                    }
                }
                break; // first chain repo carrying this name wins
            }
        }
    }

    // A transitive Requires can point at a name that is not itself a pinned
    // closure member -- e.g. cairo (pinned, a direct build_dep) needs
    // soname:libX11.so.6, but libX11 is a pre-existing base/common overlay
    // package, never a build_dep of anything in this closure, so it never
    // gets a pins.toml entry. The direct-name passes (install_specs_filtered)
    // already resolve such a name via `pins.get(name) == None` reaching
    // `subpackages_of`'s `None` arm -- this pass must offer the resolver the
    // same fallback, or any such name has no candidate provider at all and a
    // genuinely-published package fails buildroot assembly with "no installed
    // or candidate package provides". `sole_unpinned_nvr` mirrors that arm's
    // disambiguation rule exactly: resolve only when exactly one distinct
    // (version, release) exists for the name (never the highest by
    // comparison -- docs/design/downgrades.md). Same first-chain-repo-wins
    // precedence as the pinned loop above.
    let mut unpinned_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for repo in chain {
        let Ok(entries) = std::fs::read_dir(repo.join("pkgs")) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !pins.contains_key(&name) {
                unpinned_names.insert(name);
            }
        }
    }
    for name in &unpinned_names {
        for repo in chain {
            let Some(nvr) = sole_unpinned_nvr(repo, name)? else {
                continue;
            };
            let subs = subpackages_of(repo, name, Some(&nvr))?;
            if subs.is_empty() {
                continue;
            }
            for sub in &subs {
                if !seen.insert((name.clone(), sub.clone())) {
                    continue;
                }
                for m in load_pinned_manifests(repo, name, sub, &nvr) {
                    index.insert(m);
                }
            }
            break; // first chain repo carrying this name wins
        }
    }

    Ok(index)
}

/// A `[build_deps]` entry naming a pkgconfig module capability
/// (`pkgconfig:<module>`) rather than a package. rust_plan emits these for a
/// dynamic pkg-config `-sys` crate from its `[package.metadata.system-deps]`.
/// They are invisible to the name-based direct passes (there is no package by
/// that name) and drive the SysBuild pass instead.
fn is_pkgconfig_dep(name: &str) -> bool {
    name.starts_with("pkgconfig:")
}

/// The `pkgconfig:<module>` build-deps a recipe declares across `needed` +
/// `host_only`, sorted + deduped. Empty for a recipe with no dynamic
/// pkg-config `-sys` deps -- the common case, so the SysBuild pass is skipped.
fn collect_pkgconfig_reqs(recipe: &autobuilder_deps::RecipeRef) -> Vec<String> {
    let mut out: Vec<String> = recipe
        .build_deps_needed
        .iter()
        .chain(recipe.build_deps_host_only.iter())
        .map(|n| n.as_str().to_string())
        .filter(|n| is_pkgconfig_dep(n))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The pkg-config modules a recipe's DECLARED build-deps require through the
/// `Requires:` lines of their shipped `.pc` files, minus every module already
/// provided by something staged. Returned as `pkgconfig:<module>` tokens, so
/// the caller can hand them to the same SysBuild pass an explicit
/// `pkgconfig:` build-dep drives.
///
/// This is what makes the `.pc` `Requires:` edge implicit. Build deps are
/// otherwise non-transitive here, so enabling a loader in gdk-pixbuf (which
/// added `libjpeg` and `libtiff-4` to `gdk-pixbuf-2.0.pc`) silently required
/// every one of its ~69 consumers to restate those two names or fail at
/// configure. The `.pc` already records the fact; read it instead.
///
/// Wedge safety: `declared` holds ONLY the manifests staged for the recipe's
/// own `[build_deps]` -- never the floor, injected build tools or the runtime
/// closure. That is deliberate. The strip toolchain's `elfutils/dev` requires
/// `pkgconfig:liblzma`, and following requires reachable from injected state
/// is precisely the leak `ResolveMode::Build` exists to prevent
/// (pkg-resolve/src/resolver.rs L60-64). A recipe that genuinely wants
/// liblzma's `.pc` chain names elfutils itself.
///
/// Returning empty (the common case) leaves the pass skipped entirely, so a
/// recipe whose deps' `.pc` requires are already satisfied resolves exactly as
/// it did before.
fn inherited_pkgconfig_reqs(
    declared: &[pkg_format::Manifest],
    staged: &[pkg_format::Manifest],
) -> Vec<String> {
    let ns = pkg_format::Namespace::pkgconfig();
    let provided: std::collections::BTreeSet<&str> = staged
        .iter()
        .flat_map(|m| m.deps.provides.keys())
        .filter(|c| c.namespace == ns)
        .map(|c| c.name.as_str())
        .collect();
    let mut out: Vec<String> = declared
        .iter()
        .flat_map(|m| m.deps.requires.keys())
        .filter(|c| c.namespace == ns && !provided.contains(c.name.as_str()))
        .map(|c| format!("pkgconfig:{}", c.name))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Dedicated `-sys` crate build-sysroot pass. Given a recipe's declared
/// `pkgconfig:<module>` build-deps, resolve them in `ResolveMode::SysBuild`
/// against the pinned chain snapshot and return `name/subpkg` install specs
/// for every provider (the `.pc`-shipping `-devel` package plus its transitive
/// `.pc` chain) not already staged.
///
/// Wedge safety: the requires are carried by a synthetic goal whose ONLY
/// requires are the target's own pkgconfig modules. The resolver walks a
/// goal's requires, not the requires of already-installed (`staged`) state, so
/// an injected tool's `pkgconfig:` require (elfutils/dev -> pkgconfig:liblzma)
/// -- which lives only in `staged` -- is never followed. Its `.pc` chain stays
/// out of the compile sysroot, exactly the leak `Build` mode was designed to
/// prevent (pkg-resolve/src/resolver.rs L60-64).
fn sysbuild_pkgconfig_specs(
    staged: &[pkg_format::Manifest],
    pkgconfig_reqs: &[String],
    chain: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
) -> Result<Vec<String>, Error> {
    use pkg_resolve::{Goal, PackageId, PackageSpec, Resolver, StateView};

    if pkgconfig_reqs.is_empty() {
        return Ok(Vec::new());
    }

    let state = StateView::from_manifests(staged.iter().cloned());
    let mut index = build_pinned_candidate_index(chain, pins, pins_soft)?;

    let synth = synthetic_pkgconfig_goal(pkgconfig_reqs);
    let synth_name = synth.package.name.clone();
    let synth_subpkg = synth.package.subpkg.clone();
    let synth_version = synth.package.version.clone();
    index.insert(synth.clone());

    let goal = Goal::Install(PackageSpec::exact(
        PackageId::new(synth_name.clone(), synth_subpkg),
        synth_version,
    ));
    let resolver =
        Resolver::from_both(&index, &state).with_mode(pkg_resolve::ResolveMode::SysBuild);
    let closure = resolver.resolve(&[goal]).map_err(|e| Error::Publish {
        message: format!(
            "-sys pkgconfig build-sysroot closure failed: {}",
            resolver.explain_failure(&e)
        ),
    })?;

    let mut specs: Vec<String> = closure
        .install
        .iter()
        .filter(|s| s.id.name != synth_name)
        .map(|s| format!("{}/{}", s.id.name, s.id.subpkg))
        .collect();
    specs.sort();
    specs.dedup();
    Ok(specs)
}

/// Build the synthetic goal manifest that carries the target `-sys` crate's
/// `pkgconfig:<module>` requires into a SysBuild resolve. It ships nothing and
/// is filtered out of the resulting install set; its sole purpose is to give
/// the resolver a goal whose requires are exactly the modules to stage.
fn synthetic_pkgconfig_goal(pkgconfig_reqs: &[String]) -> pkg_format::Manifest {
    use pkg_format::*;
    let requires = pkgconfig_reqs
        .iter()
        .map(|r| {
            let module = r.strip_prefix("pkgconfig:").unwrap_or(r);
            (Capability::pkgconfig(module), String::new())
        })
        .collect();
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "__sysbuild_pkgconfig_root__".into(),
            subpkg: "bin".into(),
            version: "0".into(),
            release: 0,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps {
            requires,
            provides: Default::default(),
            conflicts: Default::default(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Default::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files: vec![],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

/// Format one assembled sysroot package as the `repo:name/subpkg-version-release.arch (N files)`
/// coordinate, where `repo` is the stage repo the package actually
/// resolved from (the winner of the priority chain).
fn format_installed(p: &pkg_sysroot::InstalledPackage, repo: &str) -> String {
    format!(
        "+ {}:{}/{}-{}-{}.{} ({} files)",
        repo, p.name, p.subpkg, p.version, p.release, p.arch, p.file_count
    )
}

/// The tool tree that produces these records. Stable across versions -- it
/// names the implementation, while `builder_version` names the build of it.
const BUILDER: &str = "ur";

/// Pin the flag contract (schema 7): the `probes.toml` this build ran under.
/// Publishes the policy text via `publish` and returns the sha to record.
///
/// Unlike the recipe and the sources, the policy is not in version control (it
/// is per-distro by design), so a sha alone would be a dangling reference --
/// the text is published content-addressed so a consumer can fetch what the
/// hash names.
///
/// Two rules, both load-bearing:
///
/// - **Every policy is pinned, the builtin included.** Schema 6 skipped the
///   builtin because its text ships in the tree at the recorded
///   `builder_version` -- which only answers the question while that version
///   names a rebuildable tree, and says nothing to a verifier that never
///   compares it. The compiled-in default is not fixed either: reordering its
///   flags changes `DW_AT_producer` and breaks byte equality on its own. The
///   store is content-addressed, so pinning it costs one blob per repo.
/// - A **publish failure records the sha anyway**, where the recipe-bundle path
///   safely degrades to no pin. Empty is never a claim about which policy ran
///   -- on schema 7 it cannot occur at all -- so degrading would make the
///   record assert something false. An unresolvable sha is an incomplete store;
///   an empty one is a wrong record.
fn pin_probe_policy(
    policy: &autobuilder_core::ProbePolicy,
    publish: impl FnOnce(&str, &[u8]) -> Result<(), Error>,
) -> String {
    if policy.is_builtin() {
        eprintln!("provenance: probe policy is the compiled-in default; pinning it anyway");
    }
    let sha = policy.fingerprint().to_string();
    if let Err(e) = publish(&sha, policy.source_text().as_bytes()) {
        eprintln!("provenance: probe policy publish failed, sha pinned unresolved: {e}");
    }
    sha
}

/// Assemble a buildroot-attestation record from the build's hashed
/// input set, its outputs, and the assembly facts. `source_date_epoch`
/// and `env_fingerprint` are derived from `pkg-build`'s canonical
/// scheme (the same one the build used), so a verifier need not
/// re-implement them.
#[allow(clippy::too_many_arguments)]
fn build_provenance_record(
    build_id: &str,
    registry: &str,
    registry_sha: &str,
    buildroot_repo: &str,
    winning_probe: &str,
    recipe: &autobuilder_deps::RecipeRef,
    inputs: Vec<pkg_format::provenance::InputRef>,
    outputs: Vec<pkg_format::provenance::OutputRef>,
    sources: Vec<pkg_format::provenance::SourceEntry>,
    license_ref: Vec<pkg_format::provenance::LicenseRef>,
    recipe_bundle_sha256: Option<String>,
    probe_policy_sha256: String,
) -> pkg_format::provenance::Record {
    let release = u32::try_from(recipe.release).unwrap_or(u32::MAX);
    let epoch = pkg_build::canonical_source_date_epoch(
        recipe.name.as_str(),
        &recipe.version,
        &recipe.release.to_string(),
    );
    let env_fingerprint = format!(
        "sha256:{}",
        hex::encode(pkg_build::env_hash(&pkg_build::canonical_base_env()))
    );
    pkg_format::provenance::Record {
        buildroot: pkg_format::provenance::Header {
            kind: pkg_format::provenance::KIND.to_string(),
            schema: pkg_format::provenance::SCHEMA,
            build_id: build_id.to_string(),
            registry: registry.to_string(),
            registry_sha: registry_sha.to_string(),
            buildroot_repo: buildroot_repo.to_string(),
            source_date_epoch: epoch,
            published: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            env_fingerprint,
            winning_probe: winning_probe.to_string(),
            builder: BUILDER.to_string(),
            builder_version: version_stamp::VERSION.to_string(),
            probe_policy_sha256,
        },
        recipe: pkg_format::provenance::RecipeSection {
            name: recipe.name.as_str().to_string(),
            version: recipe.version.clone(),
            release,
            source_sha256: recipe.sha256.clone(),
            recipe_bundle_sha256,
        },
        input: inputs,
        output: outputs,
        sources,
        license_ref,
        signature: None,
    }
}

/// Convert an assembled-sysroot package into a buildroot-attestation
/// input, tagged with the provisioning pass (`origin`) that installed
/// it and the stage repo (`repo`) it resolved from.
fn input_ref(
    p: &pkg_sysroot::InstalledPackage,
    repo: &str,
    origin: &str,
) -> pkg_format::provenance::InputRef {
    pkg_format::provenance::InputRef {
        repo: repo.to_string(),
        name: p.name.clone(),
        subpkg: p.subpkg.clone(),
        version: p.version.clone(),
        release: p.release,
        arch: p.arch.clone(),
        payload_sha256: p.payload_sha256.clone(),
        manifest_sha256: p.manifest_sha256.clone(),
        file_count: p.file_count,
        origin: origin.to_string(),
    }
}

/// Map an installed package's resolved origin path back to its repo
/// name. `labels` pairs each chain repo root with its display name
/// (`stage0`, `stage-dev`, `closure`). A miss is unexpected (every
/// installed package resolved from a chain member) but renders as `?`
/// rather than panicking.
fn repo_label<'a>(origin: &std::path::Path, labels: &'a [(&std::path::Path, &'a str)]) -> &'a str {
    labels
        .iter()
        .find(|(root, _)| *root == origin)
        .map(|(_, name)| *name)
        .unwrap_or("?")
}

/// Enumerate every `name/subpkg` pair under the floor chain's pkgs/
/// directories. Used to build the "install everything in stage0"
/// part of the sysroot. A chain member without a `pkgs/` dir
/// contributes nothing; the nearest member is required to have one.
///
/// The chain contributes the NAME set; each name's subpackages then come
/// from its owning member alone, via [`install_specs_filtered`]. Reading
/// every member's subpackages for a name it shares with a nearer one would
/// union sets that assembly resolves from the owner only -- on a layered
/// buildroot (`Common` -> `Base` -> `Buildroot-N.5`) a lower member's extra
/// subpkg becomes a spec the owner cannot satisfy.
fn enumerate_stage_repo_pkgs(chain: &[&Path]) -> Result<Vec<String>, Error> {
    let mut names: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, stage_repo) in chain.iter().enumerate() {
        let pkgs_dir = stage_repo.join("pkgs");
        let entries = match std::fs::read_dir(&pkgs_dir) {
            Ok(e) => e,
            Err(_) if idx > 0 => continue,
            Err(e) => {
                return Err(Error::Publish {
                    message: format!("read {}: {e}", pkgs_dir.display()),
                })
            }
        };
        for name_entry in entries {
            let name_entry = name_entry.map_err(|e| Error::Publish {
                message: format!("read {}: {e}", pkgs_dir.display()),
            })?;
            if !name_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = name_entry.file_name().to_string_lossy().into_owned();
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
    }
    let no_pins = BTreeMap::new();
    let mut out = install_specs_filtered(&names, chain, is_build_relevant_subpkg, &no_pins, false)?;
    out.sort();
    out.dedup();
    Ok(out)
}

/// The pass-1 floor install set for a buildroot chain.
///
/// `chain` is the buildroot repo followed by every repo it transitively
/// floors on, nearest-first. A single-repo buildroot (a bootstrap round's
/// complete prior leg, a Seed) is the one-element case; a layered
/// buildroot -- a federated consumer node whose `Common` stands on `Base`
/// stands on `Buildroot-N.5` -- resolves each entry from the nearest
/// member that carries it, so an upper layer's rebuild shadows the lower.
///
/// With no curated `floor_base` this is the wholesale buildroot -- every
/// package, build-relevant subpackages (the historical `@buildsys-build`
/// floor), unchanged. With a base it is exactly those entries under
/// needed-host semantics: a bare `name` expands to its host subpackages
/// (bin/data/lib, never dev), an explicit `name/subpkg` is taken verbatim
/// (the escape hatch for `glibc/dev` and the other compile-time bits the
/// toolchain genuinely needs in the floor). An entry no chain member
/// carries is warned and skipped, not fatal.
fn resolve_floor_install(chain: &[&Path], floor_base: &[String]) -> Result<Vec<String>, Error> {
    if floor_base.is_empty() {
        return enumerate_stage_repo_pkgs(chain);
    }
    let no_pins = BTreeMap::new();
    let bare: Vec<String> = floor_base
        .iter()
        .filter(|e| !e.contains('/'))
        .cloned()
        .collect();
    let mut out: Vec<String> = Vec::new();
    for name in &bare {
        let specs =
            install_specs_filtered(std::slice::from_ref(name), chain, host_subpkg, &no_pins, false)?;
        if specs.is_empty() {
            eprintln!(
                "worker: floor base '{name}' resolves to no build-relevant subpackages in floor chain {}; skipping",
                render_chain(chain)
            );
        }
        out.extend(specs);
    }
    for spec in floor_base.iter().filter(|e| e.contains('/')) {
        let (name, subpkg) = spec.split_once('/').unwrap();
        let mut found = false;
        for repo in chain {
            if subpackages_of(repo, name, None)?.iter().any(|s| s == subpkg) {
                found = true;
                break;
            }
        }
        if found {
            out.push(spec.clone());
        } else {
            eprintln!(
                "worker: floor base '{spec}' absent from floor chain {}; skipping",
                render_chain(chain)
            );
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Nearest-first chain rendering for the floor warnings, so an operator
/// reading a skip line sees every repo that was actually consulted.
fn render_chain(chain: &[&Path]) -> String {
    chain
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether a subpackage belongs in a *build* sysroot. A compiler or
/// linker reads none of these, so they are pure runtime/human payload
/// that only bloats the floor:
///   - debug/debugsrc -- DWARF + its source, /usr/lib/debug + /usr/src/debug
///   - source         -- a package's own source tree (e.g. the kernel's
///                        /usr/src/linux, tens of thousands of files);
///                        the non-debug analog of debugsrc. Dependents
///                        build against headers (dev), never source.
///   - mod            -- kernel modules under /usr/lib/modules (runtime)
///   - man/info/doc   -- human pages
///   - lang/<L>       -- locale .mo translations
/// A Rust dep's DWARF alone can dwarf its linkable content, and the
/// kernel source tree dominates per-build extraction time by file count.
/// Applied to both the wholesale buildroot enumeration and the
/// cross-recipe overlay so neither pass installs them. Enumeration
/// (`subpackages_of`) stays faithful; this is the policy layer.
fn is_build_relevant_subpkg(subpkg: &str) -> bool {
    !matches!(
        subpkg,
        "debug" | "debugsrc" | "source" | "mod" | "man" | "info" | "doc" | "lang"
    ) && !subpkg.starts_with("lang/")
}

/// List every subpackage under `<stage_repo>/pkgs/<name>/`, as the
/// slash-joined subpkg paths the publisher writes (`main`, `doc`,
/// `lang/fr`, ...). Subpackage names can contain slashes (the
/// classifier emits `lang/<code>`, so the on-disk layout nests a
/// `lang/` namespace dir over per-language leaves); a leaf is a dir
/// that itself holds the `<v>/<r>/<arch>/pkg-meta` layout. Listing
/// only the immediate children would yield the bare `lang` namespace
/// dir, which has no pkg-meta -- pkg-sysroot then can't resolve it and
/// the cross-recipe sysroot pass fails. Returns an empty Vec if the
/// name dir is absent (the caller may be probing for cross-recipe deps
/// that haven't been built yet, a closure-walk artifact, not an error).
///
/// Only subpackages present at the recipe's single newest
/// (version, release) build are returned; leftover dirs from older
/// builds are skipped with a warning (see the coherence comment in
/// the body).
/// Build the install list for the cross-recipe sysroot pass: the
/// subpackages of each needed dep, taken from the first repo in the
/// priority chain that carries that dep (closure store, then stage-dev,
/// then the buildroot). A dep that lives in only one repo is still
/// pulled -- `subpackages_of` returns empty for a name a repo doesn't
/// carry, so probing down the chain per name is safe.
/// Subpackages that belong in a "needed-host" install -- a tool the build
/// EXECUTES (gcc, cmake, gzip), not one it compiles against. Its runnable
/// bits only: the binary, its arch-independent data, and the runtime
/// shared objects its binary loads. Never `dev` (headers and link stubs
/// are needed-build -- a stated dependency, not the floor), never the
/// human/debug/locale payload. `main` is the pre-split seed blob, kept
/// whole because it can't be sliced. The buildroot floor and the
/// build-system tool injection are both pure needed-host.
fn host_subpkg(subpkg: &str) -> bool {
    matches!(subpkg, "bin" | "data" | "lib" | "main")
}

/// Expand each name into its `name/subpkg` install specs, keeping only the
/// subpackages `keep` admits, deduped. `keep` encodes the dependency kind:
/// [`is_build_relevant_subpkg`] for needed-build (compile-against, includes
/// `dev`), [`host_subpkg`] for needed-host (run-only, excludes `dev`).
///
/// Enumeration is per NAME from its OWNING repo -- the first chain member
/// carrying that name at its pin -- never unioned across the chain. This is
/// the same rule `pkg_sysroot::assemble` resolves each spec by (owner chosen
/// on the name, a subpkg the owner lacks is a hard miss, not a reason to drop
/// to a lower repo) and the same rule [`build_pinned_candidate_index`] indexes
/// by. Unioning instead let a lower repo contribute a subpkg the owner does
/// not publish, which assembly then could not satisfy: Common and stage-dev
/// both carrying libusb 1.0.30-1 -- the latter built `--disable-static`, so no
/// `staticdev` -- made every consumer of libusb die in the cross-recipe pass
/// with `package libusb (subpkg staticdev) not found in stage repo
/// /data/repo/stage-dev`, but only once stage-dev had rebuilt libusb, so it
/// hit on intra-stage build order.
fn install_specs_filtered(
    names: &[String],
    repos: &[&Path],
    keep: impl Fn(&str) -> bool,
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for name in names {
        let mut backed = false;
        for repo in repos {
            let subpkgs = subpackages_of(repo, name, pins.get(name))?;
            if subpkgs.is_empty() {
                continue;
            }
            backed = true;
            keep_specs(name, &subpkgs, &keep, &mut seen, &mut out);
            break; // owner found; lower repos are shadowed for this name
        }
        // SOFT pins: a dep pinned ahead of any built artifact resolves empty in
        // every repo, and the caller's `if !install.is_empty()` guard then drops
        // it from the sysroot SILENTLY -- see `hard_pin_unbacked`, which exists
        // only to make that loud under hard pins. A buildroot round runs soft
        // (every pin is release-bumped at wave start), so the drop was silent
        // there, and a dropped dep does not always fail the build: python found
        // no zlib.h/bzlib.h/lzma.h, turned those modules off and exited 0,
        // shipping a floor python that could not run meson. Assembly already
        // resolves soft (`AssembleRequest::soft_pins`), so only enumeration was
        // hard -- the spec never reached it. Fall back chain-level, exactly as
        // `build_pinned_candidate_index` does: max-over-available in the first
        // chain repo carrying the name, and only when NO repo has the pin.
        if backed || !pins_soft || !pins.contains_key(name) {
            continue;
        }
        for repo in repos {
            let Some(nvr) = max_available_nvr(repo, name)? else {
                continue;
            };
            let subpkgs = subpackages_of(repo, name, Some(&nvr))?;
            if subpkgs.is_empty() {
                continue;
            }
            keep_specs(name, &subpkgs, &keep, &mut seen, &mut out);
            break;
        }
    }
    Ok(out)
}

fn keep_specs(
    name: &str,
    subpkgs: &[String],
    keep: &impl Fn(&str) -> bool,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<String>,
) {
    for subpkg in subpkgs {
        if !keep(subpkg) {
            continue;
        }
        let spec = format!("{name}/{subpkg}");
        if seen.insert(spec.clone()) {
            out.push(spec);
        }
    }
}

/// Cross-recipe BUILD dependencies: the recipe compiles against these, so
/// keep the full build-relevant set including `dev`. `repos` is the
/// enumeration domain -- the overlay(s) plus, for a curated native
/// buildroot, the buildroot itself, so a needed dep's `dev` is in the floor
/// whether or not the current stage has rebuilt that dep yet.
fn build_dep_install_specs(
    cross_deps: &[String],
    repos: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
) -> Result<Vec<String>, Error> {
    install_specs_filtered(cross_deps, repos, is_build_relevant_subpkg, pins, pins_soft)
}

/// `name=v-r` for every hard-pinned dep whose pinned (version, release) is
/// built by no repo in the resolve chain. Under HARD pins (scratch/closure
/// builds) such a dep resolves to an empty subpackage set in every repo
/// ([`subpackages_of`] returns empty on a pin miss), so the caller's
/// `if !install.is_empty()` guard SILENTLY skips it -- the dep never lands in
/// the sysroot and the build dies later with a confusing missing-header/tool
/// error, or an optional-feature probe flips off. Callers turn a non-empty
/// result into a loud [`Error::PinUnbacked`] at assembly time so the failure is
/// attributed to the pin, not the compile. Only pinned names are examined; an
/// unpinned dep legitimately resolves newest-wins and is never flagged.
fn hard_pin_unbacked(
    names: &[String],
    repos: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
) -> Result<Vec<String>, Error> {
    let mut unbacked: Vec<String> = Vec::new();
    for name in names {
        let Some((v, r)) = pins.get(name) else {
            continue;
        };
        let mut found = false;
        for repo in repos {
            if !subpackages_of(repo, name, pins.get(name))?.is_empty() {
                found = true;
                break;
            }
        }
        if !found {
            unbacked.push(format!("{name}={v}-{r}"));
        }
    }
    Ok(unbacked)
}

/// Named-pointer pins contributed by the registries in `target_repo`'s
/// floor chain (its own registry excluded -- the caller pins that at higher
/// precedence). Nearest-floor-first order: a nearer layer's pointer wins on
/// a shared recipe name.
///
/// Without these, a canonical build's pin map spans only its own registry,
/// so the runtime-requires closure -- which draws candidates strictly from
/// the pin keys -- has no provider for a `host_only` tool's runtime libs
/// that live downstack (the kernel's `erofs-utils` needing `liblz4.so.1`
/// from `base`), and sysroot assembly fails even though the package sits in
/// a floored repo. A floored registry that fails to load is skipped
/// rather than failing the build: operator config is validated out of band,
/// and the build's own registry (loaded by the caller) is the hard input.
/// `name -> (version, release)` for the artefacts one roll published -- the
/// only thing that advances a repo's provisional pin. Subpackages of a name
/// share its N-V-R, so they collapse to one entry.
pub(crate) fn published_nvrs(
    artifacts: &[autobuilder_api::ArtifactRef],
) -> BTreeMap<String, (String, u32)> {
    artifacts
        .iter()
        .map(|a| (a.name.clone(), (a.version.clone(), a.release as u32)))
        .collect()
}

pub(crate) fn consumed_registry_pins(
    registries: &[RegistryConfig],
    stage_repos: &[StageRepoConfig],
    target_repo: &str,
) -> BTreeMap<String, (String, u32)> {
    let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
    // Walk the target repo's floor chain base-most first, so a nearer layer's
    // pointer overwrites on a shared name. Each floor-chain repo that realizes
    // a registry contributes that registry's recipe pins; a federated base
    // repo realizes none -- its providers reach the closure via the overlay
    // pkg-meta, not recipe pins -- and is skipped.
    for repo_name in crate::config::floor_chain_names(stage_repos, target_repo).iter().rev() {
        let Some(realizes) = stage_repos
            .iter()
            .find(|s| &s.name == repo_name)
            .and_then(|s| s.realizes.as_deref())
        else {
            continue;
        };
        let Some(rc) = registries.iter().find(|r| r.name == realizes) else {
            continue;
        };
        let Ok(reg) = autobuilder_deps::load(&rc.local_path) else {
            continue;
        };
        for (name, r) in &reg.recipes {
            pins.insert(name.as_str().to_string(), (r.version.clone(), r.release as u32));
        }
    }
    pins
}

/// Load the closure's build-dep version pins from `<closure_store>/pins.toml`.
///
/// Designer stamps this file with the named-pointer overlay for the closure:
/// each build-dep name mapped to the exact N-V-R a member should compile
/// against -- an in-flight member's latest-terminal-pass build, or the base
/// registry pointer when the member is promoted/abandoned/absent (see
/// docs/design/closure-resolution.md). The worker then selects exactly those
/// N-V-Rs instead of max-over-available, so a superseded higher build
/// lingering in the overlay is never chosen.
///
/// Absent file or malformed entries yield an empty map, i.e. legacy
/// max-over-available -- a build with no pins stamped is unaffected.
fn load_closure_pins(closure_store: Option<&Path>) -> BTreeMap<String, (String, u32)> {
    #[derive(serde::Deserialize)]
    struct PinsFile {
        #[serde(default)]
        pins: BTreeMap<String, String>,
    }
    let mut out = BTreeMap::new();
    let Some(store) = closure_store else {
        return out;
    };
    let path = store.join("pins.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return out;
    };
    let parsed: PinsFile = match toml::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("worker: ignoring unparseable {}: {e}", path.display());
            return out;
        }
    };
    for (name, nvr) in parsed.pins {
        // An Ur Project version carries no dash (the version-no-dash naming
        // principle), so the last '-' unambiguously splits version from
        // release: "3.5.6-14" -> ("3.5.6", 14).
        match nvr.rsplit_once('-').and_then(|(v, r)| r.parse::<u32>().ok().map(|rel| (v.to_string(), rel))) {
            Some(pin) => {
                out.insert(name, pin);
            }
            None => eprintln!("worker: ignoring malformed pin {name} = {nvr:?}"),
        }
    }
    out
}

/// The sole `(version, release)` build of `name` published in
/// `stage_repo` -- mirroring the disambiguation rule `subpackages_of`'s
/// `None` arm applies (docs/design/downgrades.md: current is a named
/// pointer, never a computed maximum). Resolves only when exactly one
/// distinct (version, release) exists across all of `name`'s leaves;
/// `None` both when the repo does not carry `name` at all and when more
/// than one distinct build is present with nothing to disambiguate by --
/// never the highest one by comparison. Lets a caller resolve an unpinned
/// name's own N-V-R once, then feed it to [`subpackages_of`] and
/// [`load_pinned_manifests`] the same way a pinned name's exact
/// (version, release) is used.
/// The newest (version, release) of `name` in `stage_repo`, or `None` when the
/// name is absent. Max-over-available, ordered by [`build_cmp`] exactly as
/// [`subpackages_of`]'s unpinned arm does, so the build chosen here is the one
/// assembly would resolve. This backs the SOFT-pin chain-level fallback in
/// [`build_pinned_candidate_index`]; it deliberately differs from
/// [`sole_unpinned_nvr`], which never guesses between two builds -- a soft pin
/// names a build that is *expected* to exist and is simply not built yet, so
/// falling back to the newest available is the documented behaviour
/// (docs/design/closure-resolution.md "Hard vs soft pins").
fn max_available_nvr(stage_repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error> {
    let base = stage_repo.join("pkgs").join(name);
    if !base.is_dir() {
        return Ok(None);
    }
    let mut leaves: Vec<(String, PathBuf)> = Vec::new();
    collect_subpkg_leaves(&base, &base, &mut leaves)?;
    let mut builds: Vec<(String, String)> = Vec::new();
    for (_, leaf_dir) in &leaves {
        builds.extend(leaf_builds(leaf_dir)?);
    }
    let newest = builds.iter().max_by(|a, b| build_cmp(a, b)).cloned();
    Ok(newest.and_then(|(v, r)| r.parse::<u32>().ok().map(|r| (v, r))))
}

fn sole_unpinned_nvr(stage_repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error> {
    let base = stage_repo.join("pkgs").join(name);
    if !base.is_dir() {
        return Ok(None);
    }
    let mut leaves: Vec<(String, PathBuf)> = Vec::new();
    collect_subpkg_leaves(&base, &base, &mut leaves)?;
    let mut distinct: Vec<(String, String)> = Vec::new();
    for (_, leaf_dir) in &leaves {
        distinct.extend(leaf_builds(leaf_dir)?);
    }
    distinct.sort();
    distinct.dedup();
    let sole = match distinct.len() {
        1 => distinct.into_iter().next(),
        _ => None,
    };
    Ok(sole.and_then(|(v, r)| r.parse::<u32>().ok().map(|r| (v, r))))
}

/// Print `line` to stderr the first time this process is asked to.
///
/// [`subpackages_of`] is called from three passes per job that share one
/// pin map and one repo chain -- the floor resolve plus
/// [`build_pinned_candidate_index`] twice (the runtime-requires closure and
/// the pkgconfig SysBuild pass) -- so an unsuppressed warning is emitted
/// once per pass over the same on-disk state. One worker process is one
/// job (`SubprocessWorkerHarness`), so process-wide is exactly per-job.
/// Returns whether the line was actually printed.
fn warn_once(line: String) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    let fresh = match seen.lock() {
        Ok(mut g) => g.insert(line.clone()),
        Err(_) => true,
    };
    if fresh {
        eprintln!("{line}");
    }
    fresh
}

/// `pin` names the exact `(version, release)` to enumerate subpackages
/// at (named-pointer selection); `None` keeps the legacy newest-build
/// behaviour.
fn subpackages_of(
    stage_repo: &Path,
    name: &str,
    pin: Option<&(String, u32)>,
) -> Result<Vec<String>, Error> {
    let base = stage_repo.join("pkgs").join(name);
    if !base.is_dir() {
        return Ok(Vec::new());
    }
    let mut leaves: Vec<(String, PathBuf)> = Vec::new();
    collect_subpkg_leaves(&base, &base, &mut leaves)?;

    // One coherent (version, release) per recipe. Every build
    // publishes its full subpackage set at one (v, r), but older
    // builds' dirs linger on disk -- and a rebuild that DROPS a
    // subpackage (a content-class going empty, a classifier change)
    // leaves the dropped dir behind at the old release only.
    // Listing every leaf at its own per-dir latest then mixes files
    // from different builds into one sysroot. Pick the newest
    // (v, r) across all leaves and keep only the subpackages that
    // exist at exactly that build.
    //
    // Ordering is numeric on the (v, r) dir-name pair, mirroring
    // pkg-sysroot::assemble::manifest_sort_key so the build chosen
    // here is exactly the one assembly resolves per leaf. Release
    // parses as u64 and version splits into numeric-aware
    // components: 18 > 9, and 2.10 > 2.9, where a raw string sort
    // would pick a superseded lower release.
    let mut builds: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (logical, leaf_dir) in leaves {
        builds.push((logical, leaf_builds(&leaf_dir)?));
    }
    // Named-pointer selection: a pin fixes the build to exactly its
    // (version, release), so a superseded higher build lingering on disk
    // is ignored. A pin present but matched by no on-disk build means this
    // repo does not have the package at the named N-V-R -> empty (the
    // caller's chain falls through to the next repo). Unpinned keeps the
    // newest-build-wins behaviour -- used only where there is no pin to
    // consult at all (the buildroot floor / probe-tool / host-only passes,
    // resolving against a single evolving repo that is not itself a
    // multi-branch content store with a separate registry pointer); see
    // `sole_unpinned_nvr` for the stricter never-guess rule the runtime-
    // requires closure pass applies instead, where the chain DOES include
    // multi-version-retaining repos (stage-dev, closure_store).
    let newest = match pin {
        Some((pv, pr)) => {
            let target = (pv.clone(), pr.to_string());
            if builds.iter().flat_map(|(_, vr)| vr.iter()).any(|vr| *vr == target) {
                Some(target)
            } else {
                None
            }
        }
        None => builds
            .iter()
            .flat_map(|(_, vr)| vr.iter())
            .max_by(|a, b| build_cmp(a, b))
            .cloned(),
    };
    let Some(newest) = newest else {
        return Ok(Vec::new());
    };

    let mut out: Vec<String> = Vec::new();
    let mut stale_langs: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (logical, vr) in builds {
        if vr.contains(&newest) {
            out.push(logical);
        } else if let Some((v, r)) = vr.iter().max_by(|a, b| build_cmp(a, b)) {
            // A dropped locale is rarely interesting one at a time, and a
            // framework that stops shipping translations drops them by the
            // hundred (knotifications 6.29.0-1: 102 lines). Roll the set up
            // into one line per stale build so the count is the signal.
            if logical.starts_with("lang/") {
                stale_langs.entry((v.clone(), r.clone())).or_default().push(logical);
            } else {
                warn_once(format!(
                    "worker: {name}: skipping stale subpkg {logical} \
                     (newest {v}-{r}, recipe build is {}-{})",
                    newest.0, newest.1,
                ));
            }
        }
    }
    // A handful of dropped locales is worth naming (gettext 1.0 retiring
    // en@boldquot / en@quot); a hundred is only worth counting.
    for ((v, r), langs) in stale_langs {
        let which = if langs.len() <= 4 {
            langs.join(", ")
        } else {
            format!("{} locales", langs.len())
        };
        warn_once(format!(
            "worker: {name}: skipping stale lang subpkgs last built at {v}-{r} \
             ({which}; recipe build is {}-{})",
            newest.0, newest.1,
        ));
    }
    out.sort();
    Ok(out)
}

/// Enumerate the `(version, release)` dir-name pairs that hold at
/// least one `<arch>/pkg-meta` under a subpackage leaf.
fn leaf_builds(leaf: &Path) -> Result<Vec<(String, String)>, Error> {
    let read = |dir: &Path| {
        std::fs::read_dir(dir).map_err(|e| Error::Publish {
            message: format!("read {}: {e}", dir.display()),
        })
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for v in read(leaf)?.flatten() {
        if !v.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        for r in read(&v.path())?.flatten() {
            if !r.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let has_meta = read(&r.path())?
                .flatten()
                .any(|a| a.path().join("pkg-meta").is_file());
            if has_meta {
                out.push((
                    v.file_name().to_string_lossy().into_owned(),
                    r.file_name().to_string_lossy().into_owned(),
                ));
            }
        }
    }
    Ok(out)
}

/// Order two `(version, release)` build pairs, kept consistent with
/// pkg-sysroot::assemble (both route version through pkg-resolve::vercmp)
/// so this selection and pkg-sysroot's payload extraction always agree on
/// the same build. Version compares via the canonical rpmvercmp
/// (tilde/caret-aware, so 1.0~rc1 < 1.0); release parses as `u64`.
fn build_cmp(a: &(String, String), b: &(String, String)) -> std::cmp::Ordering {
    let ra = pkg_resolve::parse_release(&a.1);
    let rb = pkg_resolve::parse_release(&b.1);
    pkg_resolve::cmp_nvr(&a.0, ra, &b.0, rb)
}

/// Walk `dir`, emitting each subpackage-leaf's logical path relative
/// to `base` (slash-joined) together with the leaf's on-disk dir. A
/// leaf is a directory holding the `<v>/<r>/<arch>/pkg-meta` layout;
/// anything else is a namespace dir and we recurse into its children.
fn collect_subpkg_leaves(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), Error> {
    if dir_has_pkg_meta_layout(dir) {
        if let Ok(rel) = dir.strip_prefix(base) {
            // Each path component is the encoded form (see
            // repo_layout::encode_subpkg_path). Decode per component
            // and rejoin with `/` to recover the logical subpkg name
            // -- callers compare these against manifest subpkg fields
            // and feed them back into pkgs_path, both of which need
            // the logical form.
            let encoded: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            // Skip-and-warn on undecodable dirs rather than fail the whole
            // walk: writers always go through encode_subpkg_path, so any
            // path that fails decode is either a stale literal-@ dir from
            // before the encoding landed (migration leftover, ignore) or
            // an unrelated foreign directory. Logging surfaces drift if
            // the encoder/decoder ever truly disagree.
            match repo_layout::decode_subpkg_path(&encoded.join("/")) {
                Ok(logical) => out.push((logical, dir.to_path_buf())),
                Err(e) => {
                    eprintln!(
                        "worker: skipping subpkg dir {} -- not a valid encoded path: {e}",
                        dir.display(),
                    );
                }
            }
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
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            collect_subpkg_leaves(base, &entry.path(), out)?;
        }
    }
    Ok(())
}

/// True when `dir` directly holds the `<version>/<release>/<arch>/pkg-meta`
/// layout -- i.e. `dir` is a subpackage leaf, not a namespace dir.
fn dir_has_pkg_meta_layout(dir: &Path) -> bool {
    let Ok(versions) = std::fs::read_dir(dir) else {
        return false;
    };
    for v in versions.flatten() {
        if !v.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let Ok(releases) = std::fs::read_dir(v.path()) else {
            continue;
        };
        for r in releases.flatten() {
            if !r.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let Ok(arches) = std::fs::read_dir(r.path()) else {
                continue;
            };
            for a in arches.flatten() {
                if a.path().join("pkg-meta").is_file() {
                    return true;
                }
            }
        }
    }
    false
}

/// Collect the build-sysroot closure for `recipe`: both `build_deps_needed`
/// and `build_deps_host_only`. Both must be installed in the build sandbox
/// -- `needed` because it is a runtime+build dep, `host_only` because it is
/// a build-time tool (e.g. a complete perl for a configure-time script).
/// The only difference between the two is Requires emission, which happens
/// elsewhere; for sysroot assembly they are equivalent. Omitting host_only
/// here made `host_only` a no-op (the tool was never present), which is why
/// libxcrypt kept hitting the stage0 seed perl despite declaring perl.
///
/// For the single-recipe path this is just the recipe's own first-level
/// lists -- the rest of the registry's recipes are not in scope to walk
/// transitively; callers that load the full registry can pass a smarter
/// closure later.
fn collect_registry_closure(recipe: &autobuilder_deps::RecipeRef) -> Vec<String> {
    // pkgconfig:<module> entries name a capability, not a package -- the
    // name-based passes cannot stage them; they drive the SysBuild pass
    // (sysbuild_pkgconfig_specs) instead. Filter them out here.
    merge_build_dep_names(&recipe.build_deps_needed, &recipe.build_deps_host_only)
        .into_iter()
        .filter(|n| !is_pkgconfig_dep(n))
        .collect()
}

/// Union of needed + host_only dep names, sorted and deduped. Split out
/// from `collect_registry_closure` so the needed/host_only merge is unit
/// testable without constructing a full `RecipeRef`.
fn merge_build_dep_names(
    needed: &[autobuilder_deps::RecipeName],
    host_only: &[autobuilder_deps::RecipeName],
) -> Vec<String> {
    let mut out: Vec<String> = needed
        .iter()
        .chain(host_only.iter())
        .map(|n| n.as_str().to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Project an autobuilder-core `CheckResult` onto the wire `CheckCounts`
/// (status enum -> snake_case token, counts widened to the wire shape).
fn check_counts_from(cr: &autobuilder_core::CheckResult) -> autobuilder_api::CheckCounts {
    use autobuilder_core::CheckStatus;
    let status = match cr.status {
        CheckStatus::Ran => "ran",
        CheckStatus::NoSuite => "no_suite",
        CheckStatus::ParseError => "parse_error",
        CheckStatus::FailedToRun => "failed_to_run",
        CheckStatus::TimedOut => "timed_out",
        CheckStatus::NoTests => "no_tests",
    };
    autobuilder_api::CheckCounts {
        passed: cr.passed,
        failed: cr.failed,
        skipped: cr.skipped,
        errored: cr.errored,
        xfailed: cr.xfailed,
        status: status.to_string(),
        extra: cr.extra.clone(),
    }
}

/// - Warning lists are not compared. Warnings are advisory.
fn assert_reproducible(
    first: &autobuilder_core::BuildResult,
    second: &autobuilder_core::BuildResult,
) -> Result<(), Error> {
    match autobuilder_core::repro_delta(&first.manifests, &second.manifests) {
        None => Ok(()),
        Some(report) => Err(Error::ReproGate { message: report }),
    }
}

/// The probe set the runner hands to
/// [`autobuilder_core::pipeline::run`] when `worker_run_pipeline` is
/// enabled. Delegates to the shared [`autobuilder_probes::default_probes`]
/// so the worker and the `pkg build` verifier detect with the identical
/// set (re-exported here for existing callers).
pub fn default_probes() -> Vec<Box<dyn autobuilder_core::Probe>> {
    autobuilder_probes::default_probes()
}

/// Classify a worker-pipeline error into a `JobFailureKind` so
/// the dispatcher's job row carries the reason alongside
/// `JobState::Failed`. Designer's `job_to_verdict` reads
/// `failure_kind` to distinguish `FailRepro` (the gate caught a
/// non-deterministic build) from `FailCompile` (a phase
/// returned nonzero). Anything else flattens to `Other` --
/// downstream cares only about the broad bucket.
fn classify_pipeline_error(e: &Error) -> autobuilder_api::JobFailureKind {
    use autobuilder_api::JobFailureKind;
    match e {
        Error::ReproGate { .. } => JobFailureKind::Repro,
        Error::Core(autobuilder_core::Error::BuildFailed { .. }) => JobFailureKind::Compile,
        // EmptyInstall: the install phase ran clean but produced
        // nothing -- a recipe authoring bug, not infrastructure.
        // Bucket as Compile so designer files it as a novel_failure
        // and treats it the same as a nonzero-exit install phase.
        Error::Core(autobuilder_core::Error::EmptyInstall { .. }) => JobFailureKind::Compile,
        // ManifestPolicy: a deny-rule FHS/turd violation in the staged
        // output -- recipe-fixable (wrong prefix, unstripped turd), so
        // bucket as Compile like EmptyInstall, not infra Other.
        Error::Core(autobuilder_core::Error::ManifestPolicy { .. }) => JobFailureKind::Compile,
        // PinUnbacked: a hard closure pin named a build-dep N-V-R that no repo
        // in the resolve chain has built (pin ahead of artifact). Closure-state
        // fixable (build the pinned N-V-R first), so bucket as Compile -- a
        // novel_failure block -- not infra Other.
        Error::PinUnbacked { .. } => JobFailureKind::Compile,
        _ => JobFailureKind::Other,
    }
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

/// Load the signing key via pkg-sign's zeroizing constructor. Its
/// error Display is static and never echoes input; the wrapper adds
/// which stage repo's config key was bad.
fn privkey_from_config(
    stage_cfg: &StageRepoConfig,
    seed_hex: &str,
) -> Result<pkg_sign::PrivateKey, Error> {
    pkg_sign::PrivateKey::from_seed_hex(seed_hex).map_err(|e| Error::ConfigInvalid {
        message: format!("stage repo '{}': signing_key_seed_hex: {e}", stage_cfg.name),
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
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
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn assemble_overlay_repos_orders_and_guards_pkgs_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let mk = |name: &str, with_pkgs: bool| {
            let root = tmp.path().join(name);
            std::fs::create_dir_all(&root).unwrap();
            if with_pkgs {
                std::fs::create_dir_all(root.join("pkgs")).unwrap();
            }
            root
        };
        let store = mk("store", true);
        let dev = mk("dev", true);
        let base = mk("Base", true);
        let empty_consumed = mk("Empty", false); // no pkgs/ -> skipped
        let consumed = vec![base.clone(), empty_consumed];

        let chain =
            assemble_overlay_repos(Some(store.as_path()), Some(dev.as_path()), &consumed);
        // Highest precedence first: store, stage-dev, then consumed Base.
        // The consumed repo without a pkgs/ dir is dropped.
        assert_eq!(chain, vec![store.as_path(), dev.as_path(), base.as_path()]);

        // A store without pkgs/ is skipped; no stage-dev, no consumes.
        let bare = mk("bare", false);
        assert!(assemble_overlay_repos(Some(bare.as_path()), None, &[]).is_empty());
    }

    #[test]
    fn run_sysusers_creates_group_table_from_floor_snippets() {
        // Gated on the host binaries, like the subuid-range tests in
        // pkg-build: skip cleanly where systemd-sysusers or the
        // util-linux unshare wrapper is absent.
        for bin in ["systemd-sysusers", "unshare"] {
            if std::process::Command::new(bin)
                .arg("--version")
                .output()
                .is_err()
            {
                eprintln!("skipping: {bin} not on PATH");
                return;
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path();
        let conf_dir = sysroot.join("usr/lib/sysusers.d");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(sysroot.join("etc")).unwrap();
        std::fs::write(conf_dir.join("x.conf"), "g tty 5 - -\n").unwrap();
        // Pre-seed a mode-0000 gshadow, as a self-hosted floor ships:
        // an unprivileged run that fails to map to root cannot open it.
        let gshadow = sysroot.join("etc/gshadow");
        std::fs::write(&gshadow, "root:::\n").unwrap();
        std::fs::set_permissions(&gshadow, std::fs::Permissions::from_mode(0o000)).unwrap();

        run_sysusers("systemd-sysusers", sysroot).unwrap();

        let group = std::fs::read_to_string(sysroot.join("etc/group")).unwrap();
        assert!(
            group.lines().any(|l| l.starts_with("tty:") && l.contains(":5:")),
            "expected tty:x:5 in generated /etc/group, got:\n{group}"
        );
    }

    #[test]
    fn run_sysusers_errors_when_binary_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let err = run_sysusers("/nonexistent/systemd-sysusers-xyz", tmp.path()).unwrap_err();
        assert!(
            matches!(&err, Error::Publish { message } if message.contains("systemd-sysusers")),
            "got {err:?}"
        );
    }

    #[test]
    fn current_uid_gid_matches_coreutils_id() {
        let (uid, gid) = current_uid_gid().unwrap();
        let run = |flag: &str| {
            String::from_utf8(
                std::process::Command::new("id")
                    .arg(flag)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap()
        };
        assert_eq!(uid, run("-u"));
        assert_eq!(gid, run("-g"));
    }

    #[test]
    fn ensure_build_operator_passwd_entry_appends_real_uid() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path();
        std::fs::create_dir_all(sysroot.join("etc")).unwrap();
        std::fs::write(sysroot.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        std::fs::write(sysroot.join("etc/group"), "root:x:0:\n").unwrap();

        ensure_build_operator_passwd_entry(sysroot).unwrap();

        let (uid, gid) = current_uid_gid().unwrap();
        let passwd = std::fs::read_to_string(sysroot.join("etc/passwd")).unwrap();
        assert!(
            passwd.lines().any(|l| l.split(':').nth(2) == Some(uid.to_string().as_str())),
            "expected a row for uid {uid} in:\n{passwd}"
        );
        let group = std::fs::read_to_string(sysroot.join("etc/group")).unwrap();
        assert!(
            group.lines().any(|l| l.split(':').nth(2) == Some(gid.to_string().as_str())),
            "expected a row for gid {gid} in:\n{group}"
        );
    }

    #[test]
    fn ensure_build_operator_passwd_entry_is_idempotent_when_id_already_present() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path();
        std::fs::create_dir_all(sysroot.join("etc")).unwrap();
        let (uid, gid) = current_uid_gid().unwrap();
        let passwd = format!("root:x:0:0:root:/root:/bin/sh\nalready:x:{uid}:{gid}::/:/bin/sh\n");
        let group = format!("root:x:0:\nalready:x:{gid}:\n");
        std::fs::write(sysroot.join("etc/passwd"), &passwd).unwrap();
        std::fs::write(sysroot.join("etc/group"), &group).unwrap();

        ensure_build_operator_passwd_entry(sysroot).unwrap();

        // No new row appended -- the file is byte-identical to what was written.
        assert_eq!(std::fs::read_to_string(sysroot.join("etc/passwd")).unwrap(), passwd);
        assert_eq!(std::fs::read_to_string(sysroot.join("etc/group")).unwrap(), group);
    }

    #[test]
    fn resolve_cve_journal_only_when_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let cve_dir = dir.path().to_path_buf();
        // No journal yet -> dormant.
        assert!(resolve_cve_journal(Some(cve_dir.clone())).is_none());
        // cve-watcher creates it -> the scan activates against that path.
        std::fs::write(cve_dir.join("journal.sqlite"), b"").unwrap();
        assert_eq!(
            resolve_cve_journal(Some(cve_dir.clone())),
            Some(cve_dir.join("journal.sqlite"))
        );
    }

    #[test]
    fn merge_build_dep_names_includes_host_only_sorted_deduped() {
        use autobuilder_deps::RecipeName;
        let needed = [RecipeName::from("filesystem"), RecipeName::from("ncurses")];
        let host_only = [RecipeName::from("perl"), RecipeName::from("filesystem")];
        // host_only must appear (the bug: it was dropped) and the union is
        // sorted + deduped (filesystem appears in both).
        assert_eq!(
            merge_build_dep_names(&needed, &host_only),
            vec![
                "filesystem".to_string(),
                "ncurses".to_string(),
                "perl".to_string()
            ]
        );
    }

    // The configured default buildroot (config `scratch_buildroot_repo`)
    // a scratch / unconfigured build falls back to.
    const DEF_BUILDROOT: &str = "the-default";

    #[test]
    fn a_scratch_build_floors_on_its_target_repo_like_any_other() {
        // Scratch used to ignore the target and take DEF_BUILDROOT, which
        // defaulted to "stage0" -- absent on every federated node, so the
        // sysroot was skipped and the build ran against the host.
        assert_eq!(
            resolve_buildroot(Some("Buildroot-1.5"), DEF_BUILDROOT),
            "Buildroot-1.5"
        );
    }

    #[test]
    fn only_a_target_with_no_floor_of_its_own_falls_back() {
        assert_eq!(resolve_buildroot(None, DEF_BUILDROOT), DEF_BUILDROOT);
    }

    #[test]
    fn registry_build_floors_on_the_target_repos_own_buildroot() {
        // The floor lives on the repo alone -- which is what lets
        // Buildroot-2.1 (floor 1.5) and Buildroot-2.2 (floor 2.1) realize
        // the one `buildroot` registry yet floor differently.
        assert_eq!(
            resolve_buildroot(Some("Buildroot-1.5"), DEF_BUILDROOT),
            "Buildroot-1.5"
        );
        assert_eq!(
            resolve_buildroot(Some("Buildroot-2.1"), DEF_BUILDROOT),
            "Buildroot-2.1"
        );
    }

    #[test]
    fn a_floorless_target_falls_back_to_the_default() {
        // Defensive only: validation requires a floor of any repo that
        // realizes a registry, so a registry build never reaches this.
        assert_eq!(resolve_buildroot(None, DEF_BUILDROOT), DEF_BUILDROOT);
    }

    fn write_registry(root: &Path, name: &str, recipes: &[(&str, &str, &str, u32)]) {
        let mut toml = format!("[registry]\nname = \"{name}\"\n");
        for (dir, ..) in recipes {
            toml.push_str(&format!("\n[[recipe]]\npath = \"{dir}\"\n"));
        }
        std::fs::write(root.join("registry.toml"), toml).unwrap();
        for (dir, rname, version, release) in recipes {
            let d = root.join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{rname}\"\nversion = \"{version}\"\nrelease = {release}\n\
                     license_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
                     url = \"https://example.invalid/{rname}.tar.gz\"\n\
                     sha256 = \"{}\"\nunpack_to = \".\"\n",
                    "0".repeat(64),
                ),
            )
            .unwrap();
        }
    }

    fn reg_cfg_at(name: &str, path: &Path) -> RegistryConfig {
        let toml = format!(
            "name = \"{name}\"\ngit_url = \"\"\nlocal_path = \"{}\"\n\
             default_stage_repo = \"{name}-stage\"\n",
            path.display(),
        );
        toml::from_str(&toml).unwrap()
    }

    fn stage_at(name: &str, realizes: &str, floor: Option<&str>) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root: PathBuf::from(format!("/r/{name}")),
            url: None,
            trust_root_path: PathBuf::from("/t"),
            retention_days: 30,
            kind: crate::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: Some(realizes.into()),
            primary: true,
            buildroot_repo: floor.map(Into::into),
            watch_upstream: true,
            watch_cve: true,
            watch_bump: true,
            watch_malware: true, scratch_floor: false,
                ..Default::default()
            }
    }

    #[test]
    fn consumed_registry_pins_span_the_floor_chain() {
        // The erofs/liblz4 incident: a `common` build floors on `Base` (which
        // realizes `base`). Its pin map must carry base's recipes, or the
        // runtime-requires closure (candidates drawn strictly from pin keys)
        // has no provider for a host_only tool's downstack runtime libs.
        let base_dir = tempfile::tempdir().unwrap();
        let common_dir = tempfile::tempdir().unwrap();
        write_registry(
            base_dir.path(),
            "base",
            &[
                ("recipes/lz4", "lz4", "1.10.0", 8),
                ("recipes/erofs-utils", "erofs-utils", "1.9.2", 3),
            ],
        );
        write_registry(
            common_dir.path(),
            "common",
            &[("recipes/linux-kernel-stable", "linux-kernel-stable", "7.0.11", 14)],
        );
        let registries = vec![
            reg_cfg_at("common", common_dir.path()),
            reg_cfg_at("base", base_dir.path()),
        ];
        // Common floors on Base; Base realizes base and is floorless.
        let stage_repos = vec![
            stage_at("Common", "common", Some("Base")),
            stage_at("Base", "base", None),
        ];

        let pins = consumed_registry_pins(&registries, &stage_repos, "Common");

        assert_eq!(pins.get("lz4"), Some(&("1.10.0".to_string(), 8)));
        assert_eq!(pins.get("erofs-utils"), Some(&("1.9.2".to_string(), 3)));
        // The build's own registry is excluded -- the caller pins it at
        // higher precedence, and Common is not in its own floor chain.
        assert!(!pins.contains_key("linux-kernel-stable"));
    }

    #[test]
    fn consumed_registry_pins_empty_without_a_floor_chain() {
        let base_dir = tempfile::tempdir().unwrap();
        write_registry(base_dir.path(), "base", &[("recipes/lz4", "lz4", "1.10.0", 8)]);
        let registries = vec![reg_cfg_at("base", base_dir.path())];
        // A floorless repo has no floor chain -> no foreign pins.
        let stage_repos = vec![stage_at("Base", "base", None)];
        assert!(consumed_registry_pins(&registries, &stage_repos, "Base").is_empty());
    }

    fn test_stage_cfg(seed: &str) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: PathBuf::from("/tmp/stub"),
            url: None,
            trust_root_path: PathBuf::from("/tmp/stub/metadata/1.root.json"),
            retention_days: 30,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: Some(seed.to_string()),
            realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() }
    }

    const DIR_META: &str =
        include_str!("../../test-corpus/manifests/happy/04-directory-entry.toml");

    fn installed(name: &str, subpkg: &str, version: &str, release: u32) -> pkg_sysroot::InstalledPackage {
        pkg_sysroot::InstalledPackage {
            name: name.to_string(),
            subpkg: subpkg.to_string(),
            version: version.to_string(),
            release,
            arch: "x86_64".to_string(),
            file_count: 0,
            payload_sha256: String::new(),
            manifest_sha256: String::new(),
            origin: std::path::PathBuf::from("/stage0"),
        }
    }

    #[test]
    fn collect_closure_manifests_reads_and_parses_pkg_metas() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // Write the sample (owns /usr/share/tree-pkg) at its pkgs path.
        let meta = repo_layout::pkgs_path(root, "tree-pkg", "bin", "0.1.0", 1, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, DIR_META).unwrap();

        let got = collect_closure_manifests(
            &[
                installed("tree-pkg", "bin", "0.1.0", 1),
                // Not on disk -> skipped, never aborts the collection.
                installed("ghost", "bin", "9.9", 1),
            ],
            &[root],
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].package.name, "tree-pkg");
        assert!(got[0]
            .files
            .iter()
            .any(|f| matches!(f, pkg_format::FileEntry::Directory(_)) && f.path() == "/usr/share/tree-pkg"));
    }

    #[test]
    fn collect_closure_manifests_searches_repos_in_priority_order() {
        let tmp = tempfile::tempdir().unwrap();
        let primary = tmp.path().join("dev");
        let fallback = tmp.path().join("stage0");
        // Present only in the fallback repo; the chain must find it.
        let meta = repo_layout::pkgs_path(&fallback, "tree-pkg", "bin", "0.1.0", 1, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, DIR_META).unwrap();

        let got = collect_closure_manifests(
            &[installed("tree-pkg", "bin", "0.1.0", 1)],
            &[primary.as_path(), fallback.as_path()],
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].package.name, "tree-pkg");
    }

    #[test]
    fn subpackages_of_descends_into_nested_namespace_dirs() {
        // m4 ships main/doc leaves plus a `lang/` namespace whose
        // real subpackages are lang/<code>. Enumeration must yield the
        // slash-joined leaves, never the bare `lang` namespace dir
        // (which has no pkg-meta and breaks the cross-recipe pass).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, arch) in [
            ("bin", "x86_64"),
            ("doc", "noarch"),
            ("lang/fr", "noarch"),
            ("lang/de", "noarch"),
        ] {
            let meta = repo_layout::pkgs_path(root, "m4", subpkg, "1.4.19", 1, arch);
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec![
                "bin".to_string(),
                "doc".to_string(),
                "lang/de".to_string(),
                "lang/fr".to_string(),
            ]
        );
    }

    #[test]
    fn subpackages_of_decodes_path_encoded_locale_modifier_components() {
        // attr's gettext locale-modifier subpackages (lang/en@boldquot,
        // lang/en@quot) land on disk as their repo_layout-encoded form
        // (lang/en\x40boldquot/). subpackages_of must return the
        // *logical* form, since callers feed it back into pkgs_path
        // (which will re-encode) and compare it to manifest subpkg
        // fields (which carry the logical name). Enumeration is faithful;
        // the build-sysroot policy filter lives in the install callers.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, arch) in [
            ("bin", "x86_64"),
            ("lang/en@boldquot", "noarch"),
            ("lang/en@quot", "noarch"),
            ("lang/en_US.UTF-8", "noarch"),
        ] {
            let meta = repo_layout::pkgs_path(root, "attr", subpkg, "2.5.2", 1, arch);
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "attr", None).unwrap(),
            vec![
                "bin".to_string(),
                "lang/en@boldquot".to_string(),
                "lang/en@quot".to_string(),
                "lang/en_US.UTF-8".to_string(),
            ],
            "logical subpkg names must round-trip through encode/decode"
        );
    }

    #[test]
    fn build_relevant_subpkg_drops_human_and_debug_payload() {
        // The build-sysroot policy: link-time classes survive, pure
        // runtime/human payload does not. Keyed on the logical subpkg
        // name (post-decode), so encoded locale modifiers are covered
        // by the `lang/` prefix arm.
        for keep in ["main", "bin", "lib", "dev", "staticdev", "data"] {
            assert!(is_build_relevant_subpkg(keep), "{keep} must be kept");
        }
        for drop in [
            "debug",
            "debugsrc",
            "source",
            "mod",
            "man",
            "info",
            "doc",
            "lang",
            "lang/fr",
            "lang/en@boldquot",
        ] {
            assert!(!is_build_relevant_subpkg(drop), "{drop} must be dropped");
        }
    }

    #[test]
    fn subpackages_of_absent_name_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(subpackages_of(tmp.path(), "nope", None).unwrap().is_empty());
    }

    #[test]
    fn build_dep_install_specs_takes_each_dep_from_its_owning_repo() {
        // The closure store carries gtk4 (a member not yet in
        // stage-dev); stage-dev carries glib. gtk4/lib lives in both.
        // Each dep is enumerated from the first overlay carrying it, so
        // a dep present in only one overlay is still pulled and a dep in
        // both contributes each spec exactly once.
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let dev = tmp.path().join("stage-dev");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.0", 1, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        seed(&store, "gtk4", "lib");
        seed(&store, "gtk4", "dev");
        seed(&dev, "gtk4", "lib"); // also in dev -> must dedup
        seed(&dev, "glib", "lib");

        let cross_deps = vec!["gtk4".to_string(), "glib".to_string()];
        let overlay: Vec<&Path> = vec![store.as_path(), dev.as_path()];
        let specs = build_dep_install_specs(&cross_deps, &overlay, &BTreeMap::new(), false).unwrap();

        // gtk4/lib appears once (store wins ordering), gtk4/dev from
        // the store, glib/lib from dev. No duplicate gtk4/lib.
        assert_eq!(
            specs,
            vec![
                "gtk4/dev".to_string(),
                "gtk4/lib".to_string(),
                "glib/lib".to_string(),
            ]
        );
    }

    #[test]
    fn build_dep_install_specs_empty_when_no_repo_carries_dep() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        std::fs::create_dir_all(store.join("pkgs")).unwrap();
        let cross_deps = vec!["absent".to_string()];
        let overlay: Vec<&Path> = vec![store.as_path()];
        assert!(build_dep_install_specs(&cross_deps, &overlay, &BTreeMap::new(), false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn build_dep_install_specs_owner_shadows_lower_repo_extra_subpkg() {
        // Regression: Common and stage-dev both publish libusb 1.0.30-1,
        // but the dev recipe builds `--disable-static` so its build has no
        // `staticdev`. Unioning the two sets asked for libusb/staticdev,
        // which assembly -- owner chosen on the NAME, stage-dev -- cannot
        // satisfy, and every libusb consumer (colord) died in the
        // cross-recipe pass. Enumerate from the owner only.
        let tmp = tempfile::tempdir().unwrap();
        let dev = tmp.path().join("stage-dev");
        let common = tmp.path().join("Common");
        let seed = |root: &Path, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, "libusb", subpkg, "1.0.30", 1, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        seed(&dev, "dev");
        seed(&dev, "lib");
        seed(&common, "dev");
        seed(&common, "lib");
        seed(&common, "staticdev");

        let cross_deps = vec!["libusb".to_string()];
        let chain: Vec<&Path> = vec![dev.as_path(), common.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("libusb".to_string(), ("1.0.30".to_string(), 1));
        let specs = build_dep_install_specs(&cross_deps, &chain, &pins, false).unwrap();

        assert_eq!(
            specs,
            vec!["libusb/dev".to_string(), "libusb/lib".to_string()],
            "a subpkg only the shadowed repo publishes must not be enumerated"
        );
    }

    /// A wave bumps every pin at its start, so a needed dep that has not
    /// rebuilt yet is pinned ahead of every built artifact. Under hard pins
    /// it enumerates empty and the caller drops it silently; python then
    /// found no bzlib.h, turned `_bz2` off and still exited 0. Soft pins must
    /// fall back so `dev` reaches the sysroot.
    fn bumped_dep_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("Buildroot-6.2");
        let floor = tmp.path().join("Buildroot-6.1");
        let seed = |root: &Path, subpkg: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, "bzip2", subpkg, "1.0.8", rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(stage.join("pkgs")).unwrap();
        for sub in ["bin", "dev", "lib"] {
            seed(&floor, sub, 14);
        }
        (tmp, stage, floor)
    }

    #[test]
    fn a_bumped_but_unbuilt_dep_is_dropped_under_hard_pins() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs =
            build_dep_install_specs(&["bzip2".to_string()], &chain, &pins, false).unwrap();

        assert!(
            specs.is_empty(),
            "hard pins keep the silent drop; hard_pin_unbacked is what makes it loud"
        );
    }

    #[test]
    fn a_bumped_but_unbuilt_dep_falls_back_to_the_floor_dev_under_soft_pins() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs = build_dep_install_specs(&["bzip2".to_string()], &chain, &pins, true).unwrap();

        assert_eq!(
            specs,
            vec![
                "bzip2/bin".to_string(),
                "bzip2/dev".to_string(),
                "bzip2/lib".to_string(),
            ],
            "the headers must reach the sysroot, or the consumer silently loses a module"
        );
    }

    #[test]
    fn a_soft_fallback_never_shadows_a_dep_the_stage_did_rebuild() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let meta = repo_layout::pkgs_path(&stage, "bzip2", "dev", "1.0.8", 15, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs = build_dep_install_specs(&["bzip2".to_string()], &chain, &pins, true).unwrap();

        assert_eq!(
            specs,
            vec!["bzip2/dev".to_string()],
            "a backed pin wins outright; the floor's older build must not leak in"
        );
    }

    #[test]
    fn a_soft_fallback_leaves_a_genuinely_unpinned_dep_alone() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];

        let hard =
            build_dep_install_specs(&["bzip2".to_string()], &chain, &BTreeMap::new(), false)
                .unwrap();
        let soft =
            build_dep_install_specs(&["bzip2".to_string()], &chain, &BTreeMap::new(), true)
                .unwrap();

        assert_eq!(hard, soft, "with no pin to miss, soft changes nothing");
        assert!(soft.contains(&"bzip2/dev".to_string()));
    }

    #[test]
    fn a_soft_host_only_fallback_still_refuses_dev() {
        // host_subpkg is run-only by design: the fallback must widen WHICH
        // build is chosen, never which subpackages the kind admits.
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs =
            install_specs_filtered(&["bzip2".to_string()], &chain, host_subpkg, &pins, true)
                .unwrap();

        assert_eq!(
            specs,
            vec!["bzip2/bin".to_string(), "bzip2/lib".to_string()],
            "needed-host falls back to the same build but keeps excluding dev"
        );
    }

    #[test]
    fn build_dep_install_specs_falls_through_when_owner_has_not_rebuilt_dep() {
        // The flip side of the shadowing rule: a needed dep the current
        // stage has NOT rebuilt still contributes its dev from the
        // buildroot, so an optional-feature probe does not flip on
        // intra-stage build order.
        let tmp = tempfile::tempdir().unwrap();
        let dev = tmp.path().join("stage-dev");
        let buildroot = tmp.path().join("Common");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "5.8.1", 3, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(dev.join("pkgs")).unwrap();
        seed(&buildroot, "xz", "dev");
        seed(&buildroot, "xz", "lib");
        seed(&buildroot, "xz", "staticdev");

        let cross_deps = vec!["xz".to_string()];
        let chain: Vec<&Path> = vec![dev.as_path(), buildroot.as_path()];
        let specs = build_dep_install_specs(&cross_deps, &chain, &BTreeMap::new(), false).unwrap();

        assert_eq!(
            specs,
            vec![
                "xz/dev".to_string(),
                "xz/lib".to_string(),
                "xz/staticdev".to_string(),
            ],
            "an unrebuilt dep resolves wholly from the buildroot"
        );
    }

    #[test]
    fn enumerate_stage_repo_pkgs_takes_owner_subpkgs_on_layered_chain() {
        // A layered buildroot (Common -> Base): Common's rebuild of zlib
        // drops `staticdev`, Base still has one. The wholesale floor set
        // must follow the nearest member that carries the name, and still
        // pick up a name only the lower member has.
        let tmp = tempfile::tempdir().unwrap();
        let common = tmp.path().join("Common");
        let base = tmp.path().join("Base");
        let seed = |root: &Path, name: &str, subpkg: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.3.1", rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        seed(&common, "zlib", "lib", 2);
        seed(&common, "zlib", "dev", 2);
        seed(&base, "zlib", "lib", 1);
        seed(&base, "zlib", "dev", 1);
        seed(&base, "zlib", "staticdev", 1);
        seed(&base, "expat", "lib", 1);

        let chain: Vec<&Path> = vec![common.as_path(), base.as_path()];
        let specs = enumerate_stage_repo_pkgs(&chain).unwrap();

        assert_eq!(
            specs,
            vec![
                "expat/lib".to_string(),
                "zlib/dev".to_string(),
                "zlib/lib".to_string(),
            ]
        );
    }

    #[test]
    fn hard_pin_unbacked_flags_pin_ahead_of_any_build() {
        // openssl is pinned at 3.5.6-2, but the only build on disk is
        // 3.5.6-1 -> the pin names a build nowhere in the chain, so the
        // dep would be silently dropped. Flag it as name=v-r.
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let meta = repo_layout::pkgs_path(&store, "openssl", "dev", "3.5.6", 1, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();

        let names = vec!["openssl".to_string()];
        let repos: Vec<&Path> = vec![store.as_path()];
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("openssl".to_string(), ("3.5.6".to_string(), 2));

        assert_eq!(
            hard_pin_unbacked(&names, &repos, &pins).unwrap(),
            vec!["openssl=3.5.6-2".to_string()],
        );
    }

    #[test]
    fn hard_pin_unbacked_ignores_backed_pin_and_unpinned_dep() {
        // A pin that matches an on-disk build is backed (not flagged). An
        // unpinned dep is never flagged even when absent -- it resolves
        // newest-wins / falls through the chain.
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let meta = repo_layout::pkgs_path(&store, "openssl", "dev", "3.5.6", 2, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        std::fs::create_dir_all(store.join("pkgs")).unwrap();

        let names = vec!["openssl".to_string(), "absent".to_string()];
        let repos: Vec<&Path> = vec![store.as_path()];
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("openssl".to_string(), ("3.5.6".to_string(), 2));

        assert!(hard_pin_unbacked(&names, &repos, &pins).unwrap().is_empty());
    }

    #[test]
    fn needed_pass_pins_drops_injected_strip_toolchain() {
        // elfutils is NOT a genuine build-dep here, so with_strip_toolchain
        // injected it. Bumping elfutils in the closure stamps its pin at an
        // unbuilt N-V-R; the injected tool must resolve soft (pin dropped) so
        // the member falls through to the newest built elfutils instead of
        // failing PinUnbacked. A genuine peer pin (zlib) is untouched.
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("elfutils".to_string(), ("0.195".to_string(), 12));
        pins.insert("zlib".to_string(), ("1.3.2".to_string(), 13));
        let genuine = vec!["zlib".to_string()];
        let got = needed_pass_pins(&pins, "bzip2", &genuine, autobuilder_core::StripPolicy::Separate);
        assert!(!got.contains_key("elfutils"), "injected strip toolchain pin must be dropped");
        assert_eq!(got.get("zlib"), Some(&("1.3.2".to_string(), 13)), "genuine peer pin kept");
    }

    #[test]
    fn needed_pass_pins_keeps_genuine_elfutils_pin() {
        // elfutils IS a declared build-dep, so it is not the injected tool:
        // keep its hard pin (designer topo-orders that build first).
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("elfutils".to_string(), ("0.195".to_string(), 12));
        let genuine = vec!["elfutils".to_string()];
        let got = needed_pass_pins(&pins, "systemd", &genuine, autobuilder_core::StripPolicy::Separate);
        assert_eq!(got.get("elfutils"), Some(&("0.195".to_string(), 12)), "genuine dep keeps hard pin");
    }

    #[test]
    fn needed_pass_pins_drops_self_pin_for_elfutils_building_itself() {
        // elfutils building itself: the injected strip toolchain IS the recipe.
        // Both the self-pin filter and the injected-tool filter drop it, so it
        // resolves to the prior built elfutils rather than pinning its own
        // unbuilt bump.
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("elfutils".to_string(), ("0.195".to_string(), 12));
        let got = needed_pass_pins(&pins, "elfutils", &[], autobuilder_core::StripPolicy::Separate);
        assert!(got.is_empty(), "elfutils self-pin must not be honored: {got:?}");
    }

    #[test]
    fn needed_pass_pins_keeps_injected_pin_when_stripping_off() {
        // Stripping off -> no strip toolchain injected -> nothing special to
        // drop (other than the self-pin). An elfutils pin here is a genuine
        // dep and is kept.
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("elfutils".to_string(), ("0.195".to_string(), 12));
        let got = needed_pass_pins(&pins, "bzip2", &[], autobuilder_core::StripPolicy::Off);
        assert_eq!(got.get("elfutils"), Some(&("0.195".to_string(), 12)));
    }

    #[test]
    fn injected_tool_pins_drops_injected_probe_tools_and_self() {
        // The autotools probe injects [autoconf, pkgconf, m4]; when pkgconf is
        // release-bumped in the same closure its pin is unbuilt. The injected
        // set (and the self-pin) resolve soft so the member falls through to the
        // newest built tool instead of failing PinUnbacked.
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("pkgconf".to_string(), ("3.0.3".to_string(), 2));
        pins.insert("m4".to_string(), ("1.4.19".to_string(), 3));
        pins.insert("zlib".to_string(), ("1.3.2".to_string(), 13));
        let injected = vec!["autoconf".to_string(), "pkgconf".to_string(), "m4".to_string()];
        let got = injected_tool_pins(&pins, "zlib", &injected);
        assert!(!got.contains_key("zlib"), "self-pin dropped");
        assert!(!got.contains_key("pkgconf"), "injected probe tool dropped");
        assert!(!got.contains_key("m4"), "injected probe tool dropped");
        assert!(got.is_empty(), "every name was self or injected: {got:?}");
    }

    #[test]
    fn injected_tool_pins_keeps_a_genuine_peer_pin() {
        // Only pkgconf is an injected probe tool here; a genuine peer (openssl)
        // keeps its hard pin so designer's ordering still holds.
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("pkgconf".to_string(), ("3.0.3".to_string(), 2));
        pins.insert("openssl".to_string(), ("3.5.7".to_string(), 3));
        let got = injected_tool_pins(&pins, "curl", &["pkgconf".to_string()]);
        assert!(!got.contains_key("pkgconf"), "injected probe tool dropped");
        assert_eq!(got.get("openssl"), Some(&("3.5.7".to_string(), 3)), "genuine peer kept");
    }

    #[test]
    fn hard_pin_unbacked_backed_by_any_repo_in_chain() {
        // The pin is absent from the overlay but present in the buildroot
        // (prior stage) -> backed by the chain, not flagged.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("overlay");
        let buildroot = tmp.path().join("buildroot");
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        let meta = repo_layout::pkgs_path(&buildroot, "m4", "bin", "1.4.19", 3, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();

        let names = vec!["m4".to_string()];
        let repos: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("m4".to_string(), ("1.4.19".to_string(), 3));

        assert!(hard_pin_unbacked(&names, &repos, &pins).unwrap().is_empty());
    }

    #[test]
    fn build_dep_install_specs_pulls_dev_from_buildroot_when_overlay_lacks_dep() {
        // The zstd/xz reproducibility fix: zstd `needed`s xz, but the current
        // stage has not rebuilt xz yet (empty overlay), so xz lives only in
        // the buildroot (the prior stage). Enumerating the build-dep set over
        // [overlay..., buildroot] must still pull xz/dev (lzma.h, the link
        // stub) -- without it zstd's optional liblzma probe flips on whoever
        // wins the intra-stage build race. `lib` and `dev` are build-relevant
        // and kept; `bin`/`doc` are not part of a compile-against set here.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage4");
        let buildroot = tmp.path().join("stage3");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "5.8.3", 9, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "xz", "lib");
        seed(&buildroot, "xz", "dev");
        seed(&buildroot, "xz", "bin");

        let cross_deps = vec!["xz".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let specs = build_dep_install_specs(&cross_deps, &chain, &BTreeMap::new(), false).unwrap();

        assert!(specs.contains(&"xz/dev".to_string()), "got {specs:?}");
        assert!(specs.contains(&"xz/lib".to_string()), "got {specs:?}");
    }

    #[test]
    fn host_only_tool_resolves_from_buildroot_not_empty_overlay() {
        // The curated-floor host_only fix: a prior-stage tool (rust's
        // cargo) lives in the buildroot, not the same-registry overlay
        // (stage2 has not built rust yet). Resolving the host_only chain
        // [overlay, buildroot] with `host_subpkg` must pick rust's run
        // bits (bin/data/lib) from the buildroot and drop dev -- exactly
        // what the wholesale floor provided incidentally.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage2");
        let buildroot = tmp.path().join("stage1");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.95.0", 9, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "rust", "bin");
        seed(&buildroot, "rust", "lib");
        seed(&buildroot, "rust", "dev");

        let names = vec!["rust".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let specs = install_specs_filtered(&names, &chain, host_subpkg, &BTreeMap::new(), false).unwrap();

        assert_eq!(specs, vec!["rust/bin".to_string(), "rust/lib".to_string()]);
    }

    #[test]
    fn host_only_self_pin_is_ignored_so_seed_resolves() {
        // rust host_only-depends on itself. The closure stamps
        // `rust = <target N-V-R>` in pins.toml (its own in-flight build),
        // which does not exist on disk yet -- honoring that pin makes the
        // host_only chain resolve to nothing (no cargo -> bootstrap fails).
        // The self-pin must be stripped so the prior-stage seed (1.95.0-11)
        // wins. Mirror the worker's filter here on the resolver primitive.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage2");
        let buildroot = tmp.path().join("stage1");
        let seed = |root: &Path, name: &str, subpkg: &str, ver: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, ver, rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "rust", "bin", "1.95.0", 11);
        seed(&buildroot, "rust", "lib", "1.95.0", 11);

        let names = vec!["rust".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];

        // With the self-pin honored the seed is invisible: the pinned N-V-R
        // matches nothing on disk.
        let mut pins = BTreeMap::new();
        pins.insert("rust".to_string(), ("1.96.1".to_string(), 2));
        let pinned = install_specs_filtered(&names, &chain, host_subpkg, &pins, false).unwrap();
        assert!(pinned.is_empty(), "self-pin should resolve to nothing: {pinned:?}");

        // Stripping the self-pin (what the worker does) falls through to the
        // seed's run bits.
        let stripped: BTreeMap<String, (String, u32)> =
            pins.iter().filter(|(k, _)| k.as_str() != "rust").map(|(k, v)| (k.clone(), v.clone())).collect();
        let resolved = install_specs_filtered(&names, &chain, host_subpkg, &stripped, false).unwrap();
        assert_eq!(resolved, vec!["rust/bin".to_string(), "rust/lib".to_string()]);
    }

    #[test]
    fn warn_once_suppresses_the_repeat_passes() {
        let line = format!("worker: warn_once probe {:?}", std::time::Instant::now());
        assert!(warn_once(line.clone()), "first pass prints");
        assert!(!warn_once(line.clone()), "second pass is suppressed");
        assert!(!warn_once(line), "third pass is suppressed");
    }

    #[test]
    fn subpackages_of_rolls_up_stale_lang_leaves_into_one_line() {
        // knotifications 6.29.0-1 shipped no translations where 6.28.0-2
        // shipped 102, so per-leaf warnings buried every other line in the
        // job log. The dropped locales are still skipped; only the
        // reporting collapses.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, ver, rel) in [
            ("lib", "6.28.0", 2),
            ("lib", "6.29.0", 1),
            ("lang/de", "6.28.0", 2),
            ("lang/fr", "6.28.0", 2),
            ("lang/nl", "6.28.0", 2),
        ] {
            let meta = repo_layout::pkgs_path(root, "knotifications", subpkg, ver, rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "knotifications", None).unwrap(),
            vec!["lib".to_string()],
            "lang leaves absent from the newest build stay skipped"
        );
    }

    #[test]
    fn subpackages_of_drops_subpkg_left_behind_at_older_release() {
        // Regression: a rebuild at release 2 that drops the `extra`
        // subpackage leaves extra's dir behind at release 1 only.
        // Enumerating every leaf at its own latest then installs
        // release-1 extra alongside release-2 bin/doc -- files from
        // two different builds in one sysroot. Only the subpackages
        // present at the recipe's newest (v, r) may be listed; a dir
        // carrying both releases (bin) is of course kept.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, rel) in [("bin", 1), ("bin", 2), ("doc", 2), ("extra", 1)] {
            let meta = repo_layout::pkgs_path(root, "m4", subpkg, "1.4.19", rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "doc".to_string()],
            "stale release-1-only subpkg must be skipped"
        );
    }

    #[test]
    fn subpackages_of_coherent_across_version_bump() {
        // Same hazard across a version bump: doc was last built at
        // 1.4.19-3 and never republished at 1.4.20; mixing it into a
        // 1.4.20 install set would pair files from different
        // upstream versions.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let old = repo_layout::pkgs_path(root, "m4", "doc", "1.4.19", 3, "noarch");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"x").unwrap();
        let new = repo_layout::pkgs_path(root, "m4", "bin", "1.4.20", 1, "x86_64");
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::write(&new, b"x").unwrap();
        assert_eq!(subpackages_of(root, "m4", None).unwrap(), vec!["bin".to_string()]);
    }

    #[test]
    fn subpackages_of_picks_newest_release_numerically_not_lexically() {
        // Regression: release 18 is the newest, but a string sort makes
        // "9" > "18". The `extra` subpkg exists only at release 18; if
        // selection picks lexical "9" it drops extra and produces a
        // subpackage set from a superseded build.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in [5, 6, 7, 9, 10, 11, 14, 15, 16, 18] {
            let meta = repo_layout::pkgs_path(root, "m4", "bin", "1.4.19", rel, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "m4", "extra", "1.4.19", 18, "noarch");
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "newest build is release 18; extra must survive"
        );
    }

    #[test]
    fn subpackages_of_ranks_prerelease_below_its_release() {
        // 1.0~rc1 is a pre-release of 1.0; selection must land on 1.0.
        // `extra` lives only at 1.0, so picking the rc would drop it.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for ver in ["1.0~rc1", "1.0"] {
            let meta = repo_layout::pkgs_path(root, "m4", "bin", ver, 1, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "m4", "extra", "1.0", 1, "noarch");
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "final 1.0 is newest; 1.0~rc1 is a pre-release"
        );
    }

    #[test]
    fn subpackages_of_picks_newest_version_component_numerically() {
        // 2.10 > 2.9 numerically; a lexical sort would invert it.
        // `extra` lives only at 2.10, so picking 2.9 would drop it.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for ver in ["2.9", "2.10"] {
            let meta = repo_layout::pkgs_path(root, "lib", "bin", ver, 1, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "lib", "extra", "2.10", 1, "noarch");
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "lib", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "2.10 outranks 2.9 numerically"
        );
    }

    #[test]
    fn subpackages_of_pin_selects_named_nvr_over_higher() {
        // The openssl incident: 3.5.6 (named) and a superseded-but-higher
        // 4.0.1 coexist. Unpinned enumeration follows the newest (4.0.1);
        // pinned to 3.5.6-14 it enumerates the named build's subpkgs, so a
        // subpkg that exists only under 4.0.1 is NOT dragged in.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (ver, rel) in [("3.5.6", 14), ("4.0.1", 1)] {
            for sub in ["lib", "dev"] {
                let meta = repo_layout::pkgs_path(root, "openssl", sub, ver, rel, "x86_64");
                std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
                std::fs::write(&meta, b"x").unwrap();
            }
        }
        // A subpkg present only under the higher build.
        let only401 = repo_layout::pkgs_path(root, "openssl", "quic", "4.0.1", 1, "x86_64");
        std::fs::create_dir_all(only401.parent().unwrap()).unwrap();
        std::fs::write(&only401, b"x").unwrap();

        assert_eq!(
            subpackages_of(root, "openssl", None).unwrap(),
            vec!["dev".to_string(), "lib".to_string(), "quic".to_string()],
            "unpinned follows newest 4.0.1 (includes quic)"
        );
        let pin = ("3.5.6".to_string(), 14u32);
        assert_eq!(
            subpackages_of(root, "openssl", Some(&pin)).unwrap(),
            vec!["dev".to_string(), "lib".to_string()],
            "pinned to 3.5.6 enumerates only the named build; quic (4.0.1-only) is excluded"
        );
    }

    #[test]
    fn subpackages_of_pin_miss_is_empty_for_chain_fallthrough() {
        // A pin matched by no on-disk build reads as "this repo lacks the
        // package at the named N-V-R" -> empty, so the caller's chain falls
        // through to the next repo instead of enumerating a wrong build.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let meta = repo_layout::pkgs_path(root, "openssl", "lib", "4.0.1", 1, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        let pin = ("3.5.6".to_string(), 14u32);
        assert!(subpackages_of(root, "openssl", Some(&pin)).unwrap().is_empty());
    }

    #[test]
    fn load_closure_pins_parses_and_tolerates_junk() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path();
        // No file -> empty.
        assert!(load_closure_pins(Some(store)).is_empty());
        assert!(load_closure_pins(None).is_empty());

        std::fs::write(
            store.join("pins.toml"),
            "[pins]\nopenssl = \"3.5.6-14\"\nzlib = \"1.3.1-2\"\nbad = \"nodash\"\n",
        )
        .unwrap();
        let pins = load_closure_pins(Some(store));
        assert_eq!(pins.get("openssl"), Some(&("3.5.6".to_string(), 14)));
        assert_eq!(pins.get("zlib"), Some(&("1.3.1".to_string(), 2)));
        assert!(!pins.contains_key("bad"), "malformed pin is dropped, not fatal");
    }

    #[test]
    fn strip_toolchain_injected_when_stripping() {
        let deps = with_strip_toolchain(
            vec!["filesystem".to_string()],
            autobuilder_core::StripPolicy::Separate,
        );
        assert_eq!(deps, vec!["filesystem".to_string(), STRIP_TOOLCHAIN_PKG.to_string()]);
    }

    #[test]
    fn strip_toolchain_absent_when_strip_off() {
        let deps = with_strip_toolchain(
            vec!["filesystem".to_string()],
            autobuilder_core::StripPolicy::Off,
        );
        assert_eq!(deps, vec!["filesystem".to_string()]);
    }

    #[test]
    fn effective_strip_hardfails_only_when_eu_strip_was_provisioned() {
        use autobuilder_core::StripPolicy;
        // eu-strip present in the assembled sysroot: missing it
        // mid-build must hard-fail.
        assert_eq!(
            effective_strip(StripPolicy::Separate, true),
            StripPolicy::SeparateRequired
        );
        // No eu-strip provisioned (bring-up before elfutils reaches
        // stage-dev, elfutils' own build, host-toolchain builds):
        // stay best-effort.
        assert_eq!(
            effective_strip(StripPolicy::Separate, false),
            StripPolicy::Separate
        );
        // fleet switch off: stays off regardless.
        assert_eq!(effective_strip(StripPolicy::Off, true), autobuilder_core::StripPolicy::Off);
        assert_eq!(effective_strip(StripPolicy::Off, false), autobuilder_core::StripPolicy::Off);
    }

    #[test]
    fn strip_toolchain_not_duplicated_if_recipe_already_declares_it() {
        // A recipe that genuinely links elfutils already lists it; the
        // run-level injection must not add a second copy.
        let deps = with_strip_toolchain(
            vec![STRIP_TOOLCHAIN_PKG.to_string()],
            autobuilder_core::StripPolicy::Separate,
        );
        assert_eq!(deps, vec![STRIP_TOOLCHAIN_PKG.to_string()]);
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
                reason: "path-immutability violation at pkgs/libxcrypt/bin/4.5.2/1/x86_64/pkg-meta".into(),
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
        assert_eq!(parsed.package.subpkg, "bin");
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

    fn manifest_for(name: &str, version: &str) -> pkg_format::Manifest {
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pairs = payloads
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                let n = SEQ.fetch_add(1, Ordering::Relaxed);
                let file = base.join(format!(
                    "ur-test-payload-{}-{n}.pkg-data",
                    std::process::id()
                ));
                std::fs::write(&file, &p).unwrap();
                (PathBuf::from(format!("payload-{i}.tar.zst")), file)
            })
            .collect();
        autobuilder_core::BuildResult {
            manifests,
            payloads: pairs,
            warnings: Vec::new(),
            check: None,
            license_refs: Vec::new(),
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
                     if message.contains("manifest 1/1") && message.contains("hello/bin")),
            "{err:?}"
        );
    }

    #[test]
    fn repro_gate_rejects_diverging_payload() {
        // A payload that fails to reproduce surfaces as a changed
        // payload.sha256 in the manifest -- the gate compares manifests,
        // which embed the payload digest.
        let a = build_result(vec![manifest_for("hello", "1.0")], vec![b"hi".to_vec()]);
        let mut m2 = manifest_for("hello", "1.0");
        m2.payload.sha256 = "f".repeat(64);
        let b = build_result(vec![m2], vec![b"bye".to_vec()]);
        let err = assert_reproducible(&a, &b).expect_err("payload divergence");
        assert!(
            matches!(&err, Error::ReproGate { message } if message.contains("manifest 1/1")),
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

    #[test]
    fn classify_pipeline_error_buckets_each_known_failure() {
        use autobuilder_api::JobFailureKind;
        assert_eq!(
            classify_pipeline_error(&Error::ReproGate { message: "x".into() }),
            JobFailureKind::Repro
        );
        assert_eq!(
            classify_pipeline_error(&Error::Core(autobuilder_core::Error::BuildFailed {
                probe: "make".into(),
                message: "boom".into(),
            })),
            JobFailureKind::Compile
        );
        assert_eq!(
            classify_pipeline_error(&Error::Core(autobuilder_core::Error::EmptyInstall {
                probes: vec!["make".into()],
            })),
            JobFailureKind::Compile
        );
        assert_eq!(
            classify_pipeline_error(&Error::Core(autobuilder_core::Error::ManifestPolicy {
                package: "p".into(),
                count: 1,
                paths: "/x".into(),
            })),
            JobFailureKind::Compile
        );
        assert_eq!(
            classify_pipeline_error(&Error::PinUnbacked { message: "n".into() }),
            JobFailureKind::Compile
        );
        // Anything outside the known set flattens to Other.
        assert_eq!(
            classify_pipeline_error(&Error::Publish { message: "n".into() }),
            JobFailureKind::Other
        );
    }

    #[test]
    fn format_installed_renders_the_repo_coordinate() {
        let p = pkg_sysroot::InstalledPackage {
            name: "m4".into(),
            subpkg: "bin".into(),
            version: "1.4.21".into(),
            release: 7,
            arch: "x86_64".into(),
            file_count: 12,
            payload_sha256: String::new(),
            manifest_sha256: String::new(),
            origin: std::path::PathBuf::from("/x"),
        };
        assert_eq!(
            format_installed(&p, "stage0"),
            "+ stage0:m4/bin-1.4.21-7.x86_64 (12 files)"
        );
    }

    #[test]
    fn provenance_record_signed_the_worker_way_verifies_and_tamper_breaks_it() {
        use pkg_format::provenance::{
            Header, InputRef, OutputRef, RecipeSection, Record, Signature, KIND, SCHEMA,
        };
        // Lives here (not in pkg-format) because pkg-sign depends on
        // pkg-format -- exercising the crypto round-trip there would cycle.
        let mut r = Record {
            buildroot: Header {
                kind: KIND.to_string(),
                schema: SCHEMA,
                build_id: "01BUILD".into(),
                registry: "bootstrap".into(),
                registry_sha: "260bac0".into(),
                buildroot_repo: "bootstrap-stage4".into(),
                source_date_epoch: 1751155200,
                published: 1751200000,
                env_fingerprint: "sha256:e".into(),
                winning_probe: "make".into(),
                builder: "ur".into(),
                builder_version: "v0-test".into(),
                probe_policy_sha256: String::new(),
            },
            recipe: RecipeSection {
                name: "zstd".into(),
                version: "1.5.7".into(),
                release: 13,
                source_sha256: "src".into(),
                recipe_bundle_sha256: None,
            },
            input: vec![InputRef {
                repo: "bootstrap-stage4".into(),
                name: "gcc".into(),
                subpkg: "bin".into(),
                version: "15.1.0".into(),
                release: 12,
                arch: "x86_64".into(),
                payload_sha256: "aa".into(),
                manifest_sha256: "bb".into(),
                file_count: 3,
                origin: "floor".into(),
            }],
            output: vec![OutputRef {
                name: "zstd".into(),
                subpkg: "bin".into(),
                version: "1.5.7".into(),
                release: 13,
                arch: "x86_64".into(),
                payload_sha256: "cc".into(),
            }],
            sources: Vec::new(),
            license_ref: Vec::new(),
            signature: None,
        };
        // Sign the canonical body the way run_real_pipeline does.
        let body = r.canonical_bytes();
        let (pubk, privk) = pkg_sign::generate();
        let sig = pkg_sign::sign_bytes(&privk, &body);
        r.signature = Some(Signature {
            algorithm: "ed25519".into(),
            public_key: pkg_sign::encode_pubkey(&pubk),
            value: sig.to_hex(),
        });
        let blob = r.signed_bytes();
        assert_eq!(sha256_hex(&blob).len(), 64, "content address is the blob sha");

        // A verifier recomputes the body from the parsed blob and verifies.
        let parsed: Record = toml::from_str(std::str::from_utf8(&blob).unwrap()).unwrap();
        let recovered =
            pkg_sign::Signature::from_hex(&parsed.signature.as_ref().unwrap().value).unwrap();
        pkg_sign::verify_bytes(&pubk, &parsed.canonical_bytes(), &recovered)
            .expect("signature verifies");

        // Tampering with an input must invalidate the signature.
        let mut tampered = parsed;
        tampered.input[0].payload_sha256 = "TAMPERED".into();
        assert!(
            pkg_sign::verify_bytes(&pubk, &tampered.canonical_bytes(), &recovered).is_err(),
            "tampering with an input must break verification"
        );
    }

    #[test]
    fn repo_label_maps_origin_to_its_chain_name_else_question_mark() {
        let a = std::path::Path::new("/repo/stage0");
        let b = std::path::Path::new("/repo/stage-dev");
        let labels = [(a, "stage0"), (b, "stage-dev")];
        assert_eq!(repo_label(b, &labels), "stage-dev");
        assert_eq!(repo_label(a, &labels), "stage0");
        assert_eq!(repo_label(std::path::Path::new("/repo/other"), &labels), "?");
    }

    #[test]
    fn enumerate_stage_repo_pkgs_lists_pairs_sorted_and_skips_stray_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // m4/doc is build-irrelevant and must be filtered from the
        // wholesale floor; bin/dev survive, sorted across names.
        for (name, sub) in [("m4", "bin"), ("m4", "dev"), ("m4", "doc"), ("bzip2", "bin")] {
            let meta = repo_layout::pkgs_path(root, name, sub, "1.0", 1, "x86_64");
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        // A stray file directly under pkgs/ must be skipped, not enumerated.
        std::fs::write(root.join("pkgs").join("README"), "ignore me").unwrap();

        assert_eq!(
            enumerate_stage_repo_pkgs(&[root]).unwrap(),
            vec![
                "bzip2/bin".to_string(),
                "m4/bin".to_string(),
                "m4/dev".to_string(),
            ]
        );
    }

    fn seed_meta(root: &Path, name: &str, sub: &str) {
        let meta = repo_layout::pkgs_path(root, name, sub, "1.0", 1, "x86_64");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
    }

    #[test]
    fn host_subpkg_admits_run_bits_and_rejects_dev_and_payload() {
        for keep in ["bin", "data", "lib", "main"] {
            assert!(host_subpkg(keep), "{keep} is needed-host");
        }
        for drop in [
            "dev", "man", "info", "doc", "debug", "debugsrc", "source", "mod", "lang",
        ] {
            assert!(!host_subpkg(drop), "{drop} is not needed-host");
        }
    }

    #[test]
    fn resolve_floor_install_empty_base_is_wholesale_with_dev() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (n, s) in [("gcc", "bin"), ("gcc", "dev"), ("zlib", "lib"), ("zlib", "dev")] {
            seed_meta(root, n, s);
        }
        // No curated base -> wholesale floor keeps dev (needed-build).
        assert_eq!(
            resolve_floor_install(&[root], &[]).unwrap(),
            vec!["gcc/bin", "gcc/dev", "zlib/dev", "zlib/lib"]
        );
    }

    #[test]
    fn resolve_floor_install_base_is_host_only_with_explicit_dev_optin() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (n, s) in [
            ("glibc", "lib"),
            ("glibc", "dev"),
            ("glibc", "data"),
            ("gcc", "bin"),
            ("gcc", "dev"),
            ("gzip", "bin"),
            ("gzip", "man"),
        ] {
            seed_meta(root, n, s);
        }
        // Bare names -> host subpkgs only (no dev, no man). Explicit
        // glibc/dev + gcc/dev opt the compile bits in; a bogus explicit
        // spec is skipped, not fatal.
        let base: Vec<String> = ["glibc", "glibc/dev", "gcc", "gcc/dev", "gzip", "gcc/nope"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            resolve_floor_install(&[root], &base).unwrap(),
            vec![
                "gcc/bin",
                "gcc/dev",
                "glibc/data",
                "glibc/dev",
                "glibc/lib",
                "gzip/bin",
            ]
        );
    }

    #[test]
    fn resolve_floor_install_bare_name_absent_from_buildroot_is_skipped_not_fatal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (n, s) in [("glibc", "lib"), ("glibc", "dev")] {
            seed_meta(root, n, s);
        }
        // `ripgrep` isn't in the buildroot at all, and `docbook` carries
        // only a build-irrelevant subpkg -- both resolve to zero host
        // specs. They no-op (with a stderr warning) rather than aborting
        // the floor; the present name still resolves.
        seed_meta(root, "docbook", "doc");
        let base: Vec<String> = ["glibc", "ripgrep", "docbook"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            resolve_floor_install(&[root], &base).unwrap(),
            vec!["glibc/lib"]
        );
    }

    #[test]
    fn resolve_floor_install_falls_through_the_floor_chain() {
        // The federated-consumer shape that broke every build: the
        // buildroot repo (`Common`) is a partial upper layer carrying none
        // of the toolchain, which lives in `Base` under it. Resolving
        // against `Common` alone yields an empty floor; the chain resolves
        // each entry from the nearest member that carries it.
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("Common");
        let lower = tmp.path().join("Base");
        seed_meta(&lower, "glibc", "lib");
        seed_meta(&lower, "glibc", "dev");
        seed_meta(&lower, "gcc", "bin");
        seed_meta(&upper, "cairo", "lib");
        let base: Vec<String> = ["glibc", "glibc/dev", "gcc", "cairo"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        assert!(
            resolve_floor_install(&[&upper], &base).unwrap() == vec!["cairo/lib"],
            "the upper layer alone carries only its own packages"
        );
        assert_eq!(
            resolve_floor_install(&[&upper, &lower], &base).unwrap(),
            vec!["cairo/lib", "gcc/bin", "glibc/dev", "glibc/lib"],
            "the chain resolves the toolchain from the lower layer"
        );
    }

    #[test]
    fn resolve_floor_install_wholesale_unions_the_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("Common");
        let lower = tmp.path().join("Base");
        seed_meta(&upper, "cairo", "lib");
        seed_meta(&upper, "zlib", "lib");
        seed_meta(&lower, "zlib", "lib");
        seed_meta(&lower, "glibc", "lib");
        seed_meta(&lower, "glibc", "doc");

        // Union of the chain's NAMES (each one's subpkgs from its owning
        // member), deduped, build-irrelevant subpkgs dropped.
        assert_eq!(
            resolve_floor_install(&[&upper, &lower], &[]).unwrap(),
            vec!["cairo/lib", "glibc/lib", "zlib/lib"]
        );
    }

    #[test]
    fn resolve_floor_install_lower_member_without_pkgs_dir_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("Common");
        let absent = tmp.path().join("NotSyncedYet");
        seed_meta(&upper, "cairo", "lib");
        // A federated floor whose mirror has not synced yet has no pkgs/;
        // it contributes nothing rather than aborting the assembly.
        assert_eq!(
            resolve_floor_install(&[&upper, &absent], &[]).unwrap(),
            vec!["cairo/lib"]
        );
    }

    #[test]
    fn point_build_symlink_creates_and_repoints_the_link() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("build");
        let t1 = tmp.path().join("build-1");
        let t2 = tmp.path().join("build-2");
        std::fs::create_dir_all(&t1).unwrap();
        std::fs::create_dir_all(&t2).unwrap();

        point_build_symlink(&link, &t1).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), t1);
        // Re-point atomically onto the second target.
        point_build_symlink(&link, &t2).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), t2);
    }

    // ---- inherited .pc Requires edge ----

    #[test]
    fn inherited_pkgconfig_reqs_harvests_declared_dep_pc_requires() {
        use pkg_format::Capability;
        // The real case: gdk-pixbuf-2.0.pc Requires libjpeg and libtiff-4
        // after r10 enabled those loaders. A recipe naming gdk-pixbuf gets
        // both without restating them.
        let gdk = manifest_with_deps(
            "gdk-pixbuf",
            "dev",
            "2.42.12",
            10,
            &[
                (Capability::pkgconfig("libjpeg"), ""),
                (Capability::pkgconfig("libtiff-4"), ""),
                (Capability::pkgconfig("glib-2.0"), ""),
            ],
            &[Capability::pkgconfig("gdk-pixbuf-2.0")],
        );
        // glib-2.0 is already staged, so only the two genuinely missing
        // modules are asked for.
        let glib = manifest_with_deps(
            "glib",
            "dev",
            "2.88.3",
            1,
            &[],
            &[Capability::pkgconfig("glib-2.0")],
        );
        let staged = vec![gdk.clone(), glib];
        assert_eq!(
            inherited_pkgconfig_reqs(&[gdk], &staged),
            vec![
                "pkgconfig:libjpeg".to_string(),
                "pkgconfig:libtiff-4".to_string()
            ]
        );
    }

    #[test]
    fn inherited_pkgconfig_reqs_is_empty_when_every_module_is_staged() {
        use pkg_format::Capability;
        // The overwhelmingly common case -- the recipe already names what its
        // deps' .pc files Require, so the SysBuild pass stays skipped and the
        // build resolves exactly as it did before this edge existed.
        let secret = manifest_with_deps(
            "libsecret",
            "dev",
            "0.21.7",
            1,
            &[(Capability::pkgconfig("libgcrypt"), "")],
            &[Capability::pkgconfig("libsecret-1")],
        );
        let gcrypt = manifest_with_deps(
            "libgcrypt",
            "dev",
            "1.11.0",
            1,
            &[],
            &[Capability::pkgconfig("libgcrypt")],
        );
        let staged = vec![secret.clone(), gcrypt];
        assert!(inherited_pkgconfig_reqs(&[secret], &staged).is_empty());
    }

    #[test]
    fn inherited_pkgconfig_reqs_ignores_injected_tool_requires() {
        use pkg_format::Capability;
        // The elfutils/dev -> pkgconfig:liblzma wedge. elfutils is injected as
        // the strip toolchain, never declared, so it is absent from `declared`
        // and its .pc chain must not be dragged into the compile sysroot --
        // the leak ResolveMode::Build exists to prevent.
        let elfutils = manifest_with_deps(
            "elfutils",
            "dev",
            "0.195",
            12,
            &[(Capability::pkgconfig("liblzma"), "")],
            &[Capability::pkgconfig("libelf")],
        );
        // Staged (injected tool), but NOT declared.
        assert!(inherited_pkgconfig_reqs(&[], &[elfutils]).is_empty());
    }

    /// The dev pass stages `genuine_deps` + the injected strip toolchain in one
    /// go, so the caller has to put the toolchain back out of `declared`. It did
    /// not, and every base build wedged once elfutils 0.196-1 reached the floor.
    /// The test above only ever proved the callee behaves given a correct
    /// `declared`; these cover the split itself.
    #[test]
    fn dev_pass_declared_drops_the_injected_strip_toolchain() {
        use pkg_format::Capability;
        let elfutils = manifest_with_deps(
            "elfutils",
            "dev",
            "0.196",
            1,
            &[(Capability::pkgconfig("liblzma"), "")],
            &[Capability::pkgconfig("libelf")],
        );
        let gmp = manifest_with_deps("gmp", "dev", "6.3.0", 1, &[], &[Capability::pkgconfig("gmp")]);
        let staged = vec![elfutils, gmp.clone()];
        // coreutils: declares openssl + gmp, never elfutils.
        let genuine = vec!["openssl".to_string(), "gmp".to_string()];
        let declared =
            dev_pass_declared(&staged, &genuine, autobuilder_core::StripPolicy::Separate);
        assert_eq!(
            declared.iter().map(|m| m.package.name.as_str()).collect::<Vec<_>>(),
            vec!["gmp"],
        );
        // The wedge itself: liblzma must not be harvested from the injected copy.
        assert!(inherited_pkgconfig_reqs(&declared, &staged).is_empty());
        // ... and it very much would be without the filter.
        assert_eq!(
            inherited_pkgconfig_reqs(&staged, &[gmp]),
            vec!["pkgconfig:liblzma".to_string()],
        );
    }

    #[test]
    fn dev_pass_declared_keeps_elfutils_when_the_recipe_names_it() {
        use pkg_format::Capability;
        let elfutils = manifest_with_deps(
            "elfutils",
            "dev",
            "0.196",
            1,
            &[(Capability::pkgconfig("liblzma"), "")],
            &[Capability::pkgconfig("libelf")],
        );
        let staged = vec![elfutils];
        // elfutils' own recipe declares xz; a consumer naming elfutils is
        // asking for its .pc chain and must keep getting it.
        let genuine = vec!["elfutils".to_string()];
        let declared =
            dev_pass_declared(&staged, &genuine, autobuilder_core::StripPolicy::Separate);
        assert_eq!(declared.len(), 1);
        assert_eq!(
            inherited_pkgconfig_reqs(&declared, &declared),
            vec!["pkgconfig:liblzma".to_string()],
        );
    }

    #[test]
    fn dev_pass_declared_is_a_passthrough_when_strip_is_off() {
        use pkg_format::Capability;
        // Strip off means nothing was injected, so anything staged under the
        // name is there because the recipe asked for it.
        let elfutils = manifest_with_deps(
            "elfutils",
            "dev",
            "0.196",
            1,
            &[(Capability::pkgconfig("liblzma"), "")],
            &[Capability::pkgconfig("libelf")],
        );
        let staged = vec![elfutils];
        let declared = dev_pass_declared(&staged, &[], autobuilder_core::StripPolicy::Off);
        assert_eq!(declared.len(), 1);
    }

    #[test]
    fn inherited_pkgconfig_reqs_ignores_non_pkgconfig_namespaces() {
        use pkg_format::Capability;
        // Only the pkgconfig namespace is inherited. soname and package
        // edges are already closed by the runtime-requires pass.
        let m = manifest_with_deps(
            "cairo",
            "dev",
            "1.18.4",
            1,
            &[
                (Capability::soname("libz.so.1"), ""),
                (Capability::package("cairo/lib"), ""),
                (Capability::pkgconfig("pixman-1"), ""),
            ],
            &[Capability::pkgconfig("cairo")],
        );
        let staged = vec![m.clone()];
        assert_eq!(
            inherited_pkgconfig_reqs(std::slice::from_ref(&m), &staged),
            vec!["pkgconfig:pixman-1".to_string()]
        );
    }

    #[test]
    fn inherited_pkgconfig_reqs_dedups_across_declared_deps() {
        use pkg_format::Capability;
        // Two declared deps both Require glib-2.0; the goal names it once.
        let a = manifest_with_deps(
            "libnotify",
            "dev",
            "0.8.6",
            1,
            &[(Capability::pkgconfig("glib-2.0"), "")],
            &[Capability::pkgconfig("libnotify")],
        );
        let b = manifest_with_deps(
            "libsecret",
            "dev",
            "0.21.7",
            1,
            &[(Capability::pkgconfig("glib-2.0"), "")],
            &[Capability::pkgconfig("libsecret-1")],
        );
        let staged = vec![a.clone(), b.clone()];
        assert_eq!(
            inherited_pkgconfig_reqs(&[a, b], &staged),
            vec!["pkgconfig:glib-2.0".to_string()]
        );
    }

    // ---- -sys pkgconfig SysBuild pass ----

    #[test]
    fn is_pkgconfig_dep_matches_only_the_namespace() {
        assert!(is_pkgconfig_dep("pkgconfig:glib-2.0"));
        assert!(!is_pkgconfig_dep("glib2-devel"));
        assert!(!is_pkgconfig_dep("rust-libc"));
    }

    #[test]
    fn sysbuild_stages_the_pkgconfig_pc_chain() {
        use pkg_format::Capability;
        // glib-sys wants pkgconfig:glib-2.0. glib2/dev provides it and its
        // glib-2.0.pc Requires libpcre2 -- a transitive .pc edge honored only
        // in SysBuild. Both the provider and its chain must land.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let glib2 = manifest_with_deps(
            "glib2",
            "dev",
            "2.80.0",
            1,
            &[(Capability::pkgconfig("libpcre2"), "")],
            &[Capability::pkgconfig("glib-2.0")],
        );
        let pcre2 = manifest_with_deps(
            "pcre2",
            "dev",
            "10.44",
            1,
            &[],
            &[Capability::pkgconfig("libpcre2")],
        );
        for m in [&glib2, &pcre2] {
            seed_manifest(repo, m);
        }
        let pins: BTreeMap<String, (String, u32)> = [
            ("glib2".to_string(), ("2.80.0".to_string(), 1)),
            ("pcre2".to_string(), ("10.44".to_string(), 1)),
        ]
        .into_iter()
        .collect();
        let staged: Vec<pkg_format::Manifest> = vec![];
        let chain: Vec<&Path> = vec![repo];
        let reqs = vec!["pkgconfig:glib-2.0".to_string()];
        let specs = sysbuild_pkgconfig_specs(&staged, &reqs, &chain, &pins, false).unwrap();
        assert_eq!(specs, vec!["glib2/dev".to_string(), "pcre2/dev".to_string()]);
    }

    #[test]
    fn sysbuild_does_not_follow_injected_tool_pkgconfig_require() {
        use pkg_format::Capability;
        // The wedge the Build mode was designed to avoid: elfutils/dev is an
        // already-staged injected tool whose .pc Requires liblzma. It lives in
        // `staged` (state), not the goal, so SysBuild must NOT follow its
        // pkgconfig require -- lzma/dev is never pulled. Only the target's own
        // glib-2.0 resolves.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let glib2 = manifest_with_deps(
            "glib2",
            "dev",
            "2.80.0",
            1,
            &[],
            &[Capability::pkgconfig("glib-2.0")],
        );
        let elfutils = manifest_with_deps(
            "elfutils",
            "dev",
            "0.191",
            1,
            &[(Capability::pkgconfig("liblzma"), "")],
            &[Capability::pkgconfig("libelf")],
        );
        let lzma = manifest_with_deps(
            "lzma",
            "dev",
            "5.6.2",
            1,
            &[],
            &[Capability::pkgconfig("liblzma")],
        );
        // glib2 + lzma are candidates in the repo; elfutils is only in state.
        for m in [&glib2, &lzma] {
            seed_manifest(repo, m);
        }
        let pins: BTreeMap<String, (String, u32)> = [
            ("glib2".to_string(), ("2.80.0".to_string(), 1)),
            ("lzma".to_string(), ("5.6.2".to_string(), 1)),
        ]
        .into_iter()
        .collect();
        let staged = vec![elfutils.clone()];
        let chain: Vec<&Path> = vec![repo];
        let reqs = vec!["pkgconfig:glib-2.0".to_string()];
        let specs = sysbuild_pkgconfig_specs(&staged, &reqs, &chain, &pins, false).unwrap();
        assert_eq!(specs, vec!["glib2/dev".to_string()]);
    }

    #[test]
    fn sysbuild_skips_a_provider_already_staged() {
        use pkg_format::Capability;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let glib2 = manifest_with_deps(
            "glib2",
            "dev",
            "2.80.0",
            1,
            &[],
            &[Capability::pkgconfig("glib-2.0")],
        );
        seed_manifest(repo, &glib2);
        let pins: BTreeMap<String, (String, u32)> =
            [("glib2".to_string(), ("2.80.0".to_string(), 1))].into_iter().collect();
        // Already staged (floor) -> the require is satisfied by state.
        let staged = vec![glib2.clone()];
        let chain: Vec<&Path> = vec![repo];
        let reqs = vec!["pkgconfig:glib-2.0".to_string()];
        let specs = sysbuild_pkgconfig_specs(&staged, &reqs, &chain, &pins, false).unwrap();
        assert!(specs.is_empty(), "already-staged provider must not restage: {specs:?}");
    }

    #[test]
    fn sysbuild_empty_reqs_is_a_noop() {
        let specs =
            sysbuild_pkgconfig_specs(&[], &[], &[], &BTreeMap::new(), false).unwrap();
        assert!(specs.is_empty());
    }

    // ---- runtime-requires closure pass ----

    fn manifest_with_deps(
        name: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        requires: &[(pkg_format::Capability, &str)],
        provides: &[pkg_format::Capability],
    ) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: requires
                    .iter()
                    .map(|(c, v)| (c.clone(), v.to_string()))
                    .collect(),
                provides: provides
                    .iter()
                    .map(|c| (c.clone(), ProvideAttrs::default()))
                    .collect(),
                conflicts: Default::default(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn seed_manifest(root: &Path, m: &pkg_format::Manifest) {
        let meta = repo_layout::pkgs_path(
            root,
            &m.package.name,
            &m.package.subpkg,
            &m.package.version,
            m.package.release as u64,
            &m.package.arch,
        );
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, pkg_format::write(m)).unwrap();
    }

    #[test]
    fn runtime_closure_pulls_transitive_package_and_soname_deps() {
        use pkg_format::Capability;
        // The dejagnu incident: a host_only tool whose runtime deps leave
        // the floor. dejagnu/bin -> package:expect/bin -> soname:libtcl ->
        // tcl/lib. None of expect/tcl are in the floor, so the closure must
        // surface both -- transitively, across a package edge then a soname.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let dejagnu = manifest_with_deps(
            "dejagnu",
            "bin",
            "1.6.3",
            2,
            &[(Capability::package("expect/bin"), "")],
            &[],
        );
        let expect = manifest_with_deps(
            "expect",
            "bin",
            "5.45.4",
            6,
            &[(Capability::soname("libtcl8.6.so"), "")],
            &[],
        );
        let tcl = manifest_with_deps(
            "tcl",
            "lib",
            "8.6.18",
            8,
            &[],
            &[Capability::soname("libtcl8.6.so")],
        );
        for m in [&dejagnu, &expect, &tcl] {
            seed_manifest(repo, m);
        }

        let pins: BTreeMap<String, (String, u32)> = [
            ("dejagnu".to_string(), ("1.6.3".to_string(), 2)),
            ("expect".to_string(), ("5.45.4".to_string(), 6)),
            ("tcl".to_string(), ("8.6.18".to_string(), 8)),
        ]
        .into_iter()
        .collect();

        // Staged so far: only the seed (dejagnu/bin), as the host_only pass
        // would leave it. expect + tcl are absent -> must be pulled.
        let staged = vec![dejagnu.clone()];
        let seeds = vec![installed("dejagnu", "bin", "1.6.3", 2)];
        let chain: Vec<&Path> = vec![repo];

        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap();
        assert_eq!(specs, vec!["expect/bin".to_string(), "tcl/lib".to_string()]);
    }

    #[test]
    fn runtime_closure_skips_deps_already_in_the_floor() {
        use pkg_format::Capability;
        // A soname the floor already provides must NOT be restaged: the
        // resolver's state satisfies it. Only the genuinely-missing edge
        // (expect/bin) comes back.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let dejagnu = manifest_with_deps(
            "dejagnu",
            "bin",
            "1.6.3",
            2,
            &[
                (Capability::package("expect/bin"), ""),
                (Capability::soname("libc.so.6"), ""),
            ],
            &[],
        );
        let expect = manifest_with_deps("expect", "bin", "5.45.4", 6, &[], &[]);
        // glibc/lib is the floor provider of libc.so.6 -- staged, not pinned
        // as a build dep, so it lives only in state.
        let glibc = manifest_with_deps(
            "glibc",
            "lib",
            "2.42",
            1,
            &[],
            &[Capability::soname("libc.so.6")],
        );
        for m in [&dejagnu, &expect] {
            seed_manifest(repo, m);
        }

        let pins: BTreeMap<String, (String, u32)> = [
            ("dejagnu".to_string(), ("1.6.3".to_string(), 2)),
            ("expect".to_string(), ("5.45.4".to_string(), 6)),
        ]
        .into_iter()
        .collect();

        let staged = vec![dejagnu.clone(), glibc.clone()];
        let seeds = vec![installed("dejagnu", "bin", "1.6.3", 2)];
        let chain: Vec<&Path> = vec![repo];

        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap();
        assert_eq!(specs, vec!["expect/bin".to_string()]);
    }

    #[test]
    fn runtime_closure_resolves_transitive_dep_not_pinned_by_closure() {
        use pkg_format::Capability;
        // The cairo -> libX11 incident: cairo is a pinned direct build_dep
        // of this closure, but cairo's OWN soname Requires (libX11.so.6)
        // names a pre-existing base/common overlay package that is not
        // itself a build_dep of anything in the closure, so it never gets
        // a pins.toml entry. libX11 is genuinely published in the repo, as
        // the sole (version, release) build on disk -- the closure must
        // still find it (via `sole_unpinned_nvr`'s single-candidate rule,
        // never a newest-build comparison), not fail with "no installed or
        // candidate package provides".
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let cairo = manifest_with_deps(
            "cairo",
            "lib",
            "1.18.4",
            3,
            &[(Capability::soname("libX11.so.6"), ">=4.0")],
            &[],
        );
        let libx11 = manifest_with_deps(
            "libX11",
            "lib",
            "1.8.7",
            1,
            &[],
            &[Capability::soname("libX11.so.6")],
        );
        for m in [&cairo, &libx11] {
            seed_manifest(repo, m);
        }

        // Only cairo is pinned -- libX11 is not a closure member.
        let pins: BTreeMap<String, (String, u32)> =
            [("cairo".to_string(), ("1.18.4".to_string(), 3))].into_iter().collect();

        let staged = vec![cairo.clone()];
        let seeds = vec![installed("cairo", "lib", "1.18.4", 3)];
        let chain: Vec<&Path> = vec![repo];

        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap();
        assert_eq!(specs, vec!["libX11/lib".to_string()]);
    }

    #[test]
    fn runtime_closure_refuses_to_guess_an_ambiguous_unpinned_transitive_dep() {
        use pkg_format::Capability;
        // Unlike the sole-build cairo/libX11 case above: two coexisting
        // builds of an unpinned transitive dep (the openssl 4.0.1/3.5.6
        // shape, but for a name with no pin anywhere to disambiguate) must
        // NOT be resolved by picking the higher one. "Current" is a named
        // pointer, never a computed maximum (docs/design/downgrades.md).
        // The closure should surface this as a missing provider, the same
        // loud failure as a name published nowhere at all -- never a
        // silent guess.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let cairo = manifest_with_deps(
            "cairo",
            "lib",
            "1.18.4",
            3,
            &[(Capability::soname("libX11.so.6"), ">=4.0")],
            &[],
        );
        seed_manifest(repo, &cairo);
        // Two distinct (version, release) builds of libX11, neither pinned.
        for (v, r) in [("1.8.6", 3u32), ("1.8.7", 1u32)] {
            let m = manifest_with_deps(
                "libX11",
                "lib",
                v,
                r,
                &[],
                &[Capability::soname("libX11.so.6")],
            );
            seed_manifest(repo, &m);
        }

        let pins: BTreeMap<String, (String, u32)> =
            [("cairo".to_string(), ("1.18.4".to_string(), 3))].into_iter().collect();
        let staged = vec![cairo.clone()];
        let seeds = vec![installed("cairo", "lib", "1.18.4", 3)];
        let chain: Vec<&Path> = vec![repo];

        let err = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap_err();
        assert!(
            matches!(&err, Error::Publish { message } if message.contains("runtime-requires closure")),
            "got {err:?}"
        );
    }

    #[test]
    fn runtime_closure_empty_seed_is_noop() {
        let pins = BTreeMap::new();
        let specs = runtime_closure_specs(&[], &[], &[], &pins, false).unwrap();
        assert!(specs.is_empty());
    }

    #[test]
    fn runtime_closure_missing_provider_is_a_loud_error() {
        use pkg_format::Capability;
        // dejagnu needs expect/bin but it is not in the pinned snapshot: the
        // closure must fail loudly, never silently drop the dep the way the
        // pre-fix flat install did.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let dejagnu = manifest_with_deps(
            "dejagnu",
            "bin",
            "1.6.3",
            2,
            &[(Capability::package("expect/bin"), "")],
            &[],
        );
        seed_manifest(repo, &dejagnu);
        let pins: BTreeMap<String, (String, u32)> =
            [("dejagnu".to_string(), ("1.6.3".to_string(), 2))].into_iter().collect();
        let staged = vec![dejagnu.clone()];
        let seeds = vec![installed("dejagnu", "bin", "1.6.3", 2)];
        let chain: Vec<&Path> = vec![repo];

        let err = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap_err();
        assert!(
            matches!(&err, Error::Publish { message } if message.contains("runtime-requires closure")),
            "got {err:?}"
        );
    }

    /// Schema 7: the compiled-in default is pinned and published like any other
    /// policy. Schema 6 recorded nothing here, leaning on `builder_version` to
    /// name a tree the text could be recovered from; that is not a promise a
    /// `-dirty` builder can keep, and the default's flag *order* moves between
    /// versions, which alone changes `DW_AT_producer`.
    #[test]
    fn the_builtin_policy_is_pinned_and_published_like_any_other() {
        let builtin = autobuilder_core::ProbePolicy::builtin();
        let mut seen: Option<(String, Vec<u8>)> = None;
        let sha = super::pin_probe_policy(builtin, |s, b| {
            seen = Some((s.to_string(), b.to_vec()));
            Ok(())
        });
        let (pub_sha, bytes) = seen.expect("the builtin is published, not skipped");
        assert_eq!(sha, builtin.fingerprint());
        assert_eq!(pub_sha, sha);
        assert_eq!(
            bytes,
            builtin.source_text().as_bytes(),
            "the stored blob is the builtin policy verbatim"
        );
    }

    /// The pin is what a verifier matches against its own builtin to decide
    /// whether it needs the blob, so it has to be the fingerprint of the text
    /// -- not a marker meaning "default".
    #[test]
    fn the_builtin_pin_is_the_fingerprint_a_verifier_can_match() {
        let sha = super::pin_probe_policy(autobuilder_core::ProbePolicy::builtin(), |_, _| Ok(()));
        assert!(!sha.is_empty(), "schema 7 never records an empty policy pin");
        assert_eq!(sha, autobuilder_core::ProbePolicy::builtin().fingerprint());
    }

    #[test]
    fn a_custom_policy_publishes_its_own_bytes_under_its_fingerprint() {
        let text = "schema_version = 1\norder = []\n[tuning]\njobs = 9\n";
        let policy = autobuilder_core::ProbePolicy::parse(text)
            .expect("a minimal policy parses");
        let mut seen: Option<(String, Vec<u8>)> = None;
        let sha = super::pin_probe_policy(&policy, |s, b| {
            seen = Some((s.to_string(), b.to_vec()));
            Ok(())
        });
        let (pub_sha, bytes) = seen.expect("a non-builtin policy is published");
        assert_eq!(sha, policy.fingerprint());
        assert_eq!(pub_sha, sha);
        assert_eq!(bytes, text.as_bytes(), "the stored blob is the policy verbatim");
    }

    /// The asymmetry with the recipe bundle: a failed publish must still pin
    /// the sha. Recording empty would assert "built on the default", which is
    /// false -- an incomplete store beats a wrong record.
    #[test]
    fn a_failed_publish_still_pins_the_sha() {
        let text = "schema_version = 1\norder = []\n[tuning]\njobs = 9\n";
        let policy = autobuilder_core::ProbePolicy::parse(text).unwrap();
        let sha = super::pin_probe_policy(&policy, |_, _| {
            Err(crate::Error::Publish {
                message: "disk full".into(),
            })
        });
        assert_eq!(sha, policy.fingerprint());
        assert!(!sha.is_empty());
    }

    /// Build the gcc wedge: a consumer needing `libgcc_s.so.1`, and a floor
    /// gcc that provides it at a release BELOW the pin. Returns
    /// (repo tempdir, staged, seeds, pins).
    #[allow(clippy::type_complexity)]
    fn bumped_pin_fixture(
        floor_release: u32,
        pin_release: u32,
        extra_gcc: Option<u32>,
    ) -> (
        tempfile::TempDir,
        Vec<pkg_format::Manifest>,
        Vec<pkg_sysroot::InstalledPackage>,
        BTreeMap<String, (String, u32)>,
    ) {
        use pkg_format::Capability;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let gettext = manifest_with_deps(
            "gettext",
            "lib",
            "0.26",
            3,
            &[(Capability::soname("libgcc_s.so.1"), "")],
            &[],
        );
        let gcc = manifest_with_deps(
            "gcc",
            "lib",
            "16.2.0",
            floor_release,
            &[],
            &[Capability::soname("libgcc_s.so.1")],
        );
        seed_manifest(repo, &gettext);
        seed_manifest(repo, &gcc);
        if let Some(r) = extra_gcc {
            let other = manifest_with_deps(
                "gcc",
                "lib",
                "16.2.0",
                r,
                &[],
                &[Capability::soname("libgcc_s.so.1")],
            );
            seed_manifest(repo, &other);
        }
        let pins: BTreeMap<String, (String, u32)> = [
            ("gettext".to_string(), ("0.26".to_string(), 3)),
            ("gcc".to_string(), ("16.2.0".to_string(), pin_release)),
        ]
        .into_iter()
        .collect();
        let staged = vec![gettext.clone()];
        let seeds = vec![installed("gettext", "lib", "0.26", 3)];
        (tmp, staged, seeds, pins)
    }

    /// The buildroot-wave wedge. A canonical round pins every build-dep at its
    /// recipe N-V-R, and the release bump that starts the wave moves those pins
    /// ahead of what the floor has built. Under HARD pins the bumped name drops
    /// out of the candidate index entirely -- not "an older build is available"
    /// but no candidate at all -- so a consumer fails even though the floor
    /// carries a provider. This is what stalled Buildroot-6.1: gcc pinned
    /// 16.2.0-4, floor had 16.2.0-2, and every recipe needing libgcc_s.so.1
    /// blocked.
    #[test]
    fn a_bumped_but_unbuilt_pin_wedges_under_hard_pins() {
        let (tmp, staged, seeds, pins) = bumped_pin_fixture(2, 4, None);
        let chain: Vec<&Path> = vec![tmp.path()];
        let err = runtime_closure_specs(&staged, &seeds, &chain, &pins, false).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("libgcc_s.so.1"), "hard pin must still fail loudly: {msg}");
    }

    /// Same inputs, SOFT pins (a canonical/bootstrap build): the unbacked pin
    /// falls through to the unpinned arm and resolves against the floor build,
    /// so the round keeps moving and gcc rebuilds at its own pace.
    #[test]
    fn a_bumped_but_unbuilt_pin_falls_back_under_soft_pins() {
        let (tmp, staged, seeds, pins) = bumped_pin_fixture(2, 4, None);
        let chain: Vec<&Path> = vec![tmp.path()];
        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, true).unwrap();
        assert_eq!(specs, vec!["gcc/lib".to_string()]);
    }

    /// A soft miss falls back to max-over-available, not to a never-guess
    /// rule: docs/design/closure-resolution.md "Hard vs soft pins" specifies
    /// max, because a soft pin names a build that is expected to exist and is
    /// merely not built yet. With -2 and -3 on disk and the pin at -4, the
    /// fallback takes -3.
    #[test]
    fn soft_fallback_takes_max_over_available() {
        let (tmp, staged, seeds, pins) = bumped_pin_fixture(2, 4, Some(3));
        let chain: Vec<&Path> = vec![tmp.path()];
        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, true).unwrap();
        assert_eq!(specs, vec!["gcc/lib".to_string()]);
        // ...and it is the newest build that got indexed, not the older one.
        let index = build_pinned_candidate_index(&chain, &pins, true).unwrap();
        let picked: Vec<u32> = index
            .candidates(&pkg_resolve::PackageId::new("gcc".to_string(), "lib".to_string()))
            .iter()
            .map(|m| m.package.release)
            .collect();
        assert_eq!(picked, vec![3], "max-over-available, not the lower build");
    }

    /// A backed pin still wins under soft pins even when a HIGHER build is
    /// sitting next to it: "a named build that *is* present is still selected
    /// over any higher one" (docs/design/closure-resolution.md). The fallback
    /// covers only the unbacked case and must never shadow a present pin.
    #[test]
    fn soft_pins_never_let_a_higher_build_shadow_a_backed_pin() {
        // On disk: gcc -4 (the pin, backed) and gcc -5 (higher). Pin must win.
        let (tmp, staged, seeds, pins) = bumped_pin_fixture(4, 4, Some(5));
        let chain: Vec<&Path> = vec![tmp.path()];
        let specs = runtime_closure_specs(&staged, &seeds, &chain, &pins, true).unwrap();
        assert_eq!(specs, vec!["gcc/lib".to_string()]);
        let index = build_pinned_candidate_index(&chain, &pins, true).unwrap();
        let picked: Vec<u32> = index
            .candidates(&pkg_resolve::PackageId::new("gcc".to_string(), "lib".to_string()))
            .iter()
            .map(|m| m.package.release)
            .collect();
        assert_eq!(picked, vec![4], "backed pin must not be shadowed by the higher build");
    }

    /// The pkgconfig SysBuild pass shares the same index builder and must get
    /// the same treatment -- it wedged on the identical cause.
    #[test]
    fn sysbuild_pkgconfig_also_honors_a_soft_pin_fallback() {
        use pkg_format::Capability;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let zlib_dev = manifest_with_deps(
            "zlib",
            "dev",
            "1.3.2",
            14,
            &[],
            &[Capability::pkgconfig("zlib")],
        );
        seed_manifest(repo, &zlib_dev);
        // Pin zlib one release ahead of what is built -- the wave bump.
        let pins: BTreeMap<String, (String, u32)> =
            [("zlib".to_string(), ("1.3.2".to_string(), 15))].into_iter().collect();
        let chain: Vec<&Path> = vec![repo];
        let reqs = vec!["pkgconfig:zlib".to_string()];

        let err = sysbuild_pkgconfig_specs(&[], &reqs, &chain, &pins, false).unwrap_err();
        assert!(format!("{err}").contains("zlib"), "hard pin still strict");

        let specs = sysbuild_pkgconfig_specs(&[], &reqs, &chain, &pins, true).unwrap();
        assert!(specs.contains(&"zlib/dev".to_string()), "soft pin resolves: {specs:?}");
    }
}
