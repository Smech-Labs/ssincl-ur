//! Per-job worker pipeline body.
//!
//! Invoked by the [`worker`] subcommand for each per-recipe job a
//! [`SubprocessWorkerHarness`] spawns.
//!
//! With `worker_run_pipeline = true` (the default) the worker runs
//! [`autobuilder_core::run`] with the [`default_probes`] set,
//! repeats the build in a fresh work_root as the reproducibility gate
//! ([`Error::ReproGate`] before publish), signs, and hands each emitted
//! (manifest, payload) pair to the [`FilesystemPublisher`]. A build that
//! emits no artefacts is an error. `worker_run_pipeline = false` fails
//! every build job without building or publishing anything.
//!
//! [`worker`]: crate::main
//! [`SubprocessWorkerHarness`]: crate::worker_subprocess::SubprocessWorkerHarness
//! [`FilesystemPublisher`]: crate::publisher_fs::FilesystemPublisher

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use autobuilder_api::{ArtifactRef, JobEvent, JobId};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::clock::now_rfc3339;
use crate::config::{RegistryConfig, StageRepoConfig, load_config};
use crate::publisher::StageRepoPublisher;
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

/// Run the build worker for one job and publish its artefacts. Takes a
/// layout so tests can run it against a re-rooted tree in-process.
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

    if !cfg.worker_run_pipeline {
        return Err(Error::ConfigInvalid {
            message: format!(
                "worker pipeline disabled (worker_run_pipeline = false); job {} not built",
                args.job_id
            ),
        });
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
    // The build's own registry alone: the membership of the repo's pointer. A
    // floor-chain name is resolvable here but never this repo's to advertise --
    // with it in, a recipe moved down to the floor kept its old N-V-R pinned
    // here forever, since that N-V-R is still in this repo's archive.
    let mut pointer_members: BTreeMap<String, (String, u32)> = BTreeMap::new();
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
                pointer_members.insert(name.as_str().to_string(), (r.version.clone(), r.release as u32));
            }
            canonical_pins.extend(pointer_members.clone());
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
        // No registry in the scratch path, so no pin cross-checks.
        Some(recipe_path) => autobuilder_deps::recipe_ref_from_dir(Path::new(recipe_path))
            .map_err(|e| Error::Publish {
                message: format!("scratch: {e}"),
            })?,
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

    // A run that produces 0 artefacts is a hard error: it almost always
    // means no probe matched the recipe's source tree.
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
        &pointer_members,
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
    Err(Error::Publish {
        message: format!(
            "no probe applied to {} source tree -- pipeline produced 0 artefacts. \
             The recipe needs a build-system marker that one of the registered \
             probes recognizes (Makefile, configure, CMakeLists.txt, meson.build, \
             Cargo.toml, etc.). See docs/components/autobuilder-probes.md.",
            recipe_ref.name.as_str()
        ),
    })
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
        .with_freshness(cfg.trust.freshness())
        .with_tuf_signers_from_configs(&cfg.stage_repos)?;
    Ok((publisher, canonical_stage_repo.clone()))
}

/// Run [`autobuilder_core::run`] for the job's recipe and publish the
/// result, returning the published artefacts.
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
    pointer_members: &BTreeMap<String, (String, u32)>,
    pins_soft: bool,
    consumed_repos: &[PathBuf],
    upstream_cache: &Path,
) -> Result<Vec<ArtifactRef>, Error> {
    let progress = JobProgress { store: Some(store), job: JobId::from(job_id) };
    let phase_start = |phase: &str| progress.phase_start(phase);
    let phase_end = |phase: &str, duration_s: u64| progress.phase_end(phase, duration_s);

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
    let (sysroot, closure_manifests, buildroot_inputs) = assemble_sysroot(&SysrootRequest {
        job_work: &job_work,
        cache_root: &cache_root,
        recipe,
        stage_repos,
        buildroot_name,
        overlay_name: &stage_cfg.name,
        closure_store,
        strip: WORKER_STRIP_POLICY,
        probe_tools: &probe_tools,
        floor_base: &buildroot_cfg.floor.base,
        pins: dep_pins,
        pins_soft,
        consumed_repos,
        upstream_cache,
        progress: &progress,
    })?;
    phase_end("sysroot", sysroot_started.elapsed().as_secs());
    let eu_strip_present = sysroot.join("usr/bin/eu-strip").exists();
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
    let phase_progress = |suffix: u8| {
        let started = std::cell::Cell::new(None::<Instant>);
        move |name: &str, b: autobuilder_core::PhaseBoundary| {
            let label = format!("{name}{suffix}");
            match b {
                autobuilder_core::PhaseBoundary::Start => {
                    started.set(Some(Instant::now()));
                    phase_start(&label);
                }
                autobuilder_core::PhaseBoundary::End => {
                    let secs = started.take().map(|t| t.elapsed().as_secs()).unwrap_or(0);
                    phase_end(&label, secs);
                }
            }
        }
    };
    let first_started = Instant::now();
    let on_phase_1 = phase_progress(1);
    let first = autobuilder_core::run_with_progress(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root: cache_root.clone(),
            scratch_base: Some(scratch_base.to_path_buf()),
            sysroot: Some(sysroot.clone()),
            identity_hint: identity_hint.clone(),
            closure_manifests: closure_manifests.clone(),
            strip: run_strip,
            license_reference_dir: license_reference_dir.map(Path::to_path_buf),
            seccomp,
            // Scan the built (name, version) against the OSV index, recording
            // a NeedsReview group and surfacing a warning. The hard block is
            // designer's promotion check, for a version change.
            cve_journal_path: cve_journal_path.clone(),
            debugsrc: None,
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

    if first.manifests.len() != first.payloads.len() {
        return Err(Error::Publish {
            message: format!(
                "build emitted {} manifest(s) but {} payload(s)",
                first.manifests.len(),
                first.payloads.len()
            ),
        });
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
    // but unpack + patches + build replay from scratch. Always-on;
    // a config flag to opt out lands when the doubled cost actually
    // bites.
    let second_target = job_work.join("build-2");
    std::fs::create_dir_all(&second_target).map_err(|e| Error::Publish {
        message: format!("mkdir {}: {e}", second_target.display()),
    })?;
    point_build_symlink(&build_link, &second_target)?;
    eprintln!("worker: starting reproducibility re-build");
    let second_started = Instant::now();
    let on_phase_2 = phase_progress(2);
    let second = autobuilder_core::run_with_progress(
        &recipe.tree,
        &probes,
        &autobuilder_core::RunConfig {
            work_root: build_link.clone(),
            cache_root: cache_root.clone(),
            scratch_base: Some(scratch_base.to_path_buf()),
            sysroot: Some(sysroot.clone()),
            identity_hint: identity_hint.clone(),
            closure_manifests: closure_manifests.clone(),
            strip: run_strip,
            license_reference_dir: license_reference_dir.map(Path::to_path_buf),
            seccomp,
            // The reproducibility re-run does not re-scan: the first build
            // already recorded the result, and the scan does not affect the
            // build output the gate compares.
            cve_journal_path: None,
            debugsrc: None,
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
        .publish_provisional_pins(publish_target, pointer_members, &published_nvrs(&rolled))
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
    publisher
        .publish_sources(publish_target, &source_blobs)
        .map_err(|e| Error::PostPublish { message: format!("source archives: {e}") })?;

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
    let blob = sign_record(&mut record, &privkey);
    let record_sha = sha256_hex(&blob);
    let stub = pkg_format::provenance::stub_bytes(job_id, &format!("sha256:{record_sha}"));
    publisher.write_provenance_record(
        publish_target,
        &record_sha,
        &blob,
        &stub,
        &record.output,
        &license_ref_blobs,
    )
    .map_err(|e| Error::PostPublish { message: format!("provenance record: {e}") })?;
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
        if let Err(e) = store.update_job_artifacts(&progress.job, &published_artifacts) {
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
                    if let Err(e) = store.set_job_check_result(&progress.job, &counts) {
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

/// The buildroot for a build: the target repo's `buildroot_repo`, scratch
/// builds included, so the floor follows the repo rather than a scalar.
fn resolve_buildroot(target_repo_buildroot: Option<&str>, default_buildroot: &str) -> String {
    target_repo_buildroot
        .map(str::to_string)
        .unwrap_or_else(|| default_buildroot.to_string())
}

/// Package that provides the strip toolchain (`/usr/bin/eu-strip`).
/// Injected into the build closure at the run level when stripping is
/// on, so no recipe has to declare it. See `docs/design/debuginfo.md`.
const STRIP_TOOLCHAIN_PKG: &str = "elfutils";

/// Whether the run injects the strip toolchain: stripping is on and the
/// recipe does not already declare it.
fn strip_toolchain_injected(deps: &[String], strip: autobuilder_core::StripPolicy) -> bool {
    strip.is_on() && !deps.iter().any(|d| d == STRIP_TOOLCHAIN_PKG)
}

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
    if strip_toolchain_injected(&deps, strip) {
        deps.push(STRIP_TOOLCHAIN_PKG.to_string());
    }
    deps
}

/// The dev pass's staged manifests minus an injected (undeclared) strip
/// toolchain, whose pkgconfig requires must not reach the -sys harvest.
fn dev_pass_declared(
    staged: &[pkg_format::Manifest],
    genuine_deps: &[String],
    strip: autobuilder_core::StripPolicy,
) -> Vec<pkg_format::Manifest> {
    let injected = strip_toolchain_injected(genuine_deps, strip);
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
        if strip_toolchain_injected(genuine_deps, strip) {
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

/// Coarse build-phase progress for the job-detail view and the job log.
/// The worker is the only place that sees these boundaries (the daemon
/// spawns it as a subprocess), so it appends the events to job_events via
/// its own store handle; the events SSE replays them. Best-effort: a
/// progress event must never fail the build, hence `let _ =`.
struct JobProgress<'a> {
    store: Option<&'a dyn StateStore>,
    job: JobId,
}

impl JobProgress<'_> {
    fn append(&self, event: JobEvent) {
        if let Some(store) = self.store {
            let _ = store.append_event(&self.job, &event);
        }
    }

    fn phase_start(&self, phase: &str) {
        self.append(JobEvent::PhaseStart { ts: now_rfc3339(), phase: phase.to_string() });
    }

    fn phase_end(&self, phase: &str, duration_s: u64) {
        self.append(JobEvent::PhaseEnd { ts: now_rfc3339(), phase: phase.to_string(), duration_s });
    }

    /// Into the job log and, as a Diagnostic, the job's event stream.
    fn say(&self, message: String) {
        eprintln!("worker: {message}");
        self.append(JobEvent::Diagnostic { ts: now_rfc3339(), message });
    }
}

/// Between progress lines of a long on-demand fetch.
const FETCH_PROGRESS_EVERY: Duration = Duration::from_secs(15);

/// Bring the payloads an install set needs from any `on-demand` federated
/// repo in `chain` into that repo's view, so pkg-sysroot finds them local.
/// A cold cache can take many minutes here with no build output, so the
/// download runs as its own `repo-fetch` phase and reports as it goes.
fn fetch_on_demand(
    stage_repos: &[StageRepoConfig],
    upstream_cache: &Path,
    chain: &[&Path],
    install: &[String],
    progress: &JobProgress<'_>,
) -> Result<(), Error> {
    let started = Instant::now();
    let mut last_said: Option<Instant> = None;
    let got = crate::floor_fetch::ensure_payloads(stage_repos, upstream_cache, chain, install, &mut |p| {
        if p.done == 0 {
            if last_said.is_none() {
                progress.phase_start(FETCH_PHASE);
            }
            progress.say(format!(
                "repo cache: fetching {} payload(s), {}, on demand from {}",
                p.total,
                crate::gc::fmt_bytes(p.bytes_total),
                p.repo
            ));
            last_said = Some(Instant::now());
        } else if p.done == p.total || last_said.is_some_and(|t| t.elapsed() >= FETCH_PROGRESS_EVERY) {
            progress.say(format!(
                "repo cache: {} {}/{} payload(s), {} of {}",
                p.repo,
                p.done,
                p.total,
                crate::gc::fmt_bytes(p.bytes_done),
                crate::gc::fmt_bytes(p.bytes_total)
            ));
            last_said = Some(Instant::now());
        }
    });
    if last_said.is_some() {
        progress.phase_end(FETCH_PHASE, started.elapsed().as_secs());
    }
    let got = got?;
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

/// The job phase an on-demand payload download runs as, nested in `sysroot`.
const FETCH_PHASE: &str = "repo-fetch";

/// The job phase a build spends waiting on a federated base's first sync.
const SYNC_PHASE: &str = "repo-sync";

/// How long a build waits for a federated base's first sync to show
/// progress: the daemon starts one at boot, so a base with neither a
/// completed nor a running sync for this long is stuck, not slow.
const FIRST_SYNC_GRACE: Duration = Duration::from_secs(300);
const FIRST_SYNC_POLL: Duration = Duration::from_secs(5);

/// Hold the build until every federated repo among `roots` has completed
/// its first sync. A fresh install's first build otherwise resolves its
/// floor against a half-written view and silently skips what is missing.
fn await_first_sync(
    stage_repos: &[StageRepoConfig],
    roots: &[&Path],
    progress: &JobProgress<'_>,
    grace: Duration,
    poll: Duration,
) -> Result<(), Error> {
    let started = Instant::now();
    let mut waited = false;
    for repo in stage_repos.iter().filter(|s| s.url.is_some() && roots.contains(&s.root.as_path())) {
        let mut idle_since = Instant::now();
        let mut last_said: Option<Instant> = None;
        loop {
            match crate::base_sync::first_sync(&repo.root) {
                crate::base_sync::FirstSync::Done => break,
                crate::base_sync::FirstSync::Running { done, total } => {
                    idle_since = Instant::now();
                    if last_said.is_none_or(|t| t.elapsed() >= FETCH_PROGRESS_EVERY) {
                        if !waited {
                            progress.phase_start(SYNC_PHASE);
                            waited = true;
                        }
                        progress.say(format!(
                            "repo sync: waiting for the first sync of {} ({done}/{total} manifest(s))",
                            repo.name
                        ));
                        last_said = Some(Instant::now());
                    }
                }
                crate::base_sync::FirstSync::NotStarted => {
                    if idle_since.elapsed() >= grace {
                        if waited {
                            progress.phase_end(SYNC_PHASE, started.elapsed().as_secs());
                        }
                        return Err(Error::Publish {
                            message: format!(
                                "federated repo {} has never completed a sync and none is \
                                 running; see the federation view or run `dispatch base-sync`",
                                repo.name
                            ),
                        });
                    }
                    if last_said.is_none() {
                        if !waited {
                            progress.phase_start(SYNC_PHASE);
                            waited = true;
                        }
                        progress.say(format!(
                            "repo sync: waiting for the first sync of {} to start",
                            repo.name
                        ));
                        last_said = Some(Instant::now());
                    }
                }
            }
            std::thread::sleep(poll);
        }
    }
    if waited {
        progress.phase_end(SYNC_PHASE, started.elapsed().as_secs());
    }
    Ok(())
}

/// Everything [`assemble_sysroot`] needs to build one job's sysroot.
struct SysrootRequest<'a> {
    job_work: &'a Path,
    cache_root: &'a Path,
    recipe: &'a autobuilder_deps::RecipeRef,
    stage_repos: &'a [StageRepoConfig],
    buildroot_name: &'a str,
    overlay_name: &'a str,
    closure_store: Option<&'a Path>,
    strip: autobuilder_core::StripPolicy,
    probe_tools: &'a [String],
    floor_base: &'a [String],
    pins: &'a BTreeMap<String, (String, u32)>,
    pins_soft: bool,
    consumed_repos: &'a [PathBuf],
    upstream_cache: &'a Path,
    progress: &'a JobProgress<'a>,
}

/// What every sysroot install pass adds to: the deferred dir chmods, the
/// assembled-sysroot listing, the attestation inputs, the totals and the
/// closure manifests.
struct SysrootPasses<'a> {
    sysroot: &'a Path,
    stage_repos: &'a [StageRepoConfig],
    upstream_cache: &'a Path,
    progress: &'a JobProgress<'a>,
    pins_soft: bool,
    repo_labels: Vec<(&'a Path, &'a str)>,
    all_pending: Vec<(PathBuf, u32)>,
    installed_pkgs: Vec<String>,
    inputs: Vec<pkg_format::provenance::InputRef>,
    total_pkgs: usize,
    total_bytes: u64,
    closure_manifests: Vec<pkg_format::Manifest>,
}

impl SysrootPasses<'_> {
    /// Fetch, extract and record one install set. Returns what it installed
    /// and the range of `closure_manifests` its packages added.
    fn install(
        &mut self,
        label: &str,
        tag: &str,
        chain: &[&Path],
        install: &[String],
        context: pkg_sysroot::Context,
        pins: &BTreeMap<String, (String, u32)>,
    ) -> Result<(Vec<pkg_sysroot::InstalledPackage>, std::ops::Range<usize>), Error> {
        let start = self.closure_manifests.len();
        if install.is_empty() {
            return Ok((Vec::new(), start..start));
        }
        fetch_on_demand(self.stage_repos, self.upstream_cache, chain, install, self.progress)?;
        let (summary, pending) = pkg_sysroot::assemble_deferred_dir_chmod(&pkg_sysroot::AssembleRequest {
            stage_repos: chain,
            install,
            context,
            sysroot: self.sysroot,
            pins,
            soft_pins: self.pins_soft,
        })
        .map_err(|e| Error::Publish {
            message: format!("sysroot assembly ({label} pass) failed: {e}"),
        })?;
        self.all_pending.extend(pending);
        for p in &summary.installed {
            let repo = repo_label(&p.origin, &self.repo_labels);
            self.installed_pkgs.push(format_installed(p, repo));
            self.inputs.push(input_ref(p, repo, tag));
        }
        self.total_pkgs += summary.installed.len();
        self.total_bytes += summary.bytes_extracted;
        self.closure_manifests
            .extend(collect_closure_manifests(&summary.installed, chain));
        Ok((summary.installed, start..self.closure_manifests.len()))
    }
}

/// Fail a hard-pinned build whose `what` names are pinned at an N-V-R no
/// repo in `chain` has built.
fn refuse_unbacked(
    what: &str,
    names: &[String],
    chain: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
) -> Result<(), Error> {
    let unbacked = hard_pin_unbacked(names, chain, pins)?;
    if unbacked.is_empty() {
        return Ok(());
    }
    Err(Error::PinUnbacked {
        message: format!(
            "{what} pinned ahead of any built artifact: {}. \
             Build the pinned N-V-R into the closure store or stage repo before \
             this member.",
            unbacked.join(", "),
        ),
    })
}

/// Assemble `<job_work>/sysroot`: `buildroot_name` is the floor, and
/// `overlay_name`'s rebuilds shadow it for the declared cross-recipe deps.
/// An unconfigured buildroot is refused with [`Error::ConfigInvalid`]
/// rather than falling through to the host toolchain. Both repro runs
/// share the one sysroot.
fn assemble_sysroot(
    req: &SysrootRequest<'_>,
) -> Result<(PathBuf, Vec<pkg_format::Manifest>, Vec<pkg_format::provenance::InputRef>), Error> {
    let SysrootRequest {
        job_work,
        cache_root,
        recipe,
        stage_repos,
        buildroot_name,
        overlay_name,
        closure_store,
        strip,
        probe_tools,
        floor_base,
        pins,
        pins_soft,
        consumed_repos,
        upstream_cache,
        progress,
    } = *req;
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

    let mut federated: Vec<&Path> = floor_chain.clone();
    federated.extend(consumed_repos.iter().map(PathBuf::as_path));
    await_first_sync(stage_repos, &federated, progress, FIRST_SYNC_GRACE, FIRST_SYNC_POLL)?;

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
        fetch_on_demand(stage_repos, upstream_cache, &floor_chain, &stage0_install, progress)
    })?;
    crate::floor_cache::clone_tree(&floor.tree, &sysroot_dir)?;
    // A lib-only native floor clones `/usr/lib64` as a symlink into `lib`;
    // reopen it as a real dir so the overlay passes below can extract a
    // still-lib64-split dep's `/usr/lib64/*` content. usrmerge_lib64 (after
    // all passes) re-collapses it into the canonical `/usr/lib64 -> lib`.
    crate::floor_cache::desymlink_lib64(&sysroot_dir)?;
    let all_pending: Vec<(PathBuf, u32)> = floor
        .pending
        .iter()
        .map(|(rel, mode)| (sysroot_dir.join(rel), *mode))
        .collect();
    let installed_pkgs: Vec<String> = floor
        .installed
        .iter()
        .map(|p| format_installed(p, repo_label(&p.origin, &repo_labels)))
        .collect();
    // Structured input set for the buildroot-attestation record, tagged
    // by provisioning pass. Built alongside the human-readable listing.
    let inputs: Vec<pkg_format::provenance::InputRef> = floor
        .installed
        .iter()
        .map(|p| input_ref(p, repo_label(&p.origin, &repo_labels), "floor"))
        .collect();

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
    let mut passes = SysrootPasses {
        sysroot: &sysroot_dir,
        stage_repos,
        upstream_cache,
        progress,
        pins_soft,
        all_pending,
        installed_pkgs,
        inputs,
        total_pkgs: floor.installed.len(),
        total_bytes: floor.bytes,
        closure_manifests: collect_closure_manifests(&floor.installed, &floor_chain),
        repo_labels,
    };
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
    // Every pass below resolves overlay-first, then from the buildroot.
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
    let dev_install = pkg_sysroot::expand(&cross_deps, pkg_sysroot::Context::Build, &enum_repos, &dev_pins, pins_soft)?;
    if enforce_hard_pins {
        refuse_unbacked("cross-recipe build dep(s)", &cross_deps, &enum_repos, &dev_pins)?;
    }
    // Same injected-tool/self-pin-dropped map the enumeration used, so
    // assembly resolves the strip toolchain to the newest built elfutils
    // instead of the unbuilt pinned N-V-R.
    let (installed, staged) =
        passes.install("cross-recipe", "build_dep", &chain, &dev_install, pkg_sysroot::Context::Build, &dev_pins)?;
    seed_installed.extend(installed);
    // `cross_deps` is `genuine_deps` plus the INJECTED strip toolchain, so
    // filter the latter back out before it can seed the inherited-pkgconfig
    // harvest -- see `dev_pass_declared`. `closure_manifests` still takes
    // the full set: the toolchain is genuinely staged, it just is not a
    // thing the recipe asked for.
    declared_manifests.extend(dev_pass_declared(&passes.closure_manifests[staged], &genuine_deps, strip));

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
            pkg_sysroot::expand(&host_only_names, pkg_sysroot::Context::Host, &chain, &host_pins, pins_soft)?;
        if enforce_hard_pins {
            refuse_unbacked("host_only build tool(s)", &host_only_names, &chain, &host_pins)?;
        }
        // Same self-pin-dropped map the enumeration used: with the full pins
        // the assembler would re-resolve the recipe's own host_only at its
        // unbuilt target N-V-R and fail hard.
        let (installed, staged) =
            passes.install("host-only tool", "host_only", &chain, &host_install, pkg_sysroot::Context::Host, &host_pins)?;
        seed_installed.extend(installed);
        declared_manifests.extend(passes.closure_manifests[staged].iter().cloned());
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
            pkg_sysroot::expand(probe_tools, pkg_sysroot::Context::Host, &chain, &tool_pins, pins_soft)?;
        if enforce_hard_pins {
            refuse_unbacked("probe build tool(s)", probe_tools, &chain, &tool_pins)?;
        }
        let (installed, _) =
            passes.install("probe-tool", "probe_tool", &chain, &tool_install, pkg_sysroot::Context::Host, &tool_pins)?;
        seed_installed.extend(installed);
    }

    // Runtime-requires closure. The passes above stage the declared build-dep
    // *names*; a build tool also needs its own runtime deps present to run
    // (dejagnu -> expect -> soname:libtcl8.6.so -> tcl/lib). Close the seed
    // set under runtime Requires against the pinned chain snapshot and stage
    // any provider the floor does not already carry. Resolved overlay-first
    // then from the buildroot, the same chain and pins the direct passes use.
    // See docs/design/buildroot.md.
    let extra_specs =
        runtime_closure_specs(&passes.closure_manifests, &seed_installed, &chain, pins, pins_soft)?;
    passes.install("runtime-closure", "runtime_closure", &chain, &extra_specs, pkg_sysroot::Context::Build, pins)?;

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
    let mut pkgconfig_reqs = collect_pkgconfig_reqs(recipe);
    pkgconfig_reqs.extend(inherited_pkgconfig_reqs(&declared_manifests, &passes.closure_manifests));
    pkgconfig_reqs.sort();
    pkgconfig_reqs.dedup();
    let sys_specs =
        sysbuild_pkgconfig_specs(&passes.closure_manifests, &pkgconfig_reqs, &chain, pins, pins_soft)?;
    passes.install("-sys pkgconfig", "sys_pkgconfig", &chain, &sys_specs, pkg_sysroot::Context::Build, pins)?;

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
    let SysrootPasses {
        mut all_pending,
        installed_pkgs,
        inputs,
        total_pkgs,
        total_bytes,
        closure_manifests,
        ..
    } = passes;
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
    Ok((sysroot_dir, closure_manifests, inputs))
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
        debugsrc: None,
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
            let meta = match repo_layout::pkgs_path(
                repo,
                &pkg.name,
                &pkg.subpkg,
                &pkg.version,
                pkg.release as u64,
                &pkg.arch,
            ) {
                Ok(meta) => meta,
                Err(e) => {
                    eprintln!("worker: skipping closure manifest of {}: {e}", pkg.name);
                    break;
                }
            };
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
    let mut out = Vec::new();
    let dir = match repo_layout::pkgs_version_dir(repo, name, subpkg, &pin.0, u64::from(pin.1)) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("worker: skipping pinned manifests of {name}/{subpkg}: {e}");
            return out;
        }
    };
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
            let subs = pkg_sysroot::subpackages_of(repo, name, Some(pin))?;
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
                let Some(nvr) = pkg_sysroot::max_available_nvr(repo, name)? else {
                    continue;
                };
                let subs = pkg_sysroot::subpackages_of(repo, name, Some(&nvr))?;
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
    // gets a pins.toml entry. The direct-name passes (pkg_sysroot::expand)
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
            let Some(nvr) = pkg_sysroot::sole_unpinned_nvr(repo, name)? else {
                continue;
            };
            let subs = pkg_sysroot::subpackages_of(repo, name, Some(&nvr))?;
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

/// Sign the record's canonical body with the stage key and return body plus
/// `[signature]`, the blob stored content-addressed by its own sha256.
fn sign_record(
    record: &mut pkg_format::provenance::Record,
    privkey: &pkg_sign::PrivateKey,
) -> Vec<u8> {
    let sig = pkg_sign::sign_bytes(privkey, &record.canonical_bytes());
    record.signature = Some(pkg_format::provenance::Signature {
        algorithm: "ed25519".to_string(),
        public_key: pkg_sign::encode_pubkey(&privkey.public_key()),
        value: sig.to_hex(),
    });
    record.signed_bytes()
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
/// from its owning member alone, via [`pkg_sysroot::expand`]. Reading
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
    let mut out = pkg_sysroot::expand(&names, pkg_sysroot::Context::Build, chain, &no_pins, false)?;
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
            pkg_sysroot::expand(std::slice::from_ref(name), pkg_sysroot::Context::Host, chain, &no_pins, false)?;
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
            if pkg_sysroot::subpackages_of(repo, name, None)?.iter().any(|s| s == subpkg) {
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






/// `name=v-r` for every hard-pinned dep whose pinned (version, release) is
/// built by no repo in the resolve chain. Under HARD pins (scratch/closure
/// builds) such a dep resolves to an empty subpackage set in every repo
/// ([`pkg_sysroot::subpackages_of`] returns empty on a pin miss), so the caller's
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
            if !pkg_sysroot::subpackages_of(repo, name, pins.get(name))?.is_empty() {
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

/// Reproducibility gate: both runs' canonical manifests (signature
/// included; Ed25519 is deterministic) and payload bytes must match in
/// order. Payload paths and warnings are not compared.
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
/// `autobuilder_core::pipeline::run` when `worker_run_pipeline` is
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
        // An empty install, a manifest-policy violation and an unbacked pin are
        // recipe or closure fixes, so they bucket with a failed phase.
        Error::Core(c) => match **c {
            autobuilder_core::Error::BuildFailed { .. }
            | autobuilder_core::Error::EmptyInstall { .. }
            | autobuilder_core::Error::ManifestPolicy { .. } => JobFailureKind::Compile,
            _ => JobFailureKind::Other,
        },
        Error::PinUnbacked { .. } => JobFailureKind::Compile,
        Error::PostPublish { .. } => JobFailureKind::PostPublish,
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
        let meta = repo_layout::pkgs_path(root, "tree-pkg", "bin", "0.1.0", 1, "x86_64").unwrap();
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
        let meta = repo_layout::pkgs_path(&fallback, "tree-pkg", "bin", "0.1.0", 1, "x86_64").unwrap();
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
    fn enumerate_stage_repo_pkgs_takes_owner_subpkgs_on_layered_chain() {
        // A layered buildroot (Common -> Base): Common's rebuild of zlib
        // drops `staticdev`, Base still has one. The wholesale floor set
        // must follow the nearest member that carries the name, and still
        // pick up a name only the lower member has.
        let tmp = tempfile::tempdir().unwrap();
        let common = tmp.path().join("Common");
        let base = tmp.path().join("Base");
        let seed = |root: &Path, name: &str, subpkg: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.3.1", rel, "x86_64").unwrap();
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
        let meta = repo_layout::pkgs_path(&store, "openssl", "dev", "3.5.6", 1, "x86_64").unwrap();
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
    fn refuse_unbacked_names_the_pass_and_the_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let meta = repo_layout::pkgs_path(&store, "openssl", "dev", "3.5.6", 1, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        let names = vec!["openssl".to_string()];
        let repos: Vec<&Path> = vec![store.as_path()];
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("openssl".to_string(), ("3.5.6".to_string(), 1));
        refuse_unbacked("probe build tool(s)", &names, &repos, &pins).unwrap();

        pins.insert("openssl".to_string(), ("3.5.6".to_string(), 2));
        let err = refuse_unbacked("probe build tool(s)", &names, &repos, &pins).unwrap_err();
        assert!(
            matches!(&err, Error::PinUnbacked { message }
                if message.starts_with("probe build tool(s) pinned ahead of any built artifact: openssl=3.5.6-2.")),
            "{err:?}"
        );
    }

    fn federated_at(root: &Path) -> StageRepoConfig {
        StageRepoConfig {
            name: "Common".into(),
            root: root.to_path_buf(),
            url: Some("http://peer/Common/".into()),
            ..Default::default()
        }
    }

    #[test]
    fn a_build_waits_out_a_running_first_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        std::fs::write(root.join(".federation-sync"), br#"{"started_at":"t","timestamp_version":1,"done":1,"total":2}"#).unwrap();
        let finisher = {
            let root = root.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                std::fs::write(root.join(".federation-meta"), b"{}").unwrap();
            })
        };
        let progress = JobProgress { store: None, job: JobId::from("job") };
        await_first_sync(&[federated_at(&root)], &[&root], &progress, Duration::ZERO, Duration::from_millis(5))
            .unwrap();
        finisher.join().unwrap();
    }

    #[test]
    fn a_build_fails_on_a_federated_base_no_sync_ever_reached() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let progress = JobProgress { store: None, job: JobId::from("job") };
        let err = await_first_sync(&[federated_at(root)], &[root], &progress, Duration::ZERO, Duration::ZERO)
            .unwrap_err();
        assert!(err.to_string().contains("Common has never completed a sync"), "{err}");

        let local = StageRepoConfig { url: None, ..federated_at(root) };
        await_first_sync(&[local], &[root], &progress, Duration::ZERO, Duration::ZERO).unwrap();
        await_first_sync(&[federated_at(root)], &[], &progress, Duration::ZERO, Duration::ZERO).unwrap();
    }

    #[test]
    fn a_sysroot_pass_failure_names_its_pass_and_an_empty_one_is_inert() {
        let tmp = tempfile::tempdir().unwrap();
        let sysroot = tmp.path().join("sysroot");
        let missing = tmp.path().join("no-such-repo");
        let mut passes = SysrootPasses {
            sysroot: &sysroot,
            stage_repos: &[],
            upstream_cache: tmp.path(),
            progress: &JobProgress { store: None, job: JobId::from("job") },
            pins_soft: false,
            repo_labels: Vec::new(),
            all_pending: Vec::new(),
            installed_pkgs: Vec::new(),
            inputs: Vec::new(),
            total_pkgs: 0,
            total_bytes: 0,
            closure_manifests: Vec::new(),
        };
        let chain: Vec<&Path> = vec![missing.as_path()];
        let pins = BTreeMap::new();

        let (installed, staged) =
            passes.install("probe-tool", "probe_tool", &chain, &[], pkg_sysroot::Context::Host, &pins).unwrap();
        assert!(installed.is_empty() && staged.is_empty());
        assert!(!sysroot.exists());

        let err = passes
            .install("probe-tool", "probe_tool", &chain, &["cmake".to_string()], pkg_sysroot::Context::Host, &pins)
            .unwrap_err();
        assert!(
            matches!(&err, Error::Publish { message } if message.starts_with("sysroot assembly (probe-tool pass) failed: ")),
            "{err:?}"
        );
        assert_eq!(passes.total_pkgs, 0);
    }

    #[test]
    fn hard_pin_unbacked_ignores_backed_pin_and_unpinned_dep() {
        // A pin that matches an on-disk build is backed (not flagged). An
        // unpinned dep is never flagged even when absent -- it resolves
        // newest-wins / falls through the chain.
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let meta = repo_layout::pkgs_path(&store, "openssl", "dev", "3.5.6", 2, "x86_64").unwrap();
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
        let meta = repo_layout::pkgs_path(&buildroot, "m4", "bin", "1.4.19", 3, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();

        let names = vec!["m4".to_string()];
        let repos: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let mut pins: BTreeMap<String, (String, u32)> = BTreeMap::new();
        pins.insert("m4".to_string(), ("1.4.19".to_string(), 3));

        assert!(hard_pin_unbacked(&names, &repos, &pins).unwrap().is_empty());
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
        use crate::publisher::PublishOutcome;
        let r = publish_outcome_to_count(
            "real-pipeline",
            PublishOutcome::Rejected { reason: "whatever".into() },
            1,
        );
        match r.unwrap_err() {
            Error::Publish { message } => {
                assert!(message.starts_with("real-pipeline"), "got: {message}");
            }
            other => panic!("expected Error::Publish, got {other:?}"),
        }
    }

    fn publish_cfg(tmp: &Path) -> crate::config::Config {
        let root = tmp.join("stage/test");
        crate::config::Config {
            socket_path: tmp.join("api.sock"),
            state_dir: tmp.join("state"),
            cache_dir: tmp.join("cache"),
            max_parallel_builds: 1,
            worker_mode: crate::WorkerMode::Noop,
            worker_run_pipeline: true,
            auth_verify_key_hex: "00".repeat(32),
            registries: Vec::new(),
            stage_repos: vec![StageRepoConfig {
                root: root.clone(),
                trust_root_path: root.join("metadata/1.root.json"),
                ..test_stage_cfg(&"42".repeat(32))
            }],
            scratch_buildroot_repo: "stage0".into(),
            attestation_key_seed_hex: None,
            scratch_repo_root: Some(tmp.join("scratch")),
            license_reference_dir: None,
            seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
            gc: Default::default(),
            interrupt_retry_cap: 3,
            trust: Default::default(),
            alerts: Default::default(),
            repro_tests: Default::default(),
            converge: Default::default(),
            federation: Default::default(),
            compose: Default::default(),
            trust_key_dir: None,
        }
    }

    fn fixture_item(dir: &Path) -> crate::publisher::PublishItem {
        let payload = b"fixture payload\n";
        let payload_path = dir.join("fixture.pkg-data");
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(&payload_path, payload).unwrap();
        let privkey = pkg_sign::PrivateKey::from_seed_hex(&"42".repeat(32)).unwrap();
        let mut manifest = manifest_for("m4", "1.4.21");
        manifest.payload = pkg_format::PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: sha256_hex(payload),
            size: payload.len() as u64,
        };
        manifest.signature.public_key = pkg_sign::encode_pubkey(&privkey.public_key());
        manifest.signature.value = pkg_sign::sign(&privkey, &manifest).to_hex();
        crate::publisher::PublishItem {
            manifest_bytes: pkg_format::canonical_bytes(&manifest),
            payload_path,
            artifact: ArtifactRef {
                name: "m4".into(),
                subpkg: "bin".into(),
                version: "1.4.21".into(),
                release: 1,
                arch: "x86_64".into(),
                sha256: sha256_hex(payload),
            },
        }
    }

    fn pkg_metas(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.file_name().is_some_and(|n| n == "pkg-meta") {
                    out.push(p);
                }
            }
        }
        out
    }

    #[test]
    fn a_canonical_target_publishes_a_verifiable_tuf_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = publish_cfg(tmp.path());
        let canonical = autobuilder_api::StageRepoName::from("test");
        let (publisher, target) = make_publish_target(&cfg, "J1", &canonical, false, None).unwrap();
        assert_eq!(target, canonical);
        let item = fixture_item(&tmp.path().join("in"));
        let rolled = vec![item.artifact.clone()];
        let outcome = publisher
            .publish_layer(&target, &[item], &autobuilder_api::RunId::from("R1"))
            .unwrap();
        assert_eq!(publish_outcome_to_count("t", outcome, 1).unwrap(), 1);
        publisher
            .publish_provisional_pins(
                &target,
                &BTreeMap::from([("m4".to_string(), ("1.4.21".to_string(), 1))]),
                &published_nvrs(&rolled),
            )
            .unwrap();

        let meta = tmp.path().join("stage/test/metadata");
        let root = pkg_tuf::verify_root(&std::fs::read(meta.join("1.root.json")).unwrap(), None).unwrap();
        let targets: pkg_tuf::Signed<pkg_tuf::Targets> =
            pkg_tuf::Signed::parse(&std::fs::read(meta.join("targets.json")).unwrap()).unwrap();
        assert_eq!(pkg_tuf::verify_role(&root, &targets).unwrap(), 1);
        let current_json = std::fs::read(tmp.path().join("stage/test").join(pkg_tuf::CURRENT_TARGET_KEY)).ok();
        let current = pkg_tuf::current_set(&targets.signed, current_json.as_deref()).unwrap();
        assert!(current.contains_key("pkgs/m4/bin/1.4.21/1/x86_64/pkg-meta"), "{:?}", current.keys());
    }

    #[test]
    fn a_scratch_target_publishes_per_job_and_never_touches_the_canonical_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = publish_cfg(tmp.path());
        let canonical = autobuilder_api::StageRepoName::from("test");
        let (publisher, target) = make_publish_target(&cfg, "JS", &canonical, true, None).unwrap();
        assert_eq!(target.as_str(), "scratch:JS");
        publisher
            .publish_layer(&target, &[fixture_item(&tmp.path().join("in"))], &autobuilder_api::RunId::from("RS"))
            .unwrap();

        let scratch = tmp.path().join("scratch/JS");
        assert_eq!(pkg_metas(&scratch).len(), 1, "the pkg-meta lands under the job's scratch dir");
        assert!(!scratch.join("metadata").exists(), "a scratch publish rolls no TUF metadata");
        assert!(!tmp.path().join("stage/test").exists(), "the canonical repo is untouched");
    }

    #[test]
    fn a_closure_store_target_publishes_into_the_store_without_tuf() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = publish_cfg(tmp.path());
        let store = tmp.path().join("closure");
        let canonical = autobuilder_api::StageRepoName::from("test");
        let (publisher, target) =
            make_publish_target(&cfg, "JC", &canonical, true, Some(&store)).unwrap();
        assert_eq!(target.as_str(), "closure-store");
        publisher
            .publish_layer(&target, &[fixture_item(&tmp.path().join("in"))], &autobuilder_api::RunId::from("RC"))
            .unwrap();
        assert_eq!(pkg_metas(&store).len(), 1);
        assert!(!store.join("metadata").exists());
        assert!(!tmp.path().join("scratch").exists());
        assert!(!tmp.path().join("stage/test").exists());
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
            classify_pipeline_error(&Error::from(autobuilder_core::Error::BuildFailed {
                probe: "make".into(),
                message: "boom".into(),
            })),
            JobFailureKind::Compile
        );
        assert_eq!(
            classify_pipeline_error(&Error::from(autobuilder_core::Error::EmptyInstall {
                probes: vec!["make".into()],
            })),
            JobFailureKind::Compile
        );
        assert_eq!(
            classify_pipeline_error(&Error::from(autobuilder_core::Error::ManifestPolicy {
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
        assert_eq!(
            classify_pipeline_error(&Error::PostPublish { message: "provenance record: ENOSPC".into() }),
            JobFailureKind::PostPublish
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
            Header, InputRef, OutputRef, RecipeSection, Record, KIND, SCHEMA,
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
        let (pubk, privk) = pkg_sign::generate();
        let blob = sign_record(&mut r, &privk);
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
    fn build_provenance_record_lands_each_argument_in_its_own_field() {
        use pkg_format::provenance::{InputRef, OutputRef};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("source")).unwrap();
        std::fs::write(dir.path().join("source/Makefile"), "all:\n").unwrap();
        std::fs::write(
            dir.path().join("recipe.toml"),
            "[recipe]\nname = \"zstd\"\nversion = \"1.5.7\"\nrelease = 13\n\
             license_hint = \"BSD-3-Clause\"\n\n[[source]]\npath = \"source\"\n",
        )
        .unwrap();
        let recipe = autobuilder_deps::recipe_ref_from_dir(dir.path()).unwrap();
        let input = InputRef {
            repo: "in-repo".into(),
            name: "gcc".into(),
            subpkg: "bin".into(),
            version: "15.1.0".into(),
            release: 12,
            arch: "x86_64".into(),
            payload_sha256: "aa".into(),
            manifest_sha256: "bb".into(),
            file_count: 3,
            origin: "floor".into(),
        };
        let output = OutputRef {
            name: "zstd".into(),
            subpkg: "bin".into(),
            version: "1.5.7".into(),
            release: 13,
            arch: "x86_64".into(),
            payload_sha256: "cc".into(),
        };
        let r = build_provenance_record(
            "BUILD-ID",
            "REGISTRY",
            "REGISTRY-SHA",
            "BUILDROOT",
            "PROBE",
            &recipe,
            vec![input.clone()],
            vec![output.clone()],
            Vec::new(),
            Vec::new(),
            Some("BUNDLE-SHA".into()),
            "POLICY-SHA".into(),
        );
        let h = &r.buildroot;
        assert_eq!(h.build_id, "BUILD-ID");
        assert_eq!(h.registry, "REGISTRY");
        assert_eq!(h.registry_sha, "REGISTRY-SHA");
        assert_eq!(h.buildroot_repo, "BUILDROOT");
        assert_eq!(h.winning_probe, "PROBE");
        assert_eq!(h.probe_policy_sha256, "POLICY-SHA");
        assert_eq!(h.builder, BUILDER);
        assert_eq!(r.recipe.name, "zstd");
        assert_eq!(r.recipe.version, "1.5.7");
        assert_eq!(r.recipe.release, 13);
        assert_eq!(r.recipe.source_sha256, recipe.sha256);
        assert_eq!(r.recipe.recipe_bundle_sha256.as_deref(), Some("BUNDLE-SHA"));
        assert_eq!(r.input, vec![input]);
        assert_eq!(r.output, vec![output]);
        assert!(r.signature.is_none());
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
            let meta = repo_layout::pkgs_path(root, name, sub, "1.0", 1, "x86_64").unwrap();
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
        let meta = repo_layout::pkgs_path(root, name, sub, "1.0", 1, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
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

    #[test]
    fn point_build_symlink_reports_a_link_it_cannot_place() {
        let tmp = tempfile::tempdir().unwrap();
        let err = point_build_symlink(&tmp.path().join("missing/build"), tmp.path()).unwrap_err();
        assert!(matches!(&err, Error::Publish { message } if message.starts_with("symlink ")), "{err:?}");

        let occupied = tmp.path().join("build");
        std::fs::create_dir_all(occupied.join("full")).unwrap();
        let err = point_build_symlink(&occupied, tmp.path()).unwrap_err();
        assert!(matches!(&err, Error::Publish { message } if message.starts_with("rename ")), "{err:?}");
    }

    #[test]
    fn check_counts_carry_every_status_token_and_the_counts() {
        use autobuilder_core::{CheckResult, CheckStatus};
        for (status, token) in [
            (CheckStatus::Ran, "ran"),
            (CheckStatus::NoSuite, "no_suite"),
            (CheckStatus::ParseError, "parse_error"),
            (CheckStatus::FailedToRun, "failed_to_run"),
            (CheckStatus::TimedOut, "timed_out"),
            (CheckStatus::NoTests, "no_tests"),
        ] {
            let cr = CheckResult {
                passed: 1,
                failed: 2,
                skipped: 3,
                errored: 4,
                xfailed: 5,
                status,
                extra: BTreeMap::from([("xpass".to_string(), 6)]),
            };
            let c = check_counts_from(&cr);
            assert_eq!(c.status, token);
            assert_eq!((c.passed, c.failed, c.skipped, c.errored, c.xfailed), (1, 2, 3, 4, 5));
            assert_eq!(c.extra.get("xpass"), Some(&6));
        }
    }

    #[test]
    fn a_bad_signing_seed_names_its_stage_repo() {
        let cfg = StageRepoConfig { name: "Dev".into(), ..Default::default() };
        let Err(err) = privkey_from_config(&cfg, "zz") else { panic!("a bad seed loaded") };
        assert!(
            matches!(&err, Error::ConfigInvalid { message } if message.starts_with("stage repo 'Dev': signing_key_seed_hex: ")),
            "{err:?}"
        );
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
    fn strip_toolchain_injected_only_when_on_and_undeclared() {
        use autobuilder_core::StripPolicy;
        let none: Vec<String> = Vec::new();
        let declared = vec!["zlib".to_string(), STRIP_TOOLCHAIN_PKG.to_string()];
        assert!(strip_toolchain_injected(&none, StripPolicy::Separate));
        assert!(!strip_toolchain_injected(&none, StripPolicy::Off));
        assert!(!strip_toolchain_injected(&declared, StripPolicy::Separate));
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
        ).unwrap();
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
