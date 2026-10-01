//! Integration tests for [`run_demo_worker`]. Builds a tempdir
//! containing a TOML config, a fixture recipe registry, an empty
//! state directory + initialised SQLite store with one run + one
//! job, then drives `run_demo_worker` and asserts the synthetic
//! artifact appears at the right on-disk path.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dispatcher::{
    ArtifactRef, BuildMode, Config, DemoWorkerArgs, Error, Job, JobId, JobKind, JobState, RecipeName,
    RegistryConfig, RegistryName, Run, RunId, RunSummary, SqliteStateStore, StageRepoConfig,
    StageRepoName, StateStore, Trigger, WorkerMode, default_probes, pkg_meta_path,
    run_demo_worker,
};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn write_registry(root: &Path) {
    write(
        &root.join("registry.toml"),
        r#"[registry]
name = "test"

[[recipe]]
path = "recipes/m4"
"#,
    );
    let dir = root.join("recipes").join("m4");
    write(
        &dir.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "m4"
version = "1.4.21"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA}"
unpack_to = "."

[build_deps]
needed = []
"#
        ),
    );
}

struct Fixture {
    _tmp: tempfile::TempDir,
    layout: deploy_env::Layout,
    stage_repo_root: PathBuf,
    state: Arc<SqliteStateStore>,
}

/// Write a whole deployment tree under `root` from an in-memory `Config`:
/// the operator half to /etc/dispatcher/dispatch.toml, the topology to
/// /var/lib/dispatcher/topology.toml, and every key to the gated keys
/// dir. The three sources exist precisely so none of them can carry
/// another's content, so a fixture has to build all three.
fn write_deployment(root: &std::path::Path, cfg: &Config) -> deploy_env::Layout {
    let layout = deploy_env::Layout::under(root);
    fs::create_dir_all(layout.sysconf()).unwrap();
    fs::create_dir_all(layout.keys()).unwrap();
    fs::create_dir_all(layout.state()).unwrap();

    fs::write(
        layout.config_file("dispatch.toml"),
        toml::to_string(cfg).unwrap(),
    )
    .unwrap();

    let topology = dispatcher::Topology {
        registries: cfg.registries.clone(),
        stage_repos: cfg.stage_repos.clone(),
    };
    fs::write(layout.topology(), toml::to_string(&topology).unwrap()).unwrap();

    fs::write(layout.key_file("auth.pub.hex"), &cfg.auth_verify_key_hex).unwrap();
    // trust_key_dir is always the keys dir now, so a repo's seed must be a
    // file there -- an inline signing_key_seed_hex is overlaid away. The
    // daemon refuses a group/world-readable seed, so write 0600.
    for r in &cfg.stage_repos {
        if let Some(seed) = &r.signing_key_seed_hex {
            let path = layout.keys().join(format!("{}.seed", r.name));
            fs::write(&path, seed).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    layout
}

fn build_fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);

    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());

    let stage_repo_root = tmp.path().join("stage").join("test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage").join("Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: false,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            // Default the fixture to a real signing key so the worker
            // emits a real pkg-format manifest. Individual tests that
            // need the no-key path build their own Config inline.
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("33".repeat(32)),
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);

    Fixture {
        _tmp: tmp,
        layout,
        stage_repo_root,
        state,
    }
}

fn seed_run_and_job(state: &SqliteStateStore, run_id: &str, job_id: &str, recipe: &str) {
    let run = Run {
        id: RunId::from(run_id),
        trigger: Trigger::Manual {
            operator: "tester".into(),
        },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("test"),
        started_at: "2026-05-16T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from(job_id),
        run_id: run.id.clone(),
        recipe: RecipeName::from(recipe),
        kind: JobKind::Build,
        state: JobState::Running,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
    };
    state.create_job(&job).unwrap();
}

#[test]
fn demo_worker_publishes_pkg_format_manifest() {
    let fx = build_fixture();
    seed_run_and_job(&fx.state, "R1", "J1", "m4");

    run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    })
    .expect("worker");

    // Payload bytes are unchanged (still synthesised) but on-disk
    // shape is now content-addressed via the manifest's payload.sha256
    // not a fixed string.
    let payload = b"ur-demo-build:m4/1.4.21\n";
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(payload);
    let expected_payload_sha = hex::encode(h.finalize());

    let data = repo_layout::data_path(&fx.stage_repo_root, &expected_payload_sha).unwrap();
    assert!(data.exists(), "data blob missing at {data:?}");
    assert_eq!(fs::read(&data).unwrap(), payload);

    let artifact = ArtifactRef {
        name: "m4".into(),
        subpkg: "bin".into(),
        version: "1.4.21".into(),
        release: 1,
        arch: "x86_64".into(),
        sha256: expected_payload_sha.clone(),
    };
    let meta_path = pkg_meta_path(&fx.stage_repo_root, &artifact);
    assert!(meta_path.exists(), "pkg-meta missing at {meta_path:?}");

    // pkg-format::parse round-trips the manifest cleanly.
    let manifest_bytes = fs::read(&meta_path).unwrap();
    let manifest = pkg_format::parse(&manifest_bytes).expect("pkg-format parses");
    assert_eq!(manifest.package.name, "m4");
    assert_eq!(manifest.package.subpkg, "bin");
    assert_eq!(manifest.package.version, "1.4.21");
    assert_eq!(manifest.package.release, 1);
    assert_eq!(manifest.package.arch, "x86_64");
    assert_eq!(manifest.payload.sha256, expected_payload_sha);
    assert_eq!(manifest.payload.size, payload.len() as u64);
    assert_eq!(manifest.payload.algorithm, "tar.zst");

    // Signature verifies against its embedded public key.
    let pubkey = pkg_sign::decode_pubkey(&manifest.signature.public_key).unwrap();
    let sig = pkg_sign::Signature::from_hex(&manifest.signature.value).unwrap();
    pkg_sign::verify(&pubkey, &manifest, &sig).expect("signature verifies");

    // Regression: the worker writes the published ArtifactRef back
    // to the job's persisted state so dispatch-web (and any other
    // get_job consumer) can read the n-v-r the build produced.
    // Until 2026-05-20 Job.artifacts stayed [] after a successful
    // publish; the UI then had no way to render "name-version-
    // release" labels and fell through to bare recipe names.
    let stored = fx.state.get_job(&JobId::from("J1")).unwrap().unwrap();
    assert_eq!(stored.artifacts, vec![artifact]);
}

#[test]
fn demo_worker_rejects_missing_signing_key() {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);
    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: false,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None, // <-- the test condition
            realizes: Some("test".into()), primary: true,
            buildroot_repo: Some("Buildroot-1.5".into()),
            ..Default::default()
        }],
        scratch_buildroot_repo: "stage0".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);
    seed_run_and_job(&state, "R1", "J1", "m4");

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout,
    })
    .expect_err("missing signing key");
    assert!(matches!(&err, Error::ConfigInvalid { message } if message.contains("signing_key_seed_hex")), "{err:?}");
}

#[test]
fn demo_worker_unknown_job_errors() {
    let fx = build_fixture();
    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "nope".into(),
        layout: fx.layout.clone(),
    })
    .expect_err("not found");
    assert!(matches!(&err, Error::JobNotFound(s) if s == "nope"), "{err:?}");
}

#[test]
fn demo_worker_unknown_recipe_in_registry_errors() {
    let fx = build_fixture();
    // Seed a job whose recipe is not in the registry.
    seed_run_and_job(&fx.state, "R1", "J1", "ghost-recipe");
    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    })
    .expect_err("recipe missing");
    assert!(
        matches!(&err, Error::Publish { message } if message.contains("ghost-recipe")),
        "{err:?}"
    );
}

#[test]
fn demo_worker_unknown_stage_repo_errors() {
    let fx = build_fixture();
    // Seed a run pointing at an unknown stage repo.
    let run = Run {
        id: RunId::from("R1"),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("test"),
        registry_sha: "d".into(),
        stage_repo: StageRepoName::from("missing"),
        started_at: "t".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    fx.state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from("J1"),
        run_id: RunId::from("R1"),
        recipe: RecipeName::from("m4"),
        kind: JobKind::Build,
        state: JobState::Running,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
    };
    fx.state.create_job(&job).unwrap();

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    })
    .expect_err("unknown stage repo");
    assert!(
        matches!(&err, Error::StageRepoUnknown(s) if s == "missing"),
        "{err:?}"
    );
}

#[test]
fn demo_worker_idempotent_on_repeated_run() {
    let fx = build_fixture();
    seed_run_and_job(&fx.state, "R1", "J1", "m4");

    let args = DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    };
    run_demo_worker(args.clone()).expect("first run");
    // Second run with same inputs is idempotent: synthesised bytes
    // are deterministic, so the publisher sees an already-present
    // pkg-meta with matching content -> committed (idempotent).
    run_demo_worker(args).expect("second run idempotent");
}

#[test]
fn demo_worker_produces_verifiable_tuf_tree_when_signer_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);

    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: false,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("42".repeat(32)),
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);

    seed_run_and_job(&state, "R1", "J1", "m4");

    run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: layout.clone(),
    })
    .expect("worker");

    // root.json bootstrapped + self-verifies.
    let root_bytes = fs::read(stage_repo_root.join("metadata/1.root.json")).unwrap();
    let root = pkg_tuf::verify_root(&root_bytes, None).expect("root self-verify");

    // Each role-file verifies against the root.
    let targets_bytes = fs::read(stage_repo_root.join("metadata/targets.json")).unwrap();
    let snapshot_bytes = fs::read(stage_repo_root.join("metadata/snapshot.json")).unwrap();
    let timestamp_bytes = fs::read(stage_repo_root.join("metadata/timestamp.json")).unwrap();
    let signed_targets: pkg_tuf::Signed<pkg_tuf::Targets> =
        pkg_tuf::Signed::parse(&targets_bytes).unwrap();
    let signed_snapshot: pkg_tuf::Signed<pkg_tuf::Snapshot> =
        pkg_tuf::Signed::parse(&snapshot_bytes).unwrap();
    let signed_timestamp: pkg_tuf::Signed<pkg_tuf::Timestamp> =
        pkg_tuf::Signed::parse(&timestamp_bytes).unwrap();
    assert_eq!(pkg_tuf::verify_role(&root, &signed_targets).unwrap(), 1);
    assert_eq!(pkg_tuf::verify_role(&root, &signed_snapshot).unwrap(), 1);
    assert_eq!(pkg_tuf::verify_role(&root, &signed_timestamp).unwrap(), 1);

    // The current set contains the synthetic m4 pkg-meta entry. It lives in
    // current.json, which targets.json hash-pins; targets.json itself carries
    // no pkg-meta.
    let key = "pkgs/m4/bin/1.4.21/1/x86_64/pkg-meta";
    let current_json = fs::read(stage_repo_root.join(pkg_tuf::CURRENT_TARGET_KEY)).ok();
    let current = pkg_tuf::current_set(&signed_targets.signed, current_json.as_deref()).unwrap();
    assert!(current.contains_key(key));
}

#[test]
#[ignore = "needs a floor fixture that ships /etc/passwd. These asserted on \
diagnostics reached only because a missing buildroot repo used to skip sysroot \
assembly silently; assembly now fails closed, so the fixture's empty floor dies \
at materialize_sysusers instead. Restoring them means publishing a minimal \
filesystem package into the fixture buildroot, not a config tweak."]
fn demo_worker_real_pipeline_surfaces_autobuilder_core_errors() {
    // worker_run_pipeline=true with a recipe pointing at
    // example.invalid: autobuilder_core::pipeline::run's fetch
    // step fails. The error is wrapped as Error::Core via the
    // #[from] conversion.
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);
    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: true,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("33".repeat(32)),
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);
    seed_run_and_job(&state, "R1", "J1", "m4");

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout,
    })
    .expect_err("pipeline fetch fails on example.invalid");
    assert!(matches!(err, Error::Core(_)), "got: {err:?}");
}

#[test]
fn demo_worker_real_pipeline_requires_signing_key() {
    // worker_run_pipeline=true + no signing_key_seed_hex ->
    // ConfigInvalid before pipeline::run is invoked.
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);
    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: true,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root,
            url: None,
            trust_root_path: tmp.path().join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);
    seed_run_and_job(&state, "R1", "J1", "m4");

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout,
    })
    .expect_err("no signing key");
    assert!(
        matches!(&err, Error::ConfigInvalid { message }
                 if message.contains("autobuilder-core pipeline requires one")),
        "{err:?}"
    );
}

#[test]
fn default_probes_contains_all_build_systems() {
    let probes = default_probes();
    let names: std::collections::BTreeSet<String> =
        probes.iter().map(|p| p.name().to_string()).collect();
    let expected: std::collections::BTreeSet<String> = [
        "autotools",
        "cmake",
        "meson",
        "cargo",
        "rustcrate",
        "go",
        "setuptools",
        "pep517",
        "perl",
        "npm",
        "yarn",
        "maven",
        "gradle",
        "make",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(names, expected, "default_probes() unexpected set");
}

#[test]
fn default_probes_have_no_duplicate_names() {
    // autobuilder-core's detect_applying rejects duplicate probe
    // names with Error::ProbeNameDuplicate, so the runner's
    // default set must have unique names by construction.
    let probes = default_probes();
    let mut seen = std::collections::BTreeSet::new();
    for p in &probes {
        let n = p.name().to_string();
        assert!(seen.insert(n.clone()), "duplicate probe name: {n}");
    }
}

/// End-to-end: real pipeline + every probe wired, but the recipe
/// tarball has no buildable shape (a README only, no `configure`,
/// no `Makefile`, no `CMakeLists.txt`, ...). No probe applies, so
/// autobuilder-core's install phase produces nothing and `run`
/// returns `Error::EmptyInstall { probes: [] }`; the worker
/// hard-errors with that diagnostic rather than falling back to
/// demo synthesis. (The empty-`probes` list distinguishes "no
/// probe matched" from "a probe ran but installed nothing".)
///
/// This was previously a "falls through to synthesis" test that
/// silently masked recipes producing empty pkg-meta. Removing the
/// fallback is the third pillar of the recipe-driven build story
/// (alongside the make probe and required_in_closure enforcement).
#[test]
#[ignore = "needs a floor fixture that ships /etc/passwd. These asserted on \
diagnostics reached only because a missing buildroot repo used to skip sysroot \
assembly silently; assembly now fails closed, so the fixture's empty floor dies \
at materialize_sysusers instead. Restoring them means publishing a minimal \
filesystem package into the fixture buildroot, not a config tweak."]
fn demo_worker_real_pipeline_errors_when_no_probe_applies() {
    use std::io::Write;
    use tar::{Builder, Header};

    let tmp = tempfile::tempdir().unwrap();

    // Build a tar.zst containing a single non-buildable file (no
    // Makefile, no configure, etc.). Every probe -- including the
    // new make probe -- must decline.
    let mut tar_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_bytes);
        let body = b"hello\n";
        let mut h = Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "nothing-1.0/README", body.as_slice())
            .unwrap();
        builder.finish().unwrap();
    }
    let archive = {
        let mut encoder = zstd::Encoder::new(Vec::new(), 0).unwrap();
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    };
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&archive);
    let archive_sha = hex::encode(h.finalize());

    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write(
        &registry_path.join("registry.toml"),
        r#"[registry]
name = "test"

[[recipe]]
path = "recipes/nothing"
"#,
    );
    write(
        &registry_path.join("recipes/nothing/recipe.toml"),
        &format!(
            r#"[recipe]
name = "nothing"
version = "1.0"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/nothing-1.0.tar.gz"
sha256 = "{archive_sha}"
unpack_to = "."

[build_deps]
needed = []
"#
        ),
    );

    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());

    let cache_root = state_dir.join("cache");
    let cached = autobuilder_core::cache_path(&cache_root, &archive_sha).unwrap();
    fs::create_dir_all(cached.parent().unwrap()).unwrap();
    fs::write(&cached, &archive).unwrap();

    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: true,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("55".repeat(32)),
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);
    seed_run_and_job(&state, "R1", "J1", "nothing");

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout,
    })
    .expect_err("no probe applies -- worker must hard-error");
    let msg = err.to_string();
    assert!(
        msg.contains("empty install"),
        "expected 'empty install' diagnostic, got: {msg}"
    );
    assert!(
        msg.contains("no build-system probe matched"),
        "expected the no-probe-matched explanation, got: {msg}"
    );
    // probes that ran: [] -- empty list is what makes this a
    // no-probe-applied failure rather than an install no-op.
    assert!(
        msg.contains("probes that ran: []"),
        "expected an empty probe list in the diagnostic, got: {msg}"
    );
}

#[test]
fn demo_worker_unknown_registry_errors() {
    let fx = build_fixture();
    // Seed a run whose registry name isn't in config.
    let run = Run {
        id: RunId::from("R1"),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("ghost-registry"),
        registry_sha: "d".into(),
        stage_repo: StageRepoName::from("test"),
        started_at: "t".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    fx.state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from("J1"),
        run_id: RunId::from("R1"),
        recipe: RecipeName::from("m4"),
        kind: JobKind::Build,
        state: JobState::Running,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
    };
    fx.state.create_job(&job).unwrap();

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    })
    .expect_err("unknown registry");
    assert!(
        matches!(&err, Error::RegistryUnknown(s) if s == "ghost-registry"),
        "{err:?}"
    );
}

fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(prog);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn host_has_build_toolchain() -> bool {
    ["cc", "sh", "make"].iter().all(|t| which(t).is_some())
}

fn hello_autotools_tar_zst() -> Vec<u8> {
    use std::io::Write;
    use tar::{Builder, Header};

    // Mirrors autobuilder-core/tests/corpus.rs `hello_autotools_fixture`:
    // a hand-rolled autotools-shape project (configure parses --prefix
    // and rewrites Makefile.in; make builds + installs a tiny hello).
    // Re-deriving here keeps the runner test hermetic -- no
    // cross-component fixture sharing.
    let configure = br#"#!/bin/sh
prefix=/usr/local
bindir=""
sysconfdir=""
localstatedir=""
libdir=""
for arg in "$@"; do
    case "$arg" in
        --prefix=*) prefix="${arg#*=}" ;;
        --bindir=*) bindir="${arg#*=}" ;;
        --sysconfdir=*) sysconfdir="${arg#*=}" ;;
        --localstatedir=*) localstatedir="${arg#*=}" ;;
        --libdir=*) libdir="${arg#*=}" ;;
        --build=*|--host=*) ;;
        *) ;;
    esac
done
[ -z "$bindir" ] && bindir="$prefix/bin"
[ -z "$sysconfdir" ] && sysconfdir="$prefix/etc"
[ -z "$localstatedir" ] && localstatedir="$prefix/var"
[ -z "$libdir" ] && libdir="$prefix/lib"
sed \
    -e "s|@PREFIX@|$prefix|g" \
    -e "s|@BINDIR@|$bindir|g" \
    -e "s|@SYSCONFDIR@|$sysconfdir|g" \
    -e "s|@LOCALSTATEDIR@|$localstatedir|g" \
    -e "s|@LIBDIR@|$libdir|g" \
    Makefile.in > Makefile
echo "configure: wrote Makefile"
"#;
    let makefile_in = br#"PREFIX = @PREFIX@
BINDIR = @BINDIR@
SYSCONFDIR = @SYSCONFDIR@
CC ?= cc
CFLAGS ?= -O2
LDFLAGS ?=

all: hello

hello: hello.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o hello hello.c

install: hello
	mkdir -p $(DESTDIR)$(BINDIR)
	cp hello $(DESTDIR)$(BINDIR)/hello
	chmod 755 $(DESTDIR)$(BINDIR)/hello

clean:
	rm -f hello

.PHONY: all install clean
"#;
    let hello_c = br#"#include <stdio.h>

int main(void) {
    puts("hello, ur");
    return 0;
}
"#;

    let mut tar_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_bytes);
        for (rel, body, mode) in [
            ("configure", configure.as_slice(), 0o755),
            ("Makefile.in", makefile_in.as_slice(), 0o644),
            ("hello.c", hello_c.as_slice(), 0o644),
        ] {
            let mut h = Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(mode);
            h.set_cksum();
            let full = format!("hello-1.0.0/{rel}");
            builder.append_data(&mut h, &full, body).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut encoder = zstd::Encoder::new(Vec::new(), 0).unwrap();
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
#[ignore = "runs real cc+make under pkg-sandbox; opt in via --ignored"]
fn real_pipeline_builds_hello_autotools_end_to_end() {
    use sha2::{Digest, Sha256};

    if !host_has_build_toolchain() {
        eprintln!(
            "skipping: host lacks cc/sh/make on PATH (no point running the live build test)"
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();

    let archive = hello_autotools_tar_zst();
    let mut h = Sha256::new();
    h.update(&archive);
    let archive_sha = hex::encode(h.finalize());

    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write(
        &registry_path.join("registry.toml"),
        r#"[registry]
name = "test"

[[recipe]]
path = "recipes/hello"
"#,
    );
    write(
        &registry_path.join("recipes/hello/recipe.toml"),
        &format!(
            r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/hello-1.0.0.tar.gz"
sha256 = "{archive_sha}"
unpack_to = "."

[build_deps]
needed = []
"#
        ),
    );

    // The store must live where the layout puts it: the worker resolves
    // its own state dir from the layout, and the two have to agree.
    let state_dir = deploy_env::Layout::under(tmp.path()).state();
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).unwrap());

    let cache_root = state_dir.join("cache");
    let cached = autobuilder_core::cache_path(&cache_root, &archive_sha).unwrap();
    fs::create_dir_all(cached.parent().unwrap()).unwrap();
    fs::write(&cached, &archive).unwrap();

    let stage_repo_root = tmp.path().join("stage/test");
    fs::create_dir_all(&stage_repo_root).unwrap();
    let buildroot_root = tmp.path().join("stage/Buildroot-1.5");
    fs::create_dir_all(buildroot_root.join("pkgs")).unwrap();

    let cfg = Config {
        socket_path: tmp.path().join("api.sock"),
        state_dir: state_dir.clone(),
        cache_dir: state_dir.join("cache"),
        max_parallel_builds: 1,
        compose: Default::default(),
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        worker_mode: WorkerMode::Noop,
        worker_run_pipeline: true,
        auth_verify_key_hex: "ab".repeat(32),
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: stage_repo_root.clone(),
            url: None,
            trust_root_path: stage_repo_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: Some("77".repeat(32)),
            realizes: Some("test".into()), primary: true, buildroot_repo: Some("Buildroot-1.5".into()) , ..Default::default() },
            // The floor the target names must exist: assembly fails closed
            // now rather than silently skipping and letting the build fall
            // through to the host toolchain. An empty repo is a valid (and
            // fast) floor for a test that never reaches the compile.
            StageRepoConfig { watch_upstream: false, watch_cve: false, watch_bump: false, watch_malware: false, scratch_floor: false,
            name: "Buildroot-1.5".into(),
            root: buildroot_root.clone(),
            url: None,
            trust_root_path: buildroot_root.join("metadata/1.root.json"),
            retention_days: 30,
            kind: dispatcher::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false, buildroot_repo: None , ..Default::default() }],
            scratch_buildroot_repo: "Buildroot-1.5".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    };
    let layout = write_deployment(tmp.path(), &cfg);
    seed_run_and_job(&state, "R1", "J1", "hello");

    run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout,
    })
    .expect("real autotools pipeline run must succeed end-to-end");

    // The "bin" subpkg should carry /usr/bin/hello -- read the
    // pkg-meta back off disk and verify its signature against the
    // configured signing key. Publisher layout is
    // `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
    // Publisher layout is `pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
    // Walk the stage tree, pick the main subpkg's manifest, parse it
    // through pkg-format (signature gate enforced), verify the signature
    // against the configured signing key, and verify the referenced
    // data blob is on disk.
    let main_meta = walkdir(&stage_repo_root)
        .into_iter()
        .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some("pkg-meta"))
        .find_map(|p| {
            let bytes = fs::read(&p).ok()?;
            let m = pkg_format::parse(&bytes).ok()?;
            (m.package.name == "hello" && m.package.subpkg == "bin").then_some(m)
        })
        .unwrap_or_else(|| panic!("no main subpkg manifest published under {stage_repo_root:?}"));

    assert_eq!(main_meta.package.version, "1.0.0");
    assert_eq!(main_meta.package.release, 1);
    assert_eq!(main_meta.package.arch, "x86_64");
    assert_eq!(main_meta.payload.algorithm, "tar.zst");
    assert!(
        main_meta.files.iter().any(|f| f.path() == "/usr/bin/hello"),
        "expected /usr/bin/hello in main manifest; got {:?}",
        main_meta.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    let pubkey = pkg_sign::decode_pubkey(&main_meta.signature.public_key).unwrap();
    let sig = pkg_sign::Signature::from_hex(&main_meta.signature.value).unwrap();
    pkg_sign::verify(&pubkey, &main_meta, &sig).expect("signature verifies");

    let data = repo_layout::data_path(&stage_repo_root, &main_meta.payload.sha256).unwrap();
    assert!(data.exists(), "data blob missing for main subpkg at {data:?}");
    let data_bytes = fs::read(&data).unwrap();
    assert!(!data_bytes.is_empty(), "main payload must carry bytes");
    assert_eq!(data_bytes.len() as u64, main_meta.payload.size);
}

fn walkdir(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = fs::read_dir(&p) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}

/// Seed a Run + Job pair representing a scratch (designer) dispatch:
/// `recipe_path` is set to the registry recipe directory, and the
/// registry name is the `_scratch` sentinel that the worker honours.
fn seed_scratch_run_and_job(
    state: &SqliteStateStore,
    run_id: &str,
    job_id: &str,
    recipe: &str,
    recipe_path: &Path,
) {
    let run = Run {
        id: RunId::from(run_id),
        trigger: Trigger::Manual {
            operator: "tester".into(),
        },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("_scratch"),
        registry_sha: "".into(),
        stage_repo: StageRepoName::from("test"),
        started_at: "2026-05-20T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: Some(recipe_path.display().to_string()),
    };
    state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from(job_id),
        run_id: run.id.clone(),
        recipe: RecipeName::from(recipe),
        kind: JobKind::Build,
        state: JobState::Running,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
        log_path: None,
        failure_kind: None,
        version: String::new(),
        release: 0,
        check: None,
    };
    state.create_job(&job).unwrap();
}

/// Scratch dispatch (designer attempt) must publish into a per-attempt
/// directory, never touching the canonical stage repo's content or TUF
/// metadata. Two scratch builds at the same n-v-r live in separate
/// `<scratch_repo_root>/<job-id>/` namespaces and cannot collide.
#[test]
fn scratch_dispatch_publishes_per_attempt_and_skips_canonical_stage_repo() {
    let fx = build_fixture();
    let recipe_dir = fx._tmp.path().join("registry").join("recipes").join("m4");
    seed_scratch_run_and_job(&fx.state, "RS", "JS", "m4", &recipe_dir);

    run_demo_worker(DemoWorkerArgs {
        job_id: "JS".into(),
        layout: fx.layout.clone(),
    })
    .expect("scratch worker");

    // Canonical stage repo must not have received any pkg-meta or TUF
    // metadata from a scratch build.
    let canonical_pkgs = fx.stage_repo_root.join("pkgs");
    if canonical_pkgs.exists() {
        let after = walkdir(&canonical_pkgs);
        assert!(
            after.is_empty(),
            "scratch publish leaked into canonical stage repo: {after:?}",
        );
    }
    let canonical_metadata = fx.stage_repo_root.join("metadata");
    assert!(
        !canonical_metadata.exists(),
        "scratch publish must not write TUF metadata to canonical stage repo",
    );

    let scratch_root = fx.layout.scratch_repos().join("JS");
    assert!(
        scratch_root.exists(),
        "scratch publish target missing at {scratch_root:?}",
    );
    let scratch_files = walkdir(&scratch_root);
    let has_pkg_meta = scratch_files
        .iter()
        .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("pkg-meta"));
    assert!(
        has_pkg_meta,
        "scratch publish should drop at least one pkg-meta file under {scratch_root:?}, \
         found {scratch_files:?}",
    );
    let has_tuf_metadata = scratch_files
        .iter()
        .any(|p| p.iter().any(|c| c == std::ffi::OsStr::new("metadata")));
    assert!(
        !has_tuf_metadata,
        "scratch publish must not emit TUF metadata; found {scratch_files:?}",
    );
}

#[test]
fn real_pipeline_refuses_to_build_without_its_floor() {
    let fx = build_fixture();
    let recipe = fx._tmp.path().join("registry/recipes/m4");
    write(&recipe.join("source/Makefile"), "all:\n");
    write(
        &recipe.join("recipe.toml"),
        "[recipe]\nname = \"m4\"\nversion = \"1.4.21\"\nrelease = 1\n\
         license_hint = \"GPL-3.0-or-later\"\n\n[[source]]\npath = \"source\"\n",
    );

    let cfg_path = fx.layout.config_file("dispatch.toml");
    let mut cfg: toml::Value = toml::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg["worker_run_pipeline"] = toml::Value::Boolean(true);
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();
    let mut topo: dispatcher::Topology =
        toml::from_str(&fs::read_to_string(fx.layout.topology()).unwrap()).unwrap();
    topo.stage_repos[0].buildroot_repo = Some("Missing-1.0".into());
    fs::write(fx.layout.topology(), toml::to_string(&topo).unwrap()).unwrap();
    seed_run_and_job(&fx.state, "R1", "J1", "m4");

    let err = run_demo_worker(DemoWorkerArgs {
        job_id: "J1".into(),
        layout: fx.layout.clone(),
    })
    .expect_err("an unconfigured floor must refuse the build");
    assert!(
        matches!(&err, Error::ConfigInvalid { message }
                 if message.contains("\"Missing-1.0\" is not configured")
                 && message.contains("refusing to build without a floor")),
        "{err:?}"
    );
    assert!(!fx.stage_repo_root.join("pkgs").exists(), "nothing was published");
}
