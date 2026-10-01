//! Surface smoke for dispatcher: lib types link, the bin
//! compiles, every public trait can be referenced, scaffold stubs
//! return Error::NotImplemented as advertised.

use std::path::PathBuf;

use dispatcher::{
    AuditEntry, AuthorizationDecision, BackoffRow, BuildMode, Config, Daemon, DispatchKind, DispatchRequest, Error,
    JobFilter, JobId, PublishItem, PublishOutcome, RegistryConfig, Role, RunId, RunSummary,
    Scheduler,
    Signature, SigningKeyRole, SigningService, StageRepoConfig, StageRepoName, StageRepoPublisher,
    StateStore, TokenClaims, TokenVerifier, Trigger, WorkerExit, WorkerHandle, WorkerHarness,
};

#[test]
fn daemon_from_config_builds_against_tempdir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = sample_config();
    cfg.state_dir = dir.path().to_path_buf();
    cfg.auth_verify_key_hex = "ab".repeat(32); // any valid hex+length
    let daemon = Daemon::from_config(cfg, None).expect("from_config");
    let _ = daemon.app_state();
}

#[test]
fn a_registry_added_to_the_live_layout_dispatches_without_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = sample_config();
    cfg.state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cfg.state_dir).unwrap();
    let daemon = Daemon::from_config(cfg, None).expect("from_config");
    let app = daemon.app_state();
    let req = || DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: "base".into(),
            recipe: "m4".into(),
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    assert!(matches!(
        app.scheduler.dispatch_run(req()),
        Err(Error::RegistryUnknown(_))
    ));

    // What the layout API's apply_topology does on a registry create.
    let recipes = dir.path().join("recipes/base");
    std::fs::create_dir_all(&recipes).unwrap();
    std::fs::write(
        recipes.join("registry.toml"),
        "[registry]\nname = \"base\"\n\n[[recipe]]\npath = \"recipes/m4\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(recipes.join("recipes/m4")).unwrap();
    std::fs::write(
        recipes.join("recipes/m4/recipe.toml"),
        format!(
            "[recipe]\nname = \"m4\"\nversion = \"1.4.21\"\nrelease = 1\n\
             license_hint = \"GPL-3.0-or-later\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.invalid/m4.tar.gz\"\nsha256 = \"{}\"\nunpack_to = \".\"\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    {
        let mut topo = app.topology.write().unwrap();
        topo.registries.push(RegistryConfig {
            name: "base".into(),
            git_url: format!("file://{}", recipes.display()),
            local_path: recipes,
            default_mode: BuildMode::Release,
            closure: None,
        });
        topo.stage_repos.push(StageRepoConfig {
            name: "Base".into(),
            root: dir.path().join("repos/Base"),
            realizes: Some("base".into()),
            primary: true,
            ..Default::default()
        });
    }
    app.scheduler.dispatch_run(req()).expect("dispatch after a live add");
}

#[test]
fn daemon_from_config_rejects_missing_state_dir() {
    let mut cfg = sample_config();
    cfg.state_dir = PathBuf::from("/definitely/not/a/real/path/here");
    let err = Daemon::from_config(cfg, None).expect_err("missing state_dir");
    assert!(matches!(err, Error::ConfigInvalid { .. }));
}

#[test]
fn daemon_from_config_rejects_invalid_auth_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = sample_config();
    cfg.state_dir = dir.path().to_path_buf();
    cfg.auth_verify_key_hex = "not-hex".into();
    let err = Daemon::from_config(cfg, None).expect_err("invalid key");
    assert!(matches!(err, Error::ConfigInvalid { .. }));
}

#[test]
fn the_operator_half_of_config_round_trips_via_toml() {
    // Only operator policy round-trips. Paths, key material and the
    // topology are `serde(skip)`: they come from the deployment layout,
    // the gated keys dir, and topology.toml respectively, so they must
    // NOT survive a trip through /etc. See docs/design/deployment-layout.md.
    let cfg = sample_config();
    let s = toml::to_string(&cfg).expect("serialize");
    let back: Config = toml::from_str(&s).expect("deserialize");

    assert_eq!(cfg.worker_mode, back.worker_mode);
    assert_eq!(cfg.max_parallel_builds, back.max_parallel_builds);
    assert_eq!(cfg.gc, back.gc);
    assert_eq!(cfg.converge, back.converge);
    assert_eq!(cfg.federation, back.federation);
    assert_eq!(cfg.scratch_buildroot_repo, back.scratch_buildroot_repo);
}

#[test]
fn config_toml_never_carries_paths_keys_or_topology() {
    let s = toml::to_string(&sample_config()).expect("serialize");
    for banned in [
        "socket_path",
        "state_dir",
        "auth_verify_key_hex",
        "[[registries]]",
        "[[stage_repos]]",
    ] {
        assert!(!s.contains(banned), "{banned} must not reach /etc:\n{s}");
    }
}

#[test]
fn dispatch_request_round_trips_via_json() {
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: "native".into(),
            recipe: "m4".into(),
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
    };
    let s = serde_json::to_string(&req).unwrap();
    let back: DispatchRequest = serde_json::from_str(&s).unwrap();
    assert_eq!(req, back);
}

#[test]
fn audit_entry_round_trips_via_json() {
    let entry = AuditEntry {
        ts: "2026-05-16T00:00:00Z".into(),
        subject: "alice".into(),
        action: "dispatch".into(),
        target: "registry/native".into(),
        token_claims_hash: "f".repeat(64),
    };
    let s = serde_json::to_string(&entry).unwrap();
    let back: AuditEntry = serde_json::from_str(&s).unwrap();
    assert_eq!(entry, back);
}

#[test]
fn job_filter_omits_optional_fields_when_empty() {
    let f = JobFilter::default();
    let s = serde_json::to_string(&f).unwrap();
    assert_eq!(s, "{}", "empty filter must serialise to {{}}");
}

#[test]
fn worker_exit_variants_have_distinct_values() {
    let a = WorkerExit::Ok;
    let b = WorkerExit::Failed { exit_code: 1 };
    let c = WorkerExit::Killed { signal: 9 };
    assert_ne!(a, b);
    assert_ne!(b, c);
}

#[test]
fn signing_key_role_is_copy() {
    let r = SigningKeyRole::StageHot;
    let r2 = r;
    assert_eq!(r, r2);
}

#[test]
fn worker_mode_default_is_subprocess() {
    // Production-shaped default: chunk-8 flip locks Subprocess as
    // the only sensible default now that the real worker pipeline
    // is wired (fetch + probes + build + repro gate + publish).
    // Tests opt down to Noop explicitly.
    assert_eq!(
        dispatcher::WorkerMode::default(),
        dispatcher::WorkerMode::Subprocess
    );
}

#[test]
fn worker_run_pipeline_default_is_true() {
    // A bare TOML config (no `worker_run_pipeline = ...`) parses
    // with the real-pipeline path enabled. The opt-out (`false`)
    // is the escape hatch, not the default.
    let toml_str = r#"
socket_path = "/run/autobuilder/api.sock"
state_dir = "/var/lib/autobuilder"
auth_verify_key_hex = "0000000000000000000000000000000000000000000000000000000000000000"
"#;
    let cfg: Config = toml::from_str(toml_str).expect("parse minimal config");
    assert!(cfg.worker_run_pipeline);
}

#[test]
fn authorization_decision_distinguishes_grant_and_deny() {
    let g = AuthorizationDecision::Granted;
    let d = AuthorizationDecision::Denied {
        reason: "scope".into(),
    };
    assert_ne!(g, d);
}

#[test]
fn publish_outcome_distinguishes_variants() {
    let a = PublishOutcome::Committed { artefacts: 3 };
    let b = PublishOutcome::NoOp;
    let c = PublishOutcome::Rejected {
        reason: "content drift on same path".into(),
    };
    assert_ne!(a, b);
    assert_ne!(a, c);
}

// The trait-object smoke tests confirm every trait can be referenced
// as `dyn Trait` -- the daemon takes them as &dyn or Arc<dyn>, so we
// pin the dyn-compatibility here.

#[test]
fn traits_are_dyn_compatible() {
    fn _state(_: &dyn StateStore) {}
    fn _scheduler(_: &dyn Scheduler) {}
    fn _worker(_: &dyn WorkerHarness) {}
    fn _publisher(_: &dyn StageRepoPublisher) {}
    fn _verifier(_: &dyn TokenVerifier) {}
    fn _signing(_: &dyn SigningService) {}
}

// Stub impls verifying trait surface signatures by satisfying them.

struct StubState;
impl StateStore for StubState {
    fn create_run(&self, _: &dispatcher::Run) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn create_job(&self, _: &dispatcher::Job) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn update_job_state(
        &self,
        _: &JobId,
        _: dispatcher::JobState,
    ) -> Result<bool, Error> {
        Err(Error::NotImplemented)
    }
    fn set_job_failure_kind(
        &self,
        _: &JobId,
        _: autobuilder_api::JobFailureKind,
    ) -> Result<(), Error> {
        Ok(())
    }
    fn update_job_artifacts(
        &self,
        _: &JobId,
        _: &[dispatcher::ArtifactRef],
    ) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn set_dep_fingerprint(&self, _: &JobId, _: &str) -> Result<(), Error> {
        Ok(())
    }
    fn set_job_check_result(
        &self,
        _: &JobId,
        _: &autobuilder_api::CheckCounts,
    ) -> Result<(), Error> {
        Ok(())
    }
    fn bump_interrupt_count(&self, _: &JobId) -> Result<u32, Error> {
        Ok(1)
    }
    fn append_event(
        &self,
        _: &JobId,
        _: &dispatcher::JobEvent,
    ) -> Result<i64, Error> {
        Err(Error::NotImplemented)
    }
    fn events_after_global(
        &self,
        _: i64,
        _: usize,
    ) -> Result<Vec<(JobId, i64, dispatcher::JobEvent)>, Error> {
        Ok(Vec::new())
    }
    fn max_event_id(&self) -> Result<i64, Error> {
        Ok(0)
    }
    fn list_jobs(&self, _: &JobFilter) -> Result<Vec<dispatcher::Job>, Error> {
        Ok(Vec::new())
    }
    fn list_backoff_rows(&self) -> Result<Vec<BackoffRow>, Error> {
        Ok(Vec::new())
    }
    fn get_job(&self, _: &JobId) -> Result<Option<dispatcher::Job>, Error> {
        Ok(None)
    }
    fn list_runs(&self, _: &StageRepoName) -> Result<Vec<dispatcher::Run>, Error> {
        Ok(Vec::new())
    }
    fn get_run(&self, _: &RunId) -> Result<Option<dispatcher::Run>, Error> {
        Ok(None)
    }
    fn update_run_summary(&self, _: &RunId, _: &RunSummary) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn set_run_finished_at(&self, _: &RunId, _: &str) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn list_events(
        &self,
        _: &JobId,
        _: Option<i64>,
        _: usize,
    ) -> Result<Vec<(i64, dispatcher::JobEvent)>, Error> {
        Ok(Vec::new())
    }
    fn audit_append(&self, _: &AuditEntry) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
    fn audit_tail(&self, _: usize) -> Result<Vec<AuditEntry>, Error> {
        Ok(Vec::new())
    }
}

struct StubScheduler;
impl Scheduler for StubScheduler {
    fn dispatch_run(&self, _: DispatchRequest) -> Result<RunId, Error> {
        Err(Error::NotImplemented)
    }
    fn cancel_run(&self, _: &RunId) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
}

struct StubWorker;
impl WorkerHarness for StubWorker {
    fn spawn(&self, _: &JobId) -> Result<WorkerHandle, Error> {
        Err(Error::NotImplemented)
    }
    fn cancel(&self, _: &JobId) -> Result<bool, Error> {
        Err(Error::NotImplemented)
    }
    fn wait(&self, _: WorkerHandle) -> Result<WorkerExit, Error> {
        Err(Error::NotImplemented)
    }
}

struct StubPublisher;
impl StageRepoPublisher for StubPublisher {
    fn publish_layer(
        &self,
        _: &StageRepoName,
        _: &[PublishItem],
        _: &RunId,
    ) -> Result<PublishOutcome, Error> {
        Err(Error::NotImplemented)
    }
    fn write_run_record(
        &self,
        _: &StageRepoName,
        _: &dispatcher::RunRecord,
    ) -> Result<(), Error> {
        Err(Error::NotImplemented)
    }
}

struct StubVerifier;
impl TokenVerifier for StubVerifier {
    fn verify(&self, _: &str) -> Result<TokenClaims, Error> {
        Err(Error::NotImplemented)
    }
    fn authorize(
        &self,
        _: &TokenClaims,
        _: Role,
        _: Option<&str>,
        _: Option<&str>,
    ) -> AuthorizationDecision {
        AuthorizationDecision::Denied {
            reason: "stub".into(),
        }
    }
}

struct StubSigning;
impl SigningService for StubSigning {
    fn sign_manifest(&self, _: SigningKeyRole, _: &[u8]) -> Result<Signature, Error> {
        Err(Error::NotImplemented)
    }
}

#[test]
fn stubs_satisfy_traits() {
    let state: &dyn StateStore = &StubState;
    let sched: &dyn Scheduler = &StubScheduler;
    let worker: &dyn WorkerHarness = &StubWorker;
    let pub_: &dyn StageRepoPublisher = &StubPublisher;
    let auth: &dyn TokenVerifier = &StubVerifier;
    let sign: &dyn SigningService = &StubSigning;

    assert!(state.list_jobs(&JobFilter::default()).is_ok());
    assert!(matches!(
        sched.dispatch_run(DispatchRequest {
            attestations: Vec::new(),
            kind: DispatchKind::Registry {
                registry: "x".into(),
                recipe: "x".into(),
                stage_repo: None,
            },
            mode: BuildMode::Release,
            trigger: Trigger::Scheduled,
        }),
        Err(Error::NotImplemented)
    ));
    assert!(matches!(
        worker.spawn(&JobId::from("j")),
        Err(Error::NotImplemented)
    ));
    assert!(matches!(
        pub_.publish_layer(&StageRepoName::from("s"), &[], &RunId::from("r")),
        Err(Error::NotImplemented)
    ));
    assert!(matches!(auth.verify(""), Err(Error::NotImplemented)));
    assert!(matches!(
        sign.sign_manifest(SigningKeyRole::StageHot, &[]),
        Err(Error::NotImplemented)
    ));
}

#[test]
fn defaulted_trait_methods_are_inert() {
    let state: &dyn StateStore = &StubState;
    let run = RunId::from("r");
    assert!(state.list_all_runs().unwrap().is_empty());
    assert_eq!(state.run_closure_store(&run).unwrap(), None);
    state.set_run_closure_store(&run, "s").unwrap();
    assert!(state.source_attestation("aa").unwrap().is_none());
    assert!(state.latest_check_result("r", "1", 1, None).unwrap().is_none());
    assert!(state.latest_composition_build("c").unwrap().is_none());
    assert!(state.composition_builds("c").unwrap().is_empty());
    state.forget_composition_build("b").unwrap();
    assert!(state.image_test_run("r").unwrap().is_none());
    assert!(state.image_test_report("r").unwrap().is_none());
    assert!(state.image_test_checks("r").unwrap().is_empty());
    assert!(state.image_test_artifacts("r").unwrap().is_empty());
    assert!(state.image_test_blob_declarations("aa").unwrap().is_empty());
    assert!(state.forget_image_test_build("c", "b").unwrap().is_empty());
    assert!(state.recent_compose_attempts("c", 5).unwrap().is_empty());
    assert!(state.load_topology().unwrap().is_none());
    state
        .save_topology(&dispatcher::Topology {
            registries: Vec::new(),
            stage_repos: Vec::new(),
        })
        .unwrap();
    assert!(state.layout_audit_tail(5).unwrap().is_empty());

    let publisher: &dyn StageRepoPublisher = &StubPublisher;
    let s = StageRepoName::from("s");
    let pins = std::collections::BTreeMap::new();
    publisher.publish_provisional_pins(&s, &pins, &pins).unwrap();
    publisher.clear_provisional_pins(&s).unwrap();
    assert_eq!(publisher.published_facts(&s), (String::new(), Vec::new()));
}

fn sample_config() -> Config {
    Config {
        socket_path: PathBuf::from("/run/autobuilder/api.sock"),
        state_dir: PathBuf::from("/var/lib/autobuilder"),
        cache_dir: PathBuf::from("/var/cache/autobuilder"),
        max_parallel_builds: 2,
        compose: Default::default(),
        worker_mode: dispatcher::WorkerMode::Noop,
        worker_run_pipeline: false,
        auth_verify_key_hex: "00".repeat(32),
        registries: vec![RegistryConfig {
            name: "native".into(),
            git_url: "https://example/native".into(),
            local_path: PathBuf::from("/var/lib/autobuilder/registries/native"),
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "native".into(),
            root: PathBuf::from("/srv/stage/native"),
            url: None,
            trust_root_path: PathBuf::from("/srv/stage/native/metadata/1.root.json"),
            retention_days: 30,
        kind: dispatcher::StageRepoKind::Native,
        signing_key_seed_hex: None,
        realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() }],
        scratch_buildroot_repo: "stage0".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    }
}
