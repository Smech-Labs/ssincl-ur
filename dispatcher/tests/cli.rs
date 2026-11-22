//! `dispatch` argument handling and exit codes, against the built binary.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_smech-dispatch");

mod common;

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn dispatch")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn no_subcommand_is_a_usage_error() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no subcommand"), "{}", stderr(&o));
}

#[test]
fn an_unknown_subcommand_is_a_usage_error() {
    let o = run(&["frobnicate"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("unknown subcommand 'frobnicate'"), "{}", stderr(&o));
}

#[test]
fn help_exits_zero_and_lists_check_config() {
    let o = run(&["check-config", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("check-config"));
}

#[test]
fn version_exits_zero() {
    assert_eq!(run(&["version"]).status.code(), Some(0));
}

#[test]
fn an_unknown_flag_is_a_usage_error() {
    let o = run(&["check-config", "--bogus"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
}

#[test]
fn check_config_without_a_config_fails_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let o = Command::new(BIN)
        .args(["check-config", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch");
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0, "the root must stay empty");
}

#[test]
fn worker_without_a_job_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let o = Command::new(BIN)
        .args(["worker", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch");
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--job"), "{}", stderr(&o));
}

fn configured_root() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc/dispatcher");
    std::fs::create_dir_all(&etc).unwrap();
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    std::fs::copy(factory, etc.join("dispatch.toml")).unwrap();
    let o = Command::new(BIN).args(["init", "--root"]).arg(tmp.path()).output().unwrap();
    assert!(o.status.success(), "init: {}", stderr(&o));
    tmp
}

fn run_in(root: &std::path::Path, args: &[&str]) -> Output {
    Command::new(BIN).args(args).arg("--root").arg(root).output().expect("spawn dispatch")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn every_subcommand_runs_against_a_valid_config() {
    let root = configured_root();
    let r = root.path();

    let o = run_in(r, &["check-config"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("ok: "), "{}", stdout(&o));

    let o = run_in(r, &["gc", "--dry-run"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("gc --dry-run: would remove 0 work dir(s), 0 log(s)"), "{}", stdout(&o));

    let o = run_in(r, &["gc"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("gc: removed 0 work dir(s), 0 log(s)"), "{}", stdout(&o));

    let o = run_in(r, &["federation-gc"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("federation-gc: reaped 0 cache blob(s)"), "{}", stdout(&o));

    let o = run_in(r, &["reconcile-pins", "--check"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("0 repo(s) drifted"), "{}", stdout(&o));

    let o = run_in(r, &["reconcile-pins"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("no registry primary repos to reconcile"), "{}", stderr(&o));

    let o = run_in(r, &["base-sync"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("no stage repos have a `url` to sync"), "{}", stderr(&o));

    let o = run_in(r, &["worker", "--job", "nope"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("job nope not found"), "{}", stderr(&o));

    let o = run_in(
        r,
        &["stage-repo", "retract", "--stage-repo", "nope", "--name", "a", "--version", "1",
          "--release", "1", "--arch", "x86_64", "--dry-run"],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("stage repo nope not configured"), "{}", stderr(&o));
}

#[test]
fn token_mint_signs_with_the_deployments_auth_key() {
    use dispatcher::TokenVerifier;
    let root = configured_root();
    let o = run_in(root.path(), &["token-mint", "--role", "viewer", "--sub", "alice"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stderr(&o).contains("role=viewer sub=alice"), "{}", stderr(&o));
    let pub_hex =
        std::fs::read_to_string(root.path().join("var/lib/dispatcher/keys/auth.pub.hex")).unwrap();
    let verifier = dispatcher::PasetoTokenVerifier::from_hex_key(pub_hex.trim()).unwrap();
    let claims = verifier.verify(stdout(&o).trim()).expect("the minted token verifies");
    assert_eq!(claims.sub, "alice");

    let o = run_in(root.path(), &["token-mint", "--role", "root"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unknown role 'root'"), "{}", stderr(&o));
    assert!(stdout(&o).is_empty(), "no token on a refused mint");
}

#[test]
fn stage_repo_without_a_subcommand_says_so() {
    let root = configured_root();
    let o = run_in(root.path(), &["stage-repo"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("stage-repo requires a subcommand (retract)"), "{}", stderr(&o));

    let o = run_in(root.path(), &["stage-repo", "bogus"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unknown subcommand 'bogus'"), "{}", stderr(&o));
}

/// A configured root whose topology holds a signed native "Dev" (seed in the
/// keys dir) carrying foo-1.0-1 and bar-2.0-1 and realizing registry "test"
/// (foo 1.0-1), and an unsigned "Bare".
fn root_with_a_published_repo() -> tempfile::TempDir {
    use dispatcher::StageRepoPublisher;
    use std::os::unix::fs::PermissionsExt;
    let root = configured_root();
    let lib = root.path().join("var/lib/dispatcher");
    let dev = lib.join("repos/Dev");
    let recipes = lib.join("recipes/test");
    common::write_registry(&recipes, &[("foo", "1.0", &[])]);
    let topology = dispatcher::Topology {
        registries: vec![common::registry("test", recipes)],
        stage_repos: vec![
            dispatcher::StageRepoConfig {
                buildroot_repo: Some("Bare".into()),
                ..common::realizing("Dev", dev.clone(), "test", true)
            },
            common::stage_repo("Bare", lib.join("repos/Bare")),
        ],
    };
    std::fs::write(lib.join("topology.toml"), toml::to_string(&topology).unwrap()).unwrap();
    let seed = lib.join("keys/Dev.seed");
    std::fs::write(&seed, "0b".repeat(32)).unwrap();
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
    dispatcher::FilesystemPublisher::new([("Dev".to_string(), dev)])
        .with_tuf_signer("Dev", common::make_signer(11))
        .publish_layer(
            &dispatcher::StageRepoName::from("Dev"),
            &[common::item("foo", "bin", "1.0", 1, b"foo"), common::item("bar", "bin", "2.0", 1, b"bar")],
            &dispatcher::RunId::from("R1"),
        )
        .unwrap();
    root
}

fn retract(root: &std::path::Path, repo: &str, extra: &[&str]) -> Output {
    let mut args = vec![
        "stage-repo", "retract", "--stage-repo", repo, "--name", "foo", "--version", "1.0", "--release", "1",
        "--arch", "x86_64",
    ];
    args.extend_from_slice(extra);
    run_in(root, &args)
}

#[test]
fn stage_repo_retract_previews_then_removes_one_nvra() {
    let root = root_with_a_published_repo();
    let r = root.path();
    let meta = r.join("var/lib/dispatcher/repos/Dev/pkgs/foo/bin/1.0/1/x86_64/pkg-meta");

    let o = retract(r, "Dev", &["--dry-run"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("dry-run: would remove 1 target key(s) and 1 on-disk file(s)"), "{}", stdout(&o));
    assert!(stdout(&o).contains("target: pkgs/foo/bin/1.0/1/x86_64/pkg-meta"), "{}", stdout(&o));
    assert!(meta.exists(), "a dry run writes nothing");

    let o = retract(r, "Dev", &[]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("retracted 1 target key(s) and 1 on-disk file(s)"), "{}", stdout(&o));
    assert!(!meta.exists());
    assert!(r.join("var/lib/dispatcher/repos/Dev/pkgs/bar/bin/2.0/1/x86_64/pkg-meta").exists());

    let o = retract(r, "Dev", &["--dry-run"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("no targets matching foo/_/1.0-1/x86_64"), "{}", stderr(&o));
}

#[test]
fn stage_repo_retract_refuses_an_unsigned_repo_and_bad_flags() {
    let root = root_with_a_published_repo();
    let r = root.path();

    let o = retract(r, "Bare", &["--dry-run"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("no targets.json at"), "{}", stderr(&o));

    let o = retract(r, "Bare", &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("stage repo 'Bare' has no signing_key_seed_hex"), "{}", stderr(&o));

    let o = run_in(r, &["stage-repo", "retract", "--stage-repo", "Dev", "--name", "foo", "--version", "1.0", "--release", "one", "--arch", "x86_64"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--release: "), "{}", stderr(&o));

    for (missing, args) in [
        ("--stage-repo", vec!["stage-repo", "retract"]),
        ("--name", vec!["stage-repo", "retract", "--stage-repo", "Dev"]),
        ("--version", vec!["stage-repo", "retract", "--stage-repo", "Dev", "--name", "foo"]),
        ("--release", vec!["stage-repo", "retract", "--stage-repo", "Dev", "--name", "foo", "--version", "1"]),
        ("--arch", vec!["stage-repo", "retract", "--stage-repo", "Dev", "--name", "foo", "--version", "1", "--release", "1"]),
    ] {
        let o = run_in(r, &args);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains(&format!("requires {missing} ")), "{missing}: {}", stderr(&o));
    }
}

#[test]
fn reconcile_pins_reports_drift_then_rolls_the_pointer() {
    let root = root_with_a_published_repo();
    let r = root.path();

    let o = run_in(r, &["reconcile-pins", "--check"]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stdout(&o).contains("Dev (test): 1 change(s)"), "{}", stdout(&o));
    assert!(stdout(&o).contains("  foo  (absent) -> 1.0-1"), "{}", stdout(&o));
    assert!(stdout(&o).contains("1 repo(s) drifted (1 name change(s))"), "{}", stdout(&o));

    let o = run_in(r, &["reconcile-pins"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("reconcile-pins: 1 re-rolled, 0 cleared, 0 unchanged, 0 errored"), "{}", stdout(&o));
    assert!(stdout(&o).contains("reconcile-sets: "), "{}", stdout(&o));

    let o = run_in(r, &["reconcile-pins", "--dry-run"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("0 repo(s) drifted (0 name change(s)), 1 in sync, 0 errored"), "{}", stdout(&o));
}

#[test]
fn the_worker_installs_probes_toml_and_refuses_a_broken_one() {
    let root = configured_root();
    let r = root.path();
    let probes = r.join("etc/dispatcher/probes.toml");
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/../autobuilder-core/contrib/factory/probes.toml"), &probes)
        .unwrap();
    let o = run_in(r, &["worker", "--job", "nope"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).contains(&format!("({})", probes.display())), "{}", stdout(&o));

    std::fs::write(&probes, "[env\n").unwrap();
    let o = run_in(r, &["worker", "--job", "nope"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("probes.toml: "), "{}", stderr(&o));
}

#[test]
fn check_config_refuses_a_missing_state_dir() {
    let root = configured_root();
    std::fs::remove_dir_all(root.path().join("var/lib/dispatcher/state")).unwrap();
    let o = run_in(root.path(), &["check-config"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("is not a directory"), "{}", stderr(&o));
}
