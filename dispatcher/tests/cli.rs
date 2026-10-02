//! `dispatch` argument handling and exit codes, against the built binary.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_dispatch");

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
