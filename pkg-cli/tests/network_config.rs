//! `[network]` in pkg.toml: the proxy every repository request goes through,
//! and the environment that overrides it.

use std::path::Path;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;

use tiny_http::{Response, Server};

mod support;
use support::pkg_bin;

const VARS: &[&str] = &[
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
    "no_proxy", "NO_PROXY",
];

const REPO: &str = "http://repo.example.invalid/Base";

/// A stand-in proxy, or origin, that answers 404 to everything and reports
/// each request target.
fn server() -> (String, mpsc::Receiver<String>) {
    let server = Server::http("127.0.0.1:0").expect("bind");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for req in server.incoming_requests() {
            let _ = tx.send(req.url().to_string());
            let _ = req.respond(Response::empty(404));
        }
    });
    (format!("http://{addr}"), rx)
}

fn config(dir: &Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("pkg.toml");
    std::fs::write(&p, body).unwrap();
    p
}

fn repo_add(dir: &Path, config: &Path, repo: &str, env: &[(&str, &str)]) -> Output {
    repo_add_with(dir, config, repo, env, &[])
}

fn repo_add_with(
    dir: &Path,
    config: &Path,
    repo: &str,
    env: &[(&str, &str)],
    flags: &[&str],
) -> Output {
    let repos = dir.join("repos.d");
    std::fs::create_dir_all(&repos).unwrap();
    let mut cmd = Command::new(pkg_bin());
    for v in VARS {
        cmd.env_remove(v);
    }
    cmd.envs(env.iter().copied())
        .arg("--repos-dir")
        .arg(&repos)
        .arg("--config")
        .arg(config)
        .arg("--state-root")
        .arg(dir.join("state"))
        .args(flags)
        .args(["repo", "add", repo, "--fingerprint", &"0".repeat(64)])
        .output()
        .expect("spawn pkg")
}

#[test]
fn the_configured_proxy_carries_repository_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (url, seen) = server();
    let cfg = config(dir.path(), &format!("[network]\nproxy = \"{url}\"\n"));
    let out = repo_add(dir.path(), &cfg, REPO, &[]);
    assert!(!out.status.success());
    assert_eq!(seen.try_recv().unwrap(), format!("{REPO}/metadata/1.root.json"));
}

#[test]
fn the_environment_overrides_the_configured_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let (configured, configured_seen) = server();
    let (from_env, env_seen) = server();
    let cfg = config(dir.path(), &format!("[network]\nproxy = \"{configured}\"\n"));
    repo_add(dir.path(), &cfg, REPO, &[("http_proxy", &from_env)]);
    assert_eq!(env_seen.try_recv().unwrap(), format!("{REPO}/metadata/1.root.json"));
    assert!(configured_seen.try_recv().is_err());
}

#[test]
fn no_proxy_in_the_environment_bypasses_the_configured_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let (configured, seen) = server();
    let (origin, origin_seen) = server();
    let cfg = config(dir.path(), &format!("[network]\nproxy = \"{configured}\"\n"));
    let out = repo_add(dir.path(), &cfg, &format!("{origin}/Base"), &[("NO_PROXY", "127.0.0.1")]);
    assert!(!out.status.success());
    assert_eq!(origin_seen.try_recv().unwrap(), "/Base/metadata/1.root.json");
    assert!(seen.try_recv().is_err(), "a bypassed request never reaches the proxy");
}

#[test]
fn an_unusable_proxy_fails_every_command_naming_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), "[network]\nproxy = \"socks5://user:pw@p:1080\"\n");
    let out = repo_add(dir.path(), &cfg, REPO, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains(&cfg.display().to_string()), "{err}");
    assert!(err.contains("only http:// proxies are supported"), "{err}");
    assert!(!err.contains("pw@"), "credentials leaked: {err}");
}

#[test]
fn vvv_traces_the_route_and_each_connection_and_never_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (url, _seen) = server();
    let authed = url.replace("http://", "http://alice:s3cret@");
    let cfg = config(dir.path(), &format!("[network]\nproxy = \"{authed}\"\n"));
    let addr = url.trim_start_matches("http://");

    let quiet = repo_add(dir.path(), &cfg, REPO, &[]);
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("net:"));

    let out = repo_add_with(dir.path(), &cfg, REPO, &[], &["-vvv", "--no-progress"]);
    let err = String::from_utf8_lossy(&out.stderr);
    for want in [
        format!("net: {REPO}: via proxy {url} ([network] proxy)"),
        format!("net: connecting to {addr} at {addr}"),
        format!("net: sending request GET {REPO}/metadata/1.root.json"),
        format!("net: response 404 to GET {REPO}/metadata/1.root.json"),
    ] {
        assert!(err.contains(&want), "missing {want:?} in:\n{err}");
    }
    assert!(!err.contains("s3cret") && !err.contains("YWxpY2U6czNjcmV0"), "credentials leaked:\n{err}");
}
