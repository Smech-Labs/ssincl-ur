//! The license-api binary: argument handling, fail-closed startup and
//! one authenticated request against a temp-root deployment.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use autobuilder_api::{Role, Scope, TOKEN_AUDIENCE, TokenClaims};

const TEST_SEED_HEX: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_smech-license-api"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn license-api");
    (
        output.status.code().expect("license-api exited via signal"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn layout(root: &Path) -> deploy_env::Layout {
    deploy_env::Layout::from_root_arg(Some(root.to_path_buf()))
}

#[test]
fn no_args_and_help_print_the_usage_with_the_real_socket_path() {
    let socket = deploy_env::Layout::system().client_socket("license-api");
    for args in [&[][..], &["help"][..], &["--help"][..]] {
        let (code, _out, err) = run(args);
        assert_eq!(code, 0, "{args:?}: {err}");
        assert!(err.contains(socket.to_str().unwrap()), "{args:?}: {err}");
        assert!(err.contains("scan/finish"), "{err}");
    }
}

#[test]
fn unknown_subcommands_and_flags_exit_two() {
    assert_eq!(run(&["nonesuch"]).0, 2);
    assert_eq!(run(&["serve", "--nonesuch"]).0, 2);
    assert_eq!(run(&["serve", "/a/positional"]).0, 2);
    assert_eq!(run(&["seed-reference", "--nonesuch"]).0, 2);
    assert_eq!(run(&["seed-reference", "--root"]).0, 2);
}

#[test]
fn serve_fails_closed_without_a_verification_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(&["serve", "--root", tmp.path().to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("no verification key"), "{err}");
    assert!(!layout(tmp.path()).client_socket("license-api").exists());
}

#[test]
fn serve_fails_closed_on_an_empty_verification_key() {
    let tmp = tempfile::tempdir().unwrap();
    let keys = layout(tmp.path()).keys();
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("auth.pub.hex"), "\n").unwrap();
    let (code, _out, err) = run(&["serve", "--root", tmp.path().to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("is empty"), "{err}");
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn get(socket: &Path, path: &str, token: Option<&str>) -> u16 {
    request(socket, "GET", path, token, b"").0
}

fn request(socket: &Path, method: &str, path: &str, token: Option<&str>, body: &[u8]) -> (u16, String) {
    let mut s = UnixStream::connect(socket).expect("connect license-api");
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    s.write_all(body).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let status = resp.split_whitespace().nth(1).and_then(|c| c.parse().ok()).expect("status line");
    (status, resp)
}

#[test]
fn serve_answers_with_a_token_and_refuses_without_one() {
    let tmp = tempfile::Builder::new().prefix("lapi").tempdir_in("/tmp").unwrap();
    let l = layout(tmp.path());
    std::fs::create_dir_all(l.keys()).unwrap();
    let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
    let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    std::fs::write(l.keys().join("auth.pub.hex"), hex::encode(vk.to_bytes())).unwrap();

    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_smech-license-api"))
            .args(["serve", "--root", tmp.path().to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn license-api"),
    );
    let socket = l.client_socket("license-api");
    let deadline = Instant::now() + Duration::from_secs(60);
    while UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "license-api never bound {}", socket.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(l.component("license").join("journal.sqlite").exists());

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let claims = TokenClaims {
        sub: "alice".into(),
        role: Role::Viewer,
        scope: Scope::unrestricted(),
        iat: now - 30,
        exp: now + 3600,
        aud: TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    };
    let token = dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
    assert_eq!(get(&socket, "/license/v1/healthz", None), 200);
    assert_eq!(get(&socket, "/license/v1/corpus_stats", None), 401);
    assert_eq!(get(&socket, "/license/v1/corpus_stats", Some("v4.public.junk")), 401);
    assert_eq!(get(&socket, "/license/v1/corpus_stats", Some(&token)), 200);
    let rank = "/license/v1/reference/rank";
    let (status, resp) = request(&socket, "POST", rank, Some(&token), b"{\"snippet\": \"\xff\xfe\"}");
    assert_eq!(status, 400, "{resp}");
    assert!(resp.contains("unreadable request body"), "{resp}");
}
