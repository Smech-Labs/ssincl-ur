//! Drive the `upstream-resolver-api` binary over a Unix socket
//! end-to-end: bind, authenticate, dispatch.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TEST_SEED_HEX: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

fn verify_key_hex() -> String {
    let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
    let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    hex::encode(vk.to_bytes())
}

fn token(role: autobuilder_api::Role) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = autobuilder_api::TokenClaims {
        sub: "test".into(),
        role,
        scope: autobuilder_api::Scope::unrestricted(),
        iat: now - 30,
        exp: now + 3600,
        aud: autobuilder_api::TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    };
    dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap()
}

struct Server {
    child: Child,
    socket: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server(dir: &std::path::Path) -> Server {
    // `--root` re-roots the whole FHS tree under `dir`, so the key and the
    // socket land at their deployment paths underneath it.
    let layout = deploy_env::Layout::under(dir);
    std::fs::create_dir_all(layout.keys()).unwrap();
    std::fs::write(layout.key_file("auth-dev.pub.hex"), verify_key_hex()).unwrap();
    let socket = layout.socket("upstream-resolver-api");

    let child = Command::new(env!("CARGO_BIN_EXE_upstream-resolver-api"))
        .arg("serve")
        .arg("--root")
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "socket never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }
    Server { child, socket }
}

/// Send one HTTP request over the UDS, return (status_code, body).
fn request(socket: &std::path::Path, raw: &str) -> (u16, String) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap();
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn post(path: &str, auth: Option<&str>, body: &str) -> String {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    req
}

#[test]
fn healthz_is_public() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = start_server(tmp.path());
    let (status, body) = request(
        &srv.socket,
        "GET /upstream/v1/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"ok\""));
}

#[test]
fn suggest_requires_auth_then_works() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = start_server(tmp.path());

    let unauth = post("/upstream/v1/suggest", None, "{}");
    let (status, _) = request(&srv.socket, &unauth);
    assert_eq!(status, 401);

    let tok = token(autobuilder_api::Role::Viewer);
    let authed = post(
        "/upstream/v1/suggest",
        Some(&tok),
        r#"{"name":"tar","version":"1.35","ecosystem":"gnu"}"#,
    );
    let (status, body) = request(&srv.socket, &authed);
    assert_eq!(status, 200);
    assert!(body.contains("ftp.gnu.org"));
}

#[test]
fn key_lookup_persist_needs_curator() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = start_server(tmp.path());
    let viewer = token(autobuilder_api::Role::Viewer);
    let fpr = "A".repeat(40);
    let body = format!(r#"{{"fingerprint":"{fpr}","persist":true}}"#);
    let (status, _) = request(
        &srv.socket,
        &post("/upstream/v1/key-lookup", Some(&viewer), &body),
    );
    assert_eq!(status, 403);
}
