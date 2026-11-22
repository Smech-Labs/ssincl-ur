//! Startup contract for the `designer-api` binary, spawned under a `--root` tempdir.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_smech-curate-api");

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn statedir(root: &Path) -> PathBuf {
    root.join("var/lib/dispatcher")
}

fn seed_root(root: &Path) {
    let keys = statedir(root).join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let vk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    std::fs::write(keys.join("auth.pub.hex"), hex::encode(vk.to_bytes())).unwrap();
    std::fs::create_dir_all(statedir(root).join("designer")).unwrap();
}

fn command(root: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args).arg("--root").arg(root).env_remove("LISTEN_FDS").env_remove("LISTEN_PID");
    c
}

#[test]
fn corrupt_config_refuses_to_start() {
    let t = tempfile::tempdir().unwrap();
    seed_root(t.path());
    std::fs::write(statedir(t.path()).join("designer/config.toml"), "this is = not [ valid").unwrap();
    let out = command(t.path(), &["serve"]).stdin(Stdio::null()).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("designer-api serve: config "), "{err}");
    assert!(err.contains("config.toml"), "{err}");
    assert!(!t.path().join("run/designer-api/designer-api.sock").exists());
}

#[test]
fn missing_config_starts_and_answers_healthz() {
    let t = tempfile::tempdir().unwrap();
    seed_root(t.path());
    let child = command(t.path(), &["serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = Killed(child);
    let sock = t.path().join("run/designer-api/designer-api.sock");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stream = loop {
        if let Ok(s) = UnixStream::connect(&sock) {
            break s;
        }
        assert!(Instant::now() < deadline, "designer-api never bound {}", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    };
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream
        .write_all(b"GET /designer/v1/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

#[test]
fn usage_names_the_socket_it_binds() {
    let t = tempfile::tempdir().unwrap();
    let out = Command::new(BIN).arg("--help").output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let bound = deploy_env::Layout::under(t.path()).client_socket("designer-api");
    let bound = bound.strip_prefix(t.path()).unwrap();
    assert!(text.contains(&format!("/{}", bound.display())), "{text}");
    assert!(!text.contains("/run/dispatcher/designer-api.sock"), "{text}");
}

#[test]
fn unknown_serve_flag_exits_2_with_usage() {
    let out = Command::new(BIN).args(["serve", "--bogus"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("unknown flag") && err.contains("usage:"), "{err}");
}
