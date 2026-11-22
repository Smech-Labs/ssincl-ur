//! The built binary: no terminal on stdin means the script path, and a
//! failure is a message on stderr and a non-zero exit.

use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_smech-root-ceremony"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn version_and_usage() {
    let (ok, out, _) = run(&["--version"], "");
    assert!(ok);
    assert!(out.starts_with("root-ceremony "), "{out}");
    let (ok, _, err) = run(&["sign", "--bogus"], "");
    assert!(!ok);
    assert!(err.starts_with("root-ceremony: unknown argument --bogus"), "{err}");
}

#[test]
fn a_seed_file_cosign_runs_from_a_script() {
    use pkg_tuf::{RoleName, Root, Signer};
    let dir = tempfile::tempdir().unwrap();
    let key = |b: u8| Signer::new(pkg_sign::PrivateKey::from_bytes([b; 32])).unwrap();
    let (old, stick, clerk) = (key(5), key(6), key(7));
    let mut r = Root::new(1, "2099-01-01T00:00:00Z".into());
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &old).unwrap();
    }
    let v1 = dir.path().join("1.root.json");
    std::fs::write(&v1, old.sign_role(r).unwrap().to_json_bytes().unwrap()).unwrap();
    let mut r = Root::new(2, "2099-01-01T00:00:00Z".into());
    pkg_tuf::enroll(&mut r, RoleName::Root, &stick).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &clerk).unwrap();
    }
    let v2 = dir.path().join("2.root.json");
    std::fs::write(&v2, stick.sign_role(r).unwrap().to_json_bytes().unwrap()).unwrap();
    let seed = dir.path().join("k.seed");
    std::fs::write(&seed, hex::encode([5u8; 32])).unwrap();
    let (v1_s, v2_s, seed_s) = (v1.to_str().unwrap(), v2.to_str().unwrap(), seed.to_str().unwrap());

    let (ok, _, err) = run(&["verify", "--root", v2_s, "--previous", v1_s], "");
    assert!(!ok, "a cutover without the old key verified");
    assert!(err.contains("does not verify"), "{err}");
    let cosign = ["cosign", "--seed-file", seed_s, "--root", v2_s, "--previous", v1_s];
    let (ok, _, err) = run(&cosign, "");
    assert!(!ok);
    assert!(err.contains("input ended at the prompt"), "{err}");
    let (ok, out, err) = run(&cosign, "yes\n");
    assert!(ok, "{err}");
    assert!(out.contains("VERIFIES as the successor of version 1"), "{out}");
    let (ok, _, _) = run(&["verify", "--root", v2_s, "--previous", v1_s], "");
    assert!(ok);
}

/// S3 of the 2026-10-08 root-ceremony review: a driver reading stdout
/// would have collected both sheets, which is the seed.
#[test]
fn init_refuses_without_a_terminal_and_prints_no_sheet() {
    let dir = tempfile::tempdir().unwrap();
    let (ok, out, err) = run(&["init", "--usb", dir.path().to_str().unwrap()], "");
    assert!(!ok);
    assert!(err.contains("runs only at a terminal"), "{err}");
    assert!(!out.contains("SHEET"), "{out}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
