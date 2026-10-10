//! The built binary: no terminal on stdin means the script path, and a
//! failure is a message on stderr and a non-zero exit.

use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_root-ceremony"))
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
    let dir = tempfile::tempdir().unwrap();
    let online = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_bytes([5; 32])).unwrap();
    let mut r = pkg_tuf::Root::new(1, "2099-01-01T00:00:00Z".into());
    for role in [pkg_tuf::RoleName::Root, pkg_tuf::RoleName::Targets, pkg_tuf::RoleName::Snapshot, pkg_tuf::RoleName::Timestamp] {
        pkg_tuf::enroll(&mut r, role, &online).unwrap();
    }
    let unsigned = pkg_tuf::Signed { signed: r, signatures: vec![] };
    let root = dir.path().join("1.root.json");
    std::fs::write(&root, unsigned.to_json_bytes().unwrap()).unwrap();
    let seed = dir.path().join("k.seed");
    std::fs::write(&seed, hex::encode([5u8; 32])).unwrap();
    let root_s = root.to_str().unwrap();

    let (ok, _, err) = run(&["verify", "--root", root_s], "");
    assert!(!ok, "an unsigned root verified");
    assert!(err.contains("does not verify"), "{err}");
    let (ok, _, err) = run(&["cosign", "--seed-file", seed.to_str().unwrap(), "--root", root_s], "");
    assert!(!ok);
    assert!(err.contains("input ended at the prompt"), "{err}");
    let (ok, out, err) = run(&["cosign", "--seed-file", seed.to_str().unwrap(), "--root", root_s], "yes\n");
    assert!(ok, "{err}");
    assert!(out.contains("VERIFIES on its own"), "{out}");
    let (ok, _, _) = run(&["verify", "--root", root_s], "");
    assert!(ok);
}

/// S3 of the 2026-10-08 root-ceremony review: a driver reading stdout
/// would have collected both sheets, which is the seed.
#[test]
fn init_refuses_without_a_terminal_and_prints_no_sheet() {
    let dir = tempfile::tempdir().unwrap();
    let pass = "correct horse battery\n";
    let (ok, out, err) = run(&["init", "--usb", dir.path().to_str().unwrap()], &pass.repeat(2));
    assert!(!ok);
    assert!(err.contains("runs only at a terminal"), "{err}");
    assert!(!out.contains("SHEET"), "{out}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
