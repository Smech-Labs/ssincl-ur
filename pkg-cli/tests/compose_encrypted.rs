//! `[disk] encrypt_root`: the passphrase arrives on stdin, once, before
//! anything else happens, and never leaves pkg in any output.
//!
//! Unprivileged: every case here ends at a refusal. The install itself is
//! compose-disk's `tests/live_device.rs`.

mod support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use support::pkg_bin;

const PASS: &str = "correct horse battery staple";

fn descriptor(dir: &Path) -> PathBuf {
    let desc = dir.join("install.toml");
    std::fs::write(
        &desc,
        "[composition]\n\
         name = \"encrypted-test\"\n\
         type = \"disk\"\n\
         \n\
         [packages]\n\
         needed = [\"hello\"]\n\
         \n\
         [disk]\n\
         size_mib = 4096\n\
         esp_mib = 260\n\
         format = \"raw\"\n\
         initrd = \"dracut\"\n\
         encrypt_root = \"luks2\"\n\
         \n\
         [guest]\n",
    )
    .unwrap();
    desc
}

/// Run `pkg compose` with `stdin` written into a pipe and closed.
fn compose(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(pkg_bin());
    cmd.arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", dir.join("no-repo").to_str().unwrap(), "compose"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match stdin {
        Some(_) => cmd.stdin(Stdio::piped()),
        None => cmd.stdin(Stdio::null()),
    };
    let mut child = cmd.spawn().expect("spawn pkg");
    if let Some(bytes) = stdin {
        let _ = child.stdin.take().unwrap().write_all(bytes);
    }
    child.wait_with_output().expect("wait")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn an_image_file_is_refused_before_stdin_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let desc = descriptor(tmp.path());
    let out = tmp.path().join("x.raw");
    let o = compose(
        tmp.path(),
        &["--composition", desc.to_str().unwrap(), "--output", out.to_str().unwrap()],
        Some(PASS.as_bytes()),
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("needs --target"), "{}", stderr(&o));
}

#[test]
fn a_passphrase_no_one_can_type_is_refused_before_anything_else() {
    let tmp = tempfile::tempdir().unwrap();
    let desc = descriptor(tmp.path());
    // Not a device: were the read not first, this is what would be refused.
    let target = tmp.path().join("not-a-disk");
    std::fs::write(&target, b"").unwrap();
    for (input, why) in [
        (Some(&b"correct horse\n"[..]), "newline"),
        (Some(&b""[..]), "empty"),
        (None, "empty"),
    ] {
        let o = compose(
            tmp.path(),
            &["--composition", desc.to_str().unwrap(), "--target", target.to_str().unwrap()],
            input,
        );
        assert!(!o.status.success());
        let e = stderr(&o);
        assert!(e.contains("passphrase is refused") && e.contains(why), "{why}: {e}");
        assert!(!e.contains("correct horse"), "the passphrase was echoed: {e}");
    }
}

#[test]
fn an_accepted_passphrase_appears_in_no_output() {
    let tmp = tempfile::tempdir().unwrap();
    let desc = descriptor(tmp.path());
    let target = tmp.path().join("not-a-disk");
    std::fs::write(&target, b"").unwrap();
    let o = compose(
        tmp.path(),
        &[
            "-vvv",
            "--composition",
            desc.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
        ],
        Some(PASS.as_bytes()),
    );
    // It fails further on (no repo, no device); what matters is how far it
    // got and what it said on the way.
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(!e.contains("passphrase is refused"), "{e}");
    let all = [o.stdout.as_slice(), o.stderr.as_slice()].concat();
    assert!(
        !all.windows(PASS.len()).any(|w| w == PASS.as_bytes()),
        "the passphrase reached pkg's output"
    );
}
