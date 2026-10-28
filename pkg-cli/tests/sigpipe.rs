use std::os::unix::process::ExitStatusExt;
use std::process::Command;

mod support;
use support::pkg_bin;

#[test]
fn closed_stdout_pipe_ends_by_sigpipe_not_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = Command::new(pkg_bin())
        .args(["completion", "bash"])
        .stdout(writer)
        .output()
        .expect("spawn pkg");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "stderr = {stderr:?}");
    assert_eq!(out.status.signal(), Some(libc::SIGPIPE), "status = {:?}", out.status);
}
