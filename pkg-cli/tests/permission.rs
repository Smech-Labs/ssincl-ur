//! Why a root shell's umask must not reach the store.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use support::pkg_bin;

/// A root shell with umask 077 once left installed/<pkg>/ 0700, and every
/// unprivileged `pkg list` after it failed on that manifest.
#[test]
fn the_store_is_created_world_readable_under_any_umask() {
    use std::os::unix::process::CommandExt;

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let mut cmd = Command::new(pkg_bin());
    cmd.arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--state-root")
        .arg(&state)
        .arg("autoremove");
    // SAFETY: umask is async-signal-safe and touches only the child.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        });
    }
    let out = cmd.output().expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for dir in ["installed", "installed.staging"] {
        let mode = std::fs::metadata(state.join(dir)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "{dir}");
    }
}
