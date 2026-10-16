//! What an unprivileged caller sees when pkg needs root, and why a root
//! shell's umask must not reach the store.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use support::pkg_bin;

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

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

#[test]
fn a_store_the_caller_cannot_lock_says_permission_denied_and_suggests_sudo() {
    if is_root() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    for dir in ["installed", "installed.staging"] {
        std::fs::create_dir_all(state.join(dir)).unwrap();
    }
    let lock = state.join(".lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o400)).unwrap();

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--state-root")
        .arg(&state)
        .arg("autoremove")
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success());
    let all = String::from_utf8_lossy(&out.stderr);
    let (startup, err) = all.split_once('\n').unwrap();
    assert!(startup.starts_with("pkg-") && startup.ends_with("..."), "{all}");
    assert!(err.starts_with(&format!("error: permission denied: {}\n", lock.display())), "{err}");
    assert!(err.contains("hint: run it as root: sudo pkg --repos-dir "), "{err}");
    let (err, version) = err.trim_end().rsplit_once('\n').unwrap();
    assert!(err.ends_with(" autoremove"), "{err}");
    assert!(version.starts_with("version: pkg-"), "{version}");
}

#[test]
fn triggers_run_refuses_an_unprivileged_caller_before_running_any() {
    if is_root() {
        return;
    }
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["triggers", "run"])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: running the system triggers needs root\n"), "{err}");
    assert!(!err.contains("warning: trigger"), "{err}");
}
