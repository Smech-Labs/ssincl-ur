//! Triage harness for the prebake `systemctl` triggers, which die with SIGSYS
//! against a real staged tree while `ldconfig` in the same sandbox succeeds.
//!
//! Drives `pkg_sandbox` directly with the spec `runner::build_spec` produces,
//! but with `SeccompDenyAction::Errno` so a blocked syscall returns `-ENOSYS`
//! and `systemctl` reports what it was trying to do instead of being killed.
//! Then repeats with `Fatal` to confirm the same run dies under the production
//! action -- i.e. that seccomp, not the tree, is the difference.
//!
//! Gated; inert unless `TRIGGERS_DIAG_STAGE` points at a staged root:
//!
//! ```text
//! TRIGGERS_DIAG_STAGE=/var/tmp/ur-disk/rootfs \
//! unshare -Ur cargo test -p triggers-runner --test diag_prebake_systemctl -- --nocapture
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use pkg_sandbox::{
    spawn_command, Command, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SeccompDenyAction,
    SyscallProfile, UidMap,
};

fn uid_map() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    }
}

fn spec(stage: &Path, action: SeccompDenyAction) -> SandboxSpec {
    SandboxSpec {
        fs_allow: vec![
            FsRule { path: PathBuf::from("/usr"), access: FsAccess::RX },
            FsRule { path: PathBuf::from("/etc/systemd/system"), access: FsAccess::RW },
            FsRule { path: PathBuf::from("/etc/ld.so.cache"), access: FsAccess::RO },
        ],
        syscall_allow: SyscallProfile::Build,
        seccomp_deny_action: action,
        net: NetMode::None,
        uid_map: uid_map(),
        working_dir: PathBuf::from("/"),
        env: Vec::new(),
        timeout: Duration::from_secs(60),
        hostname: None,
        sysroot: Some(stage.to_path_buf()),
        sysroot_binds: Some(vec!["usr".into(), "etc".into(), "run".into(), "var".into()]),
        work_dir: None,
        scratch_base: None,
    }
}

fn preset_command() -> Command {
    Command {
        program: PathBuf::from("/usr/bin/systemctl"),
        args: vec![
            "preset".into(),
            "--preset-mode=enable-only".into(),
            "dbus.socket".into(),
        ],
        cwd: None,
    }
}

/// `TRIGGERS_DIAG_ALLOW` is a file of syscall names (one per line -- the
/// current `SyscallProfile::Build` set, dumped from `seccomp_apply.rs`), and
/// `TRIGGERS_DIAG_EXTRA` a comma-separated set to add on top. Together they
/// turn this into a bisection harness for "which syscall is the Build profile
/// missing": run with `Fatal`, halve the extra set, see which half survives.
fn custom_profile() -> Option<SyscallProfile> {
    let path = std::env::var_os("TRIGGERS_DIAG_ALLOW")?;
    let mut names: Vec<String> = std::fs::read_to_string(&path)
        .expect("read TRIGGERS_DIAG_ALLOW")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if let Ok(extra) = std::env::var("TRIGGERS_DIAG_EXTRA") {
        names.extend(extra.split(',').filter(|s| !s.is_empty()).map(str::to_string));
    }
    names.sort();
    names.dedup();
    Some(SyscallProfile::Custom(names))
}

fn run(stage: &Path, action: SeccompDenyAction, label: &str) {
    let mut s = spec(stage, action);
    if let Some(profile) = custom_profile() {
        s.syscall_allow = profile;
    }
    match spawn_command(s, preset_command()) {
        Ok(out) => {
            eprintln!(
                "[{label}] status={:?}\n  stdout: {}\n  stderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim(),
            );
        }
        Err(e) => eprintln!("[{label}] spawn error: {e}"),
    }
}

#[test]
fn systemctl_preset_under_each_deny_action() {
    let Some(stage) = std::env::var_os("TRIGGERS_DIAG_STAGE").map(PathBuf::from) else {
        eprintln!("skip: set TRIGGERS_DIAG_STAGE=<staged root>");
        return;
    };
    assert!(stage.join("usr/bin/systemctl").exists(), "no systemctl in the stage");
    if std::env::var_os("TRIGGERS_DIAG_ALLOW").is_some() {
        run(&stage, SeccompDenyAction::Fatal, "fatal+custom");
        return;
    }
    run(&stage, SeccompDenyAction::Errno, "errno");
    run(&stage, SeccompDenyAction::SoftGap, "softgap");
    run(&stage, SeccompDenyAction::Fatal, "fatal");
}
