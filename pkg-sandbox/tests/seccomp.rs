//! Real-kernel seccomp tests. Verify that the BPF filter compiled from a
//! SyscallProfile is actually loaded in the child and that disallowed
//! syscalls are killed with SIGSYS, and that PR_SET_NO_NEW_PRIVS is set.
//!
//! Skip cleanly when unprivileged userns is unavailable, matching the
//! convention used by tests/launcher.rs and tests/landlock.rs.

use std::process::Command as StdCommand;
use std::time::Duration;

use pkg_sandbox::{
    Command, Error, FsAccess, FsRule, IdRange, SandboxSpec, SeccompDenyAction, SyscallProfile,
    UidMap, spawn_command,
};

fn root_uidmap() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    }
}

fn launchable(profile: SyscallProfile) -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/proc", FsAccess::RO),
    ];
    s.syscall_allow = profile;
    s
}

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

#[test]
fn minimal_profile_runs_bin_true() {
    skip_unless_userns!();
    let spec = launchable(SyscallProfile::Minimal);
    let o = spawn_command(spec, Command::new("/bin/true")).unwrap();
    assert!(
        o.success(),
        "Minimal must support /bin/true, got status={:?} stderr={:?}",
        o.status,
        String::from_utf8_lossy(&o.stderr),
    );
}

#[test]
fn build_profile_lets_shell_spawn_subprocess() {
    skip_unless_userns!();
    let spec = launchable(SyscallProfile::Build);
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/bin/true && echo ok");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "Build must support sh + subprocess: status={:?} stderr={:?}",
        o.status,
        String::from_utf8_lossy(&o.stderr),
    );
    assert_eq!(o.stdout, b"ok\n");
}

#[test]
fn no_new_privs_is_set_in_the_sandboxed_child() {
    // After seccompiler::apply_filter, PR_SET_NO_NEW_PRIVS is 1; this is
    // visible in /proc/self/status. If seccomp did not run, it would be 0.
    skip_unless_userns!();
    let spec = launchable(SyscallProfile::Build);
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("grep ^NoNewPrivs /proc/self/status");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "grep failed: {o:?}");
    let line = String::from_utf8_lossy(&o.stdout);
    assert!(
        line.trim() == "NoNewPrivs:\t1",
        "expected NoNewPrivs: 1, got {line:?}",
    );
}

#[test]
fn custom_profile_without_mmap_kills_bin_true_with_sigsys() {
    // /bin/true mmaps glibc shared objects as its second syscall (after
    // execve). With mmap deliberately missing, the kernel must terminate
    // the child with SECCOMP_RET_KILL_PROCESS, which surfaces as SIGSYS
    // (signal 31) in our wait() result.
    skip_unless_userns!();
    let allow = vec![
        "execve".to_string(),
        "exit_group".to_string(),
        "brk".to_string(),
        "arch_prctl".to_string(),
    ];
    let spec = launchable(SyscallProfile::Custom(allow));
    let o = spawn_command(spec, Command::new("/bin/true")).unwrap();
    assert_eq!(
        o.status.signal,
        Some(libc::SIGSYS),
        "expected SIGSYS kill, got status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn unclassified_syscall_still_dies_fatally_via_the_gap_trap_tier() {
    // The filter is tiered: known-dangerous syscalls -> KillProcess, allowed
    // syscalls -> Allow, everything else (unclassified) -> Trap. The point of
    // the Trap tier is triage, NOT permissiveness: an unclassified syscall
    // must still be fatal. getcpu(2) is benign and on neither list, so it
    // exercises the gap tier. Assert the probe is killed by SIGSYS rather than
    // surviving -- if a future change flipped the gap mismatch action to
    // Errno/Allow, this would catch the fail-open regression.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("getcpu")).unwrap();
    assert_eq!(
        o.status.signal,
        Some(libc::SIGSYS),
        "unclassified syscall must trap fatally (SIGSYS), got status={:?} stdout={:?}",
        o.status,
        String::from_utf8_lossy(&o.stdout),
    );
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("probe_returned"),
        "gap-tier syscall must NOT execute/return; stdout={:?}",
        String::from_utf8_lossy(&o.stdout),
    );
}

#[test]
fn softgap_turns_a_gap_syscall_into_enosys_instead_of_killing() {
    // The whole point of SeccompDenyAction::SoftGap: an unclassified (gap)
    // syscall returns -ENOSYS with no signal, so the child survives instead
    // of coredumping on SIGSYS. getcpu(2) is the same benign gap syscall the
    // fatal test uses; here it must return errno=ENOSYS and the probe must
    // print probe_returned (i.e. it kept running).
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.seccomp_deny_action = SeccompDenyAction::SoftGap;
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("getcpu")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "SoftGap must not kill a gap syscall; status={:?} stdout={stdout:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "SoftGap gap syscall must return (not die); stdout={stdout:?}",
    );
    assert!(
        stdout.contains(&format!("errno={}", libc::ENOSYS)),
        "SoftGap gap syscall must return ENOSYS; stdout={stdout:?}",
    );
}

#[test]
fn unknown_syscall_name_in_custom_is_a_typed_error() {
    // No userns probe needed: rejection happens at compile time in the
    // parent, before any fork.
    let allow = vec!["definitely_not_a_real_syscall_xyz123".to_string()];
    let spec = launchable(SyscallProfile::Custom(allow));
    let err = spawn_command(spec, Command::new("/bin/true")).unwrap_err();
    match err {
        Error::UnknownSyscall(name) => {
            assert_eq!(name, "definitely_not_a_real_syscall_xyz123");
        }
        other => panic!("expected UnknownSyscall, got {other:?}"),
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_getrusage_so_gcc_can_run() {
    // gcc 15 calls getrusage(2) during compilation; until this landed,
    // SyscallProfile::Build killed it with SIGSYS. The probe invokes
    // the syscall with NULL usage -- the kernel returns EFAULT, which is
    // fine: what matters is that seccomp lets the syscall reach the
    // kernel at all (probe_returned appears in stdout) rather than
    // terminating the process with SIGSYS.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("getrusage")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=getrusage"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let getrusage through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "getrusage must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn minimal_profile_allows_raw_setrlimit_for_go_binaries() {
    // Go >= 1.19 raises RLIMIT_NOFILE with a raw setrlimit(2) at init; under
    // Fatal the golang bootstrap died with SIGSYS in go1.20's go_bootstrap.
    // The probe passes a NULL rlimit, so the kernel answers EFAULT and no
    // limit changes -- the point is that the syscall reaches the kernel.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Minimal);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("setrlimit")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_returned"),
        "Minimal must let setrlimit through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "setrlimit must not be killed by seccomp under Fatal; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_splice_so_grep_pipe_to_devnull_survives() {
    // GNU grep uses splice(2) when stdin is a pipe and stdout is /dev/null.
    // autom4te's startup probe `m4 --help | grep reload-state >/dev/null`
    // dies with SIGSYS without this. The probe invokes the syscall with
    // bogus args -- the kernel returns EBADF, which is fine: what matters
    // is that seccomp lets the syscall reach the kernel rather than
    // terminating the process.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("splice")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=splice"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let splice through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "splice must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_pwritev_so_erofs_mkfs_can_format() {
    // erofs-utils' multi-threaded mkfs.erofs drains each compression worker's
    // diskbuf into the image with pwritev(2). pwrite64 was allowlisted but its
    // iovec siblings were not, so a hermetic `mkfs.erofs -zlz4hc` got ENOSYS
    // (SoftGap) and silently wrote a superblock-less image -- shipping corrupt
    // per-kernel boot slices. The probe invokes the syscall with zeroed args;
    // what matters is that seccomp lets it reach the kernel rather than trapping.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("pwritev")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=pwritev"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let pwritev through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "pwritev must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn minimal_profile_allows_socket_so_a_shell_can_start() {
    // MINIMAL is documented to run /bin/sh, but glibc routes the getpwuid()
    // that bash issues in initialize_shell_variables through NSS, which opens
    // a socket to try nscd / systemd-userdb before falling back to files. With
    // socket(2) unlisted the shell took SIGSYS before running a single command.
    // Creating the fd grants nothing by itself: connect / bind / listen stay in
    // BUILD_EXTRA, and netmode_none_blocks_localhost_even_with_socket_allowed
    // pins that an empty netns still blocks localhost.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Minimal);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("socket")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_returned"),
        "Minimal must let socket through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "socket must not be killed by seccomp under Minimal; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn minimal_profile_still_runs_a_shell_end_to_end() {
    // The regression this actually guards: not "is socket allowlisted" but
    // "does MINIMAL keep the promise in its own doc comment". A shell that
    // cannot finish startup fails here whatever the cause.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh").arg("-c").arg("exit 42");
    let o = spawn_command(launchable(SyscallProfile::Minimal), cmd).unwrap();
    assert_eq!(
        o.status.code,
        Some(42),
        "MINIMAL is documented to run /bin/sh; got {:?} stderr={}",
        o.status,
        String::from_utf8_lossy(&o.stderr),
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_vmsplice_so_yes_can_feed_a_pipe() {
    // splice was allowlisted but vmsplice was not, though coreutils yes(1)
    // fills a pipe with it. That made `yes . | head -c N` -- the standard way
    // to feed a bounded stream to a tool under test -- die on SIGSYS mid-run,
    // delivering a truncated 2 bytes instead of the requested count. The probe
    // invokes the syscall with zeroed args; what matters is that seccomp lets
    // it reach the kernel rather than trapping.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("vmsplice")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=vmsplice"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let vmsplice through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "vmsplice must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_io_uring_setup_so_cmake_can_run() {
    // cmake 3.31 calls io_uring_setup directly during configure/build/install
    // and has no clean fallback when it fails -- without this, cmake --version
    // dies with SIGSYS before printing anything. The probe invokes setup with
    // zeroed args, which the kernel rejects with EINVAL (entries=0); the test
    // only verifies that the syscall reaches the kernel rather than being
    // killed by seccomp. Pins this defense-in-depth carve-out against future
    // accidental removal.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("io_uring_setup")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=io_uring_setup"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let io_uring_setup through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "io_uring_setup must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_landlock_so_xz_can_self_sandbox() {
    // xz 5.6+ restricts itself with landlock at startup; xz --version dies with
    // SIGSYS on its first landlock_create_ruleset ABI probe without this (six
    // such coredumps observed). Nested landlock is safe -- it can only narrow
    // the child's already-restricted access, never widen it. The probe invokes
    // landlock_create_ruleset with zeroed args; the kernel rejects it with
    // EINVAL, which is fine -- the test only checks the syscall reaches the
    // kernel rather than being killed by seccomp. Pins the carve-out.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("landlock_create_ruleset")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=landlock_create_ruleset"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let landlock_create_ruleset through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "landlock_create_ruleset must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_seccomp_so_file_can_self_sandbox() {
    // file 5.47 built --enable-libseccomp (configure default=auto, which flips
    // on whenever libseccomp is on the buildroot floor) installs its own
    // seccomp filter at startup; `file -C -m magic` then dies with SIGSYS on
    // the nested seccomp(2) while compiling the magic database. Nested seccomp
    // is safe -- the kernel runs every installed filter and takes the most
    // severe action, so a child filter can only narrow its own syscall set,
    // never widen it or escape ours. The probe issues SECCOMP_SET_MODE_FILTER
    // with a NULL uargs; the kernel rejects it with EFAULT, which is fine --
    // the test only checks the syscall reaches the kernel rather than being
    // killed by seccomp. Pins the carve-out.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("seccomp")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=seccomp"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let seccomp through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "seccomp must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_getgroups_so_gawk_can_run() {
    // gawk's startup calls getgroups(2) twice (size=0 to probe the count,
    // then again with the real buffer) before running the user script.
    // Bisected by pkg-build against its autotools fixture; without this
    // any awk(1) invocation under Build dies with SIGSYS before printing
    // a single byte. The probe invokes getgroups with NULL,0 -- the
    // kernel returns the current count -- and asserts seccomp let it
    // through. Pins this Build-profile invariant against accidental
    // future removal.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("getgroups")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=getgroups"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let getgroups through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "getgroups must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[test]
fn build_profile_allows_setfsuid_so_ncurses_tic_can_run() {
    // ncurses tic(1) temporarily sets fsuid/fsgid to test whether the
    // invoking user may write the terminfo tree before building it. Without
    // setfsuid/setfsgid on the allowlist, `make install` dies with SIGSYS
    // ("Bad system call") the moment tic runs. Pins both against future
    // removal.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");

    for name in ["setfsuid", "setfsgid"] {
        let mut spec = launchable(SyscallProfile::Build);
        spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

        let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
        let stdout = String::from_utf8_lossy(&o.stdout);
        let stderr = String::from_utf8_lossy(&o.stderr);

        assert!(
            stdout.contains(&format!("probe_start={name}")),
            "probe never reached {name}; stdout={stdout:?} stderr={stderr:?} status={:?}",
            o.status,
        );
        assert!(
            stdout.contains("probe_returned"),
            "Build must let {name} through; stdout={stdout:?} stderr={stderr:?} status={:?}",
            o.status,
        );
        assert_ne!(
            o.status.signal,
            Some(libc::SIGSYS),
            "{name} must not be killed by seccomp under Build; status={:?}",
            o.status,
        );
    }
}

#[test]
fn build_profile_allows_times_so_ld_stats_can_run() {
    // binutils ld(1) called with -stats (ncurses' shared-library link rule
    // passes it) invokes times(2) to report link resource usage. Without it
    // ld dies with SIGSYS while writing the .so -- `collect2: ld terminated
    // with signal 31`. Pins the invariant.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("times")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=times"),
        "probe never reached times; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let times through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "times must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_restart_syscall_so_interrupted_blocking_calls_resume() {
    // restart_syscall (219) is never issued by userspace directly: the kernel
    // injects it when a signal interrupts a restartable blocking call (futex
    // with timeout, ppoll, clock_nanosleep, wait4, ...) so the call resumes
    // after the handler returns. Omitting it from the allowlist meant any
    // build that caught a signal mid-blocking-call died with SIGSYS -- an
    // intermittent, timing-dependent kill. It surfaced overnight as two rust
    // 1.95.0 bootstrap failures: `cargo build -j 16` reaping rustc children
    // generated enough SIGCHLD churn to land a signal inside a futex wait.
    // Both cores showed orig_rax=219, si_code=SYS_SECCOMP. The probe invokes
    // restart_syscall with no pending restart block -- the kernel returns
    // EINTR -- so it survives cleanly under Build. Pins the invariant.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("restart_syscall")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=restart_syscall"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let restart_syscall through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "restart_syscall must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_rt_sigsuspend_so_altstack_self_tests_survive() {
    // glibc's sigsuspend(3) -- block until a signal handler runs, then
    // restore the old mask -- is the standard way a test synchronizes with
    // its own altstack signal handler. libbsd's explicit_bzero test does
    // exactly this and died with SIGSYS: rt_sigsuspend's signal-family
    // siblings (sigaltstack, rt_sigaction, rt_sigprocmask, rt_sigreturn)
    // were already allowed, but rt_sigsuspend itself was a plain omission.
    // The probe passes sigsetsize=0, which the kernel rejects with EINVAL
    // before ever touching the (null) mask pointer -- no actual suspend,
    // just proof the syscall reached the kernel. Pins the invariant.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("rt_sigsuspend")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=rt_sigsuspend"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let rt_sigsuspend through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "rt_sigsuspend must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[test]
fn build_profile_allows_sysv_ipc_so_perl_configure_probes_survive() {
    // perl's Configure compiles+runs probe binaries calling semget/msgget/
    // shmget to set d_semget/d_msg/d_shm. Without these on the allowlist the
    // probes SIGSYS, Configure misdetects SysV IPC as absent, and perl ships
    // without IPC::SysV sem/msg support. Pin the family.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");

    for name in ["semget", "msgget", "shmget"] {
        let mut spec = launchable(SyscallProfile::Build);
        spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

        let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
        let stdout = String::from_utf8_lossy(&o.stdout);
        let stderr = String::from_utf8_lossy(&o.stderr);

        assert!(
            stdout.contains(&format!("probe_start={name}")),
            "probe never reached {name}; stdout={stdout:?} stderr={stderr:?} status={:?}",
            o.status,
        );
        assert!(
            stdout.contains("probe_returned"),
            "Build must let {name} through; stdout={stdout:?} stderr={stderr:?} status={:?}",
            o.status,
        );
        assert_ne!(
            o.status.signal,
            Some(libc::SIGSYS),
            "{name} must not be killed by seccomp under Build; status={:?}",
            o.status,
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn build_profile_allows_alarm_so_autotools_conftests_survive() {
    // Autotools/gnulib conftests use alarm(60) (or alarm(2)) as a
    // per-conftest watchdog so a buggy libc cannot hang the configure
    // run. Bisected by pkg-build's patch build: gnulib's
    // gl_cv_func_working_mktime and gl_cv_func_localtime_works both
    // call alarm() in main() prologue and die with SIGSYS without
    // this allowlist entry. The kernel SIGSYS siginfo on the conftest
    // core dump named si_syscall=37 (alarm) directly. The probe
    // invokes alarm(0) -- a no-op that cancels any pending alarm and
    // returns 0 -- so it survives cleanly under Build. Pins this
    // autotools-critical syscall against future accidental removal.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = launchable(SyscallProfile::Build);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg("alarm")).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_start=alarm"),
        "probe never reached the syscall; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert!(
        stdout.contains("probe_returned"),
        "Build must let alarm through; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "alarm must not be killed by seccomp under Build; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn custom_profile_resolves_all_x86_legacy_names() {
    // The name_to_nr table includes x86_64 legacy syscall names that the
    // standard profiles also use (creat, link, mknod, renameat, getdents,
    // futimesat, utime, utimes, etc.). A regression that deletes any one
    // table arm would be silent without a Custom test that names it --
    // mutation testing flagged exactly this gap. Naming each here means a
    // delete-match-arm mutation surfaces as compile-time Error::UnknownSyscall
    // immediately, before any fork. We don't care if the child runs cleanly;
    // we only assert compile() resolved every name.
    let names: Vec<String> = [
        "creat", "link", "mknod", "renameat", "getdents",
        "futimesat", "utime", "utimes",
        "lstat", "lchown", "chown",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.syscall_allow = SyscallProfile::Custom(names);
    let result = spawn_command(s, Command::new("/nonexistent"));
    if let Err(Error::UnknownSyscall(name)) = &result {
        panic!("seccomp compile rejected `{name}` -- name_to_nr table missing this entry");
    }
}

#[test]
fn duplicate_names_in_custom_are_deduplicated() {
    // Repeating a name must compile fine -- the kernel allowlist is a set,
    // not a multiset. We just verify the compile succeeds end-to-end by
    // launching /bin/true.
    skip_unless_userns!();
    // Start from Minimal and double it: every name appears twice.
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
    ];
    // Use a hand-picked Custom that's broad enough for /bin/true, with
    // duplicates sprinkled in. If dedup were broken, SeccompFilter::new
    // would refuse the duplicate entries.
    s.syscall_allow = SyscallProfile::Custom(vec![
        "execve".into(), "execve".into(),
        "exit_group".into(),
        "brk".into(), "brk".into(),
        "mmap".into(),
        "mprotect".into(),
        "munmap".into(),
        "arch_prctl".into(),
        "set_tid_address".into(),
        "set_robust_list".into(),
        "rseq".into(),
        "prlimit64".into(),
        "getrandom".into(),
        "openat".into(),
        "close".into(),
        "read".into(),
        "pread64".into(),
        "fstat".into(),
        "newfstatat".into(),
        "access".into(),
    ]);
    let o = spawn_command(s, Command::new("/bin/true")).unwrap();
    assert!(
        o.success(),
        "Custom with duplicates must succeed: status={:?} stderr={:?}",
        o.status,
        String::from_utf8_lossy(&o.stderr),
    );
}
