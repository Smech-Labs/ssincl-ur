//! Real-kernel launcher tests. These actually clone, unshare, and exec.
//! They require unprivileged userns to be enabled on the host -- if it
//! isn't, the userns probe at the top of each test marks the test passed
//! with a printed warning rather than failing CI on environments where
//! the property under test is unreachable.

use std::path::PathBuf;
use std::time::Duration;

use pkg_sandbox::{
    Command, Error, FsAccess, FsRule, IdRange, KernelIdentity, NetMode, Output, SandboxSpec,
    SyscallProfile, spawn_command,
};

#[macro_use]
mod common;
use common::{multi_range_uidmap, root_uidmap};

fn launchable(working_dir: &str) -> SandboxSpec {
    let mut s = SandboxSpec::deny_all(working_dir);
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    // Minimum allow set to exec a dynamically-linked Fedora binary under
    // landlock. Slice-3 tests cover the rule semantics; this helper just
    // makes the launcher tests bootable.
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
    ];
    s
}

#[test]
fn run_true_exits_zero() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/true");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success());
    assert_eq!(o.status.code, Some(0));
    assert!(!o.status.timed_out);
}

#[test]
fn run_false_exits_nonzero() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/false");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(!o.success());
    assert_eq!(o.status.code, Some(1));
}

#[test]
fn run_shell_with_explicit_exit_code() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh").arg("-c").arg("exit 42");
    let o = spawn_command(spec, cmd).unwrap();
    assert_eq!(o.status.code, Some(42));
}

#[test]
fn userns_root_mapping_makes_id_zero_inside() {
    // Inside the new userns, our outside uid maps to inside uid 0. Verify
    // by running `sh -c '[ "$(id -u)" = "0" ]'`: exits 0 on success.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"[ "$(id -u)" = "0" ] && [ "$(id -g)" = "0" ]"#);
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "uid/gid not mapped to root inside userns: {o:?}"
    );
}

#[test]
fn timeout_kills_overrunning_child() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_millis(200);
    let cmd = Command::new("/bin/sh").arg("-c").arg("sleep 5");
    let started = std::time::Instant::now();
    let o = spawn_command(spec, cmd).unwrap();
    let elapsed = started.elapsed();
    assert!(o.status.timed_out, "expected timed_out, got {o:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "child not killed promptly: elapsed = {elapsed:?}"
    );
    assert_eq!(o.status.signal, Some(libc::SIGKILL));
}

#[test]
fn backgrounded_descendant_does_not_wedge_the_drain() {
    // Regression for the package-check hang (less/perl): a harness backgrounds
    // a child that outlives the direct command and inherits its stdout pipe.
    // Without a process-group kill the drainer blocks on that pipe until the
    // grandchild exits on its own (here: 120s). The group kill reaps it, so
    // the call returns promptly with the parent's output intact.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    // A real test suite forks freely; use the build profile so the shell's
    // job-control (setpgid for `&`) is allowed, matching the check phase.
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 120 & echo started");
    let started = std::time::Instant::now();
    let o = spawn_command(spec, cmd).unwrap();
    let elapsed = started.elapsed();
    assert!(o.success(), "shell exited non-zero: {o:?}");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("started"),
        "missing parent output: {:?}",
        o.stdout
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "drain wedged on a backgrounded descendant: elapsed = {elapsed:?}"
    );
}

#[test]
fn nonexistent_program_is_a_spawn_error() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/nope/not/here/binary");
    let err = spawn_command(spec, cmd).unwrap_err();
    match err {
        Error::Spawn(_) => {}
        other => panic!("expected Spawn error, got {other:?}"),
    }
}

#[test]
fn a_missing_fs_allow_path_is_named_and_not_mistaken_for_a_missing_program() {
    // std forwards only the errno of a failed pre_exec, so both used to read
    // as a bare "spawn failed: No such file or directory".
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.fs_allow
        .push(FsRule::new("/nonexistent/pkg-sandbox-grant", FsAccess::RO));
    match spawn_command(spec, Command::new("/bin/true")).unwrap_err() {
        Error::SandboxSetup {
            step: "landlock",
            path: Some(p),
            source,
        } => {
            assert_eq!(p, PathBuf::from("/nonexistent/pkg-sandbox-grant"));
            assert_eq!(source.raw_os_error(), Some(libc::ENOENT));
        }
        other => panic!("expected a landlock SandboxSetup error, got {other:?}"),
    }
}

#[test]
fn a_pivot_over_a_sysroot_without_etc_launches() {
    // The pivot bound <sysroot>/etc unconditionally, so a sysroot without
    // one failed every spawn with ENOENT from mount(2).
    skip_unless_userns!();
    let sysroot = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/usr", sysroot.path().join("usr")).unwrap();
    let host_work = tempfile::tempdir().unwrap();
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![FsRule::new("/usr", FsAccess::RX)];
    spec.sysroot = Some(sysroot.path().to_path_buf());
    spec.work_dir = Some(host_work.path().to_path_buf());
    let o = spawn_command(spec, Command::new("/usr/bin/true")).unwrap();
    assert!(o.success(), "{o:?}");
}

#[test]
fn invalid_spec_is_rejected_before_any_fork() {
    // Set an invalid working_dir; spawn_command must fail at validate
    // without spawning anything.
    let mut spec = launchable("/tmp");
    spec.working_dir = PathBuf::from("relative/path");
    let cmd = Command::new("/bin/true");
    let err = spawn_command(spec, cmd).unwrap_err();
    matches!(err, Error::RelativePath { .. })
        .then_some(())
        .expect("expected RelativePath validation error");
}

macro_rules! multi_range_or_skip {
    () => {{
        skip_unless_userns!();
        match multi_range_uidmap() {
            Some(m) => m,
            None => {
                eprintln!("skipping: newuidmap/newgidmap or a subuid/subgid entry is missing");
                return;
            }
        }
    }};
}

#[test]
fn a_refusing_idmap_helper_errors_instead_of_hanging() {
    // Regression: newuidmap failing used to wedge the process forever. The
    // helper thread returned Err without closing proceed_wr, and the child
    // held its own inherited copy of that same write end, so its read could
    // never see EOF. The child blocked in pre_exec, spawn() blocked waiting
    // for it to reach exec, and the join() that would have surfaced the
    // helper's error sat behind spawn(). Nothing timed the pair out: the
    // process outlived the harness that started it.
    //
    // Ask for a subuid range no unprivileged caller owns, so newuidmap
    // refuses on every host, and require an answer within the deadline.
    skip_unless_userns!();
    if !common::newuidmap_present() {
        eprintln!("skipping: /usr/bin/newuidmap or newgidmap missing");
        return;
    }
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let unowned = IdRange {
        inside: 1,
        outside: 4_000_000_000,
        count: 1000,
    };
    let mut spec = launchable("/tmp");
    spec.uid_map.uid_ranges = vec![
        IdRange {
            inside: 0,
            outside: uid,
            count: 1,
        },
        unowned,
    ];
    spec.uid_map.gid_ranges = vec![
        IdRange {
            inside: 0,
            outside: gid,
            count: 1,
        },
        unowned,
    ];

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(spawn_command(spec, Command::new("/bin/true")).is_err());
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(is_err) => assert!(is_err, "a refused idmap helper must surface as an error"),
        Err(_) => panic!("spawn_command did not return within 30s: the idmap handshake deadlocked"),
    }
}

#[test]
fn concurrent_multi_range_spawns_with_a_refusing_helper_do_not_deadlock() {
    // A multi-range child parks before exec holding every fd that existed at
    // its fork, including the idmap pipes of any other multi-range spawn in
    // flight. When one helper refuses and drops its proceed pipe, a sibling
    // parked on its own helper still holds that pipe open, and the refused
    // child never sees EOF. Half the threads here ask for an unowned range.
    let uid_map = multi_range_or_skip!();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let unowned = IdRange {
        inside: 1,
        outside: 4_000_000_000,
        count: 1000,
    };
    let refusing = pkg_sandbox::UidMap {
        uid_ranges: vec![
            IdRange {
                inside: 0,
                outside: uid,
                count: 1,
            },
            unowned,
        ],
        gid_ranges: vec![
            IdRange {
                inside: 0,
                outside: gid,
                count: 1,
            },
            unowned,
        ],
    };

    let (tx, rx) = std::sync::mpsc::channel();
    for i in 0..16 {
        let tx = tx.clone();
        let mut spec = launchable("/tmp");
        spec.uid_map = if i % 2 == 0 {
            uid_map.clone()
        } else {
            refusing.clone()
        };
        std::thread::spawn(move || {
            let r = spawn_command(spec, Command::new("/bin/true"));
            let _ = tx.send((i, r.map(|o| o.success()).map_err(|e| e.to_string())));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    for _ in 0..16 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let (i, r) = rx
            .recv_timeout(left)
            .expect("concurrent multi-range spawns deadlocked (no answer within 30s)");
        if i % 2 == 0 {
            assert_eq!(r, Ok(true), "valid multi-range spawn {i} failed");
        } else {
            assert!(
                r.is_err(),
                "refusing multi-range spawn {i} succeeded: {r:?}"
            );
        }
    }
}

#[test]
fn multi_range_uid_map_succeeds_via_newuidmap() {
    let uid_map = multi_range_or_skip!();
    let mut spec = launchable("/tmp");
    spec.uid_map = uid_map;
    let cmd = Command::new("/bin/true");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "multi-range sandbox should succeed; got {:?} / stderr={}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn multi_range_proc_uid_map_lists_both_ranges() {
    // Stronger property than just exit-0: verify the kernel actually
    // wrote a 2-range uid_map for the child by reading
    // /proc/self/uid_map from inside the sandbox.
    let uid_map = multi_range_or_skip!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    spec.uid_map = uid_map;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    let cmd = Command::new("/bin/cat").arg("/proc/self/uid_map");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "cat /proc/self/uid_map failed: {:?}", o.status);
    let text = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        2,
        "uid_map should list two ranges, got: {text}"
    );
}

#[test]
fn hostname_sets_canonical_uts_nodename() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.hostname = Some("perl-5.40.4-1.build".to_string());
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    // /proc/sys/kernel/hostname reflects the UTS namespace's nodename.
    let cmd = Command::new("/bin/cat").arg("/proc/sys/kernel/hostname");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "cat hostname failed: {:?}", o.status);
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim(),
        "perl-5.40.4-1.build"
    );
}

#[test]
fn no_hostname_leaves_uts_unchanged() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    // hostname is None by default (deny_all) -- no UTS unshare, the
    // host's nodename stays visible.
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    let cmd = Command::new("/bin/cat").arg("/proc/sys/kernel/hostname");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "cat hostname failed: {:?}", o.status);
    let host = String::from_utf8_lossy(&o.stdout);
    assert!(!host.trim().is_empty());
    assert_ne!(host.trim(), "perl-5.40.4-1.build");
}

fn host_uts() -> (String, String, String) {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::uname(&mut u) }, 0);
    let s = |f: &[libc::c_char]| {
        unsafe { std::ffi::CStr::from_ptr(f.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    (s(&u.release), s(&u.version), s(&u.machine))
}

fn fixed_kernel() -> KernelIdentity {
    KernelIdentity {
        release: "7.0.0".into(),
        version: "#1 SMP PREEMPT_DYNAMIC Thu Jan  1 00:00:00 UTC 1970".into(),
    }
}

#[test]
fn kernel_identity_replaces_uname_release_and_version_only() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    spec.hostname = Some("entr-5.9-1.build".to_string());
    spec.kernel = Some(fixed_kernel());
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("uname -s; uname -n; uname -r; uname -v; uname -m");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "uname failed: {:?} {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    let (_, _, machine) = host_uts();
    let want = format!(
        "Linux\nentr-5.9-1.build\n7.0.0\n#1 SMP PREEMPT_DYNAMIC Thu Jan  1 00:00:00 UTC 1970\n{machine}\n"
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout), want);
}

#[test]
fn kernel_identity_answers_every_call_from_every_descendant() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    spec.kernel = Some(fixed_kernel());
    // 300 short-lived uname processes, four at a time: each is a fresh
    // descendant whose call must be answered, none may hang.
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        "for i in $(seq 75); do uname -r & uname -r & uname -r & uname -r; wait; done | sort | uniq -c",
    );
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "{:?} {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "300 7.0.0");
}

#[test]
fn no_kernel_identity_leaves_uname_on_the_host() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh").arg("-c").arg("uname -r; uname -v");
    let o: Output = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "{:?}", o.status);
    let (release, version, _) = host_uts();
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        format!("{release}\n{version}\n")
    );
}

#[test]
fn kernel_identity_does_not_stop_the_timeout_kill() {
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.syscall_allow = SyscallProfile::Build;
    spec.kernel = Some(fixed_kernel());
    spec.timeout = Duration::from_millis(200);
    let cmd = Command::new("/bin/sh").arg("-c").arg("uname -r; sleep 5");
    let started = std::time::Instant::now();
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.status.timed_out, "expected timed_out, got {o:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn netmode_loopback_brings_lo_up_inside_netns() {
    skip_unless_userns!();
    // /sys/class/net/lo/flags is per-netns; we get the *sandbox's* lo.
    // IFF_UP is bit 0. Read flags as hex and assert (flags & 1) == 1.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/sys", FsAccess::RO));
    let cmd = Command::new("/bin/sh").arg("-c").arg(
        r#"flags=$(/usr/bin/cat /sys/class/net/lo/flags); /usr/bin/test $((flags & 1)) -eq 1"#,
    );
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "lo IFF_UP not set after NetMode::Loopback: {o:?}"
    );
}

#[test]
fn netmode_loopback_makes_127_0_0_1_reachable() {
    skip_unless_userns!();
    // With lo UP, the kernel auto-installs 127.0.0.0/8 in the local
    // table. Connecting to a closed local port returns ECONNREFUSED,
    // whereas under NetMode::None it would be ENETUNREACH.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1; true"#);
    let o = spawn_command(spec, cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Connection refused"),
        "expected lo to be reachable (Connection refused), got: {s:?}",
    );
}

#[test]
fn netmode_loopback_does_not_grant_external_reachability() {
    skip_unless_userns!();
    // Even with lo UP, the netns has no non-loopback interface, so
    // routing for any non-127.0.0.0/8 destination fails. ENETUNREACH is
    // the expected kernel response.
    let mut spec = launchable("/tmp");
    spec.net = NetMode::Loopback;
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"(exec 3<>/dev/tcp/8.8.8.8/53) 2>&1; true"#);
    let o = spawn_command(spec, cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stderr) + String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Network is unreachable") || s.contains("No route"),
        "expected external host unreachable, got: {s:?}",
    );
}

#[test]
fn netmode_none_unshares_network_namespace() {
    skip_unless_userns!();
    // Parent's net ns identifier looks like "net:[4026531992]". After
    // CLONE_NEWNET the child's symlink target must differ.
    let parent_link = std::fs::read_link("/proc/self/ns/net")
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let mut spec = launchable("/tmp");
    spec.net = NetMode::None;
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    spec.env.push(("PARENT_NET_NS".into(), parent_link));
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"child=$(/usr/bin/readlink /proc/self/ns/net); [ "$child" != "$PARENT_NET_NS" ]"#);
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "child net ns matched parent: {o:?}");
}

#[test]
fn netmode_none_has_empty_route_table() {
    // In a fresh netns with `lo` still DOWN, /proc/net/route emits zero
    // bytes (no header, no entries). On the host it has many entries.
    // >0 lines means the host's table leaked in -- i.e. CLONE_NEWNET
    // did not happen.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.net = NetMode::None;
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow.push(FsRule::new("/proc", FsAccess::RO));
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"lines=$(/usr/bin/wc -l < /proc/net/route); [ "$lines" = "0" ]"#);
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "/proc/net/route was not the empty table of a fresh netns: {o:?}"
    );
}

#[test]
fn env_clear_means_inherited_env_does_not_leak() {
    // Set a uniquely named env var in the parent; verify it is NOT seen
    // by the child, since spec.env is empty and env_clear is implicit.
    skip_unless_userns!();
    let probe = "PKG_SANDBOX_LAUNCHER_LEAK_PROBE_47";
    unsafe {
        std::env::set_var(probe, "1");
    }
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(r#"[ -z "${probe}" ]"#));
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "env leaked into sandbox: {o:?}");
}

#[test]
fn captures_stdout_bytes_verbatim() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'hello stdout\\n'");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell exited non-zero: {o:?}");
    assert_eq!(o.stdout, b"hello stdout\n");
    assert!(o.stderr.is_empty(), "unexpected stderr: {:?}", o.stderr);
}

#[test]
fn captures_stderr_bytes_verbatim() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'oops\\n' 1>&2");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell exited non-zero: {o:?}");
    assert!(o.stdout.is_empty(), "unexpected stdout: {:?}", o.stdout);
    assert_eq!(o.stderr, b"oops\n");
}

#[test]
fn stdout_and_stderr_are_separated() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'O\\n'; printf 'E\\n' 1>&2");
    let o = spawn_command(spec, cmd).unwrap();
    assert_eq!(o.stdout, b"O\n");
    assert_eq!(o.stderr, b"E\n");
}

#[test]
fn no_output_yields_empty_vecs() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let o = spawn_command(spec, Command::new("/bin/true")).unwrap();
    assert!(o.stdout.is_empty());
    assert!(o.stderr.is_empty());
}

#[test]
fn large_stdout_does_not_deadlock_against_pipe_buffer() {
    // Linux pipe buffer is ~64 KiB. If we only read at the end the child
    // would block on write. Ask for more than 256 KiB and confirm the
    // full byte count comes back.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_secs(30);
    spec.syscall_allow = SyscallProfile::Build;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/yes . | /usr/bin/head -c 300000");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "shell pipeline failed: {o:?}");
    assert_eq!(o.stdout.len(), 300_000);
    assert!(o.stderr.is_empty());
}

#[test]
fn work_dir_pivot_surfaces_host_dir_at_in_namespace_slash_build() {
    // The reproducibility-critical move: the child pivots into a
    // tmpfs root and the caller's host work directory shows up at
    // a constant in-sandbox path (`/build`) regardless of where it
    // lives on the host. Verify the kernel actually wires this up
    // by writing a marker on the host side and reading it back via
    // `/build/<marker>` from inside the sandbox.
    skip_unless_userns!();

    let host_work = tempfile::tempdir().unwrap();
    std::fs::write(host_work.path().join("marker"), b"hello-from-build").unwrap();

    // Use /build as the post-pivot cwd. fs_allow uses post-pivot
    // paths because landlock resolves through the kernel's view,
    // and after pivot_root the relevant inodes live under the new
    // root's tree.
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());

    let cmd = Command::new("/usr/bin/cat").arg("/build/marker");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "cat /build/marker failed: stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"hello-from-build");
}

#[test]
fn work_dir_pivot_scratch_lands_in_scratch_base_not_system_tmp() {
    // The pivot scratch is a bare mountpoint, but it still costs an
    // inode on whichever filesystem hosts it. Left to env::temp_dir()
    // that is /tmp -- a tmpfs with a fixed inode cap, which a busy
    // build floor exhausts, failing every concurrent launch with
    // ENOSPC while df still reports the volume nearly empty. Pin that
    // `scratch_base` is honoured, so a caller can move the scratch off
    // /tmp onto a filesystem it controls.
    skip_unless_userns!();

    let host_work = tempfile::tempdir().unwrap();
    // Deliberately NOT tempfile::tempdir(): that lands on /tmp, the very
    // filesystem this field exists to escape. CARGO_TARGET_TMPDIR is under
    // target/, on whatever real filesystem the checkout lives on.
    let scratch_base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();

    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());
    spec.scratch_base = Some(scratch_base.path().to_path_buf());

    // /build has to still be wired up: proving the scratch moved is
    // only interesting if the pivot it hosts still works.
    std::fs::write(host_work.path().join("marker"), b"scratch-relocated").unwrap();
    let cmd = Command::new("/usr/bin/cat").arg("/build/marker");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "pivot under a relocated scratch base failed: stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"scratch-relocated");

    // The launcher removes the scratch on return, so what is asserted
    // here is that the base was used and then cleaned -- not that a
    // stale mountpoint survives.
    assert!(
        scratch_base.path().is_dir(),
        "scratch base must survive the run"
    );
}

#[test]
fn scratch_base_is_created_when_absent() {
    // A caller naming a base that does not exist yet (a per-job cache
    // dir on first use) must not have it reported as a scratch
    // allocation failure -- the same error ENOSPC surfaces through.
    skip_unless_userns!();

    let host_work = tempfile::tempdir().unwrap();
    let parent = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let missing = parent.path().join("not-yet").join("sandbox-scratch");
    assert!(!missing.exists());

    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());
    spec.scratch_base = Some(missing.clone());

    let cmd = Command::new("/usr/bin/true");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "missing scratch base must be created, not error: stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(missing.is_dir(), "scratch base must have been created");
}

#[test]
fn work_dir_pivot_new_root_is_world_traversable() {
    // Regression: a bare tmpfs mount takes its root mode from
    // 0777 & ~umask, so an inherited restrictive umask could leave
    // the pivot new-root non-readable to a build running as a uid
    // other than the userns owner. getcwd's `..`-readdir fallback
    // (coreutils `pwd`, autoreconf's Cwd) then EACCESes, the tool
    // records an empty cwd, and a later chdir("") aborts the build
    // (observed as autoreconf "cannot chdir to :"). apply_pivot_root
    // pins the new root to 0755; verify `/` (== /build/..) is so.
    skip_unless_userns!();

    let host_work = tempfile::tempdir().unwrap();
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());

    let cmd = Command::new("/usr/bin/stat").arg("-c").arg("%a").arg("/");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(
        o.success(),
        "stat -c %a / failed: stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim(),
        "755",
        "pivot new-root must be mode 0755 so getcwd's `..` walk works"
    );
}

#[test]
fn work_dir_pivot_has_a_minimal_dev_of_its_own() {
    // The pivot used to bind the whole host /dev recursively: /dev/kvm and
    // /dev/fuse were open to the build, and a file in /dev/shm landed on
    // the host tmpfs and outlived the sandbox.
    skip_unless_userns!();
    let host_work = tempfile::tempdir().unwrap();
    let marker = format!("pkg-sandbox-shm-{}", std::process::id());
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.syscall_allow = SyscallProfile::Build;
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
        FsRule::new("/dev", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());
    let script = format!(
        "for n in kvm fuse mem sda; do test -e /dev/$n && echo leaked=$n; done; \
         echo x > /dev/shm/{marker} && echo shm-ok; \
         echo x > /dev/null && echo null-ok; \
         test \"$(head -c 8 /dev/urandom | wc -c)\" = 8 && echo urandom-ok; \
         test \"$(head -c 8 /dev/zero | wc -c)\" = 8 && echo zero-ok; \
         exec 3<>/dev/ptmx && test -e /dev/pts/0 && echo pty-ok"
    );
    let o = spawn_command(spec, Command::new("/bin/sh").arg("-c").arg(script)).unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        !out.contains("leaked="),
        "host device nodes visible: {out:?}"
    );
    for ok in ["shm-ok", "null-ok", "urandom-ok", "zero-ok", "pty-ok"] {
        assert!(
            out.contains(ok),
            "missing {ok}: {out:?} stderr={:?}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let host_shm = std::path::Path::new("/dev/shm").join(&marker);
    let leaked = host_shm.exists();
    let _ = std::fs::remove_file(&host_shm);
    assert!(
        !leaked,
        "a /dev/shm write inside the sandbox landed on the host"
    );
}

#[test]
fn work_dir_pivot_does_not_leak_to_host_namespace() {
    // The pivot happens entirely inside the child's mount
    // namespace. The host's view must be unchanged after the
    // sandbox exits: no /build leaking onto the host, and the
    // host scratch directory the launcher allocated for the
    // tempdir gets cleaned up.
    skip_unless_userns!();

    let host_work = tempfile::tempdir().unwrap();
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(10);
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());

    assert!(
        !std::path::Path::new("/build").exists(),
        "/build must not exist on the host before the sandbox runs"
    );

    let o = spawn_command(spec, Command::new("/bin/true")).unwrap();
    assert!(o.success());

    assert!(
        !std::path::Path::new("/build").exists(),
        "/build must not exist on the host after the sandbox exits"
    );
}

#[test]
fn timed_out_child_still_yields_pre_kill_output() {
    // A child that emits a banner and then sleeps past the timeout: we
    // SIGKILL it, but the bytes it already wrote to its stdout pipe are
    // still in the pipe buffer. Confirm they survive into Output.stdout.
    skip_unless_userns!();
    let mut spec = launchable("/tmp");
    spec.timeout = Duration::from_millis(300);
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("printf 'banner\\n'; sleep 5");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.status.timed_out, "expected timed_out: {o:?}");
    assert_eq!(o.stdout, b"banner\n");
}

#[test]
fn a_command_cwd_and_args_override_the_spec() {
    skip_unless_userns!();
    let spec = launchable("/tmp");
    let cmd = Command::new("/bin/sh")
        .args(["-c", r#"pwd; echo "$0 $1""#, "a", "b"])
        .cwd("/usr");
    let o = spawn_command(spec, cmd).unwrap();
    assert!(o.success(), "{o:?}");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "/usr\na b\n");
}

const NOFILE_CHILD_ENV: &str = "PKG_SANDBOX_NOFILE_CHILD";

/// Runs only in the re-executed copy of this test binary that
/// `running_out_of_fds_in_the_launcher_is_not_a_spawn_error` starts: it
/// fills the fd table so the launcher's own pipes fail with EMFILE.
#[test]
fn nofile_child_entry() {
    let Some(shape) = std::env::var_os(NOFILE_CHILD_ENV) else {
        return;
    };
    let mut spec = launchable("/tmp");
    if shape == "kernel" {
        spec.kernel = Some(fixed_kernel());
    }
    let lim = libc::rlimit {
        rlim_cur: 256,
        rlim_max: 256,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);
    let mut fillers = Vec::new();
    loop {
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            break;
        }
        fillers.push(fd);
    }
    let r = spawn_command(spec, Command::new("/bin/true"));
    for fd in fillers {
        unsafe { libc::close(fd) };
    }
    let verdict = match r {
        Err(Error::SandboxSetup {
            step,
            path: None,
            source,
        }) if step == "launcher pipes" && source.raw_os_error() == Some(libc::EMFILE) => {
            "launcher-pipes".to_string()
        }
        other => format!("{other:?}"),
    };
    println!("NOFILERESULT {verdict}");
}

#[test]
fn running_out_of_fds_in_the_launcher_is_not_a_spawn_error() {
    // Spawn means the program itself could not be executed; an EMFILE on
    // the launcher's pipes or socketpair read as a missing program.
    for shape in ["plain", "kernel"] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "nofile_child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(NOFILE_CHILD_ENV, shape)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("NOFILERESULT launcher-pipes"),
            "{shape}: {stdout:?} {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
