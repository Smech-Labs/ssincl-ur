//! Real-kernel escape suite: each test demonstrates that one privilege
//! the sandboxed child *might* think it has is actually contained.
//!
//! These are not redundant with the per-pillar tests in landlock.rs,
//! seccomp.rs, and launcher.rs. Those prove each pillar enforces its own
//! invariant in isolation; this file proves that even when a caller
//! deliberately opens the gates (broad fs_allow, Build syscall profile,
//! Loopback netns), the kernel-level boundaries -- userns scoping of
//! CAP_*, init-userns DAC checks, netns isolation -- still hold.

use std::time::Duration;

use pkg_sandbox::{Command, FsAccess, FsRule, NetMode, SandboxSpec, SyscallProfile, spawn_command};

#[macro_use]
mod common;
use common::root_uidmap;

fn build_spec() -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.syscall_allow = SyscallProfile::Build;
    s.net = NetMode::None;
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc", FsAccess::RO),
        FsRule::new("/proc", FsAccess::RW),
        FsRule::new("/tmp", FsAccess::RW),
    ];
    s
}

#[test]
fn fake_root_cannot_read_host_root_only_file() {
    // /etc/shadow is mode 0 owned by host root. Our "uid 0 inside userns"
    // does not bypass DAC against an inode owned outside our userns: the
    // kernel walks the file's owner via the init userns. EACCES is the
    // correct result.
    skip_unless_userns!();
    if !std::path::Path::new("/etc/shadow").exists() {
        eprintln!("skipping: /etc/shadow not present on this host");
        return;
    }
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/cat /etc/shadow >/dev/null 2>&1; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("exit=1") || s.contains("exit=2"),
        "expected cat to fail with EACCES, got: {s:?}",
    );
}

#[test]
fn fake_root_cannot_write_to_proc_sys() {
    // /proc/sys/* DAC is checked against the init userns. Even with
    // /proc in RW landlock allow and "uid 0 in userns", write fails.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("echo 0 > /proc/sys/kernel/printk 2>/dev/null; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("exit=1"),
        "expected sh redirect to fail, got: {s:?}",
    );
}

#[test]
fn mount_syscall_is_killed_by_seccomp_under_build_profile() {
    // mount(2) is not in Build (builds never need it -- the sandbox is
    // already in a fresh mount namespace owned by the userns). /usr/bin/
    // mount tries the syscall and the kernel terminates it with SIGSYS
    // via SECCOMP_RET_KILL_PROCESS, so sh sees its child exit with
    // signal 31 -- shell exit code 128 + 31 = 159.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/usr/bin/mount -t tmpfs none /tmp/seccomp-mount-probe 2>&1; echo exit=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    // Whether mount(8) reaches mount(2) or fsopen(2) first, both are on
    // the deny layer: SIGSYS, which sh reports as 128 + 31.
    assert!(
        s.contains("exit=159"),
        "mount must die with SIGSYS inside the sandbox; got: {s:?}"
    );
}

#[test]
fn netmode_none_blocks_localhost_even_with_socket_allowed() {
    // Build profile permits socket(2)/connect(2). NetMode::None gives a
    // fresh netns with lo DOWN. Connecting to 127.0.0.1 must fail with
    // ENETUNREACH -- the syscall is reachable; the network isn't.
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1; true"#);
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Network is unreachable") || s.contains("No route"),
        "expected lo DOWN to make 127.0.0.1 unreachable, got: {s:?}",
    );
}

#[test]
fn netmode_loopback_brings_lo_up_and_routes_localhost() {
    // Mirror image of the NetMode::None test above. With lo UP the kernel
    // installs the 127.0.0.0/8 local routes, so a connect to a closed port
    // is refused by the stack rather than rejected for want of a route.
    // ECONNREFUSED (not ENETUNREACH) is the signal that lo is live.
    skip_unless_userns!();
    let mut spec = build_spec();
    spec.net = NetMode::Loopback;
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1; true"#);
    let o = spawn_command(spec, cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Connection refused"),
        "expected lo UP to route 127.0.0.1 (ECONNREFUSED on a closed port), got: {s:?}",
    );
    assert!(
        !s.contains("Network is unreachable"),
        "lo was still DOWN under NetMode::Loopback, got: {s:?}",
    );
}

#[test]
fn netmode_loopback_carries_real_traffic() {
    // Route installation alone does not prove lo passes data. Bind a
    // listener on an ephemeral 127.0.0.1 port, connect to it from the same
    // process, and require the token to survive the round trip.
    skip_unless_userns!();
    let o = run_lo_probe(&["roundtrip", "0", "TOKEN-ALPHA"], 9);
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("roundtrip=TOKEN-ALPHA"),
        "lo did not carry traffic under NetMode::Loopback; stdout={s:?} stderr={:?} status={:?}",
        String::from_utf8_lossy(&o.stderr),
        o.status,
    );
}

#[test]
fn netmode_loopback_is_private_to_each_sandbox() {
    // The property that makes Loopback safe to enable by default: each
    // sandbox unshares its own netns, so each gets its own 127.0.0.1 and
    // its own port space. Two sandboxes run concurrently on the *same*
    // fixed port with distinct tokens. If they shared a netns, one bind
    // would fail with EADDRINUSE and/or a probe would read back the other's
    // token. Both must bind, and each must see only its own token.
    skip_unless_userns!();
    const PORT: &str = "34781";
    let b = std::thread::spawn(|| run_lo_probe(&["roundtrip", PORT, "TOKEN-BRAVO"], 9));
    let a = run_lo_probe(&["roundtrip", PORT, "TOKEN-ALPHA"], 9);
    let b = b.join().expect("sandbox B probe thread panicked");

    let sa = String::from_utf8_lossy(&a.stdout).into_owned();
    let sb = String::from_utf8_lossy(&b.stdout).into_owned();
    for (label, s) in [("A", &sa), ("B", &sb)] {
        assert!(
            s.contains(&format!("bound={PORT}")),
            "sandbox {label} failed to bind 127.0.0.1:{PORT} -- netns is shared, not private; \
             stdout={s:?}",
        );
    }
    assert!(
        sa.contains("roundtrip=TOKEN-ALPHA") && !sa.contains("TOKEN-BRAVO"),
        "sandbox A saw cross-sandbox traffic on lo; stdout={sa:?}",
    );
    assert!(
        sb.contains("roundtrip=TOKEN-BRAVO") && !sb.contains("TOKEN-ALPHA"),
        "sandbox B saw cross-sandbox traffic on lo; stdout={sb:?}",
    );
}

#[test]
fn netmode_loopback_cannot_reach_a_listener_in_another_sandbox() {
    // Same isolation property from the other direction, and the one that
    // matters for a loopback shim daemon: a service bound inside sandbox A
    // must be invisible to sandbox B even while it is actively listening.
    skip_unless_userns!();
    const PORT: &str = "34782";
    let holder = std::thread::spawn(|| run_lo_probe(&["hold", PORT, "5"], 12));
    // Give the holder time to clear userns/landlock/seccomp setup and bind.
    std::thread::sleep(Duration::from_secs(2));

    let mut spec = build_spec();
    spec.net = NetMode::Loopback;
    let cmd = Command::new("/bin/sh").arg("-c").arg(format!(
        r#"{{ exec 3<>/dev/tcp/127.0.0.1/{PORT}; }} 2>&1; true"#
    ));
    let probe = spawn_command(spec, cmd).unwrap();
    let held = holder.join().expect("holder thread panicked");

    assert!(
        String::from_utf8_lossy(&held.stdout).contains(&format!("holding={PORT}")),
        "holder sandbox never bound the port, so the test proves nothing; stdout={:?}",
        String::from_utf8_lossy(&held.stdout),
    );
    let s = String::from_utf8_lossy(&probe.stdout);
    assert!(
        s.contains("Connection refused"),
        "sandbox B reached a listener living in sandbox A's netns; got: {s:?}",
    );
}

fn run_lo_probe(args: &[&str], timeout_secs: u64) -> pkg_sandbox::Output {
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-lo-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = build_spec();
    spec.net = NetMode::Loopback;
    spec.timeout = Duration::from_secs(timeout_secs);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let mut cmd = Command::new(probe);
    for a in args {
        cmd = cmd.arg(*a);
    }
    spawn_command(spec, cmd).unwrap()
}

#[test]
fn setsid_detached_descendant_dies_when_pid1_exits() {
    // The exact linux-pam / p11-kit check-phase failure mode: `meson test`
    // launches each test child with start_new_session (setsid), detaching it
    // from the process group. Now that the payload runs as PID 1 of a PID
    // namespace, PID 1's exit makes the kernel tear the whole namespace down,
    // so such a detached descendant cannot outlive teardown the way it did
    // when the process group was the only boundary.
    //
    // The outer sh (PID 1) backgrounds a setsid-detached sleeper that would
    // create `finished` ~2s later, creates `started` itself, and exits. If
    // the sleeper survived PID 1's exit it would write `finished`; we wait
    // past that window and require it never appears. /tmp is the host's here
    // (no pivot), so the sentinels are visible from this test.
    skip_unless_userns!();
    if !std::path::Path::new("/usr/bin/setsid").exists() {
        eprintln!("skipping: /usr/bin/setsid not available on this host");
        return;
    }
    let dir = format!("/tmp/pkgsandbox-escape-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let started = format!("{dir}/started");
    let finished = format!("{dir}/finished");
    let script = format!(
        "/usr/bin/setsid /bin/sh -c 'sleep 2; : > {finished}' </dev/null >/dev/null 2>&1 & \
         : > {started}; echo backgrounded",
    );
    let cmd = Command::new("/bin/sh").arg("-c").arg(&script);
    let o = spawn_command(build_spec(), cmd).unwrap();
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("backgrounded"),
        "top-level command did not run to completion; stdout={:?} status={:?}",
        String::from_utf8_lossy(&o.stdout),
        o.status,
    );
    assert!(
        std::path::Path::new(&started).exists(),
        "outer command should have created the `started` sentinel",
    );
    // Wait past the sleeper's 2s window: under containment it was SIGKILLed
    // when PID 1 exited and never gets here.
    std::thread::sleep(Duration::from_secs(4));
    let escaped = std::path::Path::new(&finished).exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !escaped,
        "a setsid-detached descendant survived PID 1 exit and wrote `finished` -- \
         the PID namespace did not contain it",
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_pid1_that_leaves_the_group_and_clears_pdeathsig_still_dies_at_timeout() {
    // The timeout kill reached PID 1 only through the process group and
    // PR_SET_PDEATHSIG, and a payload may undo both: setsid is allowed in
    // Build and prctl is unfiltered. It then kept writing into the host
    // tree after the launcher returned.
    skip_unless_userns!();
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe).parent().unwrap();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let alive = dir.path().join("alive");
    let mut spec = build_spec();
    spec.timeout = Duration::from_secs(2);
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let cmd = Command::new(probe)
        .arg("detach")
        .arg(alive.to_str().unwrap());
    let o = spawn_command(spec, cmd).expect("a timed-out run must still return its status");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("detached"),
        "{o:?}"
    );
    assert!(o.status.timed_out, "{o:?}");

    let len = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let before = len(&alive);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        len(&alive),
        before,
        "the detached PID 1 outlived the launcher"
    );
}

#[cfg(target_arch = "x86_64")]
fn host_shm_segment_is_invisible(uid_map: pkg_sandbox::UidMap) {
    let id = unsafe { libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600) };
    assert!(id >= 0, "shmget: {}", std::io::Error::last_os_error());
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let mut spec = build_spec();
    spec.uid_map = uid_map;
    spec.fs_allow.push(FsRule::new(
        std::path::Path::new(probe).parent().unwrap(),
        FsAccess::RX,
    ));
    let o = spawn_command(spec, Command::new(probe).arg("shmstat").arg(id.to_string()));
    unsafe { libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) };
    let o = o.unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains(&format!("shmstat ret=-1 errno={}", libc::EINVAL)),
        "the host's SysV shm segment is visible inside the sandbox: {out:?} {o:?}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn host_sysv_shm_is_invisible_inside_the_sandbox() {
    skip_unless_userns!();
    host_shm_segment_is_invisible(root_uidmap());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn host_sysv_shm_is_invisible_inside_a_multi_range_sandbox() {
    skip_unless_userns!();
    let Some(uid_map) = common::multi_range_uidmap() else {
        eprintln!("skipping: newuidmap/newgidmap or a subuid/subgid entry is missing");
        return;
    };
    host_shm_segment_is_invisible(uid_map);
}

// CAP_CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, SETFCAP.
const BUILD_CAPS: &str = "00000000800000fb";

fn capability_line(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_string())
        .unwrap_or_default()
}

#[test]
fn the_payload_keeps_only_the_build_capabilities() {
    // Mapped to uid 0 in its own userns, the payload used to exec with every
    // capability, CAP_SYS_ADMIN and CAP_NET_ADMIN included: rtnetlink and
    // net/sched were reachable against its netns.
    skip_unless_userns!();
    let o = spawn_command(
        build_spec(),
        Command::new("/usr/bin/cat").arg("/proc/self/status"),
    )
    .unwrap();
    assert!(o.success(), "{o:?}");
    let status = String::from_utf8_lossy(&o.stdout);
    for key in ["CapEff:", "CapPrm:", "CapBnd:"] {
        assert_eq!(
            capability_line(&status, key),
            BUILD_CAPS,
            "{key} in {status}"
        );
    }
    assert_eq!(
        capability_line(&status, "CapInh:"),
        "0000000000000000",
        "{status}"
    );
}

#[test]
fn the_multi_range_payload_keeps_only_the_build_capabilities() {
    skip_unless_userns!();
    let Some(uid_map) = common::multi_range_uidmap() else {
        eprintln!("skipping: newuidmap/newgidmap or a subuid/subgid entry is missing");
        return;
    };
    let mut spec = build_spec();
    spec.uid_map = uid_map;
    let o = spawn_command(spec, Command::new("/usr/bin/cat").arg("/proc/self/status")).unwrap();
    assert!(o.success(), "{o:?}");
    let status = String::from_utf8_lossy(&o.stdout);
    assert_eq!(capability_line(&status, "CapEff:"), BUILD_CAPS, "{status}");
}

#[test]
fn a_build_cannot_configure_its_own_network_namespace() {
    skip_unless_userns!();
    let Some(ip) = ["/usr/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        eprintln!("skipping: ip(8) not present on this host");
        return;
    };
    let cmd = Command::new("/bin/sh").arg("-c").arg(format!(
        "{ip} addr add 10.9.9.9/32 dev lo 2>&1; echo exit=$?"
    ));
    let o = spawn_command(build_spec(), cmd).unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains("Operation not permitted") && !s.contains("exit=0"),
        "{s:?}"
    );
}

#[cfg(target_arch = "x86_64")]
fn probe_returns(name: &str) -> String {
    probe_returns_in(build_spec(), name)
}

#[cfg(target_arch = "x86_64")]
fn probe_returns_in(mut spec: SandboxSpec, name: &str) -> String {
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    spec.fs_allow.push(FsRule::new(
        std::path::Path::new(probe).parent().unwrap(),
        FsAccess::RX,
    ));
    let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[cfg(target_arch = "x86_64")]
#[test]
fn clone_with_a_namespace_flag_is_refused() {
    skip_unless_userns!();
    let out = probe_returns("clone-newuser");
    assert!(
        out.contains(&format!("ret=-1 errno={}", libc::EPERM)),
        "{out:?}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn clone3_reads_as_absent_so_libc_falls_back_to_clone() {
    skip_unless_userns!();
    let out = probe_returns("clone3");
    assert!(
        out.contains(&format!("ret=-1 errno={}", libc::ENOSYS)),
        "{out:?}"
    );
}

#[test]
fn a_shell_still_forks_and_reaps_children_under_the_clone_filter() {
    skip_unless_userns!();
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("/bin/true & wait $!; echo reaped=$?");
    let o = spawn_command(build_spec(), cmd).unwrap();
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("reaped=0"),
        "{o:?}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_no_pivot_sandbox_cannot_reach_host_sockets_under_run() {
    // Landlock V3 does not mediate connect(2) and an empty netns scopes only
    // AF_INET and abstract sockets, so a no-pivot sandbox reached the
    // session bus under /run/user/<uid> and authenticated to it.
    skip_unless_userns!();
    let runtime = std::path::PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    if !runtime.is_dir() {
        eprintln!("skipping: no {} on this host", runtime.display());
        return;
    }
    let sock = runtime.join(format!("pkg-sandbox-escape-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new(
        std::path::Path::new(probe).parent().unwrap(),
        FsAccess::RX,
    ));
    let o = spawn_command(
        spec,
        Command::new(probe)
            .arg("connect-unix")
            .arg(sock.to_str().unwrap()),
    );
    drop(listener);
    let _ = std::fs::remove_file(&sock);
    let out = String::from_utf8_lossy(&o.unwrap().stdout).into_owned();
    assert!(
        out.contains(&format!("connect errno={}", libc::ENOENT)),
        "{out:?}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_no_pivot_sandbox_sees_only_the_granted_part_of_host_tmp() {
    // Pathname sockets under host /tmp (the X server's /tmp/.X11-unix among
    // them) were reachable: landlock V3 does not mediate connect(2). Only
    // fs_allow grants under /tmp are bound into the sandbox's fresh /tmp.
    skip_unless_userns!();
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock = dir.path().join("listener.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let granted = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::write(granted.path().join("in"), "host-file").unwrap();

    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let mut spec = build_spec();
    spec.fs_allow
        .retain(|r| r.path != std::path::Path::new("/tmp"));
    spec.fs_allow.push(FsRule::new(
        std::path::Path::new(probe).parent().unwrap(),
        FsAccess::RX,
    ));
    spec.fs_allow
        .push(FsRule::new(granted.path(), FsAccess::RW));
    let o = spawn_command(
        spec.clone(),
        Command::new(probe)
            .arg("connect-unix")
            .arg(sock.to_str().unwrap()),
    );
    let out = String::from_utf8_lossy(&o.unwrap().stdout).into_owned();
    assert!(
        out.contains(&format!("connect errno={}", libc::ENOENT)),
        "{out:?}"
    );

    let g = granted.path().display();
    let script = format!("cat {g}/in && echo written > {g}/out");
    let o = spawn_command(spec, Command::new("/bin/sh").arg("-c").arg(script)).unwrap();
    drop(listener);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "host-file", "{o:?}");
    assert_eq!(
        std::fs::read_to_string(granted.path().join("out")).unwrap(),
        "written\n"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn terminal_injection_ioctls_are_refused() {
    // TIOCSTI types into the terminal it targets (bubblewrap CVE-2017-5226);
    // hosts with dev.tty.legacy_tiocsti=1 still honour it.
    skip_unless_userns!();
    for name in ["tiocsti", "tioclinux"] {
        let out = probe_returns(name);
        assert!(
            out.contains(&format!("ret=-1 errno={}", libc::EPERM)),
            "{name}: {out:?}"
        );
    }
}

const TTY_CHILD_ENV: &str = "PKG_SANDBOX_TTY_CHILD";

/// Runs only in the re-executed copy of this test binary that
/// `the_sandbox_has_no_controlling_terminal` starts with a pty as its
/// controlling terminal.
#[test]
fn tty_child_entry() {
    if std::env::var_os(TTY_CHILD_ENV).is_none() {
        return;
    }
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new("/dev", FsAccess::RW));
    let cmd = Command::new("/bin/sh")
        .arg("-c")
        .arg("if true 3<>/dev/tty 2>/dev/null; then echo tty=open; else echo tty=closed; fi");
    let o = spawn_command(spec, cmd).unwrap();
    println!("TTYRESULT {}", String::from_utf8_lossy(&o.stdout).trim());
}

#[test]
fn the_sandbox_has_no_controlling_terminal() {
    // A sandbox launched from a terminal shared its session, so /dev/tty
    // was the operator's terminal: readable, writable, and a TIOCSTI target.
    skip_unless_userns!();
    use std::os::unix::process::CommandExt;
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    assert!(master >= 0);
    assert_eq!(unsafe { libc::grantpt(master) }, 0);
    assert_eq!(unsafe { libc::unlockpt(master) }, 0);
    let slave = unsafe { std::ffi::CStr::from_ptr(libc::ptsname(master)) }.to_owned();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "tty_child_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(TTY_CHILD_ENV, "1")
        .stdin(std::process::Stdio::null());
    unsafe {
        child.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = libc::open(slave.as_ptr(), libc::O_RDWR);
            if fd < 0 || libc::ioctl(fd, libc::TIOCSCTTY, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = child.output().unwrap();
    unsafe { libc::close(master) };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TTYRESULT tty=closed"),
        "{stdout:?} {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_arch = "x86_64")]
fn probe_dangerous_syscall_must_die(name: &str) {
    if !common::userns_available() {
        eprintln!("skipping {name}: unprivileged userns not available");
        return;
    }
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    // The probe must reach the marker line: that proves stdlib startup
    // didn't itself hit an unallowed syscall. If this fails, the test
    // result is ambiguous -- we'd be seeing SIGSYS for an unrelated
    // syscall, not for the dangerous one we wanted to probe.
    assert!(
        stdout.contains(&format!("probe_start={name}")),
        "probe({name}) never reached the syscall site; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    // probe_returned would mean seccomp let the syscall through and the
    // kernel returned EPERM/EINVAL from the actual handler. That is the
    // failure we are guarding against.
    assert!(
        !stdout.contains("probe_returned"),
        "probe({name}) returned from the dangerous syscall -- seccomp did not kill it; stdout={stdout:?}",
    );
    assert_eq!(
        o.status.signal,
        Some(libc::SIGSYS),
        "probe({name}) did not die with SIGSYS; status={:?} stdout={stdout:?} stderr={stderr:?}",
        o.status,
    );
    assert_eq!(
        o.status.code, None,
        "probe({name}) somehow exited normally; status={:?}",
        o.status,
    );
}

#[cfg(target_arch = "x86_64")]
fn probe_allowed_syscall_must_survive(name: &str) {
    if !common::userns_available() {
        eprintln!("skipping {name}: unprivileged userns not available");
        return;
    }
    let probe = env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe");
    let probe_dir = std::path::Path::new(probe)
        .parent()
        .expect("probe path has no parent");
    let mut spec = build_spec();
    spec.fs_allow.push(FsRule::new(probe_dir, FsAccess::RX));

    let o = spawn_command(spec, Command::new(probe).arg(name)).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);

    assert!(
        stdout.contains("probe_returned"),
        "probe({name}) was killed before returning -- syscall is not allowlisted; stdout={stdout:?} stderr={stderr:?} status={:?}",
        o.status,
    );
    assert_ne!(
        o.status.signal,
        Some(libc::SIGSYS),
        "probe({name}) died with SIGSYS -- allowlist gap; stdout={stdout:?} stderr={stderr:?}",
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sched_getscheduler_under_build_survives() {
    // Regression: coreutils sort (glibc 2.43 nproc path) calls
    // sched_getscheduler at startup. A gap here TRAPs sort with SIGSYS, which
    // silently empties `... | sort` pipelines (git's generate-cmdlist.sh).
    probe_allowed_syscall_must_survive("sched_getscheduler");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn kexec_load_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("kexec_load");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn reboot_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("reboot");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn init_module_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("init_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn finit_module_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("finit_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn bpf_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("bpf");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn ptrace_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("ptrace");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn swapon_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("swapon");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn pivot_root_under_build_is_killed_by_seccomp() {
    probe_dangerous_syscall_must_die("pivot_root");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn delete_module_under_build_is_killed_by_seccomp() {
    // delete_module(2) is the companion of init_module/finit_module; without
    // a pin here a probe-table entry for it could silently drift to allowed.
    probe_dangerous_syscall_must_die("delete_module");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn syslog_under_build_is_killed_by_seccomp() {
    // syslog(2) SYSLOG_ACTION_READ_ALL streams the kernel ring buffer to
    // userspace -- a classic info-leak vector for builds that should not see
    // anything outside their sandbox. Build does not include it, but pin it
    // anyway so the no-allow stays kernel-verified.
    probe_dangerous_syscall_must_die("syslog");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn perf_event_open_under_build_is_killed_by_seccomp() {
    // perf_event_open(2) is a huge kernel attack surface (long CVE history)
    // and lets a process sample arbitrary CPU/cache counters across the
    // system. Sandboxed builds have no business calling it.
    probe_dangerous_syscall_must_die("perf_event_open");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn userfaultfd_under_build_is_killed_by_seccomp() {
    // userfaultfd(2) hands a process a fd it can use to handle page faults
    // in userspace -- a favorite primitive for heap-spray and race-window
    // exploits. Deny by default.
    probe_dangerous_syscall_must_die("userfaultfd");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn process_vm_readv_under_build_is_killed_by_seccomp() {
    // process_vm_readv(2) lets a process read another process's memory
    // (subject to ptrace_may_access checks). A malicious build step that
    // shares a pid namespace with siblings could peek at them; deny it
    // unconditionally.
    probe_dangerous_syscall_must_die("process_vm_readv");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn fsopen_under_build_is_killed_by_seccomp() {
    // fsopen(2) is the first step of the new mount API (kernel 5.2+),
    // companion to fsmount/fsconfig/move_mount. mount() is already pinned
    // (mount_syscall_is_killed_by_seccomp_under_build_profile); the new
    // API needs its own pin so a build cannot route around mount() via the
    // newer entry points.
    probe_dangerous_syscall_must_die("fsopen");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn move_mount_under_build_is_killed_by_seccomp() {
    // move_mount(2) attaches an unattached mount fd into the filesystem
    // hierarchy. It is independent of fsopen -- the mount fd can come from
    // open_tree -- so the fsopen pin alone does not close this entry point.
    probe_dangerous_syscall_must_die("move_mount");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn open_tree_under_build_is_killed_by_seccomp() {
    // open_tree(2) clones an existing mount into a detached mount fd
    // (OPEN_TREE_CLONE) or just opens a path-bound mount. Pairs with
    // move_mount as the other route into the new mount API; pin both so
    // the entire new-API surface is closed regardless of which entry point
    // a build reaches for.
    probe_dangerous_syscall_must_die("open_tree");
}

fn fixed_kernel() -> pkg_sandbox::KernelIdentity {
    pkg_sandbox::KernelIdentity {
        release: "7.0.0".into(),
        version: "#1 SMP PREEMPT_DYNAMIC Thu Jan  1 00:00:00 UTC 1970".into(),
    }
}

/// The shape pkg-build runs every phase in: a `work_dir` pivot plus a
/// fixed kernel. The embedder holds a file open without CLOEXEC; the
/// payload must start with fds 0-2 only and must not reach that file.
fn pivoted_payload_gets_no_inherited_fd(uid_map: pkg_sandbox::UidMap) {
    let outside = tempfile::NamedTempFile::new().unwrap();
    let path = std::ffi::CString::new(outside.path().to_str().unwrap()).unwrap();
    let leaked = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_APPEND) };
    assert!(leaked >= 3);

    let host_work = tempfile::tempdir().unwrap();
    let mut spec = SandboxSpec::deny_all("/build");
    spec.uid_map = uid_map;
    spec.timeout = Duration::from_secs(10);
    spec.syscall_allow = SyscallProfile::Build;
    spec.kernel = Some(fixed_kernel());
    spec.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
        FsRule::new("/build", FsAccess::RW),
        FsRule::new("/proc", FsAccess::RO),
        FsRule::new("/dev", FsAccess::RW),
    ];
    spec.work_dir = Some(host_work.path().to_path_buf());
    // ls holds the directory it lists open as fd 3.
    let script = format!(
        "uname -r; ls /proc/self/fd | tr '\\n' ' '; echo; \
         echo written-from-sandbox >&{leaked} 2>/dev/null && echo wrote"
    );
    let o = spawn_command(spec, Command::new("/bin/sh").arg("-c").arg(script));
    unsafe { libc::close(leaked) };
    let o = o.unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(
        out,
        "7.0.0\n0 1 2 3 \n",
        "stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(std::fs::read_to_string(outside.path()).unwrap(), "");
}

#[test]
fn a_pivoted_payload_gets_no_inherited_fd() {
    skip_unless_userns!();
    pivoted_payload_gets_no_inherited_fd(root_uidmap());
}

#[test]
fn a_pivoted_multi_range_payload_gets_no_inherited_fd() {
    skip_unless_userns!();
    let Some(uid_map) = common::multi_range_uidmap() else {
        eprintln!("skipping: no newuidmap or subuid range for this user");
        return;
    };
    pivoted_payload_gets_no_inherited_fd(uid_map);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn uname_with_a_bad_buffer_fails_efault_under_the_kernel_identity() {
    skip_unless_userns!();
    let mut spec = build_spec();
    spec.kernel = Some(fixed_kernel());
    let out = probe_returns_in(spec, "uname-null");
    assert!(
        out.contains(&format!("ret=-1 errno={}", libc::EFAULT)),
        "{out:?}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn the_kernel_identity_holds_the_one_listener_a_payload_could_ask_for() {
    // The kernel allows one user-notification listener per filter chain,
    // and the uname layer is inherited by everything in the sandbox.
    skip_unless_userns!();
    let out = probe_returns("new-listener");
    assert!(out.contains("new_listener ok"), "{out:?}");
    let mut spec = build_spec();
    spec.kernel = Some(fixed_kernel());
    let out = probe_returns_in(spec, "new-listener");
    assert!(
        out.contains(&format!("new_listener errno={}", libc::EBUSY)),
        "{out:?}"
    );
}

#[test]
fn a_no_pivot_sandbox_binds_nested_file_and_dir_grants_under_tmp() {
    skip_unless_userns!();
    let top = tempfile::tempdir_in("/tmp").unwrap();
    let t = top.path();
    std::fs::create_dir_all(t.join("a/b")).unwrap();
    std::fs::write(t.join("a/b/f.txt"), "granted-file").unwrap();
    std::fs::write(t.join("a/b/sibling.txt"), "not-granted").unwrap();
    std::fs::create_dir_all(t.join("x/y")).unwrap();
    std::fs::write(t.join("x/y/in"), "granted-dir").unwrap();
    std::fs::write(t.join("x/other"), "not-granted").unwrap();

    let mut spec = build_spec();
    spec.fs_allow
        .retain(|r| r.path != std::path::Path::new("/tmp"));
    spec.fs_allow.push(FsRule::new("/dev", FsAccess::RW));
    spec.fs_allow
        .push(FsRule::new(t.join("a/b/f.txt"), FsAccess::RW));
    spec.fs_allow.push(FsRule::new(t.join("x/y"), FsAccess::RW));
    let t = t.display();
    let script = format!(
        "cat {t}/a/b/f.txt; echo; echo more >> {t}/a/b/f.txt && echo file-written; \
         cat {t}/x/y/in; echo; echo new > {t}/x/y/out && echo dir-written; \
         test -e {t}/a/b/sibling.txt && echo leaked=sibling; \
         test -e {t}/x/other && echo leaked=other; \
         ls {t}/a/b >/dev/null 2>&1 && echo listed=parent; true"
    );
    let o = spawn_command(spec.clone(), Command::new("/bin/sh").arg("-c").arg(script)).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "granted-file\nfile-written\ngranted-dir\ndir-written\n",
        "stderr={:?}",
        String::from_utf8_lossy(&o.stderr)
    );
    let t = top.path();
    assert_eq!(
        std::fs::read_to_string(t.join("a/b/f.txt")).unwrap(),
        "granted-filemore\n"
    );
    assert_eq!(std::fs::read_to_string(t.join("x/y/out")).unwrap(), "new\n");

    let missing = t.join("x/missing");
    spec.fs_allow.push(FsRule::new(&missing, FsAccess::RW));
    match spawn_command(spec, Command::new("/bin/true")) {
        Err(pkg_sandbox::Error::SandboxSetup { step, path, .. }) => {
            assert_eq!(step, "landlock");
            assert_eq!(path.as_deref(), Some(missing.as_path()));
        }
        other => panic!("expected a landlock SandboxSetup error, got {other:?}"),
    }
}
