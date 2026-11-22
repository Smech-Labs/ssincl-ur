// Test helper for the escape suite. Invokes one named syscall with zeroed
// args and reports back via stdout. The escape tests run this under
// SyscallProfile::Build (which does not include any of these calls) and
// assert that seccomp kills the probe with SIGSYS before "probe_returned"
// ever reaches stdout. Built into target/<profile>/sandbox-syscall-probe
// from the [[bin]] entry in Cargo.toml; tests find it via
// env!("CARGO_BIN_EXE_smech-sandbox-syscall-probe").

#[cfg(target_arch = "x86_64")]
fn main() -> std::process::ExitCode {
    use std::io::Write;

    let syscall = match std::env::args().nth(1) {
        Some(s) => s,
        None => {
            let _ = writeln!(std::io::stderr(), "usage: sandbox-syscall-probe <syscall>");
            return std::process::ExitCode::from(2);
        }
    };
    // seccomp needs explicit args: the generic all-zero path would be
    // SECCOMP_SET_MODE_STRICT(NULL), which locks this thread into strict mode
    // (a side effect that would then SIGKILL the probe on exit_group). Instead
    // issue SECCOMP_SET_MODE_FILTER with a NULL uargs, which the kernel rejects
    // with EFAULT -- proving the syscall reached the kernel (not killed by our
    // filter) without changing thread state. Mirrors the landlock probe intent.
    if syscall == "seccomp" {
        println!("probe_start={syscall}");
        let _ = std::io::stdout().flush();
        const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
        let ret = unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0u64, 0u64) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        println!("probe_returned ret={ret} errno={errno}");
        return std::process::ExitCode::SUCCESS;
    }

    // uname(2) with a NULL buffer: EFAULT, whoever answers the call.
    if syscall == "uname-null" {
        let ret = unsafe { libc::syscall(libc::SYS_uname, 0usize) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        println!("probe_returned ret={ret} errno={errno}");
        return std::process::ExitCode::SUCCESS;
    }

    // An allow-all filter asking for its own user-notification listener,
    // as libseccomp's notify tests and container runtimes do.
    if syscall == "new-listener" {
        let mut allow = libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        };
        let prog = libc::sock_fprog {
            len: 1,
            filter: &mut allow,
        };
        let ret = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &prog as *const libc::sock_fprog,
            )
        };
        if ret >= 0 {
            println!("new_listener ok");
        } else {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            println!("new_listener errno={errno}");
        }
        return std::process::ExitCode::SUCCESS;
    }

    // Leave both teardown links a PID 1 has: the launcher's process group
    // (setsid) and the parent-death signal. Then keep writing to the named
    // file so the test can see whether anything is still running.
    if syscall == "detach" {
        let Some(path) = std::env::args().nth(2) else {
            let _ = writeln!(
                std::io::stderr(),
                "usage: sandbox-syscall-probe detach <file>"
            );
            return std::process::ExitCode::from(2);
        };
        unsafe {
            libc::setsid();
            libc::prctl(libc::PR_SET_PDEATHSIG, 0);
        }
        println!("detached");
        let _ = std::io::stdout().flush();
        for _ in 0..15 {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
            {
                let _ = writeln!(f, "alive");
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        return std::process::ExitCode::SUCCESS;
    }

    // IPC_STAT a SysV shm segment id the host created: only reachable when
    // the sandbox shares the host's IPC namespace.
    if syscall == "shmstat" {
        let Some(id) = std::env::args()
            .nth(2)
            .and_then(|a| a.parse::<libc::c_int>().ok())
        else {
            let _ = writeln!(
                std::io::stderr(),
                "usage: sandbox-syscall-probe shmstat <shmid>"
            );
            return std::process::ExitCode::from(2);
        };
        let mut ds: libc::shmid_ds = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::shmctl(id, libc::IPC_STAT, &mut ds) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        println!("shmstat ret={ret} errno={errno}");
        return std::process::ExitCode::SUCCESS;
    }

    // Namespace creation through clone(2) and clone3(2), which the
    // unshare/setns deny does not cover.
    if syscall == "clone-newuser" || syscall == "clone3" {
        println!("probe_start={syscall}");
        let _ = std::io::stdout().flush();
        let ret = unsafe {
            if syscall == "clone3" {
                libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize)
            } else {
                let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong;
                libc::syscall(libc::SYS_clone, flags, 0usize, 0usize, 0usize, 0usize)
            }
        };
        if ret == 0 {
            unsafe { libc::_exit(0) };
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if ret > 0 {
            unsafe { libc::waitpid(ret as libc::pid_t, std::ptr::null_mut(), 0) };
        }
        println!("probe_returned ret={ret} errno={errno}");
        return std::process::ExitCode::SUCCESS;
    }

    if syscall == "connect-unix" {
        let Some(path) = std::env::args().nth(2) else {
            let _ = writeln!(
                std::io::stderr(),
                "usage: sandbox-syscall-probe connect-unix <path>"
            );
            return std::process::ExitCode::from(2);
        };
        match std::os::unix::net::UnixStream::connect(&path) {
            Ok(_) => println!("connect ok"),
            Err(e) => println!("connect errno={}", e.raw_os_error().unwrap_or(0)),
        }
        return std::process::ExitCode::SUCCESS;
    }

    // Terminal ioctls that reach past the sandbox: TIOCSTI pushes input
    // into a tty, TIOCLINUX drives the virtual console. Issued on stdout (a
    // pipe): the kernel answers ENOTTY, a filter EPERM.
    if syscall == "tiocsti" || syscall == "tioclinux" {
        let cmd = if syscall == "tiocsti" {
            libc::TIOCSTI
        } else {
            libc::TIOCLINUX
        };
        let byte = 0u8;
        let ret = unsafe { libc::ioctl(1, cmd, &byte) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        println!("probe_returned ret={ret} errno={errno}");
        return std::process::ExitCode::SUCCESS;
    }

    let nr: libc::c_long = match syscall.as_str() {
        "kexec_load" => libc::SYS_kexec_load,
        "reboot" => libc::SYS_reboot,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "bpf" => libc::SYS_bpf,
        "ptrace" => libc::SYS_ptrace,
        "swapon" => libc::SYS_swapon,
        "pivot_root" => libc::SYS_pivot_root,
        "syslog" => libc::SYS_syslog,
        "perf_event_open" => libc::SYS_perf_event_open,
        "userfaultfd" => libc::SYS_userfaultfd,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "fsopen" => libc::SYS_fsopen,
        "move_mount" => libc::SYS_move_mount,
        "open_tree" => libc::SYS_open_tree,
        "getrusage" => libc::SYS_getrusage,
        "getgroups" => libc::SYS_getgroups,
        "splice" => libc::SYS_splice,
        "socket" => libc::SYS_socket,
        "vmsplice" => libc::SYS_vmsplice,
        "pwritev" => libc::SYS_pwritev,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "landlock_create_ruleset" => libc::SYS_landlock_create_ruleset,
        "alarm" => libc::SYS_alarm,
        "setfsuid" => libc::SYS_setfsuid,
        "setfsgid" => libc::SYS_setfsgid,
        "times" => libc::SYS_times,
        "restart_syscall" => libc::SYS_restart_syscall,
        "rt_sigsuspend" => libc::SYS_rt_sigsuspend,
        // allowlisted in Minimal: must survive under Build (coreutils sort
        // issues it at startup; a gap here SIGSYS-kills every `... | sort`)
        "sched_getscheduler" => libc::SYS_sched_getscheduler,
        // allowlisted in Minimal: Go's runtime issues it raw at init
        "setrlimit" => libc::SYS_setrlimit,
        // benign + neither allowlisted nor denylisted: exercises the gap/TRAP tier
        "getcpu" => libc::SYS_getcpu,
        "semget" => libc::SYS_semget,
        "msgget" => libc::SYS_msgget,
        "shmget" => libc::SYS_shmget,
        other => {
            let _ = writeln!(std::io::stderr(), "unknown syscall: {other}");
            return std::process::ExitCode::from(3);
        }
    };

    // Marker line: proves the probe survived stdlib init and made it to the
    // invocation site. If seccomp killed an earlier syscall during startup,
    // this never reaches stdout and the test will catch that mismatch.
    println!("probe_start={syscall}");
    let _ = std::io::stdout().flush();

    let ret = unsafe { libc::syscall(nr, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64) };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);

    // Reaching this line means seccomp let the dangerous syscall through.
    // The kernel's own capability check would then return EPERM/EINVAL --
    // useful detail, but the test treats any "probe_returned" output as
    // failure.
    println!("probe_returned ret={ret} errno={errno}");
    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    eprintln!("sandbox-syscall-probe is x86_64-only for now");
    std::process::exit(99);
}
