//! Seccomp syscall filtering.
//!
//! Compiles a `SyscallProfile` to a BPF program in the parent and installs
//! it in the child during `pre_exec`, after landlock. Default action for
//! any syscall not in the allowlist is `KillProcess` -- a denied syscall
//! terminates the child outright with SIGSYS, so callers see a clean
//! `ExitStatus.signal == SIGSYS` instead of a process limping on past an
//! errno return.
//!
//! Build the BPF in the parent: filter compilation allocates and uses
//! HashMaps, neither of which is safe between fork and exec. The compiled
//! `BpfProgram` is a `Vec<sock_filter>` whose backing storage was
//! allocated in the parent; reading it post-fork is async-signal-safe.
//! `seccompiler::apply_filter` itself only calls `prctl(PR_SET_NO_NEW_PRIVS)`
//! and `seccomp(SECCOMP_SET_MODE_FILTER, ..)` plus a stack `sock_fprog`,
//! which is allocation-free.
//!
//! Architecture mapping: syscall numbers are arch-dependent (e.g. `open`
//! exists only on x86_64; aarch64 requires `openat`). We resolve names to
//! numbers via a hand-maintained table that cfg-gates the arch-specific
//! entries, so the Minimal/Build profiles compile to a kernel-correct
//! BPF on each supported host.

use std::collections::BTreeMap;

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

use crate::{Error, SyscallProfile};

pub fn compile(profile: &SyscallProfile) -> Result<BpfProgram, Error> {
    let names: Vec<&str> = match profile {
        SyscallProfile::Minimal => MINIMAL.to_vec(),
        SyscallProfile::Build => MINIMAL.iter().chain(BUILD_EXTRA.iter()).copied().collect(),
        SyscallProfile::Custom(list) => list.iter().map(String::as_str).collect(),
    };

    let mut numbers: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for name in &names {
        let nr = name_to_nr(name).ok_or_else(|| Error::UnknownSyscall((*name).to_string()))?;
        numbers.entry(nr).or_default();
    }

    let arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| Error::SeccompUnsupportedArch(std::env::consts::ARCH))?;
    let filter = SeccompFilter::new(
        numbers.into_iter().collect(),
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| Error::SeccompCompile(e.to_string()))?;
    let bpf: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| Error::SeccompCompile(e.to_string()))?;
    Ok(bpf)
}

pub fn apply(bpf: &BpfProgram) -> std::io::Result<()> {
    seccompiler::apply_filter(bpf).map_err(|e| match e {
        seccompiler::Error::Prctl(io) | seccompiler::Error::Seccomp(io) => io,
        other => std::io::Error::other(other.to_string()),
    })
}

/// Resolves a syscall name to its arch-specific number. The table is
/// intentionally hand-maintained: it covers what Minimal+Build need plus
/// the common names callers reach for via `Custom`. Unknown names are a
/// hard error rather than a silent allow.
#[allow(clippy::too_many_lines)]
fn name_to_nr(name: &str) -> Option<libc::c_long> {
    Some(match name {
        "read" => libc::SYS_read,
        "write" => libc::SYS_write,
        "readv" => libc::SYS_readv,
        "writev" => libc::SYS_writev,
        "pread64" => libc::SYS_pread64,
        "pwrite64" => libc::SYS_pwrite64,
        "close" => libc::SYS_close,
        "close_range" => libc::SYS_close_range,
        "openat" => libc::SYS_openat,
        "openat2" => libc::SYS_openat2,
        "fstat" => libc::SYS_fstat,
        "newfstatat" => libc::SYS_newfstatat,
        "statx" => libc::SYS_statx,
        "statfs" => libc::SYS_statfs,
        "fstatfs" => libc::SYS_fstatfs,
        "getdents64" => libc::SYS_getdents64,
        "lseek" => libc::SYS_lseek,
        // fadvise64: libc 0.2.186 exposes SYS_fadvise64 on x86_64 and
        // riscv64 but not on aarch64 (even though the aarch64 kernel
        // has it as syscall #223 in asm-generic). Cfg-gate accordingly.
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        "fadvise64" => libc::SYS_fadvise64,
        "faccessat" => libc::SYS_faccessat,
        "faccessat2" => libc::SYS_faccessat2,
        "brk" => libc::SYS_brk,
        "mmap" => libc::SYS_mmap,
        "mprotect" => libc::SYS_mprotect,
        "munmap" => libc::SYS_munmap,
        "mremap" => libc::SYS_mremap,
        "madvise" => libc::SYS_madvise,
        "execve" => libc::SYS_execve,
        "execveat" => libc::SYS_execveat,
        "exit" => libc::SYS_exit,
        "exit_group" => libc::SYS_exit_group,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        "rt_sigpending" => libc::SYS_rt_sigpending,
        "rt_sigreturn" => libc::SYS_rt_sigreturn,
        "restart_syscall" => libc::SYS_restart_syscall,
        "sigaltstack" => libc::SYS_sigaltstack,
        "prctl" => libc::SYS_prctl,
        "set_tid_address" => libc::SYS_set_tid_address,
        "set_robust_list" => libc::SYS_set_robust_list,
        "rseq" => libc::SYS_rseq,
        "prlimit64" => libc::SYS_prlimit64,
        "getrlimit" => libc::SYS_getrlimit,
        "getrusage" => libc::SYS_getrusage,
        "times" => libc::SYS_times,
        "getrandom" => libc::SYS_getrandom,
        "getpid" => libc::SYS_getpid,
        "getppid" => libc::SYS_getppid,
        "gettid" => libc::SYS_gettid,
        "getuid" => libc::SYS_getuid,
        "geteuid" => libc::SYS_geteuid,
        "getgid" => libc::SYS_getgid,
        "getegid" => libc::SYS_getegid,
        "getresuid" => libc::SYS_getresuid,
        "getresgid" => libc::SYS_getresgid,
        "getgroups" => libc::SYS_getgroups,
        "setfsuid" => libc::SYS_setfsuid,
        "setfsgid" => libc::SYS_setfsgid,
        // getpgrp: removed from new arches (aarch64, riscv64) -- modern
        // userspace calls getpgid(0) instead. libc 0.2.186 reflects this.
        #[cfg(target_arch = "x86_64")]
        "getpgrp" => libc::SYS_getpgrp,
        "getpgid" => libc::SYS_getpgid,
        "setpgid" => libc::SYS_setpgid,
        "getsid" => libc::SYS_getsid,
        "utimensat" => libc::SYS_utimensat,
        "clock_gettime" => libc::SYS_clock_gettime,
        "clock_nanosleep" => libc::SYS_clock_nanosleep,
        "nanosleep" => libc::SYS_nanosleep,
        "gettimeofday" => libc::SYS_gettimeofday,
        // alarm: x86_64 has SYS_alarm (#37); aarch64 and riscv64 dropped
        // the alarm syscall in favor of routing libc's alarm() through
        // setitimer. Cfg-gate the name accordingly.
        #[cfg(target_arch = "x86_64")]
        "alarm" => libc::SYS_alarm,
        "setitimer" => libc::SYS_setitimer,
        "getitimer" => libc::SYS_getitimer,
        "timer_create" => libc::SYS_timer_create,
        "timer_settime" => libc::SYS_timer_settime,
        "timer_gettime" => libc::SYS_timer_gettime,
        "timer_delete" => libc::SYS_timer_delete,
        "timer_getoverrun" => libc::SYS_timer_getoverrun,
        "timerfd_create" => libc::SYS_timerfd_create,
        "timerfd_settime" => libc::SYS_timerfd_settime,
        "timerfd_gettime" => libc::SYS_timerfd_gettime,
        "ioctl" => libc::SYS_ioctl,
        "fcntl" => libc::SYS_fcntl,
        "flock" => libc::SYS_flock,
        "fsync" => libc::SYS_fsync,
        "fdatasync" => libc::SYS_fdatasync,
        "fallocate" => libc::SYS_fallocate,
        "dup" => libc::SYS_dup,
        "dup3" => libc::SYS_dup3,
        "pipe2" => libc::SYS_pipe2,
        "eventfd2" => libc::SYS_eventfd2,
        "epoll_create1" => libc::SYS_epoll_create1,
        "epoll_ctl" => libc::SYS_epoll_ctl,
        "epoll_pwait" => libc::SYS_epoll_pwait,
        "ppoll" => libc::SYS_ppoll,
        "pselect6" => libc::SYS_pselect6,
        "futex" => libc::SYS_futex,
        "sched_yield" => libc::SYS_sched_yield,
        "sched_getaffinity" => libc::SYS_sched_getaffinity,
        "uname" => libc::SYS_uname,
        "sysinfo" => libc::SYS_sysinfo,
        "tgkill" => libc::SYS_tgkill,
        "kill" => libc::SYS_kill,

        // Build extras: process spawning, FS manipulation, debuggers.
        "clone" => libc::SYS_clone,
        "clone3" => libc::SYS_clone3,
        "wait4" => libc::SYS_wait4,
        "waitid" => libc::SYS_waitid,
        "chdir" => libc::SYS_chdir,
        "fchdir" => libc::SYS_fchdir,
        "getcwd" => libc::SYS_getcwd,
        "mkdirat" => libc::SYS_mkdirat,
        "mknodat" => libc::SYS_mknodat,
        "unlinkat" => libc::SYS_unlinkat,
        "renameat2" => libc::SYS_renameat2,
        "symlinkat" => libc::SYS_symlinkat,
        "readlinkat" => libc::SYS_readlinkat,
        "linkat" => libc::SYS_linkat,
        "fchmod" => libc::SYS_fchmod,
        "fchmodat" => libc::SYS_fchmodat,
        // fchmodat2 (Linux 6.6+, syscall #452 on asm-generic): libc 0.2.186
        // only exposes SYS_fchmodat2 for x86_64 even though the constant
        // is generic. Drop it on other arches until libc catches up.
        #[cfg(target_arch = "x86_64")]
        "fchmodat2" => libc::SYS_fchmodat2,
        "fchown" => libc::SYS_fchown,
        "fchownat" => libc::SYS_fchownat,
        "ftruncate" => libc::SYS_ftruncate,
        "truncate" => libc::SYS_truncate,
        "umask" => libc::SYS_umask,
        "memfd_create" => libc::SYS_memfd_create,
        "pidfd_open" => libc::SYS_pidfd_open,
        "pidfd_send_signal" => libc::SYS_pidfd_send_signal,
        "socket" => libc::SYS_socket,
        "socketpair" => libc::SYS_socketpair,
        "connect" => libc::SYS_connect,
        "bind" => libc::SYS_bind,
        "listen" => libc::SYS_listen,
        "accept4" => libc::SYS_accept4,
        "getsockname" => libc::SYS_getsockname,
        "getpeername" => libc::SYS_getpeername,
        "getsockopt" => libc::SYS_getsockopt,
        "setsockopt" => libc::SYS_setsockopt,
        "shutdown" => libc::SYS_shutdown,
        "sendto" => libc::SYS_sendto,
        "recvfrom" => libc::SYS_recvfrom,
        "sendmsg" => libc::SYS_sendmsg,
        "recvmsg" => libc::SYS_recvmsg,
        "semget" => libc::SYS_semget,
        "semop" => libc::SYS_semop,
        "semctl" => libc::SYS_semctl,
        "semtimedop" => libc::SYS_semtimedop,
        "msgget" => libc::SYS_msgget,
        "msgsnd" => libc::SYS_msgsnd,
        "msgrcv" => libc::SYS_msgrcv,
        "msgctl" => libc::SYS_msgctl,
        "shmget" => libc::SYS_shmget,
        "shmat" => libc::SYS_shmat,
        "shmdt" => libc::SYS_shmdt,
        "shmctl" => libc::SYS_shmctl,
        "copy_file_range" => libc::SYS_copy_file_range,
        // sendfile: kernel-generic but libc 0.2.186 lacks SYS_sendfile on
        // aarch64. Skip the arm there; the more modern copy_file_range is
        // already universally available.
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        "sendfile" => libc::SYS_sendfile,
        "splice" => libc::SYS_splice,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "io_uring_enter" => libc::SYS_io_uring_enter,
        "io_uring_register" => libc::SYS_io_uring_register,
        "fsetxattr" => libc::SYS_fsetxattr,
        "fgetxattr" => libc::SYS_fgetxattr,
        "flistxattr" => libc::SYS_flistxattr,
        "fremovexattr" => libc::SYS_fremovexattr,
        "setxattr" => libc::SYS_setxattr,
        "lsetxattr" => libc::SYS_lsetxattr,
        "getxattr" => libc::SYS_getxattr,
        "lgetxattr" => libc::SYS_lgetxattr,
        "listxattr" => libc::SYS_listxattr,
        "llistxattr" => libc::SYS_llistxattr,
        "removexattr" => libc::SYS_removexattr,
        "lremovexattr" => libc::SYS_lremovexattr,

        // Arch-specific legacy syscalls (present on x86_64, absent on
        // aarch64 / riscv64 which dropped them in favor of the *at forms).
        #[cfg(target_arch = "x86_64")]
        "arch_prctl" => libc::SYS_arch_prctl,
        #[cfg(target_arch = "x86_64")]
        "open" => libc::SYS_open,
        #[cfg(target_arch = "x86_64")]
        "creat" => libc::SYS_creat,
        #[cfg(target_arch = "x86_64")]
        "link" => libc::SYS_link,
        #[cfg(target_arch = "x86_64")]
        "mknod" => libc::SYS_mknod,
        #[cfg(target_arch = "x86_64")]
        "renameat" => libc::SYS_renameat,
        #[cfg(target_arch = "x86_64")]
        "getdents" => libc::SYS_getdents,
        #[cfg(target_arch = "x86_64")]
        "futimesat" => libc::SYS_futimesat,
        #[cfg(target_arch = "x86_64")]
        "utime" => libc::SYS_utime,
        #[cfg(target_arch = "x86_64")]
        "utimes" => libc::SYS_utimes,
        #[cfg(target_arch = "x86_64")]
        "stat" => libc::SYS_stat,
        #[cfg(target_arch = "x86_64")]
        "lstat" => libc::SYS_lstat,
        #[cfg(target_arch = "x86_64")]
        "access" => libc::SYS_access,
        #[cfg(target_arch = "x86_64")]
        "poll" => libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        "select" => libc::SYS_select,
        #[cfg(target_arch = "x86_64")]
        "pipe" => libc::SYS_pipe,
        #[cfg(target_arch = "x86_64")]
        "dup2" => libc::SYS_dup2,
        #[cfg(target_arch = "x86_64")]
        "fork" => libc::SYS_fork,
        #[cfg(target_arch = "x86_64")]
        "vfork" => libc::SYS_vfork,
        #[cfg(target_arch = "x86_64")]
        "mkdir" => libc::SYS_mkdir,
        #[cfg(target_arch = "x86_64")]
        "rmdir" => libc::SYS_rmdir,
        #[cfg(target_arch = "x86_64")]
        "unlink" => libc::SYS_unlink,
        #[cfg(target_arch = "x86_64")]
        "rename" => libc::SYS_rename,
        #[cfg(target_arch = "x86_64")]
        "symlink" => libc::SYS_symlink,
        #[cfg(target_arch = "x86_64")]
        "readlink" => libc::SYS_readlink,
        #[cfg(target_arch = "x86_64")]
        "chmod" => libc::SYS_chmod,
        #[cfg(target_arch = "x86_64")]
        "chown" => libc::SYS_chown,
        #[cfg(target_arch = "x86_64")]
        "lchown" => libc::SYS_lchown,
        #[cfg(target_arch = "x86_64")]
        "epoll_create" => libc::SYS_epoll_create,
        #[cfg(target_arch = "x86_64")]
        "epoll_wait" => libc::SYS_epoll_wait,
        #[cfg(target_arch = "x86_64")]
        "eventfd" => libc::SYS_eventfd,

        _ => return None,
    })
}

/// Bare-essential syscalls for executing a statically- or dynamically-linked
/// program that reads input, writes output, and exits. Sized for /bin/true,
/// /bin/cat, /bin/sh (sans subprocess spawning), and similar.
#[rustfmt::skip]
const MINIMAL: &[&str] = &[
    // exec / exit
    "execve", "execveat", "exit", "exit_group",

    // stdin/stdout/stderr I/O
    "read", "write", "readv", "writev", "pread64", "pwrite64", "lseek",
    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))] "fadvise64",
    "close", "close_range",

    // file descriptors and metadata
    "openat", "openat2",
    "fstat", "newfstatat", "statx",
    "statfs", "fstatfs", "getdents64",
    "faccessat", "faccessat2",
    "fcntl", "ioctl", "dup", "dup3",
    "pipe2",

    // memory management (libc + dynamic loader)
    "brk", "mmap", "mprotect", "munmap", "mremap", "madvise",

    // signals and process state (libc startup). restart_syscall is never
    // issued by userspace directly: the kernel injects it when a signal
    // interrupts a restartable blocking call (futex with timeout, ppoll,
    // clock_nanosleep, wait4, ...) so the call resumes after the handler
    // returns. Omitting it means any blocking syscall that catches a signal
    // mid-flight dies with SIGSYS -- an intermittent, timing-dependent kill
    // that surfaces under heavy SIGCHLD churn (e.g. `cargo build -j N`
    // reaping many rustc children). Fundamental enough to live in Minimal.
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "restart_syscall", "sigaltstack",
    "set_tid_address", "set_robust_list", "rseq",
    "prctl", "prlimit64", "getrlimit",
    "getpid", "getppid", "gettid",
    "getuid", "geteuid", "getgid", "getegid",
    "getresuid", "getresgid",
    #[cfg(target_arch = "x86_64")] "getpgrp",
    "getpgid", "getsid",
    "getcwd",
    "utimensat",
    "tgkill", "kill",

    // time / scheduling
    "clock_gettime", "clock_nanosleep", "nanosleep", "gettimeofday",
    "sched_yield", "sched_getaffinity", "futex",

    // misc startup
    "getrandom", "uname", "sysinfo",

    // x86_64 legacy forms still emitted by current glibc on Fedora 43:
    // arch_prctl (FS register), access (still used by ld.so), poll, pipe.
    #[cfg(target_arch = "x86_64")] "arch_prctl",
    #[cfg(target_arch = "x86_64")] "access",
    #[cfg(target_arch = "x86_64")] "poll",
    #[cfg(target_arch = "x86_64")] "pipe",
    #[cfg(target_arch = "x86_64")] "dup2",
    #[cfg(target_arch = "x86_64")] "stat",
    #[cfg(target_arch = "x86_64")] "lstat",
    #[cfg(target_arch = "x86_64")] "open",
];

/// Build extras on top of Minimal: process spawning (for compilers driving
/// preprocessors/assemblers/linkers), filesystem manipulation, and the
/// epoll/eventfd family used by modern build systems.
#[rustfmt::skip]
const BUILD_EXTRA: &[&str] = &[
    // process spawning + reaping
    "clone", "clone3", "wait4", "waitid",
    "pidfd_open", "pidfd_send_signal",
    #[cfg(target_arch = "x86_64")] "fork",
    #[cfg(target_arch = "x86_64")] "vfork",

    // process-group management. meson/ninja setpgid their job workers so a
    // single SIGINT to the group reaches every subprocess; rt_sigpending is
    // touched by Python's signal-mask plumbing during multiprocessing fork
    // handlers. Both observed empirically during `meson setup`.
    "setpgid", "rt_sigpending",

    // supplementary group lookup. gawk's startup pair calls getgroups twice
    // (size=0 to probe the count, then again with the real buffer) before
    // it runs the user's program. Bisected by pkg-build against its
    // autotools fixture; without this the entire autotools pipeline dies
    // with SIGSYS the moment any awk(1) script runs.
    "getgroups",

    // filesystem-credential probe. ncurses tic(1) temporarily sets fsuid/fsgid
    // (setfsuid/setfsgid) to test whether the invoking user may write the
    // terminfo tree before building it; without these it dies with SIGSYS
    // ("Bad system call") at `make install`. Metadata-only against the calling
    // process -- landlock + the uid map still gate which files are reachable.
    "setfsuid", "setfsgid",

    // working directory (`getcwd` is in Minimal -- shells use it everywhere).
    "chdir", "fchdir",

    // filesystem mutation
    "mkdirat", "mknodat", "unlinkat", "renameat2", "symlinkat", "readlinkat", "linkat",
    "fchmod", "fchmodat",
    #[cfg(target_arch = "x86_64")] "fchmodat2",
    "fchown", "fchownat",
    "ftruncate", "truncate",
    "umask", "memfd_create",

    // file locking + durability. autotools/meson/ninja take flock on their
    // build-directory lockfile; fsync is reached for atomic-rename patterns
    // (write tmp -> fsync -> rename). fdatasync skips metadata flush and is
    // the symmetric companion to fsync that some emitters prefer; fallocate
    // preallocates file extents and is common in modern build tooling (cargo
    // sccache cache, ELF linkers, rustc incremental). All three are common
    // across build systems.
    "flock", "fsync", "fdatasync", "fallocate",
    #[cfg(target_arch = "x86_64")] "mkdir",
    #[cfg(target_arch = "x86_64")] "rmdir",
    #[cfg(target_arch = "x86_64")] "unlink",
    #[cfg(target_arch = "x86_64")] "rename",
    #[cfg(target_arch = "x86_64")] "symlink",
    #[cfg(target_arch = "x86_64")] "readlink",
    #[cfg(target_arch = "x86_64")] "chmod",
    #[cfg(target_arch = "x86_64")] "chown",
    #[cfg(target_arch = "x86_64")] "lchown",

    // Pre-*at legacy forms still emitted by older programs on x86_64.
    // Each has a safer modern replacement already in the allowlist
    // (creat -> openat, link -> linkat, mknod -> mknodat, renameat ->
    // renameat2, getdents -> getdents64, futimesat / utime / utimes ->
    // utimensat); we allow the originals so legacy code does not SIGSYS
    // on a pure version-difference. mknod is kernel-gated for device
    // nodes (needs CAP_MKNOD against the init userns, which the
    // sandboxed child never has), so allowing it is safe at our policy
    // layer -- only regular-file creation paths actually succeed.
    #[cfg(target_arch = "x86_64")] "creat",
    #[cfg(target_arch = "x86_64")] "link",
    #[cfg(target_arch = "x86_64")] "mknod",
    #[cfg(target_arch = "x86_64")] "renameat",
    #[cfg(target_arch = "x86_64")] "getdents",
    #[cfg(target_arch = "x86_64")] "futimesat",
    #[cfg(target_arch = "x86_64")] "utime",
    #[cfg(target_arch = "x86_64")] "utimes",

    // event loops used by cargo, ninja, make's jobserver, etc.
    "epoll_create1", "epoll_ctl", "epoll_pwait", "ppoll", "pselect6",
    "eventfd2",

    // resource accounting. gcc 15 calls getrusage during compilation
    // (for `-ftime-report` and internal accounting); without it the
    // compiler dies with SIGSYS before producing any object code.
    "getrusage",

    // process-times accounting. binutils ld(1) invoked with -stats (ncurses'
    // shared-library link rule passes it) calls times(2) to report link
    // resource usage; without it ld dies with SIGSYS while writing the .so,
    // surfacing as `collect2: ld terminated with signal 31`. Resource-metadata
    // only against the calling process.
    "times",

    // timer / alarm family. Autotools and gnulib conftests use
    // alarm(60) (or alarm(2)) as a per-conftest watchdog so a buggy
    // libc cannot hang the configure run. Bisected by pkg-build's
    // patch build against gnulib's gl_cv_func_working_mktime and
    // gl_cv_func_localtime_works -- the kernel's SIGSYS siginfo on
    // the conftest core dump named si_syscall=37 (alarm) directly.
    // setitimer / getitimer carry alarm() on archs that dropped
    // SYS_alarm (aarch64, riscv64), plus serve SIGVTALRM / SIGPROF
    // timers used by some profilers and test runners. The POSIX
    // timer_* family and the fd-based timerfd_* family are added
    // pre-emptively: niche but cheap to allow, and a build hitting
    // them today fails with SIGSYS rather than a clean ENOSYS that
    // upstream code can branch on. All are metadata-only against
    // the calling process; landlock + netns + uid map continue to
    // gate every escape vector that would actually matter.
    #[cfg(target_arch = "x86_64")] "alarm",
    "setitimer", "getitimer",
    "timer_create", "timer_settime", "timer_gettime",
    "timer_delete", "timer_getoverrun",
    "timerfd_create", "timerfd_settime", "timerfd_gettime",

    // large-file copy primitives used by GNU coreutils install/cp.
    // copy_file_range is the modern path (kernel chooses per-fs);
    // sendfile is the legacy fallback that some older glibcs still
    // emit. Build pipelines hit these during `make install`. splice
    // is what GNU grep reaches for when piping pipe -> /dev/null
    // (autom4te's `m4 --help | grep reload-state >/dev/null` startup
    // probe is the autotools entry point that bisected to this).
    "copy_file_range",
    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))] "sendfile",
    "splice",

    // xattr family. coreutils install(1) preserves xattrs by default
    // (calling fsetxattr after the data copy); tar/cp/rsync used in
    // build steps reach for the rest. All metadata-only -- the
    // landlock layer still gates which files are touched.
    "fsetxattr", "fgetxattr", "flistxattr", "fremovexattr",
    "setxattr", "lsetxattr", "getxattr", "lgetxattr",
    "listxattr", "llistxattr", "removexattr", "lremovexattr",

    // socket family. Defense-in-depth still applies: NetMode::None blocks
    // even localhost; NetMode::Loopback exposes only lo; only NetMode::Full
    // grants the host network. Build needs this for distcc, ccache, sccache,
    // and other compiler-driver IPC.
    "socket", "socketpair", "connect", "bind", "listen", "accept4",
    "getsockname", "getpeername", "getsockopt", "setsockopt", "shutdown",
    "sendto", "recvfrom", "sendmsg", "recvmsg",

    // SysV IPC (semaphores, message queues, shared memory). perl's Configure
    // compiles+runs probe binaries calling semget/msgget/shmget to set
    // d_semget/d_msg/d_shm; without these the probes SIGSYS (Bad system call),
    // Configure silently misdetects SysV IPC as absent, and perl ships without
    // IPC::SysV sem/msg support. The IPC objects live in the sandbox's own IPC
    // namespace, so this is not an escape vector.
    "semget", "semop", "semctl", "semtimedop",
    "msgget", "msgsnd", "msgrcv", "msgctl",
    "shmget", "shmat", "shmdt", "shmctl",

    // io_uring trio. cmake 3.31 calls io_uring_setup + io_uring_enter
    // directly during configure/build/install and has no clean fallback
    // path -- denying these kills the cmake fixture with SIGSYS. Trade-off
    // accepted by the maintainer: SQE operations dispatch through the ring
    // rather than per-syscall entry points, so allowing the trio punctures
    // per-syscall filtering of I/O ops (Build already permits the same set
    // of operations via direct syscall paths, so the marginal escape surface
    // is small). Landlock and the network namespace continue to gate file
    // and network access regardless of dispatch path. Kernel attack surface
    // does broaden (io_uring CVE history); that risk is acceptable for the
    // hermetic upstream-source build threat model that Build targets.
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    #[cfg(target_arch = "x86_64")] "epoll_create",
    #[cfg(target_arch = "x86_64")] "epoll_wait",
    #[cfg(target_arch = "x86_64")] "eventfd",
    #[cfg(target_arch = "x86_64")] "select",
];
