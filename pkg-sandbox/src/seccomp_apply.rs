//! Seccomp syscall filtering.
//!
//! Compiles a `SyscallProfile` to a BPF program in the parent and installs
//! it in the child during `pre_exec`, after landlock. The action a blocked
//! syscall gets is selected by `SeccompDenyAction`: `Fatal` (the default)
//! terminates the child with SIGSYS -- so callers see a clean
//! `ExitStatus.signal == SIGSYS` instead of a process limping on past an
//! errno return, at the cost of a coredump -- while `SoftGap` / `Errno`
//! trade that signal for `-ENOSYS` returns and no coredump. See
//! `SeccompDenyAction` for the tradeoff.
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

use std::collections::{BTreeMap, BTreeSet};

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::{Error, SeccompDenyAction, SyscallProfile};

/// Errno a blocked syscall returns under `SoftGap` / `Errno`. `ENOSYS`
/// ("function not implemented") is the value probing programs already
/// branch on when a syscall is missing, so a blocked syscall reads as
/// "kernel doesn't have it" and callers take their fallback path.
const DENY_ERRNO: u32 = libc::ENOSYS as u32;

/// Compiles a profile to a stack of BPF layers the launcher installs in order.
/// Two layers, so a denied syscall is classifiable from its coredump alone:
///
///   1. deny -- known-dangerous syscalls (see `DENY`) -> `KillProcess`. An
///      uncatchable, deliberate block. Everything else -> `Allow` (this layer
///      only has an opinion about the denylist).
///   2. gap  -- allowlisted syscalls -> `Allow`. Everything else -> `Trap`:
///      still fatal (an uncaught `SIGSYS` cores the child), but catchable and
///      semantically "we never classified this syscall" rather than "we
///      deliberately blocked it".
///
/// The kernel runs every installed filter and applies the most severe action,
/// so KILL (deny) beats TRAP (gap) beats ALLOW. A denylisted syscall is killed
/// outright; an allowlisted one is permitted (and is subtracted from the deny
/// set below so an explicit allow always wins); anything else traps.
///
/// The payoff is triage: a `KillProcess` core reads as "something tried a
/// forbidden op", a `Trap` core reads as "our allowlist has a gap" -- the
/// bucket that benign omissions like restart_syscall / msync / mlock landed
/// in, where they masqueraded as deliberate denials.
///
/// Tradeoff: TRAP is catchable, so a hostile child that installs a SIGSYS
/// handler can survive (not execute -- just survive) an unclassified syscall,
/// where KILL gave it no choice. The genuinely dangerous set stays on the
/// uncatchable KILL layer, so this only softens the unclassified tail.
pub fn compile(
    profile: &SyscallProfile,
    action: SeccompDenyAction,
) -> Result<Vec<BpfProgram>, Error> {
    // Per-layer action. Fatal keeps the loud original (deny KILL, gap
    // TRAP); SoftGap softens only the gap tail to ENOSYS but keeps the
    // dangerous deny set uncatchable; Errno softens both.
    let deny_action = match action {
        SeccompDenyAction::Fatal | SeccompDenyAction::SoftGap => SeccompAction::KillProcess,
        SeccompDenyAction::Errno => SeccompAction::Errno(DENY_ERRNO),
    };
    let gap_action = match action {
        SeccompDenyAction::Fatal => SeccompAction::Trap,
        SeccompDenyAction::SoftGap | SeccompDenyAction::Errno => SeccompAction::Errno(DENY_ERRNO),
    };

    let allow_names: Vec<&str> = match profile {
        SyscallProfile::Minimal => MINIMAL.to_vec(),
        SyscallProfile::Build => MINIMAL.iter().chain(BUILD_EXTRA.iter()).copied().collect(),
        SyscallProfile::Custom(list) => list.iter().map(String::as_str).collect(),
    };

    let arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| Error::SeccompUnsupportedArch(std::env::consts::ARCH))?;

    let mut allow_nrs: BTreeSet<i64> = BTreeSet::new();
    for name in &allow_names {
        let nr = name_to_nr(name).ok_or_else(|| Error::UnknownSyscall((*name).to_string()))?;
        allow_nrs.insert(nr);
    }
    let allow: BTreeMap<i64, Vec<seccompiler::SeccompRule>> =
        allow_nrs.iter().map(|nr| (*nr, Vec::new())).collect();

    let deny: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = deny_set(&allow_nrs)
        .iter()
        .map(|nr| (*nr, Vec::new()))
        .collect();

    let mut layers: Vec<BpfProgram> = Vec::new();

    // Deny layer (skipped when empty: seccompiler rejects an empty rule map).
    if !deny.is_empty() {
        layers.push(layer(deny, SeccompAction::Allow, deny_action, arch)?);
    }

    // clone(2) with a namespace flag makes a user namespace with a full
    // capability set in it, which the unshare/setns deny exists to prevent.
    // The kernel applies the most severe action across layers, so this
    // ERRNO only narrows an allowlisted clone and never softens a TRAP.
    let compile_err = |e: seccompiler::BackendError| Error::SeccompCompile(e.to_string());
    let ns_rules = CLONE_NS_FLAGS
        .iter()
        .map(|&flag| {
            let cond = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )
            .map_err(compile_err)?;
            SeccompRule::new(vec![cond]).map_err(compile_err)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let errno = |e: i32| SeccompAction::Errno(e as u32);
    layers.push(layer(
        [(libc::SYS_clone, ns_rules)].into(),
        SeccompAction::Allow,
        errno(libc::EPERM),
        arch,
    )?);
    // clone3 keeps its flags behind a pointer BPF cannot follow. ENOSYS makes
    // glibc fall back to clone(2), where the rule above sees them.
    layers.push(layer(
        [(libc::SYS_clone3, Vec::new())].into(),
        SeccompAction::Allow,
        errno(libc::ENOSYS),
        arch,
    )?);

    // Terminal ioctls that act beyond the sandbox's own fds: TIOCSTI pushes
    // input into a tty (keystroke injection into whatever reads it next),
    // TIOCLINUX drives the virtual console. The kernel takes cmd as an
    // unsigned int, so the low 32 bits are what it acts on.
    let tty_rules = [libc::TIOCSTI, libc::TIOCLINUX]
        .iter()
        .map(|&cmd| {
            let cond =
                SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, cmd as _)
                    .map_err(compile_err)?;
            SeccompRule::new(vec![cond]).map_err(compile_err)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    layers.push(layer(
        [(libc::SYS_ioctl, tty_rules)].into(),
        SeccompAction::Allow,
        errno(libc::EPERM),
        arch,
    )?);

    // Gap layer: allow the allowlist, apply the gap action to everything else.
    let mut gap = layer(allow, gap_action, SeccompAction::Allow, arch)?;
    tag_trap_data(&mut gap, GAP_TRAP_TAG);
    layers.push(gap);

    Ok(layers)
}

/// Namespace flags in clone(2)'s first argument. CLONE_NEWTIME is left out:
/// there that bit belongs to the exit signal, and a time namespace needs
/// clone3 or unshare, both refused.
const CLONE_NS_FLAGS: [u64; 7] = [
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWNET as u64,
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWCGROUP as u64,
];

fn layer(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    mismatch: SeccompAction,
    matched: SeccompAction,
    arch: TargetArch,
) -> Result<BpfProgram, Error> {
    SeccompFilter::new(rules, mismatch, matched, arch)
        .map_err(|e| Error::SeccompCompile(e.to_string()))?
        .try_into()
        .map_err(|e: seccompiler::BackendError| Error::SeccompCompile(e.to_string()))
}

/// Known-dangerous syscall numbers minus anything explicitly allowed. An
/// explicit allow always wins, so the deny layer must never name an allowlisted
/// syscall (a KILL would otherwise override the gap layer's ALLOW). Names that
/// do not resolve on this arch are silently skipped.
fn deny_set(allow_nrs: &BTreeSet<i64>) -> BTreeSet<i64> {
    DENY.iter()
        .filter_map(|name| name_to_nr(name))
        .filter(|nr| !allow_nrs.contains(nr))
        .collect()
}

/// `SECCOMP_RET_DATA` sentinel OR'd into the gap layer's TRAP return. The
/// kernel copies these low 16 bits into `siginfo.si_errno` when it delivers
/// the SIGSYS, so a coredump tells the two denial classes apart at a glance:
/// a deliberate deny (KILL_PROCESS) leaves `si_errno == 0`, an unclassified
/// gap (TRAP) leaves `si_errno == GAP_TRAP_TAG`. seccompiler emits TRAP with
/// zero data, so we stamp it post-compilation. "FA11" reads as "fall-through"
/// -- a syscall that fell off the allowlist.
const GAP_TRAP_TAG: u32 = 0xFA11;

/// Rewrites every `SECCOMP_RET_TRAP` return in a compiled program to carry
/// `tag` in its `SECCOMP_RET_DATA` field. Only TRAP returns are touched; ALLOW
/// and KILL returns (different action bits) are left intact.
fn tag_trap_data(bpf: &mut BpfProgram, tag: u32) {
    const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K
    const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
    const ACTION_MASK: u32 = 0xffff_0000;
    const DATA_MASK: u32 = 0x0000_ffff;
    for insn in bpf.iter_mut() {
        if insn.code == BPF_RET_K && (insn.k & ACTION_MASK) == SECCOMP_RET_TRAP {
            insn.k = SECCOMP_RET_TRAP | (tag & DATA_MASK);
        }
    }
}

pub fn apply(layers: &[BpfProgram]) -> std::io::Result<()> {
    for bpf in layers {
        seccompiler::apply_filter(bpf).map_err(|e| match e {
            seccompiler::Error::Prctl(io) | seccompiler::Error::Seccomp(io) => io,
            // Post-fork: no allocating io::Error, and std keeps only the errno.
            _ => std::io::Error::from_raw_os_error(libc::EINVAL),
        })?;
    }
    Ok(())
}

/// Resolves a syscall name to its arch-specific number. The table is
/// intentionally hand-maintained: it covers what Minimal+Build need plus
/// the common names callers reach for via `Custom`. Unknown names are a
/// hard error rather than a silent allow.
fn name_to_nr(name: &str) -> Option<libc::c_long> {
    Some(match name {
        "read" => libc::SYS_read,
        "write" => libc::SYS_write,
        "readv" => libc::SYS_readv,
        "writev" => libc::SYS_writev,
        "pread64" => libc::SYS_pread64,
        "pwrite64" => libc::SYS_pwrite64,
        "preadv" => libc::SYS_preadv,
        "pwritev" => libc::SYS_pwritev,
        "preadv2" => libc::SYS_preadv2,
        "pwritev2" => libc::SYS_pwritev2,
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
        "msync" => libc::SYS_msync,
        "mlock" => libc::SYS_mlock,
        "munlock" => libc::SYS_munlock,
        "getpriority" => libc::SYS_getpriority,
        "setpriority" => libc::SYS_setpriority,
        "execve" => libc::SYS_execve,
        "execveat" => libc::SYS_execveat,
        "exit" => libc::SYS_exit,
        "exit_group" => libc::SYS_exit_group,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        "rt_sigpending" => libc::SYS_rt_sigpending,
        "rt_sigreturn" => libc::SYS_rt_sigreturn,
        "rt_sigsuspend" => libc::SYS_rt_sigsuspend,
        "restart_syscall" => libc::SYS_restart_syscall,
        "sigaltstack" => libc::SYS_sigaltstack,
        "prctl" => libc::SYS_prctl,
        "set_tid_address" => libc::SYS_set_tid_address,
        "set_robust_list" => libc::SYS_set_robust_list,
        "rseq" => libc::SYS_rseq,
        "prlimit64" => libc::SYS_prlimit64,
        "name_to_handle_at" => libc::SYS_name_to_handle_at,
        "getrlimit" => libc::SYS_getrlimit,
        "setrlimit" => libc::SYS_setrlimit,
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
        "setsid" => libc::SYS_setsid,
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
        "sched_getscheduler" => libc::SYS_sched_getscheduler,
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
        // accept: legacy entry point, present on x86_64/aarch64 but dropped on
        // riscv64 (generic-unistd) in favor of accept4. Same capability as
        // accept4 minus the flags arg.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "accept" => libc::SYS_accept,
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
        "vmsplice" => libc::SYS_vmsplice,
        "tee" => libc::SYS_tee,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "io_uring_enter" => libc::SYS_io_uring_enter,
        "io_uring_register" => libc::SYS_io_uring_register,
        "landlock_create_ruleset" => libc::SYS_landlock_create_ruleset,
        "landlock_add_rule" => libc::SYS_landlock_add_rule,
        "landlock_restrict_self" => libc::SYS_landlock_restrict_self,
        "seccomp" => libc::SYS_seccomp,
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

        // Known-dangerous syscalls (see DENY). Resolved here so the deny layer
        // can name them; none of these is ever in the allowlist.
        "ptrace" => libc::SYS_ptrace,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "process_vm_writev" => libc::SYS_process_vm_writev,
        "kexec_load" => libc::SYS_kexec_load,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "reboot" => libc::SYS_reboot,
        "bpf" => libc::SYS_bpf,
        "perf_event_open" => libc::SYS_perf_event_open,
        "userfaultfd" => libc::SYS_userfaultfd,
        "swapon" => libc::SYS_swapon,
        "swapoff" => libc::SYS_swapoff,
        "pivot_root" => libc::SYS_pivot_root,
        "syslog" => libc::SYS_syslog,
        "fsopen" => libc::SYS_fsopen,
        "move_mount" => libc::SYS_move_mount,
        "open_tree" => libc::SYS_open_tree,
        "setns" => libc::SYS_setns,
        "unshare" => libc::SYS_unshare,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "keyctl" => libc::SYS_keyctl,

        _ => return None,
    })
}

/// Known-dangerous syscalls: the curated "known bad" set. These get an
/// explicit, uncatchable `KillProcess` (a deliberate block that reads loudly
/// in a coredump) instead of falling through to the gap layer's `Trap`. It is
/// the same set the escape suite probes. It need not be exhaustive -- anything
/// dangerous-but-unlisted still dies via the gap TRAP and surfaces as an
/// unclassified gap to triage, then either allow or add here. Names must
/// resolve in `name_to_nr`; an unresolved name is silently skipped (it cannot
/// be issued on this arch anyway).
#[rustfmt::skip]
const DENY: &[&str] = &[
    // debugging / cross-process memory
    "ptrace", "process_vm_readv", "process_vm_writev",
    // kernel module + machine-state control
    "kexec_load", "init_module", "finit_module", "delete_module", "reboot",
    "bpf", "perf_event_open", "userfaultfd",
    // swap + filesystem / namespace mutation
    "swapon", "swapoff", "pivot_root", "mount", "umount2",
    "fsopen", "move_mount", "open_tree", "setns", "unshare",
    // kernel log + kernel keyring
    "syslog", "add_key", "request_key", "keyctl",
];

/// Bare-essential syscalls for executing a statically- or dynamically-linked
/// program that reads input, writes output, and exits. Sized for /bin/true,
/// /bin/cat, /bin/sh (sans subprocess spawning), and similar.
#[rustfmt::skip]
const MINIMAL: &[&str] = &[
    // exec / exit
    "execve", "execveat", "exit", "exit_group",

    // stdin/stdout/stderr I/O
    "read", "write", "readv", "writev", "pread64", "pwrite64", "lseek",
    // positioned vectored I/O. pwrite64 is allowlisted but its iovec siblings
    // were not; erofs-utils' multi-threaded mkfs.erofs drains each worker's
    // compression diskbuf with pwritev, so a hermetic image build gets ENOSYS
    // under SoftGap (and silently writes a superblock-less image) or SIGSYS
    // under Fatal without these.
    "preadv", "pwritev", "preadv2", "pwritev2",
    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))] "fadvise64",
    "close", "close_range",

    // file descriptors and metadata
    "openat", "openat2",
    "fstat", "newfstatat", "statx",
    "statfs", "fstatfs", "getdents64",
    "faccessat", "faccessat2",
    "fcntl", "ioctl", "dup", "dup3",
    "pipe2",

    // memory management (libc + dynamic loader). msync flushes an mmap'd
    // region to its backing store; gcc 16's cc1plus reaches it on its
    // mmap-based output/PCH paths and dies with SIGSYS without it (six
    // identical cc1plus coredumps during a gcc-16.1.0 libstdc++ build, each
    // cascading into an xgcc driver SIGSEGV). Metadata/data-flush against the
    // process's own mappings -- landlock still gates the backing files.
    "brk", "mmap", "mprotect", "munmap", "mremap", "madvise", "msync",

    // signals and process state (libc startup). restart_syscall is never
    // issued by userspace directly: the kernel injects it when a signal
    // interrupts a restartable blocking call (futex with timeout, ppoll,
    // clock_nanosleep, wait4, ...) so the call resumes after the handler
    // returns. Omitting it means any blocking syscall that catches a signal
    // mid-flight dies with SIGSYS -- an intermittent, timing-dependent kill
    // that surfaces under heavy SIGCHLD churn (e.g. `cargo build -j N`
    // reaping many rustc children). Fundamental enough to live in Minimal.
    // rt_sigsuspend belongs alongside its sigaltstack/rt_sigaction siblings:
    // glibc's sigsuspend(3) (block until a handler runs, then restore the
    // old mask) is the standard way to synchronize with an altstack signal
    // handler -- omitting it kills any such self-test with SIGSYS.
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "rt_sigsuspend", "restart_syscall",
    "sigaltstack",
    "set_tid_address", "set_robust_list", "rseq",
    // setrlimit is the self-only subset of prlimit64. glibc routes its
    // wrapper through prlimit64, but Go's runtime issues the raw syscall at
    // init (raising RLIMIT_NOFILE, go >= 1.19) and dies with SIGSYS under
    // Fatal without it -- the golang bootstrap chain's go1.20 stage.
    "prctl", "prlimit64", "getrlimit", "setrlimit",
    "getpid", "getppid", "gettid",
    "getuid", "geteuid", "getgid", "getegid",
    "getresuid", "getresgid",
    // socket(2) alone, for name lookups rather than networking. glibc routes
    // getpwuid / getgrgid through NSS, which opens a socket to try nscd or
    // systemd-userdb before it ever falls back to files -- so bash dies with
    // SIGSYS in initialize_shell_variables during startup, and MINIMAL is
    // documented to run /bin/sh. connect has to come along or the probe traps
    // one call later; both must be allowed to *fail* for NSS to fall back to
    // files. Neither grants reach on its own: bind / listen stay in
    // BUILD_EXTRA, and NetMode::None puts the child in an empty netns where
    // even localhost is unreachable (see
    // netmode_none_blocks_localhost_even_with_socket_allowed).
    "socket", "connect",
    #[cfg(target_arch = "x86_64")] "getpgrp",
    "getpgid", "getsid",
    "getcwd",
    "utimensat",
    "tgkill", "kill",

    // time / scheduling. sched_getscheduler is a read-only scheduler query
    // that coreutils sort (glibc 2.43 nproc path) issues at startup; without
    // it the gap layer TRAPs sort with SIGSYS, which silently empties any
    // `... | sort` pipeline (e.g. git's generate-cmdlist.sh categories).
    "clock_gettime", "clock_nanosleep", "nanosleep", "gettimeofday",
    "sched_yield", "sched_getaffinity", "sched_getscheduler", "futex",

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
    // handlers. Both observed empirically during `meson setup`. setsid is the
    // sibling operation: `meson test` launches every test child with
    // start_new_session=True, so the forked child calls setsid(2) before it
    // execs the test binary -- without it here, every meson test dies with
    // SIGSYS in that pre-exec window and the whole suite reports 0 passed
    // (linux-pam 78/78, p11-kit 67/67 observed identical). Metadata-only
    // against the caller's own session; the reaper already accounts for a
    // setsid-escaped descendant (see run.rs), and landlock + netns + the uid
    // map remain the real boundary.
    "setpgid", "setsid", "rt_sigpending",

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

    // secure-memory locking. libgcrypt's configure probes mlock() to decide
    // whether it can lock gcry secmem so secret key material never swaps to
    // disk. Killed under seccomp, the conftest SIGSYS-dies, configure reads it
    // as "mlock absent", and libgcrypt silently ships WITHOUT secure-memory
    // locking -- a crypto-hygiene regression with no build failure to flag it
    // (six libgcrypt conftest coredumps observed). munlock is its symmetric
    // companion. Metadata against the process's own address space (memory
    // residency); no escape vector.
    "mlock", "munlock",

    // scheduling-priority probe. CPython's configure probes getpriority(2)
    // to configure os.getpriority/os.setpriority into the stdlib; killed, the
    // conftest dies and Python silently ships without nice-level introspection
    // (four python-3.14 conftest coredumps observed). setpriority is the
    // write side. Read-only / own-process metadata; no escape surface.
    "getpriority", "setpriority",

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
    // vmsplice and tee are the rest of that family. coreutils yes(1) gorges a
    // pipe with vmsplice, so `yes . | head -c N` -- the shape every build uses
    // to feed a bounded stream to a tool -- dies on SIGSYS with splice alone.
    "vmsplice", "tee",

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
    // and other compiler-driver IPC. socket / connect themselves live in
    // MINIMAL -- glibc NSS reaches for them long before any of this.
    "socketpair", "bind", "listen",
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))] "accept",
    "accept4",
    "getsockname", "getpeername", "getsockopt", "setsockopt", "shutdown",
    "sendto", "recvfrom", "sendmsg", "recvmsg",

    // SysV IPC (semaphores, message queues, shared memory). perl's Configure
    // compiles+runs probe binaries calling semget/msgget/shmget to set
    // d_semget/d_msg/d_shm; without these the probes SIGSYS (Bad system call),
    // Configure silently misdetects SysV IPC as absent, and perl ships without
    // IPC::SysV sem/msg support. The launcher unshares an IPC namespace, so
    // the objects are the sandbox's own and the host's stay out of reach.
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

    // landlock self-sandboxing. xz 5.6+ (and a growing set of hardened tools)
    // restrict themselves with landlock at startup; xz --version dies with
    // SIGSYS on its very first landlock_create_ruleset ABI probe otherwise.
    // Safe by construction: these only let a process restrict ITSELF (and its
    // descendants), never escalate or escape. Our own landlock layer is already
    // installed before exec, so a child's ruleset stacks on top -- landlock
    // layers intersect, so a nested ruleset can only narrow access, never widen
    // it. Pure defense-in-depth; the marginal cost is kernel LSM attack surface
    // (same trade already accepted for io_uring).
    "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",

    // seccomp self-sandboxing. file 5.47 (built --enable-libseccomp, the
    // configure default=auto, which flips on whenever libseccomp is on the
    // buildroot floor -- e.g. the bootstrap-stage2 leg building against
    // stage1's own libseccomp) installs its own seccomp filter at startup;
    // `file -C -m magic` then dies with SIGSYS ("Bad system call") on the
    // nested seccomp(2) while compiling the magic database. A growing set of
    // hardened tools self-restrict the same way. Safe by construction, exactly
    // like landlock above: the kernel runs every installed filter and applies
    // the most severe action, so a child's filter can only narrow its own
    // syscall set, never widen it or escape ours (which is already installed
    // before exec). Allowing the syscall permits all of its operations --
    // SET_MODE_FILTER, the GET_ACTION_AVAIL / GET_NOTIF_SIZES introspection
    // probes libseccomp issues, and SET_MODE_STRICT -- since we do not filter
    // on arguments. The user-notification listener (NEW_LISTENER) only
    // supervises the child's own descendants and cannot relax our outer layer.
    // Marginal cost is kernel LSM/seccomp attack surface (same trade already
    // accepted for io_uring and landlock).
    "seccomp",

    // Mount-id lookup. systemd resolves paths with `path_get_mnt_id()`, which
    // is `name_to_handle_at(AT_HANDLE_MNT_ID_UNIQUE)` -- so `systemctl preset`
    // against a staged tree died with SIGSYS mid-run (gap-tagged, i.e. an
    // omission), and no composed image ever got its vendor presets applied.
    // Handing out a handle is not the dangerous half: the escape is
    // `open_by_handle_at`, which resolves a handle to an open file bypassing
    // the visible path namespace, needs CAP_DAC_READ_SEARCH in the initial
    // user ns, and is deliberately NOT listed here. Same split the common
    // container profiles draw.
    "name_to_handle_at",
    #[cfg(target_arch = "x86_64")] "epoll_create",
    #[cfg(target_arch = "x86_64")] "epoll_wait",
    #[cfg(target_arch = "x86_64")] "eventfd",
    #[cfg(target_arch = "x86_64")] "select",
];

#[cfg(test)]
mod tests {
    use super::*;

    const BPF_RET_K: u16 = 0x06;
    const ACTION_MASK: u32 = 0xffff_0000;
    const RET_TRAP: u32 = 0x0003_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const DATA_MASK: u32 = 0x0000_ffff;

    fn rets(bpf: &BpfProgram) -> Vec<u32> {
        bpf.iter()
            .filter(|i| i.code == BPF_RET_K)
            .map(|i| i.k)
            .collect()
    }

    #[test]
    fn build_compiles_to_a_deny_then_gap_layer_stack() {
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::Fatal).unwrap();
        assert_eq!(
            layers.len(),
            5,
            "expected deny, clone, clone3, tty ioctl and gap layers"
        );
        let deny = rets(&layers[0]);
        let gap = rets(&layers[4]);
        assert!(
            deny.iter().any(|k| k & ACTION_MASK == RET_KILL_PROCESS),
            "deny layer must KILL_PROCESS the denylist",
        );
        assert!(
            gap.iter().any(|k| k & ACTION_MASK == RET_ALLOW),
            "gap layer must ALLOW the allowlist",
        );
    }

    // systemd resolves paths through name_to_handle_at (mount-id lookup);
    // without it every prebake `systemctl preset` died with SIGSYS. The
    // dangerous half is open_by_handle_at, which turns a handle into an open
    // file outside the visible namespace -- it must stay unlisted, so a
    // sandboxed child can name a handle but never redeem one.
    #[test]
    fn name_to_handle_at_is_allowed_but_open_by_handle_at_is_not() {
        let names: Vec<&str> = MINIMAL.iter().chain(BUILD_EXTRA.iter()).copied().collect();
        assert!(names.contains(&"name_to_handle_at"));
        assert!(!names.contains(&"open_by_handle_at"));
        assert!(name_to_nr("name_to_handle_at").is_some());
    }

    #[test]
    fn softgap_keeps_deny_kill_but_makes_the_gap_return_enosys() {
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::SoftGap).unwrap();
        assert_eq!(
            layers.len(),
            5,
            "expected deny, clone, clone3, tty ioctl and gap layers"
        );
        let deny = rets(&layers[0]);
        let gap = rets(&layers[4]);
        assert!(
            deny.iter().any(|k| k & ACTION_MASK == RET_KILL_PROCESS),
            "SoftGap must keep the dangerous deny set on KILL_PROCESS",
        );
        assert!(
            !gap.iter().any(|k| k & ACTION_MASK == RET_TRAP),
            "SoftGap must have no TRAP in the gap layer -- no coredump",
        );
        let enosys = RET_ERRNO | (DENY_ERRNO & DATA_MASK);
        assert!(
            gap.contains(&enosys),
            "SoftGap gap layer must return ENOSYS for un-allowlisted syscalls",
        );
    }

    #[test]
    fn errno_makes_both_deny_and_gap_return_enosys_and_never_traps() {
        // The only KILL_PROCESS seccompiler emits is the inherent
        // wrong-architecture guard, so we do not assert its absence; the
        // behavioral claim is that neither the deny rules nor the gap
        // default produce a fatal SIGSYS. A TRAP would core a gap; assert
        // there is none, and that the deny and gap layers return ENOSYS.
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::Errno).unwrap();
        assert_eq!(
            layers.len(),
            5,
            "expected deny, clone, clone3, tty ioctl and gap layers"
        );
        let enosys = RET_ERRNO | (DENY_ERRNO & DATA_MASK);
        for layer in &layers {
            assert!(
                !rets(layer).iter().any(|k| k & ACTION_MASK == RET_TRAP),
                "Errno must not TRAP -- no coredump anywhere",
            );
        }
        for layer in [&layers[0], &layers[4]] {
            assert!(
                rets(layer).contains(&enosys),
                "deny and gap must return ENOSYS for the syscalls they block",
            );
        }
    }

    #[test]
    fn every_gap_trap_carries_the_classification_tag() {
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::Fatal).unwrap();
        let gap = &layers[layers.len() - 1];
        let traps: Vec<u32> = rets(gap)
            .into_iter()
            .filter(|k| k & ACTION_MASK == RET_TRAP)
            .collect();
        assert!(
            !traps.is_empty(),
            "gap layer must TRAP non-allowlisted syscalls"
        );
        for k in traps {
            assert_eq!(
                k & DATA_MASK,
                GAP_TRAP_TAG & DATA_MASK,
                "every gap TRAP must carry GAP_TRAP_TAG in SECCOMP_RET_DATA so the \
                 coredump distinguishes a gap from a deliberate deny",
            );
        }
    }

    #[test]
    fn build_profile_allows_setsid_for_meson_test_children() {
        // `meson test` launches every test child with start_new_session=True,
        // so the child calls setsid(2) before exec. It must resolve and be in
        // the Build allowlist, or the whole meson test suite dies with SIGSYS
        // before any test body runs (linux-pam, p11-kit regression).
        assert!(
            name_to_nr("setsid").is_some(),
            "setsid must resolve to a syscall nr"
        );
        assert!(
            BUILD_EXTRA.contains(&"setsid"),
            "setsid must be in the Build allowlist",
        );
        let setsid = name_to_nr("setsid").unwrap();
        assert!(
            !deny_set(&BTreeSet::new()).contains(&setsid),
            "setsid must never be on the dangerous deny set",
        );
    }

    #[test]
    fn minimal_profile_allows_setrlimit_for_the_go_runtime() {
        // Go >= 1.19 raises RLIMIT_NOFILE with a raw setrlimit(2) at init,
        // not glibc's prlimit64 route; without it every Go binary dies with
        // SIGSYS under Fatal before main (golang bootstrap regression).
        let setrlimit = name_to_nr("setrlimit").expect("setrlimit must resolve to a syscall nr");
        assert!(
            MINIMAL.contains(&"setrlimit"),
            "setrlimit must be in the Minimal allowlist"
        );
        assert!(
            !deny_set(&BTreeSet::new()).contains(&setrlimit),
            "setrlimit must never be on the dangerous deny set",
        );
    }

    #[test]
    fn deny_set_excludes_anything_explicitly_allowed() {
        // An explicit allow always wins: a syscall on both DENY and the
        // allowlist must be dropped from the deny set, so the deny layer's
        // KILL never overrides the gap layer's ALLOW.
        let ptrace = name_to_nr("ptrace").unwrap();
        assert!(
            deny_set(&BTreeSet::new()).contains(&ptrace),
            "ptrace must be denied when not allowlisted",
        );
        let allowed: BTreeSet<i64> = [ptrace].into_iter().collect();
        assert!(
            !deny_set(&allowed).contains(&ptrace),
            "an explicit allow of ptrace must remove it from the deny set",
        );
    }

    #[test]
    fn clone_namespace_flags_get_eperm_and_clone3_gets_enosys() {
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::Fatal).unwrap();
        let eperm = RET_ERRNO | (libc::EPERM as u32 & DATA_MASK);
        let enosys = RET_ERRNO | (libc::ENOSYS as u32 & DATA_MASK);
        assert!(rets(&layers[1]).contains(&eperm));
        assert!(rets(&layers[2]).contains(&enosys));
        assert!(!CLONE_NS_FLAGS.contains(&(libc::CLONE_NEWTIME as u64)));
    }

    #[test]
    fn terminal_injection_ioctls_get_eperm() {
        let layers = compile(&SyscallProfile::Build, SeccompDenyAction::Fatal).unwrap();
        let eperm = RET_ERRNO | (libc::EPERM as u32 & DATA_MASK);
        assert!(rets(&layers[3]).contains(&eperm));
        let ks: Vec<u32> = layers[3].iter().map(|i| i.k).collect();
        for cmd in [libc::TIOCSTI, libc::TIOCLINUX] {
            assert!(ks.contains(&(cmd as u32)), "no comparison against {cmd:#x}");
        }
    }
}
