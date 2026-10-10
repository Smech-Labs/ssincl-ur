//! Sandbox specification: pure data, no kernel calls.
//!
//! `SandboxSpec` is the declared isolation envelope. It is validated up
//! front so that mistakes (relative paths, duplicates, zero timeout)
//! surface before the sandbox even tries to launch -- the contract is
//! "if `validate` returns Ok, the spec describes a launchable sandbox".
//! Whether the host kernel supports it (userns, landlock ABI v3) is checked
//! at launch.
//!
//! Default-deny is structural: `SandboxSpec::deny_all()` describes a
//! sandbox that can read nothing, write nothing, make no syscalls beyond
//! the Minimal profile, and reach no network.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    pub fs_allow: Vec<FsRule>,
    pub syscall_allow: SyscallProfile,
    /// How the seccomp filter reacts to a blocked syscall. Defaults to
    /// `Fatal` (SIGSYS + coredump). Callers dial it to `SoftGap` / `Errno`
    /// to stop the coredump churn from build phases and test suites that
    /// poke un-allowlisted syscalls.
    pub seccomp_deny_action: SeccompDenyAction,
    pub net: NetMode,
    pub uid_map: UidMap,
    pub working_dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    /// Optional canonical hostname for the sandbox. When `Some`, the
    /// launcher unshares a UTS namespace and `sethostname`s to this value
    /// (and clears the NIS domainname), so `uname(2)`/`gethostname(2)`
    /// return a host-invariant name. Build callers set it to a per-package
    /// canonical value so anything that embeds the build host (e.g. perl's
    /// Config `cf_email`) is reproducible across machines. `None` leaves
    /// the host's UTS values visible.
    pub hostname: Option<String>,
    /// Optional kernel identity for `uname(2)`. A UTS namespace covers only
    /// the nodename and domainname, so `release` and `version` always report
    /// the host kernel; when `Some`, the launcher answers every `uname` in the
    /// sandbox itself (seccomp user notification), with these two fields in
    /// place of the host's. `/proc/version` and `/proc/sys/kernel/{osrelease,
    /// version}` still show the host. `None` leaves `uname` untouched.
    pub kernel: Option<KernelIdentity>,
    /// Optional sysroot to overlay onto the child's mount namespace.
    ///
    /// When `Some(path)`, the launcher unshares a fresh mount
    /// namespace, makes `/` private (so mount events do not leak to
    /// the host), and bind-mounts a small fixed set of subdirectories
    /// from the sysroot at the corresponding host paths:
    ///
    /// - `<sysroot>/usr` -> `/usr`   (always, if the source exists)
    /// - `<sysroot>/etc` -> `/etc`   (if the source exists)
    ///
    /// Anything not bound stays as the host surfaces it (`/dev`), except
    /// `/proc`, a fresh procfs for the sandbox's PID namespace, and `/run`
    /// and `/tmp` (see `NetMode::None`). Distros where `/bin`,
    /// `/sbin`, `/lib`, `/lib64` are symlinks into `/usr` (the
    /// "usrmerge" arrangement -- Fedora, Debian since bookworm,
    /// Arch, etc.) follow those symlinks into the bound `/usr`
    /// transparently; on a non-usrmerged host, those paths would
    /// stay host-side.
    ///
    /// `None` is the legacy behaviour: the host's `/usr` and `/etc`
    /// are visible directly. Builds against the host toolchain use
    /// this; stage1+ builds against an assembled sysroot use the
    /// Some variant.
    pub sysroot: Option<PathBuf>,

    /// Which subdirectories of `sysroot` to bind, overriding the
    /// `["usr", "etc"]` default. `None` keeps that default, so a
    /// caller that only needs a toolchain view says nothing.
    ///
    /// Trigger execution against a staged tree needs `var` as well:
    /// cache regenerators write `/var/cache/man`, `/var/lib/texmf`
    /// and the CA store, and an unbound `/var` would send those to
    /// the host. It is opt-in rather than added to the default set
    /// because binding `var` changes what every existing sysroot
    /// build sees, and a build that writes `/var/tmp` would land
    /// somewhere new.
    ///
    /// Each entry is a single path component: no `/`, no `..`, not
    /// absolute. A named subdirectory that does not exist in the
    /// sysroot is skipped, same as the default set.
    pub sysroot_binds: Option<Vec<String>>,

    /// Optional host directory to surface at the in-sandbox path
    /// `/build` via `pivot_root` into a fresh tmpfs root.
    ///
    /// When `Some(host_dir)`, the launcher (inside the unprivileged
    /// userns where we have CAP_SYS_ADMIN):
    ///
    ///   1. tmpfs-mounts a scratch directory as the future root,
    ///   2. mkdir's `/usr` `/etc` `/proc` `/dev` `/tmp` `/build`
    ///      `/oldroot` inside it,
    ///   3. bind-mounts host `/usr` `/etc` onto the corresponding
    ///      new-root targets (or the sysroot equivalents when
    ///      `sysroot` is also `Some`), and builds a minimal `/dev`:
    ///      null, zero, full, random, urandom and tty bound from the
    ///      host, a private devpts and a private `/dev/shm`,
    ///   4. mounts a fresh `proc` at `/proc` and a fresh tmpfs at
    ///      `/tmp`,
    ///   5. bind-mounts `host_dir` onto the new-root `/build`,
    ///   6. `pivot_root`s into the new root and detaches the
    ///      former root from `/oldroot`.
    ///
    /// The child then sees a minimal filesystem where the build
    /// happens at a fixed `/build` path -- byte-identical across
    /// hosts and across the repro gate's two attempts -- which
    /// retires the class of recipe-level patches that scrub
    /// embedded build paths. The host filesystem is not modified
    /// beyond the parent's `mkdtemp` of the scratch mountpoint
    /// under `scratch_base`.
    ///
    /// `None` is the legacy behaviour: no pivot, the host root is
    /// visible (subject to `sysroot` and landlock).
    pub work_dir: Option<PathBuf>,

    /// Host directory to `mkdtemp` the `work_dir` pivot scratch under.
    ///
    /// The scratch dir is a bare mountpoint -- a fresh tmpfs is mounted
    /// over it immediately -- so it costs one directory inode and holds
    /// nothing. That is exactly why it must not be left to
    /// `std::env::temp_dir()`: `/tmp` is typically a tmpfs with a fixed
    /// inode cap, and once that cap is reached every concurrent sandbox
    /// launch fails with ENOSPC while the filesystem still reports free
    /// bytes. A caller that runs builds continuously points this at a
    /// real filesystem it controls.
    ///
    /// The base must not be a directory whose entries something else
    /// enumerates and reaps (a job work root, say) -- a live scratch
    /// mountpoint there can be swept out from under a running build.
    ///
    /// `None` falls back to `std::env::temp_dir()`. Ignored when
    /// `work_dir` is `None`, since no pivot happens.
    pub scratch_base: Option<PathBuf>,
}

impl SandboxSpec {
    /// A spec that allows nothing beyond the kernel-required baseline:
    /// no filesystem access, minimal syscall profile, no network, no
    /// inherited environment, 60s timeout. The uid_map is empty and must
    /// be set before `validate()` or a spawn will accept the spec.
    pub fn deny_all(working_dir: impl Into<PathBuf>) -> SandboxSpec {
        SandboxSpec {
            fs_allow: Vec::new(),
            syscall_allow: SyscallProfile::Minimal,
            seccomp_deny_action: SeccompDenyAction::Fatal,
            net: NetMode::None,
            uid_map: UidMap::default(),
            working_dir: working_dir.into(),
            env: Vec::new(),
            timeout: Duration::from_secs(60),
            hostname: None,
            kernel: None,
            sysroot: None,
            sysroot_binds: None,
            work_dir: None,
            scratch_base: None,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        validate_path("working_dir", &self.working_dir)?;
        if let Some(ref p) = self.work_dir {
            validate_path("work_dir", p)?;
        }
        if let Some(ref p) = self.sysroot {
            validate_path("sysroot", p)?;
        }
        if let Some(ref p) = self.scratch_base {
            validate_path("scratch_base", p)?;
        }
        if let Some(ref subs) = self.sysroot_binds {
            if self.work_dir.is_some() {
                return Err(Error::SysrootBindsWithPivot);
            }
            if subs.is_empty() {
                return Err(Error::EmptySysrootBinds);
            }
            for sub in subs {
                if sub.is_empty()
                    || sub.contains('/')
                    || sub.contains('\0')
                    || sub == "."
                    || sub == ".."
                {
                    return Err(Error::InvalidSysrootBind(sub.clone()));
                }
            }
        }

        let mut seen_fs: BTreeSet<PathBuf> = BTreeSet::new();
        for rule in &self.fs_allow {
            validate_path("fs_allow.path", &rule.path)?;
            if !seen_fs.insert(rule.path.clone()) {
                return Err(Error::DuplicateFsRule(rule.path.clone()));
            }
            if !rule.access.is_anything_allowed() {
                return Err(Error::ConflictingFsAccess(rule.path.clone()));
            }
        }

        if let SyscallProfile::Custom(list) = &self.syscall_allow
            && list.is_empty()
        {
            return Err(Error::EmptySyscallAllowlist);
        }

        let mut seen_env: BTreeSet<&str> = BTreeSet::new();
        for (k, v) in &self.env {
            if k.is_empty() || k.contains('=') || k.contains('\0') {
                return Err(Error::InvalidEnvName(k.clone()));
            }
            if v.contains('\0') {
                return Err(Error::InvalidEnvValue { name: k.clone() });
            }
            if !seen_env.insert(k.as_str()) {
                return Err(Error::DuplicateEnvName(k.clone()));
            }
        }

        if self.timeout.is_zero() {
            return Err(Error::ZeroTimeout);
        }

        if let Some(h) = &self.hostname
            && (h.is_empty() || h.len() > 64 || h.contains('\0'))
        {
            return Err(Error::InvalidHostname(h.clone()));
        }

        if let Some(k) = &self.kernel {
            for (field, v) in [("release", &k.release), ("version", &k.version)] {
                if v.is_empty() || v.len() > 64 || v.contains('\0') {
                    return Err(Error::InvalidKernelIdentity {
                        field,
                        value: v.clone(),
                    });
                }
            }
        }

        self.uid_map.validate()?;

        Ok(())
    }
}

/// What `uname(2)` reports as `release` and `version` inside a sandbox (see
/// [`SandboxSpec::kernel`]). Each is 1 to 64 bytes with no NUL, the room
/// `struct utsname` gives a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelIdentity {
    pub release: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRule {
    pub path: PathBuf,
    pub access: FsAccess,
}

impl FsRule {
    pub fn new(path: impl Into<PathBuf>, access: FsAccess) -> FsRule {
        FsRule {
            path: path.into(),
            access,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsAccess {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl FsAccess {
    pub const RO: FsAccess = FsAccess {
        read: true,
        write: false,
        execute: false,
    };
    pub const RW: FsAccess = FsAccess {
        read: true,
        write: true,
        execute: false,
    };
    pub const RX: FsAccess = FsAccess {
        read: true,
        write: false,
        execute: true,
    };
    pub const RWX: FsAccess = FsAccess {
        read: true,
        write: true,
        execute: true,
    };

    pub fn is_anything_allowed(&self) -> bool {
        self.read || self.write || self.execute
    }
}

/// How the sandbox reacts to a syscall that the seccomp filter blocks.
///
/// A blocked syscall can either kill the child with an uncatchable
/// `SIGSYS` -- which the kernel turns into a coredump -- or return
/// `-ENOSYS` with no signal at all. Fatal is the security-loud default:
/// a forbidden op stops the child dead and leaves a triage-able core
/// (deny vs gap, see `seccomp_apply`). The errno variants trade that
/// signal for quiet -- no `SIGSYS`, no coredump; the child gets `-ENOSYS`
/// and either falls back or fails on its own terms. The tradeoff is a
/// real one: a `Build` phase that hits a gap syscall no longer dies
/// loudly, so a silent misbuild (the libgcrypt-without-mlock class) is
/// possible where a coredump would have flagged it. `SoftGap` keeps that
/// risk confined to the unclassified tail; the dangerous deny set stays
/// fatal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum SeccompDenyAction {
    /// deny layer -> `KILL_PROCESS`, gap layer -> `TRAP`. Both deliver a
    /// fatal `SIGSYS` the kernel coredumps. The default.
    #[default]
    Fatal,
    /// deny layer -> `KILL_PROCESS` (dangerous syscalls still die loudly
    /// and dump), gap layer -> `ERRNO(ENOSYS)`. Silences the
    /// unclassified-tail coredumps -- e.g. `make check` binaries poking
    /// un-allowlisted syscalls -- while a genuinely-forbidden op still
    /// stops the child.
    SoftGap,
    /// deny and gap layers both -> `ERRNO(ENOSYS)`. No seccomp coredumps
    /// at all; every blocked syscall just returns `-ENOSYS`.
    Errno,
}

impl std::str::FromStr for SeccompDenyAction {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fatal" => Ok(SeccompDenyAction::Fatal),
            "softgap" => Ok(SeccompDenyAction::SoftGap),
            "errno" => Ok(SeccompDenyAction::Errno),
            other => Err(Error::InvalidSeccompDenyAction(other.to_string())),
        }
    }
}

impl std::fmt::Display for SeccompDenyAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SeccompDenyAction::Fatal => "fatal",
            SeccompDenyAction::SoftGap => "softgap",
            SeccompDenyAction::Errno => "errno",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallProfile {
    /// Minimal allowlist sufficient for spawning a process and reading
    /// or writing files. Defined by the launcher, not by callers.
    Minimal,
    /// Minimal plus build-related syscalls: process spawn and wait for
    /// compiler drivers, filesystem mutation, sockets, io_uring. ptrace
    /// and the rest of the deny set stay blocked. Defined by the launcher.
    Build,
    /// Caller-provided allowlist of syscall names. Names are resolved
    /// to numbers per the host architecture at launch time.
    Custom(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetMode {
    /// Own network namespace with no interface up, loopback included.
    /// socket() and connect() stay allowed: the netns scopes AF_INET and
    /// abstract AF_UNIX sockets, but pathname AF_UNIX sockets resolve
    /// through the filesystem. A pivoted sandbox (`work_dir`) sees none of
    /// the host's. A no-pivot one gets an empty `/run` and a fresh `/tmp`
    /// holding only the `fs_allow` grants beneath it, but still reaches
    /// sockets elsewhere in the host tree that it can name.
    #[default]
    None,
    /// Own network namespace with only `lo` brought up. Pathname sockets
    /// as for `None`.
    Loopback,
    /// Inherit host network, and in a no-pivot sandbox the host's `/run`
    /// and `/tmp`.
    /// Reproducibility CI flags packages that build with this enabled.
    Full,
}

/// Userns uid/gid mapping. Each entry maps a contiguous range of host
/// ids to a contiguous range of in-namespace ids of the same length.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UidMap {
    pub uid_ranges: Vec<IdRange>,
    pub gid_ranges: Vec<IdRange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRange {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

impl UidMap {
    pub fn validate(&self) -> Result<(), Error> {
        if self.uid_ranges.is_empty() && self.gid_ranges.is_empty() {
            return Err(Error::EmptyUidMap);
        }
        for r in self.uid_ranges.iter().chain(&self.gid_ranges) {
            // The kernel rejects an extent whose end wraps u32.
            if r.count == 0
                || r.inside.checked_add(r.count).is_none()
                || r.outside.checked_add(r.count).is_none()
            {
                return Err(Error::InvalidIdRange {
                    inside: r.inside,
                    outside: r.outside,
                    count: r.count,
                });
            }
        }
        for ranges in [&self.uid_ranges, &self.gid_ranges] {
            check_no_overlap(ranges, |r| r.inside)?;
            check_no_overlap(ranges, |r| r.outside)?;
        }
        Ok(())
    }
}

/// Ranges sorted along one axis must each end at or before the next begins.
fn check_no_overlap(ranges: &[IdRange], start: fn(&IdRange) -> u32) -> Result<(), Error> {
    let mut sorted: Vec<&IdRange> = ranges.iter().collect();
    sorted.sort_by_key(|r| start(r));
    for w in sorted.windows(2) {
        if start(w[0]) + w[0].count > start(w[1]) {
            return Err(Error::OverlappingUidMap);
        }
    }
    Ok(())
}

fn validate_path(field: &'static str, path: &Path) -> Result<(), Error> {
    if !path.is_absolute() {
        return Err(Error::RelativePath {
            field,
            path: path.to_path_buf(),
        });
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(Error::NulInPath {
            field,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}
