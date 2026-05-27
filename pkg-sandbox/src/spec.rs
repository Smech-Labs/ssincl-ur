//! Sandbox specification: pure data, no kernel calls.
//!
//! `SandboxSpec` is the declared isolation envelope. It is validated up
//! front so that mistakes (relative paths, duplicates, zero timeout)
//! surface before the sandbox even tries to launch -- the contract is
//! "if `validate` returns Ok, the spec describes a launchable sandbox".
//! Whether the kernel will actually accept and enforce it is a separate
//! concern handled at launch time, in subsequent slices of this crate.
//!
//! Default-deny is structural: every collection here is empty by default.
//! `SandboxSpec::default()` describes a sandbox that can read nothing,
//! write nothing, make no syscalls beyond the seccomp baseline, and reach
//! no network.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    pub fs_allow: Vec<FsRule>,
    pub syscall_allow: SyscallProfile,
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
    /// Anything not bound stays as the host kernel surfaces it (so
    /// `/proc`, `/dev`, `/tmp` are unchanged). Distros where `/bin`,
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

    /// Optional host directory to surface at the in-sandbox path
    /// `/build` via `pivot_root` into a fresh tmpfs root.
    ///
    /// When `Some(host_dir)`, the launcher (inside the unprivileged
    /// userns where we have CAP_SYS_ADMIN):
    ///
    ///   1. tmpfs-mounts a scratch directory as the future root,
    ///   2. mkdir's `/usr` `/etc` `/proc` `/dev` `/tmp` `/build`
    ///      `/oldroot` inside it,
    ///   3. bind-mounts host `/usr` `/etc` `/dev` onto the
    ///      corresponding new-root targets (or the sysroot
    ///      equivalents when `sysroot` is also `Some`),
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
    /// embedded build paths. No host-side setup required: the
    /// scratch mountpoint is created by the parent before fork
    /// and lives in `/tmp`; the userns child has CAP_SYS_ADMIN
    /// only inside its own namespace, so the host filesystem is
    /// not modified beyond the parent's `mkdtemp`.
    ///
    /// `None` is the legacy behaviour: no pivot, the host root is
    /// visible (subject to `sysroot` and landlock).
    pub work_dir: Option<PathBuf>,
}

impl SandboxSpec {
    /// A spec that allows nothing beyond the kernel-required baseline:
    /// no filesystem access, minimal syscall profile, no network, an
    /// empty uid map, working directory `/`, no inherited environment,
    /// 60s timeout.
    pub fn deny_all(working_dir: impl Into<PathBuf>) -> SandboxSpec {
        SandboxSpec {
            fs_allow: Vec::new(),
            syscall_allow: SyscallProfile::Minimal,
            net: NetMode::None,
            uid_map: UidMap::default(),
            working_dir: working_dir.into(),
            env: Vec::new(),
            timeout: Duration::from_secs(60),
            hostname: None,
            sysroot: None,
            work_dir: None,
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

        self.uid_map.validate()?;

        Ok(())
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallProfile {
    /// Minimal allowlist sufficient for spawning a process and reading
    /// or writing files. Defined by the launcher, not by callers.
    Minimal,
    /// Minimal plus build-related syscalls (e.g. mmap, clone for
    /// compilers, ptrace for debuggers). Defined by the launcher.
    Build,
    /// Caller-provided allowlist of syscall names. Names are resolved
    /// to numbers per the host architecture at launch time.
    Custom(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetMode {
    /// No network namespace; deny all socket() calls via seccomp.
    #[default]
    None,
    /// Own network namespace with only `lo` brought up.
    Loopback,
    /// Inherit host network. Reproducibility CI flags packages that
    /// build with this enabled.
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
        check_no_overlap(&self.uid_ranges)?;
        check_no_overlap(&self.gid_ranges)?;
        Ok(())
    }
}

fn check_no_overlap(ranges: &[IdRange]) -> Result<(), Error> {
    let mut sorted: Vec<&IdRange> = ranges.iter().collect();
    sorted.sort_by_key(|r| r.inside);
    for w in sorted.windows(2) {
        let a = w[0];
        let b = w[1];
        let a_end = a.inside.saturating_add(a.count);
        if a_end > b.inside {
            return Err(Error::OverlappingUidMap);
        }
    }
    let mut sorted: Vec<&IdRange> = ranges.iter().collect();
    sorted.sort_by_key(|r| r.outside);
    for w in sorted.windows(2) {
        let a = w[0];
        let b = w[1];
        let a_end = a.outside.saturating_add(a.count);
        if a_end > b.outside {
            return Err(Error::OverlappingUidMap);
        }
    }
    Ok(())
}

fn validate_path(field: &'static str, path: &Path) -> Result<(), Error> {
    let _ = field;
    if !path.is_absolute() {
        return Err(Error::RelativePath(path.to_path_buf()));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(Error::NulInPath(path.to_path_buf()));
    }
    Ok(())
}
