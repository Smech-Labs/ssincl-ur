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

    /// Additional bind-mounts the launcher applies in the child's
    /// mount namespace, after the sysroot mounts. Each entry maps
    /// a host-side `source` directory onto an in-namespace `target`
    /// path. The autobuilder uses this to surface a per-job work
    /// directory at a canonical in-namespace path (`/build`), so
    /// that any build output that captures CFLAGS / LDFLAGS /
    /// `getcwd()` sees a host-invariant location -- the central
    /// mechanism that replaces per-recipe patches scrubbing
    /// embedded build paths.
    ///
    /// Both `source` and `target` must be absolute. `target` must
    /// already exist on the host as a directory: the userns child
    /// has no write access to `/`, so mkdir-on-mount is not an
    /// option, and `mount(2)` requires the mountpoint to exist.
    pub bind_mounts: Vec<BindMount>,
}

/// One bind-mount: host `source` directory surfaced at in-namespace
/// `target`. Both paths are absolute. The launcher applies them via
/// `mount(2)` with `MS_BIND | MS_REC` after `MS_REC|MS_PRIVATE` on
/// `/`, so the mount stays local to the child's namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMount {
    pub source: PathBuf,
    pub target: PathBuf,
}

impl BindMount {
    pub fn new(source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> BindMount {
        BindMount {
            source: source.into(),
            target: target.into(),
        }
    }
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
            sysroot: None,
            bind_mounts: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        validate_path("working_dir", &self.working_dir)?;
        if let Some(ref p) = self.sysroot {
            validate_path("sysroot", p)?;
        }

        let mut seen_bind_targets: BTreeSet<PathBuf> = BTreeSet::new();
        for bm in &self.bind_mounts {
            validate_path("bind_mount.source", &bm.source)?;
            validate_path("bind_mount.target", &bm.target)?;
            if !seen_bind_targets.insert(bm.target.clone()) {
                return Err(Error::DuplicateBindMountTarget(bm.target.clone()));
            }
            // Reject targets that would shadow a sysroot bind. The
            // sysroot mounts are applied first; layering a bind over
            // the same path would either silently mask the sysroot
            // (if MS_BIND on a non-empty mountpoint) or fail at
            // mount time -- neither is the caller's intent.
            for sysroot_path in ["/usr", "/etc"] {
                if bm.target == std::path::Path::new(sysroot_path) {
                    return Err(Error::BindMountShadowsSysroot {
                        target: bm.target.clone(),
                        sysroot_target: PathBuf::from(sysroot_path),
                    });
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
