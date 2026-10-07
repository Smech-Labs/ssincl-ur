use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{field} must be an absolute path: {path:?}")]
    RelativePath { field: &'static str, path: PathBuf },

    #[error("{field} contains a NUL byte: {path:?}")]
    NulInPath { field: &'static str, path: PathBuf },

    #[error("duplicate fs_allow path: {0:?}")]
    DuplicateFsRule(PathBuf),

    #[error("conflicting fs_allow access modes for {0:?}")]
    ConflictingFsAccess(PathBuf),

    #[error("env var name must be non-empty and free of '=' and NUL: {0:?}")]
    InvalidEnvName(String),

    #[error("env var value contains a NUL byte: name={name:?}")]
    InvalidEnvValue { name: String },

    #[error("duplicate env var: {0}")]
    DuplicateEnvName(String),

    #[error("timeout must be non-zero")]
    ZeroTimeout,

    #[error("uid/gid map is empty; userns requires at least one mapping")]
    EmptyUidMap,

    #[error("uid/gid map ranges overlap or are non-monotonic")]
    OverlappingUidMap,

    #[error(
        "uid/gid map range inside={inside} outside={outside} count={count} is empty or runs past u32"
    )]
    InvalidIdRange {
        inside: u32,
        outside: u32,
        count: u32,
    },

    #[error("hostname must be 1 to 64 bytes with no NUL: {0:?}")]
    InvalidHostname(String),
    #[error("kernel {field} must be 1 to 64 bytes with no NUL: {value:?}")]
    InvalidKernelIdentity { field: &'static str, value: String },

    #[error("custom syscall allowlist is empty")]
    EmptySyscallAllowlist,

    #[error("sysroot_binds is empty; use None for the default set")]
    EmptySysrootBinds,

    #[error("sysroot_binds entry {0:?} is not a single path component")]
    InvalidSysrootBind(String),

    #[error(
        "sysroot_binds cannot be combined with work_dir: the pivot binds only the sysroot's usr and etc"
    )]
    SysrootBindsWithPivot,

    #[error("invalid seccomp deny action {0:?} (expected \"fatal\", \"softgap\", or \"errno\")")]
    InvalidSeccompDenyAction(String),

    #[error("spawn failed: {0}")]
    Spawn(std::io::Error),

    #[error("wait failed: {0}")]
    Wait(std::io::Error),

    #[error("user namespace setup failed: {0}")]
    UsernsSetup(std::io::Error),

    #[error(
        "sandbox setup failed at {step}{}: {source}",
        path.as_ref().map(|p| format!(" ({p:?})")).unwrap_or_default()
    )]
    SandboxSetup {
        step: &'static str,
        path: Option<PathBuf>,
        source: std::io::Error,
    },

    #[error("landlock ABI v3 (Linux 6.2+) is required to confine the sandbox: {0}")]
    LandlockUnsupported(String),

    #[error(
        "multi-range uid/gid map requested but newuidmap / newgidmap are not available on this host (install shadow-utils and configure /etc/subuid)"
    )]
    NewuidmapUnavailable,

    #[error("newuidmap helper failed: {0}")]
    NewuidmapFailed(String),

    #[error("newgidmap helper failed: {0}")]
    NewgidmapFailed(String),

    #[error("idmap sync pipe failed: {0}")]
    IdmapSyncPipe(std::io::Error),

    #[error("unknown syscall name in syscall allowlist: {0}")]
    UnknownSyscall(String),

    #[error("seccomp filter compilation failed: {0}")]
    SeccompCompile(String),

    #[error("seccomp target architecture is not supported: {0}")]
    SeccompUnsupportedArch(&'static str),

    #[error("could not allocate a tmpdir to host the pivot_root scratch: {0}")]
    PivotScratch(std::io::Error),
}
