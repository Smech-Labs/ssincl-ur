use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("path must be absolute: {0:?}")]
    RelativePath(PathBuf),

    #[error("path contains a NUL byte: {0:?}")]
    NulInPath(PathBuf),

    #[error("duplicate fs_allow path: {0:?}")]
    DuplicateFsRule(PathBuf),

    #[error("conflicting fs_allow access modes for {0:?}")]
    ConflictingFsAccess(PathBuf),

    #[error("duplicate bind_mount target: {0:?}")]
    DuplicateBindMountTarget(PathBuf),

    #[error("bind_mount target {target:?} would shadow sysroot bind {sysroot_target:?}")]
    BindMountShadowsSysroot {
        target: PathBuf,
        sysroot_target: PathBuf,
    },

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

    #[error("custom syscall allowlist is empty")]
    EmptySyscallAllowlist,

    #[error("spawn failed: {0}")]
    Spawn(std::io::Error),

    #[error("wait failed: {0}")]
    Wait(std::io::Error),

    #[error("userns setup failed: {0}")]
    UsernsSetup(std::io::Error),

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
}
