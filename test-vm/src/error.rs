use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("base image not found: {0}")]
    BaseImageMissing(PathBuf),

    #[error("unsupported TEST_VM_ARCH={0:?}; expected x86_64 or aarch64")]
    UnsupportedArch(String),

    #[error("aarch64 needs TEST_VM_FIRMWARE pointing at the UEFI blob")]
    FirmwareMissing,

    #[error("UEFI firmware not found at {0}")]
    FirmwareNotFound(PathBuf),

    #[error(
        "ssh key not found at {0}; set TEST_VM_SSH_KEY or drop a key at \
        ~/.ssh/test-vm-id_ed25519"
    )]
    SshKeyMissing(PathBuf),

    #[error("guest sshd did not become reachable within {elapsed_ms} ms")]
    SshNotReady { elapsed_ms: u128 },

    #[error("kernel image not found: {0}")]
    KernelMissing(PathBuf),

    #[error("console marker {marker:?} not seen within {elapsed_ms} ms")]
    ConsoleNotReady { marker: String, elapsed_ms: u128 },

    /// The console tail travels with the error because on a locked-root image
    /// there is no other way in: if the seed did not provision the
    /// administrator, ssh never opens and the console is the whole diagnosis.
    #[error(
        "guest sshd did not become reachable within {elapsed_ms} ms; \
        last console output:\n{console_tail}"
    )]
    ImageNotReady { elapsed_ms: u128, console_tail: String },

    #[error("seed volume not found: {0}")]
    SeedMissing(PathBuf),

    #[error("seed volume: {path}: {source}")]
    Seed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("seed carries no documents; a labelled volume with nothing on it provisions nothing")]
    SeedEmpty,

    #[error("xorriso not found; install it to build seed volumes")]
    SeedToolMissing,

    #[error("xorriso failed (exit code {exit_code:?}): {stderr}")]
    SeedIso {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("test-vm setup failed ({stage}): {source}")]
    Setup {
        stage: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to spawn {binary}: {source}")]
    Exec {
        binary: String,
        #[source]
        source: std::io::Error,
    },

    #[error("scp {direction} failed (exit code {exit_code:?})")]
    CopyFailed {
        direction: &'static str,
        exit_code: Option<i32>,
    },

    #[error("qemu process: {0}")]
    Process(String),

    #[error("QMP: {0}")]
    Qmp(String),

    #[error("HMP reported: {0}")]
    QmpHmp(String),
}

impl From<crate::qemu_proc::ProcError> for Error {
    fn from(e: crate::qemu_proc::ProcError) -> Self {
        Error::Process(e.to_string())
    }
}

impl From<crate::qmp_conn::ConnError> for Error {
    fn from(e: crate::qmp_conn::ConnError) -> Self {
        Error::Qmp(e.to_string())
    }
}
