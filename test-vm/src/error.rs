use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("base image not found: {0}")]
    BaseImageMissing(PathBuf),

    #[error("test-vm setup failed ({stage}): {source}")]
    Setup {
        stage: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("qemu process: {0}")]
    Process(String),

    #[error("QMP: {0}")]
    Qmp(String),

    #[error("HMP reported: {0}")]
    QmpHmp(String),

    #[error("test-vm scaffold: {0} is not yet wired")]
    NotImplemented(&'static str),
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
