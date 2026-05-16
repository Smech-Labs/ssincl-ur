use autobuilder_api::JobId;

use crate::Error;

/// Opaque handle to a running worker subprocess. The scheduler holds
/// one per in-flight job; cancellation flows through this handle.
#[derive(Debug)]
pub struct WorkerHandle {
    pub job_id: JobId,
    pub pid: u32,
}

/// Exit information for a finished worker subprocess.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum WorkerExit {
    /// Worker exited with status 0 and produced expected outputs.
    Ok,
    /// Worker exited with a non-zero status.
    Failed { exit_code: i32 },
    /// Worker was killed by a signal (or by the supervisor in
    /// response to a cancellation request).
    Killed { signal: i32 },
}

/// Trait owning the lifecycle of one per-recipe worker subprocess.
///
/// Scaffold: every method returns [`Error::NotImplemented`].
pub trait WorkerHarness: Send + Sync {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error>;
    fn cancel(&self, handle: &WorkerHandle) -> Result<(), Error>;
    fn wait(&self, handle: WorkerHandle) -> Result<WorkerExit, Error>;
}
