use autobuilder_api::JobId;

use crate::Error;

/// Opaque handle to a running worker subprocess, returned by
/// [`WorkerHarness::spawn`] and consumed by [`WorkerHarness::wait`].
/// Cancellation keys by `job_id` (see [`WorkerHarness::cancel`]), so a
/// canceller that only knows the job id need not hold the handle.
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
/// Live implementation: `SubprocessWorkerHarness` (`worker_subprocess`);
/// `NoopWorkerHarness` below is the test stub.
pub trait WorkerHarness: Send + Sync {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error>;
    /// Signal the in-flight worker for `job_id` to stop (SIGKILL). The
    /// kill is fire-and-forget: a concurrent [`wait`](Self::wait) owns
    /// reaping and will return [`WorkerExit::Killed`]. Returns `true`
    /// if a live worker was found and signalled, `false` if there was
    /// no in-flight worker for that job (already finished, or never
    /// spawned in this process -- e.g. after a daemon restart).
    fn cancel(&self, job_id: &JobId) -> Result<bool, Error>;
    fn wait(&self, handle: WorkerHandle) -> Result<WorkerExit, Error>;
}

/// A `WorkerHarness` that never actually spawns a subprocess. `spawn`
/// returns a fabricated handle, `wait` immediately returns
/// [`WorkerExit::Ok`]. Useful for exercising the orchestrator's
/// scheduler / executor / state-store path without touching the build
/// pipeline -- daemon dev mode and integration tests both consume it.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWorkerHarness;

impl WorkerHarness for NoopWorkerHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid: 0,
        })
    }

    fn wait(&self, _handle: WorkerHandle) -> Result<WorkerExit, Error> {
        Ok(WorkerExit::Ok)
    }

    fn cancel(&self, _job_id: &JobId) -> Result<bool, Error> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_noop_harness_echoes_the_job_and_always_exits_ok() {
        let h = NoopWorkerHarness;
        let id = JobId::from("j-1");
        let handle = h.spawn(&id).unwrap();
        assert_eq!(handle.job_id, id);
        assert_eq!(handle.pid, 0);
        assert!(!h.cancel(&id).unwrap());
        assert_eq!(h.wait(handle).unwrap(), WorkerExit::Ok);
    }
}
