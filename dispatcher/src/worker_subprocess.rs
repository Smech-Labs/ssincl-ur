//! Subprocess-based [`WorkerHarness`].
//!
//! Each call to [`SubprocessWorkerHarness::spawn`] forks a child
//! process whose stdout+stderr are captured to a per-job log file
//! under `<state_dir>/logs/<job-id>.log`. [`wait`](Self::wait) polls
//! `try_wait` and reaps the child on exit. [`cancel`](Self::cancel)
//! sends SIGKILL to the child (the in-flight wait sees the exit on
//! its next poll and returns [`WorkerExit::Killed`]).
//!
//! Polling vs. blocking: this trait is sync (the executor is sync).
//! A blocking wait on the Child would hold the harness's `Mutex` for
//! the entire build, blocking cancel and the next spawn. The poll
//! loop holds the lock only for the duration of `try_wait`, sleeping
//! between polls so cancel can preempt at any moment.
//!
//! What this chunk DOES NOT do:
//!
//! - The build pipeline inside the worker subprocess. The
//!   `worker` subcommand body in `main.rs` is a v0 stub that
//!   parses `--job <id>`, logs, and exits 0. Real sources fetch,
//!   sandbox setup, autobuilder-core invocation, reproducibility
//!   gate, and SigningService + FilesystemPublisher integration
//!   are a follow-up chunk.
//! - Daemon wiring. The Daemon still constructs `NoopWorkerHarness`
//!   by default; swapping to `SubprocessWorkerHarness` is a
//!   config-driven decision that lands alongside the real worker
//!   pipeline.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use autobuilder_api::JobId;

use crate::Error;
use crate::worker::{WorkerExit, WorkerHandle, WorkerHarness};

/// Compute the path to a job's per-subprocess log file under the
/// daemon's state directory. The supervising harness writes here;
/// the API's `/jobs/{id}/log` endpoint reads from here.
pub fn log_path_for_job(state_dir: &std::path::Path, job_id: &JobId) -> PathBuf {
    state_dir
        .join("logs")
        .join(format!("{}.log", job_id.as_str()))
}

const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

type CommandBuilder = Box<dyn Fn(&JobId) -> Command + Send + Sync + 'static>;

/// Subprocess-based worker harness.
pub struct SubprocessWorkerHarness {
    builder: CommandBuilder,
    state_dir: PathBuf,
    children: Mutex<Children>,
}

#[derive(Default)]
struct Children {
    live: HashMap<String, Child>,
    // A cancel that found no child: the job may sit between its Running
    // transition and spawn, so spawn must not start it.
    cancelled: HashSet<String>,
}

impl std::fmt::Debug for SubprocessWorkerHarness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubprocessWorkerHarness")
            .field("state_dir", &self.state_dir)
            .field(
                "in_flight",
                &self.children.lock().map(|c| c.live.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl SubprocessWorkerHarness {
    /// Production constructor: spawns `<exe> worker --job <id>` for
    /// each job. The same binary serves both the daemon (`serve`)
    /// and the worker (`worker`) subcommands.
    pub fn new(exe: PathBuf, state_dir: PathBuf) -> Self {
        SubprocessWorkerHarness::with_command_builder(
            move |job_id| {
                let mut cmd = Command::new(&exe);
                cmd.arg("worker").arg("--job").arg(job_id.as_str());
                cmd
            },
            state_dir,
        )
    }

    /// Daemon constructor: spawns `<exe> worker --job <id> --config
    /// <config_path>`. The worker re-reads the daemon's config to
    /// find registries + stage repos.
    pub fn for_daemon(exe: PathBuf, config_path: PathBuf, state_dir: PathBuf) -> Self {
        SubprocessWorkerHarness::with_command_builder(
            move |job_id| {
                let mut cmd = Command::new(&exe);
                cmd.arg("worker")
                    .arg("--job")
                    .arg(job_id.as_str())
                    .arg("--config")
                    .arg(&config_path);
                cmd
            },
            state_dir,
        )
    }

    /// Custom-command constructor: tests inject a closure that
    /// returns any [`Command`]. Useful for `/bin/true` /
    /// `/bin/false` / `/bin/sleep`-style harness tests that don't
    /// require the runner's own `worker` subcommand.
    pub fn with_command_builder<F>(builder: F, state_dir: PathBuf) -> Self
    where
        F: Fn(&JobId) -> Command + Send + Sync + 'static,
    {
        SubprocessWorkerHarness {
            builder: Box::new(builder),
            state_dir,
            children: Mutex::new(Children::default()),
        }
    }

    /// Path the worker's log file for a given job will be written to.
    /// Exposed for operator tooling and tests.
    pub fn log_path_for(&self, job_id: &JobId) -> PathBuf {
        log_path_for_job(&self.state_dir, job_id)
    }

    fn lock_children(&self) -> Result<std::sync::MutexGuard<'_, Children>, Error> {
        self.children.lock().map_err(|e| Error::WorkerSpawn {
            message: format!("subprocess harness mutex poisoned: {e}"),
        })
    }
}

impl WorkerHarness for SubprocessWorkerHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        let log_path = self.log_path_for(job_id);
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::WorkerSpawn {
                message: format!("mkdir {}: {e}", parent.display()),
            })?;
        }
        let log = std::fs::File::create(&log_path).map_err(|e| Error::WorkerSpawn {
            message: format!("create log file {}: {e}", log_path.display()),
        })?;
        let stderr_dup = log.try_clone().map_err(|e| Error::WorkerSpawn {
            message: format!("dup log fd: {e}"),
        })?;

        let mut cmd = (self.builder)(job_id);
        cmd.stdout(Stdio::from(log));
        cmd.stderr(Stdio::from(stderr_dup));
        cmd.stdin(Stdio::null());

        let mut children = self.lock_children()?;
        if children.cancelled.contains(job_id.as_str()) {
            return Ok(WorkerHandle {
                job_id: job_id.clone(),
                pid: 0,
            });
        }
        if children.live.contains_key(job_id.as_str()) {
            return Err(Error::WorkerSpawn {
                message: format!("job {} already has a live worker", job_id.as_str()),
            });
        }
        let child = cmd.spawn().map_err(|e| Error::WorkerSpawn {
            message: format!("spawn worker for job {}: {e}", job_id.as_str()),
        })?;
        let pid = child.id();
        children.live.insert(job_id.as_str().to_string(), child);
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid,
        })
    }

    fn wait(&self, handle: WorkerHandle) -> Result<WorkerExit, Error> {
        loop {
            let mut guard = self.lock_children()?;
            let children = &mut *guard;
            let child = match children.live.get_mut(handle.job_id.as_str()) {
                Some(c) => c,
                None if children.cancelled.remove(handle.job_id.as_str()) => {
                    return Ok(WorkerExit::Killed { signal: 9 });
                }
                None => {
                    return Err(Error::WorkerSpawn {
                        message: format!(
                            "no in-flight child for job {}",
                            handle.job_id.as_str()
                        ),
                    });
                }
            };
            let exit = child.try_wait().map_err(|e| Error::WorkerSpawn {
                message: format!("try_wait: {e}"),
            })?;
            if let Some(status) = exit {
                // Remove BEFORE returning so a follow-up cancel on the
                // same job_id sees nothing rather than reaping twice.
                children.live.remove(handle.job_id.as_str());
                return Ok(translate_exit(status));
            }
            drop(guard);
            std::thread::sleep(WAIT_POLL_INTERVAL);
        }
    }

    fn cancel(&self, job_id: &JobId) -> Result<bool, Error> {
        let mut children = self.lock_children()?;
        match children.live.get_mut(job_id.as_str()) {
            Some(child) => {
                // Child::kill sends SIGKILL on Unix. We do NOT reap
                // here: the executor is parked in wait() for this job
                // (a job is only Running because wait() is polling it),
                // and its next poll observes the exit, reaps, removes,
                // and returns WorkerExit::Killed { signal: 9 } -- which
                // the executor maps to Cancelled. Reaping here would
                // race that wait() into a "no in-flight child" error.
                let _ = child.kill();
                Ok(true)
            }
            None => {
                children.cancelled.insert(job_id.as_str().to_string());
                Ok(false)
            }
        }
    }
}

fn translate_exit(status: std::process::ExitStatus) -> WorkerExit {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return WorkerExit::Killed { signal: sig };
        }
    }
    if status.success() {
        WorkerExit::Ok
    } else {
        WorkerExit::Failed {
            exit_code: status.code().unwrap_or(-1),
        }
    }
}
