//! Store-wide advisory lock.
//!
//! Two things must never run concurrently against one state root: orphan
//! recovery and a live transaction. Recovery decides what to roll back
//! purely from the contents of a `txn-*` directory, so without mutual
//! exclusion an ordinary second `pkg` invocation would see another live
//! process's half-written commit as an orphan and undo it. The PID baked
//! into the directory name is not enough on its own -- PIDs are reused,
//! and a liveness probe still leaves two commits free to interleave.
//!
//! `State::open` takes the lock only for the length of the recovery scan
//! and drops it before returning, so concurrent readers serialize for
//! microseconds rather than for as long as someone holds a `State`.
//! `Transaction` holds it from `begin` to `commit`/`rollback`/drop.
//!
//! flock is released by the kernel when the holding process dies, so a
//! crash mid-transaction leaves the lock free for the next opener to
//! recover -- which is exactly the case recovery exists for.

use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::Error;

/// Held for as long as the caller needs exclusive access. Releases on drop
/// (the kernel drops the flock when the fd closes).
#[derive(Debug)]
pub(crate) struct StoreLock {
    _file: File,
}

impl StoreLock {
    /// Blocks until no other process holds the lock. Waiting is bounded by
    /// the other holder's transaction, not by how long it keeps a `State`.
    pub(crate) fn acquire(lock_path: &Path) -> Result<StoreLock, Error> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)
            .map_err(|e| Error::io(lock_path, e))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| Error::Lock {
                path: lock_path.to_path_buf(),
                source: std::io::Error::from(e),
            })?;
        Ok(StoreLock { _file: file })
    }
}
