//! Store flock: recovery and a live transaction must never overlap; the kernel drops it on crash.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use rustix::fs::FlockOperation;

use crate::Error;

#[derive(Debug)]
pub(crate) struct StoreLock {
    _file: File,
}

impl StoreLock {
    /// Blocks until no other process holds the lock, saying so on stderr if it has to wait.
    pub(crate) fn acquire(lock_path: &Path) -> Result<StoreLock, Error> {
        Self::acquire_with(lock_path, || {
            eprintln!(
                "pkg-state: waiting for the store lock at {}, held by another process",
                lock_path.display()
            )
        })
    }

    pub(crate) fn acquire_with(
        lock_path: &Path,
        on_wait: impl FnOnce(),
    ) -> Result<StoreLock, Error> {
        let lock_err = |source: std::io::Error| Error::Lock {
            path: lock_path.to_path_buf(),
            source,
        };
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(lock_path)
            .map_err(|e| Error::io(lock_path, e))?;
        restrict(&file).map_err(lock_err)?;
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                on_wait();
                rustix::fs::flock(&file, FlockOperation::LockExclusive)
                    .map_err(|e| lock_err(e.into()))?;
            }
            Err(e) => return Err(lock_err(e.into())),
        }
        Ok(StoreLock { _file: file })
    }
}

// flock needs only an open fd, so a lock file anyone else can open lets them
// stall every writer. Stores created before 0600 still carry a 0644 file.
fn restrict(file: &File) -> std::io::Result<()> {
    let meta = file.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("lock file is owned by uid {}, not by us", meta.uid()),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        rustix::fs::fchmod(file, rustix::fs::Mode::from_raw_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_new_lock_file_is_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".lock");
        let _l = StoreLock::acquire(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn an_existing_world_readable_lock_file_is_tightened() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".lock");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _l = StoreLock::acquire(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn a_symlinked_lock_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        std::fs::write(&target, b"").unwrap();
        let path = tmp.path().join(".lock");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(StoreLock::acquire(&path).is_err());
    }

    #[test]
    fn contention_is_reported_before_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".lock");
        let held = StoreLock::acquire(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let waiter = std::thread::spawn(move || {
            StoreLock::acquire_with(&p, || tx.send(()).unwrap()).map(|_| ())
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("waiter must report contention while the lock is held");
        drop(held);
        waiter
            .join()
            .unwrap()
            .expect("waiter gets the lock once it is free");
    }

    #[test]
    fn no_report_when_uncontended() {
        let tmp = tempfile::tempdir().unwrap();
        let mut waited = false;
        let _l = StoreLock::acquire_with(&tmp.path().join(".lock"), || waited = true).unwrap();
        assert!(!waited);
    }
}
