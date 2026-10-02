//! Best-effort SIGUSR1 wake from designer-mcp/designer-api to `designer run` via a flocked pidfile;
//! the loop polls anyway. Protocol: "designer-mcp <-> designer interaction" in docs/components/designer.md.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::error::Error;

/// Set by the SIGUSR1 handler; [`take_wake`] swap-clears it.
static WAKE_PENDING: AtomicBool = AtomicBool::new(false);

/// Set by the SIGTERM / SIGINT handlers; read by [`should_exit`].
static EXIT_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn on_wake_signal(_: i32) {
    WAKE_PENDING.store(true, Ordering::SeqCst);
}

extern "C" fn on_exit_signal(_: i32) {
    EXIT_PENDING.store(true, Ordering::SeqCst);
}

/// Ignore SIGUSR1 (its default kills the process) before `write_pidfile`; `--watch` uses
/// [`install_watch_handlers`] instead.
#[allow(unsafe_code)]
pub fn install_sigusr1_handler() -> Result<(), Error> {
    // SAFETY: signal(2) with SIG_IGN touches only process-global state.
    let prev = unsafe { libc::signal(libc::SIGUSR1, libc::SIG_IGN) };
    if prev == libc::SIG_ERR {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// SIGUSR1 sets the wake flag, SIGTERM / SIGINT the exit flag; an alternative to
/// [`install_sigusr1_handler`], installed for the process lifetime.
#[allow(unsafe_code)]
pub fn install_watch_handlers() -> Result<(), Error> {
    // SAFETY: the handlers only store to a lock-free AtomicBool, which is async-signal-safe.
    unsafe {
        if libc::signal(libc::SIGUSR1, on_wake_signal as *const () as libc::sighandler_t)
            == libc::SIG_ERR
        {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        if libc::signal(libc::SIGTERM, on_exit_signal as *const () as libc::sighandler_t)
            == libc::SIG_ERR
        {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        if libc::signal(libc::SIGINT, on_exit_signal as *const () as libc::sighandler_t)
            == libc::SIG_ERR
        {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// True if a wake signal has been received since the last call to
/// `take_wake`. Atomically swaps the flag back to false.
pub fn take_wake() -> bool {
    WAKE_PENDING.swap(false, Ordering::SeqCst)
}

/// True if a SIGTERM / SIGINT has been received. Latches -- never
/// returns false once an exit signal has been delivered.
pub fn should_exit() -> bool {
    EXIT_PENDING.load(Ordering::SeqCst)
}

/// Test helper: clear both flags.
#[doc(hidden)]
pub fn reset_flags_for_test() {
    WAKE_PENDING.store(false, Ordering::SeqCst);
    EXIT_PENDING.store(false, Ordering::SeqCst);
}

/// Test helper: simulate an exit signal without raising it.
#[doc(hidden)]
pub fn set_exit_for_test() {
    EXIT_PENDING.store(true, Ordering::SeqCst);
}

/// Serializes tests that touch the static flags: a parallel reset would leave a watch loop asleep.
#[doc(hidden)]
pub fn test_flag_lock() -> std::sync::MutexGuard<'static, ()> {
    static M: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn held_pidfiles() -> std::sync::MutexGuard<'static, HashMap<PathBuf, File>> {
    static HELD: OnceLock<Mutex<HashMap<PathBuf, File>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[allow(unsafe_code)]
fn try_flock(file: &File, op: libc::c_int) -> std::io::Result<bool> {
    // SAFETY: flock(2) on a descriptor this File owns; no memory is shared.
    let rc = unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Write our PID to `path` under an exclusive flock held until [`release_pidfile`] or exit;
/// fails untouched when another live designer holds it.
pub fn write_pidfile(path: &Path) -> Result<(), Error> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    if !try_flock(&file, libc::LOCK_EX)? {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            format!("{} is locked by a running designer", path.display()),
        )));
    }
    file.set_len(0)?;
    file.write_all(format!("{}\n", std::process::id()).as_bytes())?;
    held_pidfiles().insert(path.to_path_buf(), file);
    Ok(())
}

/// Remove `path` and drop its lock, only if this process holds it;
/// a pidfile owned by another designer is left alone.
pub fn release_pidfile(path: &Path) {
    if let Some(file) = held_pidfiles().remove(path) {
        let _ = std::fs::remove_file(path);
        drop(file);
    }
}

/// `None` for a missing or malformed file and for pids <= 1, which kill(2) reads as a group,
/// init or everyone.
fn read_pidfile(path: &Path) -> Option<i32> {
    let bytes = std::fs::read(path).ok()?;
    let s = std::str::from_utf8(&bytes).ok()?;
    s.trim().parse::<i32>().ok().filter(|&p| p > 1)
}

/// SIGUSR1 the pid in `pid_path` only while a designer holds its flock; `false` on any failure.
#[allow(unsafe_code)]
pub fn wake_designer(pid_path: &Path) -> bool {
    let Ok(file) = File::open(pid_path) else {
        return false;
    };
    if try_flock(&file, libc::LOCK_SH).unwrap_or(true) {
        return false;
    }
    let Some(pid) = read_pidfile(pid_path) else {
        return false;
    };
    // SAFETY: kill(2) shares no memory; a gone pid is ESRCH, reported as false.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR1) };
    rc == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_then_read_pidfile_round_trips() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        write_pidfile(&p).unwrap();
        let read_back = read_pidfile(&p).unwrap();
        assert_eq!(read_back as u32, std::process::id());
    }

    #[test]
    fn read_pidfile_missing_returns_none() {
        let tmp = tempdir().unwrap();
        assert!(read_pidfile(&tmp.path().join("no-such-file")).is_none());
    }

    #[test]
    fn read_pidfile_malformed_returns_none() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        std::fs::write(&p, "not a pid").unwrap();
        assert!(read_pidfile(&p).is_none());
    }

    #[test]
    fn read_pidfile_rejects_pids_kill_would_broadcast() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        std::fs::write(&p, "").unwrap();
        let holder = File::open(&p).unwrap();
        assert!(try_flock(&holder, libc::LOCK_EX).unwrap());
        for bad in ["0", "-1", "1", "-42", "", "12abc", "99999999999"] {
            std::fs::write(&p, format!("{bad}\n")).unwrap();
            assert!(read_pidfile(&p).is_none(), "{bad:?} must not parse as a pid");
            assert!(!wake_designer(&p), "{bad:?} must not be signalled");
        }
    }

    #[test]
    fn stale_unlocked_pidfile_is_not_signalled() {
        let _lock = test_flag_lock();
        install_sigusr1_handler().unwrap();
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        std::fs::write(&p, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(read_pidfile(&p), Some(std::process::id() as i32));
        assert!(!wake_designer(&p));
    }

    #[test]
    fn second_writer_is_refused_and_leaves_the_holder_pidfile() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        std::fs::write(&p, "4242\n").unwrap();
        let holder = File::open(&p).unwrap();
        assert!(try_flock(&holder, libc::LOCK_EX).unwrap());
        assert!(write_pidfile(&p).is_err());
        release_pidfile(&p);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "4242\n");
        drop(holder);
        write_pidfile(&p).unwrap();
        assert_eq!(read_pidfile(&p), Some(std::process::id() as i32));
        release_pidfile(&p);
        assert!(!p.exists());
        assert!(!wake_designer(&p));
    }

    #[test]
    fn wake_designer_no_pidfile_returns_false() {
        let tmp = tempdir().unwrap();
        assert!(!wake_designer(&tmp.path().join("missing")));
    }

    #[test]
    #[allow(unsafe_code)]
    fn watch_handlers_capture_real_sigusr1() {
        let _lock = test_flag_lock();
        reset_flags_for_test();
        install_watch_handlers().unwrap();
        assert!(!take_wake());
        // Send ourselves a SIGUSR1; the handler runs synchronously
        // on this thread before kill(2) returns on POSIX.
        let rc = unsafe { libc::kill(std::process::id() as libc::pid_t, libc::SIGUSR1) };
        assert_eq!(rc, 0);
        // Yield to ensure the signal has been processed.
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(take_wake(), "SIGUSR1 should have set the wake flag");
        assert!(!take_wake(), "take_wake should clear the flag");
    }

    #[test]
    fn install_watch_handlers_is_idempotent() {
        let _lock = test_flag_lock();
        // Calling install twice is fine -- libc::signal just
        // overwrites the previous disposition.
        install_watch_handlers().unwrap();
        install_watch_handlers().unwrap();
    }

    #[test]
    fn wake_self_with_sig_ign_serialized_against_other_flag_tests() {
        // This test would otherwise race with the watch tests --
        // install_sigusr1_handler sets SIG_IGN, undoing the real
        // handler in watch_handlers_capture_real_sigusr1.
        let _lock = test_flag_lock();
        install_sigusr1_handler().unwrap();
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        write_pidfile(&p).unwrap();
        assert!(wake_designer(&p));
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
