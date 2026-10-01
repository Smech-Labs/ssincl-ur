//! Notify channel between designer-mcp and designer.
//!
//! designer-mcp records decide-class calls durably in the journal,
//! then attempts to wake designer's loop via `SIGUSR1`. Wake-up is
//! purely an optimization: designer's loop polls the journal and
//! would pick the decision up on the next iteration regardless.
//! Every helper here is best-effort and silent on failure -- a
//! missing pidfile, a stale pid, or a permission denial all mean
//! "no live designer to wake," not an error worth surfacing to the
//! MCP client.
//!
//! The protocol:
//!
//! 1. `designer run` calls [`install_sigusr1_handler`] before
//!    anything else so a wake signal becomes a no-op rather than
//!    terminating the process (SIGUSR1's default disposition).
//! 2. After installing the handler, `designer run` writes its PID
//!    to `<data-dir>/designer.pid` via [`write_pidfile`] and
//!    removes the file on clean exit.
//! 3. designer-mcp's decide-class handlers call [`wake_designer`]
//!    after the journal write succeeds.

#![allow(unsafe_code)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::Error;

/// Set by the SIGUSR1 handler. The watch loop's
/// [`take_wake`] swap-clears it on each pass.
static WAKE_PENDING: AtomicBool = AtomicBool::new(false);

/// Set by the SIGTERM / SIGINT handlers. The watch loop polls it
/// via [`should_exit`]; once set, the loop tears down and returns.
static EXIT_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn on_wake_signal(_: i32) {
    WAKE_PENDING.store(true, Ordering::SeqCst);
}

extern "C" fn on_exit_signal(_: i32) {
    EXIT_PENDING.store(true, Ordering::SeqCst);
}

/// Install a no-op handler for SIGUSR1. Without this, the default
/// action terminates the process -- which would turn the wake
/// optimization into an accidental DoS. Must be called before
/// `write_pidfile`. Used by run-to-idle mode where the wake is
/// purely an optimization (the loop already polls); for the
/// `--watch` mode use [`install_watch_handlers`] instead.
pub fn install_sigusr1_handler() -> Result<(), Error> {
    // SAFETY: `signal(2)` with `SIG_IGN` is async-signal-safe and
    // touches only process-global state. The libc call is the
    // canonical way to mark a signal ignored on Linux.
    let prev = unsafe { libc::signal(libc::SIGUSR1, libc::SIG_IGN) };
    if prev == libc::SIG_ERR {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Install real handlers for SIGUSR1 (wake) and SIGTERM / SIGINT
/// (exit). Each handler does the bare minimum: store true into a
/// static `AtomicBool`. The watch loop drains the wake flag at the
/// top of every iteration and polls the exit flag during its
/// sleep chunks.
///
/// This supersedes [`install_sigusr1_handler`] -- callers pick one.
/// The handlers stay installed for the lifetime of the process.
pub fn install_watch_handlers() -> Result<(), Error> {
    // SAFETY: `signal(2)` writes process-global handler state; the
    // handler fn is a plain extern "C" that only touches
    // `AtomicBool` (lock-free, async-signal-safe on every platform
    // libc claims to support).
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

/// Test helper: clear the flags so a watch-loop unit test sees a
/// pristine state. Production code never calls this.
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

/// Test helper: serialize every test that touches the static
/// signal flags or installs handlers. `cargo test` runs tests in
/// parallel by default; without this mutex, a reset in one test
/// races with a flag-set in another and the loop sleeps
/// indefinitely.
#[doc(hidden)]
pub fn test_flag_lock() -> std::sync::MutexGuard<'static, ()> {
    static M: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Atomically write the current process's PID to `path` (tmp +
/// rename). Returns the path so callers can pass it to a
/// drop-guard for cleanup.
pub fn write_pidfile(path: &Path) -> Result<(), Error> {
    let pid = std::process::id();
    let tmp = path.with_extension("pid.tmp");
    std::fs::write(&tmp, format!("{pid}\n"))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read a PID from `path`. Returns `None` if the file is missing,
/// empty, or malformed (so a stale-or-half-written pidfile doesn't
/// crash the caller), and for 0, 1 and negatives, which kill(2) reads
/// as a process group, init, or every signalable process.
pub fn read_pidfile(path: &Path) -> Option<i32> {
    let bytes = std::fs::read(path).ok()?;
    let s = std::str::from_utf8(&bytes).ok()?;
    s.trim().parse::<i32>().ok().filter(|&p| p > 1)
}

/// Best-effort: read `<data-dir>/designer.pid`, send SIGUSR1 to
/// that PID. Returns `true` if the kill(2) call succeeded; `false`
/// for every failure mode (missing pidfile, stale PID, EPERM, etc.).
pub fn wake_designer(pid_path: &Path) -> bool {
    let Some(pid) = read_pidfile(pid_path) else {
        return false;
    };
    // SAFETY: kill(2) is async-signal-safe; signalling a missing
    // pid returns ESRCH and we handle that as a clean false.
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
        for bad in ["0", "-1", "1", "-42", "", "12abc", "99999999999"] {
            std::fs::write(&p, format!("{bad}\n")).unwrap();
            assert!(read_pidfile(&p).is_none(), "{bad:?} must not parse as a pid");
            assert!(!wake_designer(&p), "{bad:?} must not be signalled");
        }
    }

    #[test]
    fn wake_designer_no_pidfile_returns_false() {
        let tmp = tempdir().unwrap();
        assert!(!wake_designer(&tmp.path().join("missing")));
    }

    #[test]
    fn wake_self_after_handler_installed_does_not_terminate() {
        // Install SIG_IGN, write our own pid, send SIGUSR1 to
        // ourselves. If the handler weren't installed the test
        // process would die here; the assertion only matters
        // because reaching the next line proves we survived.
        install_sigusr1_handler().unwrap();
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("designer.pid");
        write_pidfile(&p).unwrap();
        assert!(wake_designer(&p));
        // Yield briefly to make sure the signal was delivered.
        std::thread::sleep(std::time::Duration::from_millis(10));
        // Test must reach here.
    }

    #[test]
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
