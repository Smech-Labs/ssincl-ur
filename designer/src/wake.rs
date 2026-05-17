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

use crate::error::Error;

/// Install a no-op handler for SIGUSR1. Without this, the default
/// action terminates the process -- which would turn the wake
/// optimization into an accidental DoS. Must be called before
/// `write_pidfile`.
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
/// crash the caller).
pub fn read_pidfile(path: &Path) -> Option<i32> {
    let bytes = std::fs::read(path).ok()?;
    let s = std::str::from_utf8(&bytes).ok()?;
    s.trim().parse::<i32>().ok()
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
}
