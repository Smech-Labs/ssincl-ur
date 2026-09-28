//! systemd socket activation.
//!
//! When a `.socket` unit is active systemd binds the listening socket
//! itself, then passes it to the service as an open file descriptor.
//! That is what lets the socket carry a mode and a group the service's
//! own umask could never give it: `SocketMode=` and `SocketGroup=` are
//! applied by systemd at bind time, so a client UID can be granted
//! `connect(2)` on one socket without being granted anything on the
//! directory holding it.

use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::Error;

/// systemd's `SD_LISTEN_FDS_START`: passed descriptors begin at 3.
const LISTEN_FDS_START: RawFd = 3;

/// An fd may be adopted once. A second `from_raw_fd` on the same
/// descriptor would hand out two owners of one resource.
static ADOPTED: AtomicBool = AtomicBool::new(false);

/// Decide which descriptor to adopt from systemd's activation
/// environment.
///
/// Pure, so the contract is testable without touching the process
/// environment. `LISTEN_PID` must name *this* process: the variables
/// are inherited across `fork`, so a child that does not check would
/// happily adopt a socket belonging to its parent.
pub(crate) fn activation_fd(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    mypid: u32,
) -> Result<Option<RawFd>, Error> {
    let Some(fds) = listen_fds else {
        return Ok(None);
    };
    let pid: u32 = listen_pid
        .ok_or_else(|| Error::Activation("LISTEN_FDS set without LISTEN_PID".into()))?
        .parse()
        .map_err(|_| Error::Activation(format!("LISTEN_PID is not a pid: {listen_pid:?}")))?;
    if pid != mypid {
        return Err(Error::Activation(format!(
            "LISTEN_PID is {pid}, this process is {mypid}: the passed sockets \
             belong to another process"
        )));
    }
    let count: i32 = fds
        .parse()
        .map_err(|_| Error::Activation(format!("LISTEN_FDS is not a count: {fds:?}")))?;
    match count {
        0 => Ok(None),
        1 => Ok(Some(LISTEN_FDS_START)),
        n => Err(Error::Activation(format!(
            "systemd passed {n} sockets; this server serves exactly one"
        ))),
    }
}

/// Adopt the listening socket systemd passed, if it passed one.
///
/// `Ok(None)` means no activation is in play and the caller should
/// bind for itself.
pub fn listener_from_env() -> Result<Option<UnixListener>, Error> {
    let pid = std::env::var("LISTEN_PID").ok();
    let fds = std::env::var("LISTEN_FDS").ok();
    let Some(fd) = activation_fd(pid.as_deref(), fds.as_deref(), std::process::id())? else {
        return Ok(None);
    };
    if ADOPTED.swap(true, Ordering::SeqCst) {
        return Err(Error::Activation(
            "the activation socket was already adopted".into(),
        ));
    }
    // SAFETY: systemd guarantees descriptor 3 is an open listening
    // socket in this process when LISTEN_PID names us, which is
    // checked above. The ADOPTED latch makes this the only owner: no
    // other code in this crate constructs a listener from a raw
    // descriptor, so the fd is neither closed nor duplicated
    // elsewhere.
    #[allow(unsafe_code)]
    let inherited = unsafe { UnixListener::from_raw_fd(fd) };
    // systemd passes the fd without FD_CLOEXEC; every child we spawn
    // would inherit the listening socket. try_clone dups with CLOEXEC.
    let listener = inherited
        .try_clone()
        .map_err(|e| Error::Activation(format!("dup activation socket: {e}")))?;
    drop(inherited);
    Ok(Some(listener))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_listen_fds_means_no_activation() {
        assert!(activation_fd(None, None, 42).unwrap().is_none());
        assert!(activation_fd(Some("42"), None, 42).unwrap().is_none());
    }

    #[test]
    fn zero_sockets_means_no_activation() {
        assert!(activation_fd(Some("42"), Some("0"), 42).unwrap().is_none());
    }

    #[test]
    fn one_socket_is_descriptor_three() {
        assert_eq!(activation_fd(Some("42"), Some("1"), 42).unwrap(), Some(3));
    }

    #[test]
    fn a_claim_for_another_process_is_refused() {
        let e = activation_fd(Some("41"), Some("1"), 42).unwrap_err();
        assert!(e.to_string().contains("belong to another process"), "{e}");
    }

    #[test]
    fn more_than_one_socket_is_refused() {
        let e = activation_fd(Some("42"), Some("2"), 42).unwrap_err();
        assert!(e.to_string().contains("exactly one"), "{e}");
    }

    #[test]
    fn malformed_activation_environment_is_refused() {
        assert!(activation_fd(None, Some("1"), 42).is_err());
        assert!(activation_fd(Some("x"), Some("1"), 42).is_err());
        assert!(activation_fd(Some("42"), Some("x"), 42).is_err());
    }
}
