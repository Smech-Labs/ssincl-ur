//! A fixed kernel `release` and `version` for `uname(2)`.
//!
//! A UTS namespace covers the nodename and domainname only, so the release
//! and version a build can capture (perl's Config, python's sysconfig, a
//! configure-generated header) follow the host kernel. PID 1 installs a
//! one-syscall seccomp filter that turns `uname` into a user notification
//! and hands the listener to the supervisor over a socketpair; the
//! supervisor answers each call by writing a `struct utsname` into the
//! caller, its own UTS values with the two fields replaced.
//!
//! Everything past fork is async-signal-safe: raw syscalls over buffers
//! built in the parent.

#![allow(unsafe_code)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::KernelIdentity;

// _IOWR('!', 0, struct seccomp_notif) and friends; libc carries the structs
// but not the request numbers.
const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;
const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;
const _: () = assert!(std::mem::size_of::<libc::seccomp_notif>() == 0x50);
const _: () = assert!(std::mem::size_of::<libc::seccomp_notif_resp>() == 0x18);

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

const UTS_FIELD: usize = 65;

/// What the child needs, built in the parent.
pub(crate) struct UtsNotify {
    /// PID 1 sends the listener on `tx`; the supervisor receives on `rx`.
    pub(crate) tx: libc::c_int,
    pub(crate) rx: libc::c_int,
    release: [u8; UTS_FIELD],
    version: [u8; UTS_FIELD],
    filter: [libc::sock_filter; 6],
}

impl UtsNotify {
    /// The child's setup plus the parent's ends of the socketpair, which
    /// the parent drops once the child is spawned.
    pub(crate) fn new(kernel: &KernelIdentity) -> std::io::Result<(UtsNotify, [OwnedFd; 2])> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let owned = unsafe { [OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])] };
        let notify = UtsNotify {
            tx: owned[0].as_raw_fd(),
            rx: owned[1].as_raw_fd(),
            release: field(&kernel.release),
            version: field(&kernel.version),
            filter: uname_filter(),
        };
        Ok((notify, owned))
    }

    /// PID 1, before the deny and gap layers (which do not allow
    /// `seccomp(2)`): install the notify layer and hand its listener to the
    /// supervisor. EBUSY means an enclosing sandbox already holds the chain's
    /// one listener and answers `uname` itself, so this layer is skipped.
    pub(crate) unsafe fn install(&self) -> std::io::Result<()> {
        unsafe {
            libc::close(self.rx);
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let prog = libc::sock_fprog {
                len: self.filter.len() as u16,
                filter: self.filter.as_ptr() as *mut libc::sock_filter,
            };
            let listener = libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &prog as *const libc::sock_fprog,
            );
            if listener < 0 {
                let e = std::io::Error::last_os_error();
                libc::close(self.tx);
                return if e.raw_os_error() == Some(libc::EBUSY) {
                    Ok(())
                } else {
                    Err(e)
                };
            }
            let listener = listener as libc::c_int;
            let sent = send_fd(self.tx, listener);
            libc::close(listener);
            libc::close(self.tx);
            sent
        }
    }

    /// The supervisor: answer `uname` until PID 1 exits. Returns early only
    /// when the listener cannot be served at all; closing it on the way out
    /// makes any later `uname` fail with ENOSYS rather than hang.
    pub(crate) unsafe fn serve(&self, pid1: libc::pid_t) {
        unsafe {
            let mut uts: libc::utsname = std::mem::zeroed();
            libc::uname(&mut uts);
            copy_field(&mut uts.release, &self.release);
            copy_field(&mut uts.version, &self.version);

            let pidfd = libc::syscall(libc::SYS_pidfd_open, pid1, 0) as libc::c_int;
            if pidfd < 0 {
                libc::close(self.rx);
                return;
            }
            let mut sock = self.rx;
            let mut listener: libc::c_int = -1;
            loop {
                let mut fds = [
                    libc::pollfd {
                        fd: pidfd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: sock,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: listener,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                if libc::poll(fds.as_mut_ptr(), 3, -1) < 0 {
                    if *libc::__errno_location() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if fds[2].revents & libc::POLLIN != 0 {
                    answer_one(listener, &uts);
                } else if fds[2].revents != 0 {
                    libc::close(listener);
                    listener = -1;
                }
                if fds[1].revents != 0 {
                    listener = recv_fd(sock);
                    libc::close(sock);
                    sock = -1;
                }
                if fds[0].revents != 0 {
                    break;
                }
            }
            libc::close(pidfd);
            if sock >= 0 {
                libc::close(sock);
            }
            if listener >= 0 {
                libc::close(listener);
            }
        }
    }
}

fn field(s: &str) -> [u8; UTS_FIELD] {
    let mut f = [0u8; UTS_FIELD];
    f[..s.len()].copy_from_slice(s.as_bytes());
    f
}

fn copy_field(dst: &mut [libc::c_char; UTS_FIELD], src: &[u8; UTS_FIELD]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s as libc::c_char;
    }
}

/// `nr == uname` on the native arch -> notify; everything else -> allow, so
/// this layer only ever has an opinion about one syscall.
fn uname_filter() -> [libc::sock_filter; 6] {
    let stmt = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let ld = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let ret = libc::BPF_RET | libc::BPF_K;
    [
        stmt(ld, 4),
        jeq(AUDIT_ARCH, 0, 3),
        stmt(ld, 0),
        jeq(libc::SYS_uname as u32, 0, 1),
        stmt(ret, libc::SECCOMP_RET_USER_NOTIF),
        stmt(ret, libc::SECCOMP_RET_ALLOW),
    ]
}

#[repr(C)]
union CmsgBuf {
    _align: libc::cmsghdr,
    buf: [u8; 32],
}

unsafe fn send_fd(sock: libc::c_int, fd: libc::c_int) -> std::io::Result<()> {
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        let mut cbuf: CmsgBuf = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut libc::c_int, fd);
        loop {
            if libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) == 1 {
                return Ok(());
            }
            if *libc::__errno_location() != libc::EINTR {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
}

/// The listener PID 1 sent, or -1 when it sent none (it died, or skipped
/// the layer under an enclosing sandbox).
unsafe fn recv_fd(sock: libc::c_int) -> libc::c_int {
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        let mut cbuf: CmsgBuf = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = std::mem::size_of::<CmsgBuf>();
        let n = loop {
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n >= 0 || *libc::__errno_location() != libc::EINTR {
                break n;
            }
        };
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if n < 1 || cmsg.is_null() || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return -1;
        }
        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::c_int)
    }
}

unsafe fn answer_one(listener: libc::c_int, uts: &libc::utsname) {
    unsafe {
        let mut req: libc::seccomp_notif = std::mem::zeroed();
        if libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &mut req) != 0 {
            return;
        }
        let mut resp = libc::seccomp_notif_resp {
            id: req.id,
            val: 0,
            error: 0,
            flags: 0,
        };
        if req.data.nr as libc::c_long == libc::SYS_uname {
            if let Err(errno) = write_uts(listener, &req, uts) {
                resp.val = -1;
                resp.error = -errno;
            }
        } else {
            resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
        }
        libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &mut resp);
    }
}

/// Write `uts` at the caller's buffer through `/proc/<pid>/mem`. The
/// notification is re-checked after the open, so a pid that died and was
/// reused in between is never written to.
unsafe fn write_uts(
    listener: libc::c_int,
    req: &libc::seccomp_notif,
    uts: &libc::utsname,
) -> Result<(), libc::c_int> {
    unsafe {
        let mut path = [0u8; 32];
        let prefix = b"/proc/";
        path[..prefix.len()].copy_from_slice(prefix);
        let mut at = prefix.len() + crate::run::format_u32_into(req.pid, &mut path[prefix.len()..]);
        path[at..at + 4].copy_from_slice(b"/mem");
        at += 4;
        path[at] = 0;
        let fd = libc::open(
            path.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(*libc::__errno_location());
        }
        let mut id = req.id;
        if libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) != 0 {
            libc::close(fd);
            return Err(libc::ESRCH);
        }
        let len = std::mem::size_of::<libc::utsname>();
        let n = libc::pwrite(
            fd,
            uts as *const libc::utsname as *const libc::c_void,
            len,
            req.data.args[0] as libc::off_t,
        );
        libc::close(fd);
        if n as usize != len {
            return Err(libc::EFAULT);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_nul_padded_to_the_utsname_width() {
        let f = field("7.0.0");
        assert_eq!(&f[..6], b"7.0.0\0");
        assert!(f[5..].iter().all(|b| *b == 0));
    }

    #[test]
    fn the_filter_notifies_only_native_uname() {
        let f = uname_filter();
        assert_eq!(f[1].k, AUDIT_ARCH);
        assert_eq!(f[3].k, libc::SYS_uname as u32);
        assert_eq!(f[4].k, libc::SECCOMP_RET_USER_NOTIF);
        assert_eq!(f[5].k, libc::SECCOMP_RET_ALLOW);
        // Both misses (wrong arch, other syscall) land on ALLOW.
        assert_eq!(1 + 1 + f[1].jf as usize, 5);
        assert_eq!(3 + 1 + f[3].jf as usize, 5);
    }
}
