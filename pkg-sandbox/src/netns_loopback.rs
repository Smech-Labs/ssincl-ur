//! Bring the loopback interface UP inside a fresh network namespace.
//!
//! Runs inside `pre_exec` after `unshare(CLONE_NEWNET)`. Sends a single
//! RTM_NEWLINK netlink message to set IFF_UP on ifindex 1 (lo, the first
//! and only interface in a fresh netns). The kernel auto-installs the
//! 127.0.0.0/8 local routes when lo transitions UP, so we do not need a
//! follow-up RTM_NEWADDR -- 127.0.0.1 becomes reachable immediately.
//!
//! All buffers are stack-allocated and all operations are direct syscalls,
//! keeping this function safe in the async-signal-safe post-fork context.

#![allow(unsafe_code)]

use std::io;

const NLMSG_ERROR: u16 = 2;

pub fn bring_up_lo() -> io::Result<()> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let res = unsafe { send_link_up_and_wait(fd) };
    unsafe { libc::close(fd) };
    res
}

unsafe fn send_link_up_and_wait(fd: libc::c_int) -> io::Result<()> {
    // Layout: nlmsghdr (16 bytes) + ifinfomsg (16 bytes) = 32 bytes total.
    //
    // nlmsghdr {
    //   __u32 nlmsg_len;   // 32
    //   __u16 nlmsg_type;  // RTM_NEWLINK = 16
    //   __u16 nlmsg_flags; // NLM_F_REQUEST | NLM_F_ACK = 0x05
    //   __u32 nlmsg_seq;   // 1
    //   __u32 nlmsg_pid;   // 0 (kernel chooses)
    // }
    // ifinfomsg {
    //   __u8  ifi_family;  // AF_UNSPEC = 0
    //   __u8  __ifi_pad;   // 0
    //   __u16 ifi_type;    // 0 (filled by kernel)
    //   __s32 ifi_index;   // 1 (lo)
    //   __u32 ifi_flags;   // IFF_UP = 1
    //   __u32 ifi_change;  // IFF_UP = 1 (mask)
    // }
    let mut req = [0u8; 32];
    let req_len = req.len() as u32;
    let iff_up: u32 = libc::IFF_UP as u32;
    let flags: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;

    req[0..4].copy_from_slice(&req_len.to_ne_bytes());
    req[4..6].copy_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    // pid stays 0
    // ifi_family, pad, ifi_type stay 0 (bytes 16..20)
    req[20..24].copy_from_slice(&1i32.to_ne_bytes());
    req[24..28].copy_from_slice(&iff_up.to_ne_bytes());
    req[28..32].copy_from_slice(&iff_up.to_ne_bytes());

    let sent = unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != req.len() {
        return Err(io::Error::other("short netlink send"));
    }

    // NLMSG_ERROR is the only response we expect (with NLM_F_ACK set).
    // Layout: nlmsghdr (16 bytes) + struct nlmsgerr { int error; nlmsghdr orig }.
    // We only care about bytes 0..20 -- the type at 4..6 and the errno at 16..20.
    let mut resp = [0u8; 1024];
    let n = unsafe { libc::recv(fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if (n as usize) < 20 {
        return Err(io::Error::other("truncated netlink ack"));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type != NLMSG_ERROR {
        return Err(io::Error::other("unexpected netlink response type"));
    }
    let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
    if errno != 0 {
        return Err(io::Error::from_raw_os_error(-errno));
    }
    Ok(())
}
