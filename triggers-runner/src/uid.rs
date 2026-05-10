//! Build a single-range uid/gid map that maps the current outside id to
//! 0 inside the userns. This is the only mapping shape the unprivileged
//! `pkg-sandbox` launcher accepts in this slice; running as root, it
//! reduces to an identity map (outside=0 -> inside=0).

#![allow(unsafe_code)]

use pkg_sandbox::{IdRange, UidMap};

pub fn current_user_to_root() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange {
            inside: 0,
            outside: uid,
            count: 1,
        }],
        gid_ranges: vec![IdRange {
            inside: 0,
            outside: gid,
            count: 1,
        }],
    }
}
