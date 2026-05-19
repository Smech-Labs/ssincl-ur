#![allow(unsafe_code)]

use pkg_sandbox::{IdRange, UidMap};

/// Map the operator's real uid/gid to namespace-root (uid 0).
///
/// **Use for `Install` only.** DESTDIR installs frequently set
/// setuid bits and non-default ownership via `install -o root -g
/// root -m 4755 ...`; Linux refuses `chown` from a non-root caller
/// (it would strip the setuid bit), so the install phase needs to
/// run as namespace-root for those `install` invocations to
/// succeed. Configure / Build / Check never need this -- use
/// [`current_user_identity`] for those phases instead.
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

/// Identity-map the operator's real uid/gid into the namespace:
/// inside-uid == outside-uid.
///
/// **Use for `Configure` / `Build` / `Check` / `Lua`.** These
/// phases don't perform privileged file-ownership operations, and
/// running them as namespace-root has real downsides: tools like
/// npm/yarn refuse to run as uid 0, some autotools macros switch
/// behavior under uid 0, and "permission denied" errors from
/// inside the sandbox become misleading. Identity mapping makes
/// the build see a regular user just like a developer's
/// workstation would.
pub fn current_user_identity() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange {
            inside: uid,
            outside: uid,
            count: 1,
        }],
        gid_ranges: vec![IdRange {
            inside: gid,
            outside: gid,
            count: 1,
        }],
    }
}
