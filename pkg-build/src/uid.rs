#![allow(unsafe_code)]

use pkg_sandbox::{IdRange, UidMap};

use crate::Error;

/// Map the operator's real uid/gid to namespace-root (uid 0),
/// **plus** the full subordinate range from `/etc/subuid` and
/// `/etc/subgid` so the install phase can resolve and chown to
/// any system uid the recipe's sysusers closure declares.
///
/// **Use for `Install` only.** DESTDIR installs frequently set
/// setuid bits and non-default ownership via `install -o root -g
/// root -m 4755 ...`; Linux refuses `chown` from a non-root caller
/// (it would strip the setuid bit), so the install phase needs to
/// run as namespace-root for those `install` invocations to
/// succeed. The subordinate range additionally lets `install -o
/// mail` (and friends) resolve to a real namespace uid; pkg-sandbox
/// invokes `newuidmap` / `newgidmap` to materialize the multi-
/// range map for this case.
///
/// Errors with [`Error::SubuidMissing`] / [`Error::SubgidMissing`]
/// when the host's `/etc/subuid` / `/etc/subgid` doesn't have an
/// entry for the operator. This is a hard requirement on the
/// build host -- see the urlinux project's host-setup notes.
/// Configure / Build / Check never need this -- use
/// [`current_user_identity`] for those phases instead.
pub fn current_user_to_root() -> Result<UidMap, Error> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let (sub_uid_start, sub_uid_count) = read_subid_for_self("/etc/subuid")
        .map_err(|reason| Error::SubuidMissing { reason })?;
    let (sub_gid_start, sub_gid_count) = read_subid_for_self("/etc/subgid")
        .map_err(|reason| Error::SubgidMissing { reason })?;
    Ok(UidMap {
        uid_ranges: vec![
            IdRange {
                inside: 0,
                outside: uid,
                count: 1,
            },
            IdRange {
                inside: 1,
                outside: sub_uid_start,
                count: sub_uid_count,
            },
        ],
        gid_ranges: vec![
            IdRange {
                inside: 0,
                outside: gid,
                count: 1,
            },
            IdRange {
                inside: 1,
                outside: sub_gid_start,
                count: sub_gid_count,
            },
        ],
    })
}

/// Read `/etc/subuid` or `/etc/subgid` and return `(start, count)`
/// for the calling user's first entry. Multiple entries per user
/// are allowed by shadow-utils but we use only the first; recipes
/// don't currently need more than 65 536 contiguous ids.
fn read_subid_for_self(path: &str) -> Result<(u32, u32), String> {
    let user = current_user_name().ok_or_else(|| "could not resolve user name".to_string())?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read {path}: {e}"))?;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(name) = parts.next() else { continue };
        if name != user {
            continue;
        }
        let Some(start_s) = parts.next() else { continue };
        let Some(count_s) = parts.next() else { continue };
        let start: u32 = start_s
            .parse()
            .map_err(|e| format!("parse start in {path}: {e}"))?;
        let count: u32 = count_s
            .parse()
            .map_err(|e| format!("parse count in {path}: {e}"))?;
        return Ok((start, count));
    }
    Err(format!("no entry for {user:?} in {path}"))
}

fn current_user_name() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        let name = (*pw).pw_name;
        if name.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr(name)
            .to_str()
            .ok()
            .map(|s| s.to_string())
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
