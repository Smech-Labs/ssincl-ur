#![allow(unsafe_code)]

use pkg_sandbox::{IdRange, UidMap};

use crate::Error;

/// The uid every non-install phase runs as inside the sandbox, whoever builds.
/// Above the system range sysusers allocates from, so it never collides with
/// an account the floor declares.
pub const BUILD_UID: u32 = 1000;
pub const BUILD_GID: u32 = 1000;
pub const BUILD_USER: &str = "build-operator";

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
/// build host -- see the Ur Project's host-setup notes.
/// Configure / Build / Check never need this -- use
/// [`current_user_identity`] for those phases instead.
pub fn current_user_to_root() -> Result<UidMap, Error> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let user = current_user_name();
    let subuid = read_subid("/etc/subuid", user.as_deref(), uid);
    let subgid = read_subid("/etc/subgid", user.as_deref(), uid);
    let fix = || {
        let mut cmds = Vec::new();
        for (path, res) in [("/etc/subuid", &subuid), ("/etc/subgid", &subgid)] {
            if res.is_err() {
                cmds.push(subid_fix(path, user.as_deref(), uid));
            }
        }
        cmds.join(" && ")
    };
    let (sub_uid_start, sub_uid_count) = subuid
        .clone()
        .map_err(|reason| Error::SubuidMissing { reason, fix: fix() })?;
    let (sub_gid_start, sub_gid_count) = subgid
        .clone()
        .map_err(|reason| Error::SubgidMissing { reason, fix: fix() })?;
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
/// for the calling user's first entry, keyed by name or numeric uid.
#[cfg(test)]
fn read_subid_for_self(path: &str) -> Result<(u32, u32), String> {
    let uid = unsafe { libc::getuid() };
    read_subid(path, current_user_name().as_deref(), uid)
}

fn read_subid(path: &str, user: Option<&str>, uid: u32) -> Result<(u32, u32), String> {
    let uid_key = uid.to_string();
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read {path}: {e}"))?;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(name) = parts.next() else { continue };
        if name != uid_key && Some(name) != user {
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
        if count == 0 {
            return Err(format!("zero-length range for {name:?} in {path}"));
        }
        return Ok((start, count));
    }
    let who = user.map_or_else(|| format!("uid {uid}"), |u| format!("{u:?} (uid {uid})"));
    Err(format!("no entry for {who} in {path}"))
}

const SUBID_FLOOR: u64 = 100_000;
const SUBID_COUNT: u64 = 65_536;

/// The exact command that gives the caller a range in `path`, placed
/// after every range already allocated there so nothing overlaps.
fn subid_fix(path: &str, user: Option<&str>, uid: u32) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let uid_key = uid.to_string();
    let mut start = SUBID_FLOOR;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let name = parts.next().unwrap_or_default();
        if name == uid_key || Some(name) == user {
            return format!("repair the malformed entry for {name:?} in {path}");
        }
        let start_n = parts.next().and_then(|s| s.parse::<u64>().ok());
        let count_n = parts.next().and_then(|s| s.parse::<u64>().ok());
        if let (Some(s), Some(c)) = (start_n, count_n) {
            start = start.max(s + c);
        }
    }
    let key = user.map_or(uid_key, str::to_string);
    format!("run: echo '{key}:{start}:{SUBID_COUNT}' | sudo tee -a {path}")
}

fn current_user_name() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let mut buf = vec![0u8; 4096];
    loop {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut result)
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        return unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()
            .map(|s| s.to_string());
    }
}

/// Map the operator's real uid/gid to the fixed [`BUILD_UID`]/[`BUILD_GID`].
///
/// The inside id is a constant, not the caller's own: anything a build embeds
/// from `id -u` or `getpwuid` must not depend on which account ran it, or a
/// rebuild by a different user diverges from the dispatcher's.
///
/// **Use for `Configure` / `Build` / `Check` / `Lua`.** These
/// phases don't perform privileged file-ownership operations, and
/// running them as namespace-root has real downsides: tools like
/// npm/yarn refuse to run as uid 0, some autotools macros switch
/// behavior under uid 0, and "permission denied" errors from
/// inside the sandbox become misleading. The build sees a regular
/// user, the same one on every host.
pub fn current_user_identity() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange {
            inside: BUILD_UID,
            outside: uid,
            count: 1,
        }],
        gid_ranges: vec![IdRange {
            inside: BUILD_GID,
            outside: gid,
            count: 1,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn subid_file(body: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("subid");
        std::fs::write(&path, body).unwrap();
        let path = path.to_str().unwrap().to_string();
        (dir, path)
    }

    #[test]
    fn read_subid_for_self_parses_first_matching_entry() {
        let Some(user) = current_user_name() else {
            eprintln!("skipping: current user has no passwd name");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("subid");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "someoneelse:1:2").unwrap();
        writeln!(f, "{user}:100000:65536").unwrap();
        writeln!(f, "{user}:900000:1000").unwrap();
        drop(f);
        assert_eq!(
            read_subid_for_self(path.to_str().unwrap()).unwrap(),
            (100000, 65536)
        );
    }

    #[test]
    fn read_subid_matches_numeric_uid_key() {
        let (_d, path) = subid_file("other:1:2\n1000:200000:65536\n");
        assert_eq!(read_subid(&path, Some("alice"), 1000).unwrap(), (200000, 65536));
        assert_eq!(read_subid(&path, None, 1000).unwrap(), (200000, 65536));
    }

    #[test]
    fn read_subid_matches_name_key() {
        let (_d, path) = subid_file("bob:1:2\nalice:300000:10\n");
        assert_eq!(read_subid(&path, Some("alice"), 1000).unwrap(), (300000, 10));
    }

    #[test]
    fn read_subid_rejects_zero_count() {
        let (_d, path) = subid_file("alice:100000:0\n");
        let err = read_subid(&path, Some("alice"), 1000).unwrap_err();
        assert!(err.contains("zero-length"), "got {err}");
    }

    #[test]
    fn read_subid_errors_on_unparseable_start() {
        let (_d, path) = subid_file("alice:x:65536\n");
        let err = read_subid(&path, Some("alice"), 1000).unwrap_err();
        assert!(err.contains("parse start"), "got {err}");
    }

    #[test]
    fn read_subid_skips_truncated_lines() {
        let (_d, path) = subid_file("alice\nalice:5\nalice:7:8\n");
        assert_eq!(read_subid(&path, Some("alice"), 1000).unwrap(), (7, 8));
    }

    #[test]
    fn read_subid_errors_on_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent");
        let err = read_subid(path.to_str().unwrap(), Some("alice"), 1000).unwrap_err();
        assert!(err.starts_with("read "), "got {err}");
    }

    #[test]
    fn read_subid_error_names_uid_without_user() {
        let (_d, path) = subid_file("bob:1:2\n");
        let err = read_subid(&path, None, 4242).unwrap_err();
        assert!(err.contains("uid 4242"), "got {err}");
    }

    #[test]
    fn read_subid_for_self_errors_when_user_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("subid");
        std::fs::write(&path, b"otheruser:1:2\n").unwrap();
        let err = read_subid_for_self(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("no entry"), "got {err}");
    }

    #[test]
    fn read_subid_for_self_errors_on_unparseable_count() {
        let Some(user) = current_user_name() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("subid");
        std::fs::write(&path, format!("{user}:100000:notanum\n")).unwrap();
        let err = read_subid_for_self(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("parse count"), "got {err}");
    }

    #[test]
    fn subid_fix_appends_after_the_highest_range() {
        let (_d, path) = subid_file("dispatch:100000:65536\nother:300000:10\n");
        assert_eq!(
            subid_fix(&path, Some("sofar"), 1000),
            format!("run: echo 'sofar:300010:65536' | sudo tee -a {path}")
        );
    }

    #[test]
    fn subid_fix_starts_at_the_floor_for_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent");
        let path = path.to_str().unwrap();
        assert_eq!(
            subid_fix(path, None, 4242),
            format!("run: echo '4242:100000:65536' | sudo tee -a {path}")
        );
    }

    #[test]
    fn subid_fix_never_appends_over_a_malformed_own_entry() {
        let (_d, path) = subid_file("alice:x:1\n");
        let fix = subid_fix(&path, Some("alice"), 1000);
        assert!(fix.starts_with("repair the malformed entry"), "got {fix}");
    }

    #[test]
    fn current_user_identity_maps_self_to_the_fixed_build_ids() {
        let m = current_user_identity();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert_eq!(m.uid_ranges.len(), 1);
        assert_eq!(m.uid_ranges[0].inside, BUILD_UID);
        assert_eq!(m.gid_ranges[0].inside, BUILD_GID);
        assert_eq!(m.gid_ranges[0].outside, gid);
        assert_eq!(m.uid_ranges[0].outside, uid);
        assert_eq!(m.uid_ranges[0].count, 1);
    }
}
