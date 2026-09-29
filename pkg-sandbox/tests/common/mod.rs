#![allow(dead_code)]

use std::process::{Command as StdCommand, Stdio};

use pkg_sandbox::{IdRange, UidMap};

pub fn root_uidmap() -> UidMap {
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

pub fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[allow(unused_macros)]
macro_rules! skip_unless_userns {
    () => {
        if !common::userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

pub fn newuidmap_present() -> bool {
    std::path::Path::new("/usr/bin/newuidmap").is_file()
        && std::path::Path::new("/usr/bin/newgidmap").is_file()
}

fn current_user_name() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[2] == uid.to_string() {
            return Some(f[0].to_string());
        }
    }
    None
}

// shadow-utils accepts either the user name or the numeric id in the
// first field.
fn read_first_subid(path: &str, id: u32, name: Option<&str>) -> Option<(u32, u32)> {
    for line in std::fs::read_to_string(path).ok()?.lines() {
        let mut it = line.split(':');
        let who = it.next()?;
        let start: u32 = it.next()?.parse().ok()?;
        let count: u32 = it.next()?.parse().ok()?;
        if who == id.to_string() || Some(who) == name {
            return Some((start, count));
        }
    }
    None
}

/// Two-range uid/gid map mirroring the production build sandbox (uid->0
/// plus a subuid range). `None` when newuidmap/newgidmap are missing or
/// this host has no subuid/subgid entry for the current user.
pub fn multi_range_uidmap() -> Option<UidMap> {
    if !newuidmap_present() {
        return None;
    }
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = current_user_name();
    let (su_start, su_count) = read_first_subid("/etc/subuid", uid, name.as_deref())?;
    let (sg_start, sg_count) = read_first_subid("/etc/subgid", gid, name.as_deref())?;
    Some(UidMap {
        uid_ranges: vec![
            IdRange {
                inside: 0,
                outside: uid,
                count: 1,
            },
            IdRange {
                inside: 1,
                outside: su_start,
                count: su_count,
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
                outside: sg_start,
                count: sg_count,
            },
        ],
    })
}
