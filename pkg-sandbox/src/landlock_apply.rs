//! Landlock filesystem isolation.
//!
//! Split across the fork boundary. `plan()` runs in the parent (allocation
//! is fine there) and turns `SandboxSpec.fs_allow` into raw landlock flag
//! values plus NUL-terminated path bytes. `apply()` runs in the child inside `pre_exec`, after userns setup
//! and pivot_root and before exec, and builds the ruleset with landlock
//! syscalls only -- no heap allocation, no locks, honoring run.rs's
//! async-signal-safety invariant. The path fds are opened in the child so
//! they resolve against the post-pivot mount namespace, not the host root.
//! Landlock restrictions are inherited across exec and across forks, so they
//! stick on the launched program and any of its descendants.
//!
//! Mapping `FsAccess { read, write, execute }` to landlock flags:
//!
//! - `read`    -> EXECUTE + READ_FILE + READ_DIR (execute rides along, so
//!   a build can run what it compiled into an RW tree)
//! - `write`   -> every other V3 right: WRITE_FILE, REMOVE_*, MAKE_*,
//!   REFER, TRUNCATE
//! - `execute` -> EXECUTE
//!
//! ABI is currently fixed at V3 (kernel 6.2+). `check_abi` refuses an older
//! kernel in the parent with a typed error; in the child, 5.13-6.1 would
//! fail `landlock_create_ruleset` with EINVAL on the V3 TRUNCATE bit, and a
//! kernel without landlock with ENOSYS or EOPNOTSUPP.

#![allow(unsafe_code)]

use crate::{FsAccess, FsRule};

const ABI_TARGET: libc::c_long = 3;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;

// include/uapi/linux/landlock.h; bits 0-12 are ABI v1, REFER v2, TRUNCATE v3.
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const ACCESS_FS_ALL_V3: u64 = (1 << 15) - 1;

const ACCESS_READ: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
const ACCESS_WRITE: u64 = ACCESS_FS_ALL_V3 & !ACCESS_READ;
/// Rights valid on a non-directory; the rest make landlock_add_rule EINVAL.
const ACCESS_FILE: u64 =
    ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// One resolved fs rule: a NUL-terminated path (opened in the child) and the
/// landlock access bitmask that path is granted.
pub struct PlannedRule {
    path: Vec<u8>,
    access: u64,
}

/// Everything the child needs to build the ruleset without allocating.
pub struct LandlockPlan {
    handled: u64,
    rules: Vec<PlannedRule>,
}

/// Parent-side: compute flag values and NUL-terminate paths. One planned
/// rule per `fs_allow` entry, in order, so a failing index names the path.
/// `SandboxSpec::validate` has already refused a rule with no access.
pub fn plan(rules: &[FsRule]) -> LandlockPlan {
    let rules = rules
        .iter()
        .map(|rule| PlannedRule {
            path: crate::run::nul_path(&rule.path),
            access: build_access(rule.access),
        })
        .collect();
    LandlockPlan {
        handled: ACCESS_FS_ALL_V3,
        rules,
    }
}

/// The running kernel's landlock ABI must be at least ABI_TARGET. Checked
/// in the parent so an old kernel gets a typed error, not a bare EINVAL.
pub fn check_abi() -> Result<(), crate::Error> {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let e = std::io::Error::last_os_error();
        return Err(crate::Error::LandlockUnsupported(format!(
            "landlock is not available: {e}"
        )));
    }
    if abi < ABI_TARGET {
        return Err(crate::Error::LandlockUnsupported(format!(
            "this kernel offers ABI v{abi}"
        )));
    }
    Ok(())
}

/// Child-side: build and enforce the ruleset with syscalls only. Runs even
/// when `plan.rules` is empty -- an empty ruleset is the default-deny that
/// makes exec of a non-allowed binary fail. `failed_rule` is left at the
/// index of the rule being added when an error returns.
pub fn apply(plan: &LandlockPlan, failed_rule: &mut u32) -> std::io::Result<()> {
    let attr = RulesetAttr {
        handled_access_fs: plan.handled,
        handled_access_net: 0,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0,
        )
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as libc::c_int;

    for (i, rule) in plan.rules.iter().enumerate() {
        *failed_rule = i as u32;
        let parent_fd = unsafe {
            libc::open(
                rule.path.as_ptr() as *const libc::c_char,
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if parent_fd < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(ruleset_fd) };
            return Err(e);
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(parent_fd, &mut st) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(parent_fd) };
            unsafe { libc::close(ruleset_fd) };
            return Err(e);
        }
        let mut access = rule.access;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            access &= ACCESS_FILE;
        }
        if access == 0 {
            unsafe { libc::close(parent_fd) };
            continue;
        }
        let pb = PathBeneathAttr {
            allowed_access: access,
            parent_fd,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &pb as *const PathBeneathAttr,
                0,
            )
        };
        let add_err = (rc != 0).then(std::io::Error::last_os_error);
        unsafe { libc::close(parent_fd) };
        if let Some(e) = add_err {
            unsafe { libc::close(ruleset_fd) };
            return Err(e);
        }
    }

    *failed_rule = u32::MAX;
    // restrict_self requires NO_NEW_PRIVS; the landlock crate set it for us
    // before, the raw path must set it explicitly.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        return Err(e);
    }
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0) };
    let restrict_err = (rc != 0).then(std::io::Error::last_os_error);
    unsafe { libc::close(ruleset_fd) };
    match restrict_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn build_access(access: FsAccess) -> u64 {
    let mut flags = 0;
    if access.read {
        flags |= ACCESS_READ;
    }
    if access.write {
        flags |= ACCESS_WRITE;
    }
    if access.execute {
        flags |= ACCESS_FS_EXECUTE;
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    // The masks the landlock crate (0.4.4, ABI::V3) produced before these
    // constants replaced it.
    #[test]
    fn access_masks_match_what_the_landlock_crate_gave() {
        assert_eq!(ACCESS_FS_ALL_V3, 0x7fff);
        assert_eq!(ACCESS_READ, 0xd);
        assert_eq!(ACCESS_WRITE, 0x7ff2);
        assert_eq!(ACCESS_FILE, 0x4007);
        assert_eq!(build_access(FsAccess::RX), 0xd);
        assert_eq!(build_access(FsAccess::RWX), 0x7fff);
    }
}
