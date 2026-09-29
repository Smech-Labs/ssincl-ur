//! Landlock filesystem isolation.
//!
//! Split across the fork boundary. `plan()` runs in the parent (allocation
//! is fine there) and turns `SandboxSpec.fs_allow` into raw landlock flag
//! values plus NUL-terminated path bytes; the flag values come from the
//! `landlock` crate so the security-relevant mapping stays audited in one
//! place. `apply()` runs in the child inside `pre_exec`, after userns setup
//! and pivot_root and before exec, and builds the ruleset with landlock
//! syscalls only -- no heap allocation, no locks, honoring run.rs's
//! async-signal-safety invariant. The path fds are opened in the child so
//! they resolve against the post-pivot mount namespace, not the host root.
//! Landlock restrictions are inherited across exec and across forks, so they
//! stick on the launched program and any of its descendants.
//!
//! Mapping `FsAccess { read, write, execute }` to landlock flags:
//!
//! - `read`    -> `AccessFs::from_read(abi)`   (READ_FILE + READ_DIR)
//! - `write`   -> `AccessFs::from_write(abi)`  (WRITE_FILE + REMOVE_* +
//!   MAKE_REG + MAKE_DIR + MAKE_SYM + TRUNCATE on V3)
//! - `execute` -> `AccessFs::Execute`
//!
//! ABI is currently fixed at V3 (kernel 6.2+). `check_abi` refuses an older
//! kernel in the parent with a typed error; in the child, 5.13-6.1 would
//! fail `landlock_create_ruleset` with EINVAL on the V3 TRUNCATE bit, and a
//! kernel without landlock with ENOSYS or EOPNOTSUPP.

#![allow(unsafe_code)]

use std::os::unix::ffi::OsStrExt;

use landlock::{ABI, Access, AccessFs, BitFlags};

use crate::{FsAccess, FsRule};

const ABI_TARGET: ABI = ABI::V3;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;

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
    /// Access rights valid on a non-directory. Directory-only rights on a
    /// regular file make `landlock_add_rule` return EINVAL, so the child
    /// masks a file rule's access down to this before adding it -- matching
    /// the landlock crate's ACCESS_FILE reduction.
    file_mask: u64,
    rules: Vec<PlannedRule>,
}

/// Parent-side: compute flag values and NUL-terminate paths. One planned
/// rule per `fs_allow` entry, in order, so a failing index names the path.
/// `SandboxSpec::validate` has already refused a rule with no access.
pub fn plan(rules: &[FsRule]) -> LandlockPlan {
    let handled = AccessFs::from_all(ABI_TARGET).bits();
    let file_mask = AccessFs::from_file(ABI_TARGET).bits();
    let mut planned = Vec::new();
    for rule in rules {
        let access = build_access(rule.access);
        let mut path = rule.path.as_os_str().as_bytes().to_vec();
        path.push(0);
        planned.push(PlannedRule { path, access: access.bits() });
    }
    LandlockPlan { handled, file_mask, rules: planned }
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
        return Err(crate::Error::LandlockUnsupported(format!("landlock is not available: {e}")));
    }
    if abi < 3 {
        return Err(crate::Error::LandlockUnsupported(format!("this kernel offers ABI v{abi}")));
    }
    Ok(())
}

/// Child-side: build and enforce the ruleset with syscalls only. Runs even
/// when `plan.rules` is empty -- an empty ruleset is the default-deny that
/// makes exec of a non-allowed binary fail. `failed_rule` is left at the
/// index of the rule being added when an error returns.
pub fn apply(plan: &LandlockPlan, failed_rule: &mut u32) -> std::io::Result<()> {
    let attr = RulesetAttr { handled_access_fs: plan.handled, handled_access_net: 0 };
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
        let parent_fd =
            unsafe { libc::open(rule.path.as_ptr() as *const libc::c_char, libc::O_PATH | libc::O_CLOEXEC) };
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
            access &= plan.file_mask;
        }
        if access == 0 {
            unsafe { libc::close(parent_fd) };
            continue;
        }
        let pb = PathBeneathAttr { allowed_access: access, parent_fd };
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

fn build_access(access: FsAccess) -> BitFlags<AccessFs> {
    let mut flags: BitFlags<AccessFs> = BitFlags::empty();
    if access.read {
        flags |= AccessFs::from_read(ABI_TARGET);
    }
    if access.write {
        flags |= AccessFs::from_write(ABI_TARGET);
    }
    if access.execute {
        flags |= BitFlags::from(AccessFs::Execute);
    }
    flags
}
