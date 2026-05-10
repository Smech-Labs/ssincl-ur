//! Landlock filesystem isolation.
//!
//! Builds a landlock ruleset from `SandboxSpec.fs_allow` and applies it to
//! the current process inside `pre_exec`, after userns setup and before
//! exec. Landlock restrictions are inherited across exec and across forks,
//! so they stick on the launched program and any of its descendants.
//!
//! Mapping `FsAccess { read, write, execute }` to landlock flags:
//!
//! - `read`    -> `AccessFs::from_read(abi)`   (READ_FILE + READ_DIR)
//! - `write`   -> `AccessFs::from_write(abi)`  (WRITE_FILE + REMOVE_* +
//!                                              MAKE_REG + MAKE_DIR +
//!                                              MAKE_SYM + TRUNCATE on V3)
//! - `execute` -> `AccessFs::Execute`
//!
//! ABI is currently fixed at V3 (kernel 6.2+). Older kernels return
//! `RulesetStatus::NotEnforced`, which we surface as a typed error rather
//! than silently letting the launcher run unsandboxed.

#![allow(unsafe_code)]

use landlock::{
    ABI, Access, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};

use crate::{FsAccess, FsRule};

const ABI_TARGET: ABI = ABI::V3;

pub fn apply(rules: &[FsRule]) -> std::io::Result<()> {
    let access_all = AccessFs::from_all(ABI_TARGET);

    let mut created = Ruleset::default()
        .handle_access(access_all)
        .map_err(io)?
        .create()
        .map_err(io)?;

    for rule in rules {
        let access = build_access(rule.access);
        if access.is_empty() {
            continue;
        }
        let path_fd = PathFd::new(&rule.path).map_err(io)?;
        created = created
            .add_rule(PathBeneath::new(path_fd, access))
            .map_err(io)?;
    }

    let status = created.restrict_self().map_err(io)?;
    match status.ruleset {
        RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => Ok(()),
        RulesetStatus::NotEnforced => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "landlock not enforced (kernel does not support landlock ABI v1+)",
        )),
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

fn io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}
