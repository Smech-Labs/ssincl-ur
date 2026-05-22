//! Spec validation: every defect that would make the launcher fail in a
//! confusing way has to surface as a typed error here, before launch.
//! Default-deny is structural -- the test for that is at the bottom of
//! this file: a freshly-constructed `SandboxSpec::deny_all` allows
//! nothing.

use std::path::PathBuf;
use std::time::Duration;

use pkg_sandbox::{
    BindMount, Error, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap,
};

fn root_uidmap() -> UidMap {
    UidMap {
        uid_ranges: vec![IdRange {
            inside: 0,
            outside: 1000,
            count: 1,
        }],
        gid_ranges: vec![IdRange {
            inside: 0,
            outside: 1000,
            count: 1,
        }],
    }
}

fn launchable() -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/work");
    s.uid_map = root_uidmap();
    s
}

#[test]
fn deny_all_validates_with_a_uid_map() {
    let spec = launchable();
    spec.validate().unwrap();
}

#[test]
fn deny_all_with_no_uid_map_is_rejected() {
    let spec = SandboxSpec::deny_all("/work");
    match spec.validate().unwrap_err() {
        Error::EmptyUidMap => {}
        other => panic!("expected EmptyUidMap, got {other:?}"),
    }
}

#[test]
fn working_dir_must_be_absolute() {
    let mut spec = launchable();
    spec.working_dir = PathBuf::from("relative/path");
    match spec.validate().unwrap_err() {
        Error::RelativePath(p) if p == PathBuf::from("relative/path") => {}
        other => panic!("expected RelativePath, got {other:?}"),
    }
}

#[test]
fn fs_allow_path_must_be_absolute() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new("usr/lib", FsAccess::RO));
    match spec.validate().unwrap_err() {
        Error::RelativePath(_) => {}
        other => panic!("expected RelativePath, got {other:?}"),
    }
}

#[test]
fn fs_allow_rejects_no_access_at_all() {
    // An FsRule with read=write=execute=false is a typo, not a feature.
    // Removing the entry is the right way to express "no access".
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new(
        "/usr",
        FsAccess {
            read: false,
            write: false,
            execute: false,
        },
    ));
    match spec.validate().unwrap_err() {
        Error::ConflictingFsAccess(p) if p == PathBuf::from("/usr") => {}
        other => panic!("expected ConflictingFsAccess, got {other:?}"),
    }
}

#[test]
fn fs_allow_rejects_duplicate_paths() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new("/usr", FsAccess::RO));
    spec.fs_allow.push(FsRule::new("/usr", FsAccess::RW));
    match spec.validate().unwrap_err() {
        Error::DuplicateFsRule(p) if p == PathBuf::from("/usr") => {}
        other => panic!("expected DuplicateFsRule, got {other:?}"),
    }
}

#[test]
fn nul_byte_in_path_is_rejected() {
    let mut spec = launchable();
    let bad: PathBuf = PathBuf::from(std::ffi::OsString::from("/usr\0evil"));
    spec.fs_allow.push(FsRule::new(bad, FsAccess::RO));
    match spec.validate().unwrap_err() {
        Error::NulInPath(_) => {}
        other => panic!("expected NulInPath, got {other:?}"),
    }
}

#[test]
fn empty_custom_syscall_allowlist_is_rejected() {
    let mut spec = launchable();
    spec.syscall_allow = SyscallProfile::Custom(Vec::new());
    match spec.validate().unwrap_err() {
        Error::EmptySyscallAllowlist => {}
        other => panic!("expected EmptySyscallAllowlist, got {other:?}"),
    }
}

#[test]
fn env_name_with_equals_is_rejected() {
    let mut spec = launchable();
    spec.env.push(("BAD=NAME".to_string(), "value".to_string()));
    match spec.validate().unwrap_err() {
        Error::InvalidEnvName(name) if name == "BAD=NAME" => {}
        other => panic!("expected InvalidEnvName, got {other:?}"),
    }
}

#[test]
fn empty_env_name_is_rejected() {
    let mut spec = launchable();
    spec.env.push((String::new(), "v".to_string()));
    match spec.validate().unwrap_err() {
        Error::InvalidEnvName(name) if name.is_empty() => {}
        other => panic!("expected InvalidEnvName, got {other:?}"),
    }
}

#[test]
fn env_value_with_nul_is_rejected() {
    let mut spec = launchable();
    spec.env.push(("X".to_string(), "a\0b".to_string()));
    match spec.validate().unwrap_err() {
        Error::InvalidEnvValue { name } if name == "X" => {}
        other => panic!("expected InvalidEnvValue, got {other:?}"),
    }
}

#[test]
fn duplicate_env_name_is_rejected() {
    let mut spec = launchable();
    spec.env.push(("PATH".to_string(), "/usr/bin".to_string()));
    spec.env.push(("PATH".to_string(), "/bin".to_string()));
    match spec.validate().unwrap_err() {
        Error::DuplicateEnvName(name) if name == "PATH" => {}
        other => panic!("expected DuplicateEnvName, got {other:?}"),
    }
}

#[test]
fn zero_timeout_is_rejected() {
    let mut spec = launchable();
    spec.timeout = Duration::from_secs(0);
    match spec.validate().unwrap_err() {
        Error::ZeroTimeout => {}
        other => panic!("expected ZeroTimeout, got {other:?}"),
    }
}

#[test]
fn overlapping_uid_ranges_are_rejected() {
    let mut spec = launchable();
    spec.uid_map.uid_ranges = vec![
        IdRange {
            inside: 0,
            outside: 1000,
            count: 100,
        },
        IdRange {
            inside: 50,
            outside: 2000,
            count: 100,
        },
    ];
    match spec.validate().unwrap_err() {
        Error::OverlappingUidMap => {}
        other => panic!("expected OverlappingUidMap, got {other:?}"),
    }
}

#[test]
fn adjacent_uid_ranges_are_accepted() {
    // The overlap check uses a_end > b.inside (and again a_end > b.outside),
    // where a_end = a.inside + a.count. Two ranges that meet edge-to-edge
    // (a_end == b.inside, and same for outside) are adjacent, not
    // overlapping; the open-interval semantics say a covers
    // [a.inside, a.inside+a.count) so a_end == b.inside is fine. Both halves
    // of the check (inside and outside) need to be exercised, otherwise a
    // mutation that flips one but not the other slips through.
    let mut spec = launchable();
    spec.uid_map.uid_ranges = vec![
        IdRange { inside: 0, outside: 1000, count: 100 },
        IdRange { inside: 100, outside: 1100, count: 100 },
    ];
    spec.uid_map.gid_ranges = vec![
        IdRange { inside: 0, outside: 1000, count: 50 },
        IdRange { inside: 50, outside: 1050, count: 50 },
    ];
    spec.validate().unwrap();
}

#[test]
fn uid_map_with_only_uid_ranges_validates() {
    // Half-empty UidMap (uid_ranges populated, gid_ranges empty) is
    // structurally fine -- the launcher may reject it at runtime but the
    // spec's EmptyUidMap guard fires only when BOTH are empty.
    let mut spec = launchable();
    spec.uid_map.gid_ranges = Vec::new();
    spec.validate().unwrap();
}

#[test]
fn fs_access_with_only_write_validates() {
    // is_anything_allowed must return true when ANY access bit is set,
    // not only when multiple bits are set. Single-bit FsAccess is unusual
    // but legal; the validator must accept it.
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new(
        "/tmp/wo",
        FsAccess { read: false, write: true, execute: false },
    ));
    spec.validate().unwrap();
}

#[test]
fn fs_access_with_only_execute_validates() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new(
        "/tmp/xo",
        FsAccess { read: false, write: false, execute: true },
    ));
    spec.validate().unwrap();
}

#[test]
fn overlapping_outside_uid_ranges_are_rejected() {
    let mut spec = launchable();
    spec.uid_map.uid_ranges = vec![
        IdRange {
            inside: 0,
            outside: 1000,
            count: 100,
        },
        IdRange {
            inside: 200,
            outside: 1050,
            count: 100,
        },
    ];
    match spec.validate().unwrap_err() {
        Error::OverlappingUidMap => {}
        other => panic!("expected OverlappingUidMap, got {other:?}"),
    }
}

#[test]
fn well_formed_full_spec_validates() {
    let spec = SandboxSpec {
        fs_allow: vec![
            FsRule::new("/usr", FsAccess::RX),
            FsRule::new("/tmp/work", FsAccess::RW),
        ],
        syscall_allow: SyscallProfile::Build,
        net: NetMode::Loopback,
        uid_map: root_uidmap(),
        working_dir: PathBuf::from("/tmp/work"),
        env: vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("HOME".to_string(), "/tmp/work".to_string()),
        ],
        timeout: Duration::from_secs(120),
        sysroot: None,
        bind_mounts: Vec::new(),
    };
    spec.validate().unwrap();
}

#[test]
fn deny_all_is_structurally_default_deny() {
    // Pin the security property: a spec built via deny_all has no
    // filesystem rules, no network, no env, and the most restrictive
    // syscall profile. Adding any of those is opt-in by the caller.
    let spec = SandboxSpec::deny_all("/work");
    assert!(spec.fs_allow.is_empty());
    assert_eq!(spec.net, NetMode::None);
    assert!(spec.env.is_empty());
    assert_eq!(spec.syscall_allow, SyscallProfile::Minimal);
}

#[test]
fn bind_mount_validate_accepts_canonical_build_mapping() {
    // The autobuilder uses one bind_mount: host work_root surfaced
    // at the in-namespace `/build`. Pin that this validates so a
    // future tightening doesn't accidentally reject it.
    let mut s = launchable();
    s.bind_mounts = vec![BindMount::new("/var/lib/urlinux/work/job/build-1", "/build")];
    s.validate().unwrap();
}

#[test]
fn bind_mount_validate_rejects_relative_source() {
    let mut s = launchable();
    s.bind_mounts = vec![BindMount::new("relative/source", "/build")];
    match s.validate().unwrap_err() {
        Error::RelativePath(p) => assert_eq!(p, PathBuf::from("relative/source")),
        other => panic!("expected RelativePath, got {other:?}"),
    }
}

#[test]
fn bind_mount_validate_rejects_relative_target() {
    let mut s = launchable();
    s.bind_mounts = vec![BindMount::new("/abs/source", "rel/target")];
    match s.validate().unwrap_err() {
        Error::RelativePath(p) => assert_eq!(p, PathBuf::from("rel/target")),
        other => panic!("expected RelativePath, got {other:?}"),
    }
}

#[test]
fn bind_mount_validate_rejects_duplicate_targets() {
    let mut s = launchable();
    s.bind_mounts = vec![
        BindMount::new("/host/a", "/build"),
        BindMount::new("/host/b", "/build"),
    ];
    match s.validate().unwrap_err() {
        Error::DuplicateBindMountTarget(p) => assert_eq!(p, PathBuf::from("/build")),
        other => panic!("expected DuplicateBindMountTarget, got {other:?}"),
    }
}

#[test]
fn bind_mount_validate_rejects_shadowing_sysroot_targets() {
    // Mounting host content at `/usr` or `/etc` would silently
    // collide with the sysroot bind. Surface that early.
    for shadow in ["/usr", "/etc"] {
        let mut s = launchable();
        s.bind_mounts = vec![BindMount::new("/host/anywhere", shadow)];
        match s.validate().unwrap_err() {
            Error::BindMountShadowsSysroot { target, sysroot_target } => {
                assert_eq!(target, PathBuf::from(shadow));
                assert_eq!(sysroot_target, PathBuf::from(shadow));
            }
            other => panic!("expected BindMountShadowsSysroot for {shadow}, got {other:?}"),
        }
    }
}

#[test]
fn deny_all_starts_with_empty_bind_mounts() {
    let spec = SandboxSpec::deny_all("/work");
    assert!(spec.bind_mounts.is_empty());
}

#[test]
fn fs_access_constants_match_their_intent() {
    assert!(FsAccess::RO.read && !FsAccess::RO.write && !FsAccess::RO.execute);
    assert!(FsAccess::RW.read && FsAccess::RW.write && !FsAccess::RW.execute);
    assert!(FsAccess::RX.read && !FsAccess::RX.write && FsAccess::RX.execute);
    assert!(FsAccess::RWX.read && FsAccess::RWX.write && FsAccess::RWX.execute);
}
