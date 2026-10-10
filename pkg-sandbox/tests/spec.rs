//! Spec validation: every defect that would make the launcher fail in a
//! confusing way has to surface as a typed error here, before launch.
//! Default-deny is structural -- the test for that is at the bottom of
//! this file: a freshly-constructed `SandboxSpec::deny_all` allows
//! nothing.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pkg_sandbox::{
    Error, FsAccess, FsRule, IdRange, KernelIdentity, NetMode, SandboxSpec, SeccompDenyAction,
    SyscallProfile, UidMap,
};

#[macro_use]
mod common;
use common::root_uidmap;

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
        Error::RelativePath {
            field: "working_dir",
            path,
        } if path == Path::new("relative/path") => {}
        other => panic!("expected RelativePath, got {other:?}"),
    }
}

#[test]
fn fs_allow_path_must_be_absolute() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new("usr/lib", FsAccess::RO));
    match spec.validate().unwrap_err() {
        Error::RelativePath {
            field: "fs_allow.path",
            ..
        } => {}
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
        Error::ConflictingFsAccess(p) if p == Path::new("/usr") => {}
        other => panic!("expected ConflictingFsAccess, got {other:?}"),
    }
}

#[test]
fn fs_allow_rejects_duplicate_paths() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new("/usr", FsAccess::RO));
    spec.fs_allow.push(FsRule::new("/usr", FsAccess::RW));
    match spec.validate().unwrap_err() {
        Error::DuplicateFsRule(p) if p == Path::new("/usr") => {}
        other => panic!("expected DuplicateFsRule, got {other:?}"),
    }
}

#[test]
fn nul_byte_in_path_is_rejected() {
    let mut spec = launchable();
    let bad: PathBuf = PathBuf::from(std::ffi::OsString::from("/usr\0evil"));
    spec.fs_allow.push(FsRule::new(bad, FsAccess::RO));
    match spec.validate().unwrap_err() {
        Error::NulInPath {
            field: "fs_allow.path",
            ..
        } => {}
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
        IdRange {
            inside: 0,
            outside: 1000,
            count: 100,
        },
        IdRange {
            inside: 100,
            outside: 1100,
            count: 100,
        },
    ];
    spec.uid_map.gid_ranges = vec![
        IdRange {
            inside: 0,
            outside: 1000,
            count: 50,
        },
        IdRange {
            inside: 50,
            outside: 1050,
            count: 50,
        },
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
        FsAccess {
            read: false,
            write: true,
            execute: false,
        },
    ));
    spec.validate().unwrap();
}

#[test]
fn fs_access_with_only_execute_validates() {
    let mut spec = launchable();
    spec.fs_allow.push(FsRule::new(
        "/tmp/xo",
        FsAccess {
            read: false,
            write: false,
            execute: true,
        },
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
        seccomp_deny_action: SeccompDenyAction::Fatal,
        net: NetMode::Loopback,
        uid_map: root_uidmap(),
        working_dir: PathBuf::from("/tmp/work"),
        env: vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("HOME".to_string(), "/tmp/work".to_string()),
        ],
        timeout: Duration::from_secs(120),
        hostname: None,
        kernel: None,
        sysroot: None,
        sysroot_binds: None,
        work_dir: None,
        scratch_base: None,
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
#[allow(clippy::assertions_on_constants)]
fn fs_access_constants_match_their_intent() {
    assert!(FsAccess::RO.read && !FsAccess::RO.write && !FsAccess::RO.execute);
    assert!(FsAccess::RW.read && FsAccess::RW.write && !FsAccess::RW.execute);
    assert!(FsAccess::RX.read && !FsAccess::RX.write && FsAccess::RX.execute);
    assert!(FsAccess::RWX.read && FsAccess::RWX.write && FsAccess::RWX.execute);
}

// sysroot_binds names subdirectories, not paths: an entry with a
// separator would compose a bind target the launcher never intended.
#[test]
fn sysroot_binds_must_be_single_components() {
    let mut spec = SandboxSpec::deny_all("/");
    spec.uid_map = UidMap {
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
    };
    spec.sysroot = Some(std::path::PathBuf::from("/stage"));

    for bad in ["usr/share", "../etc", "..", "", "/usr"] {
        spec.sysroot_binds = Some(vec![bad.to_string()]);
        assert!(
            matches!(spec.validate(), Err(Error::InvalidSysrootBind(_))),
            "expected rejection for {bad:?}"
        );
    }

    spec.sysroot_binds = Some(Vec::new());
    assert!(matches!(spec.validate(), Err(Error::EmptySysrootBinds)));

    spec.sysroot_binds = Some(vec!["usr".into(), "etc".into(), "var".into()]);
    assert!(spec.validate().is_ok());
}

#[test]
fn a_path_error_names_the_field_it_came_from() {
    let mut spec = launchable();
    spec.scratch_base = Some(PathBuf::from("cache/sandbox"));
    let msg = spec.validate().unwrap_err().to_string();
    assert!(
        msg.contains("scratch_base") && msg.contains("cache/sandbox"),
        "{msg}"
    );
}

#[test]
fn sysroot_binds_are_refused_under_a_pivot() {
    // The pivot binds only the sysroot's usr and etc; var and run would
    // silently fall into the throwaway tmpfs root.
    let mut spec = launchable();
    spec.sysroot = Some(PathBuf::from("/stage"));
    spec.sysroot_binds = Some(vec!["usr".into(), "var".into()]);
    spec.validate().unwrap();
    spec.work_dir = Some(PathBuf::from("/work"));
    assert!(matches!(
        spec.validate().unwrap_err(),
        Error::SysrootBindsWithPivot
    ));
}

#[test]
fn a_hostname_the_kernel_would_refuse_is_rejected() {
    for bad in ["", "a\0b", &"h".repeat(65)] {
        let mut spec = launchable();
        spec.hostname = Some(bad.to_string());
        assert!(
            matches!(spec.validate().unwrap_err(), Error::InvalidHostname(_)),
            "{bad:?}"
        );
    }
    let mut spec = launchable();
    spec.hostname = Some("h".repeat(64));
    spec.validate().unwrap();
}

#[test]
fn a_kernel_identity_that_does_not_fit_utsname_is_rejected() {
    let ok = || KernelIdentity {
        release: "7.0.0".into(),
        version: "#1".into(),
    };
    for (field, bad) in [
        ("release", ""),
        ("version", "a\0b"),
        ("release", &"r".repeat(65)[..]),
    ] {
        let mut k = ok();
        if field == "release" {
            k.release = bad.to_string();
        } else {
            k.version = bad.to_string();
        }
        let mut spec = launchable();
        spec.kernel = Some(k);
        match spec.validate().unwrap_err() {
            Error::InvalidKernelIdentity { field: f, .. } => assert_eq!(f, field, "{bad:?}"),
            e => panic!("{bad:?}: {e:?}"),
        }
    }
    let mut spec = launchable();
    spec.kernel = Some(KernelIdentity {
        release: "r".repeat(64),
        version: "v".repeat(64),
    });
    spec.validate().unwrap();
}

#[test]
fn an_empty_or_wrapping_id_range_is_rejected() {
    let cases = [
        IdRange {
            inside: 0,
            outside: 100_000,
            count: 0,
        },
        IdRange {
            inside: u32::MAX - 1,
            outside: 100_000,
            count: 10,
        },
        IdRange {
            inside: 0,
            outside: u32::MAX - 1,
            count: 10,
        },
    ];
    for r in cases {
        let mut spec = launchable();
        spec.uid_map.uid_ranges = vec![r];
        assert!(
            matches!(spec.validate().unwrap_err(), Error::InvalidIdRange { .. }),
            "{r:?}"
        );
    }
}

#[test]
fn seccomp_deny_action_round_trips_through_its_name() {
    for a in [
        SeccompDenyAction::Fatal,
        SeccompDenyAction::SoftGap,
        SeccompDenyAction::Errno,
    ] {
        assert_eq!(a.to_string().parse::<SeccompDenyAction>().unwrap(), a);
    }
    assert!(matches!(
        "kill".parse::<SeccompDenyAction>(),
        Err(Error::InvalidSeccompDenyAction(s)) if s == "kill"
    ));
}
