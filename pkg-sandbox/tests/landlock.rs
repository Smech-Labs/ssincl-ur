//! Real-kernel landlock tests. They verify the rule-effect contract:
//! a path NOT covered by an allow rule is unreachable inside the
//! sandbox, and a path covered by an allow rule is reachable per the
//! granted access mode (read / write / execute).
//!
//! Landlock requires kernel 5.13+ for ABI v1 and 6.2+ for the ABI v3
//! features we target. Tests probe via /usr/bin/unshare for userns and
//! by construction for landlock; if either is unavailable the test
//! prints a skip message rather than failing CI on hosts where the
//! property under test is unreachable.

use std::process::Command as StdCommand;
use std::time::Duration;

use pkg_sandbox::{
    Command, FsAccess, FsRule, IdRange, SandboxSpec, UidMap, spawn_command,
};

fn root_uidmap() -> UidMap {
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

fn basic_allow() -> Vec<FsRule> {
    // Enough for a dynamically-linked Fedora binary to exec and load
    // libc. Tests append additional rules onto this baseline.
    vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
    ]
}

fn launchable_with_allow(working_dir: &str, fs_allow: Vec<FsRule>) -> SandboxSpec {
    let mut s = SandboxSpec::deny_all(working_dir);
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.fs_allow = fs_allow;
    s
}

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

#[test]
fn read_outside_allow_is_denied() {
    skip_unless_userns!();
    // Basic allow does NOT include /etc beyond ld.so.cache; cat'ing
    // /etc/passwd must fail under landlock.
    let spec = launchable_with_allow("/", basic_allow());
    let cmd = Command::new("/usr/bin/cat").arg("/etc/passwd");
    let s = spawn_command(spec, cmd).unwrap();
    assert!(
        !s.success(),
        "cat /etc/passwd should be denied by landlock: {s:?}"
    );
}

#[test]
fn read_inside_allow_is_permitted() {
    skip_unless_userns!();
    // Add /etc to allow; cat /etc/passwd must now succeed.
    let mut allow = basic_allow();
    allow.push(FsRule::new("/etc", FsAccess::RO));
    let spec = launchable_with_allow("/", allow);
    let cmd = Command::new("/usr/bin/cat").arg("/etc/passwd");
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "cat /etc/passwd failed despite RO on /etc: {s:?}");
}

#[test]
fn write_to_read_only_path_is_denied() {
    skip_unless_userns!();
    let dir = std::env::temp_dir().join(format!(
        "pkg-sandbox-ro-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("victim");
    std::fs::write(&target, "original").unwrap();

    let mut allow = basic_allow();
    allow.push(FsRule::new(&dir, FsAccess::RO));
    let spec = launchable_with_allow("/", allow);

    // sh -c 'echo overwritten > <target>' truncates and writes.
    let cmd = Command::new("/usr/bin/sh")
        .arg("-c")
        .arg(format!("echo overwritten > {}", target.display()));
    let s = spawn_command(spec, cmd).unwrap();
    assert!(!s.success(), "write succeeded despite RO allow: {s:?}");

    let after = std::fs::read_to_string(&target).unwrap();
    assert_eq!(after, "original", "file content was modified: {after:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_to_rw_path_is_permitted() {
    skip_unless_userns!();
    let dir = std::env::temp_dir().join(format!(
        "pkg-sandbox-rw-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut allow = basic_allow();
    allow.push(FsRule::new(&dir, FsAccess::RW));
    let spec = launchable_with_allow("/", allow);

    let target = dir.join("note.txt");
    let cmd = Command::new("/usr/bin/sh")
        .arg("-c")
        .arg(format!("echo hello > {}", target.display()));
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "write to RW path failed: {s:?}");

    let after = std::fs::read_to_string(&target).unwrap();
    assert_eq!(after.trim(), "hello");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_outside_allow_cannot_be_exec() {
    skip_unless_userns!();
    // A shell exists at /usr/bin/sh under our basic_allow; copy it to
    // /tmp and try to exec from there with NO allow on /tmp -- landlock
    // must deny the exec.
    let dir = std::env::temp_dir().join(format!(
        "pkg-sandbox-exec-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("sh-copy");
    std::fs::copy("/usr/bin/sh", &copy).unwrap();
    let mut perms = std::fs::metadata(&copy).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o755);
    std::fs::set_permissions(&copy, perms).unwrap();

    // basic_allow grants /usr but not the temp dir.
    let spec = launchable_with_allow("/", basic_allow());
    let cmd = Command::new(&copy).arg("-c").arg("exit 0");
    let result = spawn_command(spec, cmd);
    match result {
        Err(_) => {} // exec denied at spawn time
        Ok(s) if !s.success() => {} // exec ran but child errored on missing libs etc.
        Ok(s) => panic!("binary outside allow was exec'd successfully: {s:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_only_file_rule_only_grants_that_one_file() {
    skip_unless_userns!();
    // Single-file rule for /etc/ld.so.cache; cat /etc/ld.so.cache works,
    // but cat /etc/passwd does not, even though both live in /etc.
    let spec = launchable_with_allow("/", basic_allow());
    let ok = Command::new("/usr/bin/cat").arg("/etc/ld.so.cache");
    let s = spawn_command(spec, ok).unwrap();
    assert!(s.success(), "cat /etc/ld.so.cache failed: {s:?}");

    let spec = launchable_with_allow("/", basic_allow());
    let denied = Command::new("/usr/bin/cat").arg("/etc/passwd");
    let s = spawn_command(spec, denied).unwrap();
    assert!(!s.success(), "/etc/passwd readable via single-file allow leak: {s:?}");
}

#[test]
fn rules_apply_to_descendants_of_a_directory() {
    skip_unless_userns!();
    // Confirm PathBeneath: an allow on /usr also covers /usr/bin/cat,
    // /usr/lib64/libc.so.6, etc. -- verified transitively by the fact
    // that any of these tests exec at all, but pin it explicitly here.
    let spec = launchable_with_allow("/", basic_allow());
    let cmd = Command::new("/usr/bin/cat").arg("/usr/lib/os-release");
    let s = spawn_command(spec, cmd).unwrap();
    assert!(
        s.success(),
        "cat /usr/lib/os-release failed despite /usr in RX allow: {s:?}"
    );
}

#[test]
fn empty_allow_makes_exec_unreachable() {
    skip_unless_userns!();
    // No fs_allow at all -> default-deny; exec must fail because the
    // binary's path is not landlock-allowed.
    let mut spec = SandboxSpec::deny_all("/");
    spec.uid_map = root_uidmap();
    spec.timeout = Duration::from_secs(5);
    let cmd = Command::new("/usr/bin/cat").arg("/etc/ld.so.cache");
    let result = spawn_command(spec, cmd);
    match result {
        Err(_) => {}
        Ok(s) if !s.success() => {}
        Ok(s) => panic!("exec succeeded with empty fs_allow: {s:?}"),
    }
}

#[test]
fn newly_created_file_in_rw_allow_inherits_landlock_on_write_path() {
    skip_unless_userns!();
    let dir = std::env::temp_dir().join(format!(
        "pkg-sandbox-mkfile-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut allow = basic_allow();
    allow.push(FsRule::new(&dir, FsAccess::RW));
    let spec = launchable_with_allow("/", allow);

    // Create a brand-new file in the RW dir.
    let cmd = Command::new("/usr/bin/sh")
        .arg("-c")
        .arg(format!("touch {}/created", dir.display()));
    let s = spawn_command(spec, cmd).unwrap();
    assert!(s.success(), "touch in RW dir failed: {s:?}");
    assert!(dir.join("created").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

