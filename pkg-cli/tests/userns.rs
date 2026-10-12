//! `enter` and `private_mounts` in a process of their own. libtest runs every
//! test on a spawned thread and unshare(CLONE_NEWUSER) refuses a
//! multi-threaded process, so this binary has no harness.

use std::os::unix::fs::MetadataExt;

use pkg_cli::common::userns::{enter, private_mounts, Entered};

fn main() {
    let proc_self = std::fs::metadata("/proc/self").expect("stat /proc/self");
    let (uid, gid) = (proc_self.uid(), proc_self.gid());
    if uid == 0 {
        println!("userns: skipped, already root");
        return;
    }
    let disabled = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .is_ok_and(|s| s.trim() == "0")
        || !std::process::Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .is_ok_and(|s| s.success());
    if disabled {
        let e = enter().expect_err("user namespaces are off here").to_string();
        assert!(e.contains("user.max_user_namespaces"), "{e}");
        println!("userns: unavailable, and enter says so");
        return;
    }

    let entered = enter().expect("enter");
    assert!(rustix::process::geteuid().is_root(), "unshared but not mapped to root");
    let map = |f: &str| {
        let s = std::fs::read_to_string(format!("/proc/self/{f}")).unwrap();
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("owned");
    std::fs::write(&file, b"").unwrap();
    std::os::unix::fs::chown(&file, Some(0), Some(0)).expect("chown to uid 0");
    match entered {
        // wall and write are setgid tty, gid 5.
        Entered::NewNamespace => {
            assert!(map("uid_map").starts_with(&format!("0 {uid} 1 1 ")), "{}", map("uid_map"));
            assert!(map("gid_map").starts_with(&format!("0 {gid} 1 1 ")), "{}", map("gid_map"));
            std::os::unix::fs::chown(&file, Some(0), Some(5)).expect("chown to gid 5");
            println!("userns: subordinate ids mapped");
        }
        Entered::RootOnly(why) => {
            assert_eq!(map("uid_map"), format!("0 {uid} 1"));
            assert_eq!(map("gid_map"), format!("0 {gid} 1"));
            assert_eq!(map("setgroups"), "deny");
            println!("userns: uid 0 alone, because {why}");
        }
        Entered::AlreadyRoot => panic!("not root before, so not already root"),
    }

    private_mounts().expect("private mounts");
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = mountinfo
        .lines()
        .find(|l| l.split(' ').nth(4) == Some("/"))
        .expect("a / mount");
    // Private, not merely a slave: nothing propagates in either direction.
    assert!(!root.contains("shared:") && !root.contains("master:"), "/ still propagates: {root}");
    println!("userns: mapped to uid 0, mounts private");
}
