//! [`inspect`] against real block devices.
//!
//! The unit tests in `probe.rs` cover the byte rules with arrays. This covers
//! the part they cannot: that a device written by the real tools reads back
//! as what those tools put there, and that reading a device at all works.
//!
//! Skips cleanly without root or `losetup`, matching how `compose-slice`
//! treats a missing `mkfs.erofs`. A gated test that never actually runs as
//! root is worth nothing, so this one is run both ways.

use std::path::{Path, PathBuf};
use std::process::Command;

use live_install::probe::{Content, inspect};

const MIB: u64 = 1024 * 1024;

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--help")
        .output()
        .map(|o| o.status.success() || !o.stderr.is_empty())
        .unwrap_or(false)
}

fn is_root() -> bool {
    // SAFETY: geteuid(2) takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn skip(why: &str) -> bool {
    eprintln!("SKIP: {why}");
    true
}

struct Loop {
    node: PathBuf,
    _dir: tempfile::TempDir,
}

impl Loop {
    fn new(mib: u64) -> Option<Loop> {
        let dir = tempfile::tempdir().ok()?;
        let img = dir.path().join("disk.img");
        let f = std::fs::File::create(&img).ok()?;
        f.set_len(mib * MIB).ok()?;
        drop(f);
        let out = Command::new("losetup")
            .args(["--find", "--show"])
            .arg(&img)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let node = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
        Some(Loop { node, _dir: dir })
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup").arg("-d").arg(&self.node).status();
    }
}

fn run(cmd: &str, args: &[&str], node: &Path) -> bool {
    Command::new(cmd)
        .args(args)
        .arg(node)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn a_freshly_zeroed_device_reads_as_empty() {
    if !is_root() && skip("needs root for losetup") {
        return;
    }
    let Some(lo) = Loop::new(64) else {
        eprintln!("SKIP: losetup unavailable");
        return;
    };
    assert_eq!(inspect(&lo.node).unwrap(), Content::Empty);
}

#[test]
fn a_device_sgdisk_partitioned_reads_back_as_a_gpt_with_that_many_entries() {
    if !is_root() && skip("needs root for losetup") {
        return;
    }
    if !have("sgdisk") && skip("gptfdisk not installed") {
        return;
    }
    let Some(lo) = Loop::new(64) else {
        eprintln!("SKIP: losetup unavailable");
        return;
    };
    assert!(run("sgdisk", &["-n", "1:0:+8M", "-n", "2:0:+8M"], &lo.node));
    match inspect(&lo.node).unwrap() {
        Content::PartitionTable { kind, entries } => {
            assert_eq!(kind, "GPT");
            assert_eq!(entries, 2, "sgdisk wrote 2 partitions");
        }
        other => panic!("expected a GPT, got {other:?}"),
    }
}

/// The case a naive check misses: `wipefs` clears the front and leaves the
/// backup header, and `sgdisk` will recover the table from it.
#[test]
fn a_device_with_only_a_backup_gpt_is_still_not_empty() {
    if !is_root() && skip("needs root for losetup") {
        return;
    }
    if !have("sgdisk") && skip("gptfdisk not installed") {
        return;
    }
    let Some(lo) = Loop::new(64) else {
        eprintln!("SKIP: losetup unavailable");
        return;
    };
    assert!(run("sgdisk", &["-n", "1:0:+8M"], &lo.node));
    // Clear the protective MBR and primary header only.
    assert!(
        Command::new("dd")
            .args(["if=/dev/zero", "bs=512", "count=34", "conv=notrunc"])
            .arg(format!("of={}", lo.node.display()))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    );
    match inspect(&lo.node).unwrap() {
        Content::PartitionTable { kind, .. } => assert!(
            kind.contains("backup"),
            "expected the backup header to be what was found, got {kind}"
        ),
        other => panic!("a recoverable GPT read as {other:?}"),
    }
}

#[test]
fn a_whole_device_filesystem_with_no_partition_table_is_found() {
    if !is_root() && skip("needs root for losetup") {
        return;
    }
    if !have("mke2fs") && skip("e2fsprogs not installed") {
        return;
    }
    let Some(lo) = Loop::new(64) else {
        eprintln!("SKIP: losetup unavailable");
        return;
    };
    assert!(run("mke2fs", &["-q", "-t", "ext4", "-F"], &lo.node));
    assert_eq!(
        inspect(&lo.node).unwrap(),
        Content::Signature("ext2/3/4"),
        "an ext4 written straight to the disk must not read as empty"
    );
}

#[test]
fn a_device_that_cannot_be_opened_is_an_error_and_not_a_verdict() {
    let e = inspect(Path::new("/dev/definitely-not-a-device"));
    assert!(e.is_err());
}
