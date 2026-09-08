//! The mount sequence, against a real kernel.
//!
//! Everything in `src/mount.rs` is syscalls, and the unit tests can only
//! prove that a failure surfaces as an errno. This exercises the actual
//! sequence the init performs -- compressed erofs lower read-only, ext4
//! upper, overlay of the two -- and asserts the property the whole design
//! rests on: writes land in the upper and the lower is untouched.
//!
//! Requires root, mkfs.erofs and mke2fs, and skips cleanly without any of
//! them, matching how compose-slice's tests treat a missing mkfs.erofs.
//!
//! Runs in its own mount namespace so nothing it mounts is visible to the
//! host or survives the test, however it exits.
//!
//! What this still does not cover: switch_root, and therefore `run()` as a
//! whole. That needs a booted kernel, not a mount namespace.

use std::path::{Path, PathBuf};
use std::process::Command;

use live_init::mount;

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn have(tool: &str) -> Option<PathBuf> {
    // mkfs tools live in sbin, which is often not on a test runner's PATH.
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = Path::new(dir).join(tool);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Move into a private mount namespace so the test's mounts are invisible to
/// the rest of the system and are torn down with the process.
fn enter_private_mount_namespace() {
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNS) },
        0,
        "unshare(CLONE_NEWNS): {}",
        std::io::Error::last_os_error()
    );
    // Without this the new namespace still shares propagation with the host,
    // so the mounts below would leak out of it.
    mount::mount("none", Path::new("/"), "", libc::MS_REC | libc::MS_PRIVATE, "")
        .expect("make / private in the new namespace");
}

/// Attach `image` to a free loop device and return its node.
///
/// `mount(8)`'s `-o loop` is a userspace convenience: it sets up the loop
/// device and then passes the node to `mount(2)`. This test mounts image
/// files, so it has to do that part itself. The init never does -- it mounts
/// a partition device node, which is why `mount::mount` takes a source path
/// and offers no loop handling of its own.
struct Loop {
    node: PathBuf,
}

impl Loop {
    fn attach(image: &Path) -> Loop {
        let losetup = have("losetup").expect("losetup present when running as root");
        let out = Command::new(&losetup)
            .arg("--find")
            .arg("--show")
            .arg(image)
            .output()
            .expect("run losetup");
        assert!(
            out.status.success(),
            "losetup failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let node = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
        assert!(node.exists(), "losetup named a node that does not exist: {node:?}");
        Loop { node }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        if let Some(losetup) = have("losetup") {
            let _ = Command::new(losetup).arg("-d").arg(&self.node).output();
        }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    /// A lower tree with a known file, built into a compressed erofs, plus an
    /// empty ext4 to be the upper.
    fn new(mkfs_erofs: &Path, mke2fs: &Path) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(tree.join("etc")).unwrap();
        std::fs::write(tree.join("etc/marker"), "from the lower\n").unwrap();

        // lz4hc rather than zstd: this must mount on whatever kernel the test
        // runs on, and zstd erofs needs EROFS_FS_ZIP_ZSTD, which is a recent
        // pin. Compression is the point -- an uncompressed erofs would not
        // exercise the decompression path at all.
        let out = Command::new(mkfs_erofs)
            .arg("-zlz4hc")
            .arg("-T1")
            .arg("-U")
            .arg("00000000-0000-0000-0000-000000000000")
            .arg("--all-root")
            .arg(dir.path().join("lower.erofs"))
            .arg(&tree)
            .output()
            .expect("run mkfs.erofs");
        assert!(
            out.status.success(),
            "mkfs.erofs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let upper = dir.path().join("upper.ext4");
        std::fs::File::create(&upper)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let out = Command::new(mke2fs)
            .arg("-q")
            .arg("-F")
            .arg("-t")
            .arg("ext4")
            .arg(&upper)
            .output()
            .expect("run mke2fs");
        assert!(
            out.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        for d in ["mnt/lower", "mnt/persist", "mnt/newroot"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        Fixture { dir }
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }
}

#[test]
fn a_compressed_erofs_lower_and_an_ext4_upper_overlay_into_a_writable_root() {
    if !is_root() {
        eprintln!("skip: needs root to mount");
        return;
    }
    let (Some(mkfs_erofs), Some(mke2fs)) = (have("mkfs.erofs"), have("mke2fs")) else {
        eprintln!("skip: mkfs.erofs or mke2fs not present");
        return;
    };
    enter_private_mount_namespace();
    let f = Fixture::new(&mkfs_erofs, &mke2fs);

    let lower_dev = Loop::attach(&f.at("lower.erofs"));
    mount::mount(
        &lower_dev.node.to_string_lossy(),
        &f.at("mnt/lower"),
        "erofs",
        libc::MS_RDONLY | libc::MS_NODEV,
        "",
    )
    .expect("mount the compressed erofs lower");
    assert_eq!(
        std::fs::read_to_string(f.at("mnt/lower/etc/marker")).unwrap(),
        "from the lower\n",
        "the erofs did not decompress to what went into it"
    );

    let upper_dev = Loop::attach(&f.at("upper.ext4"));
    mount::mount(
        &upper_dev.node.to_string_lossy(),
        &f.at("mnt/persist"),
        "ext4",
        0,
        "",
    )
    .expect("mount the ext4 upper");

    let upper = f.at("mnt/persist/upper");
    let work = f.at("mnt/persist/work");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    mount::overlay(&f.at("mnt/newroot"), &f.at("mnt/lower"), &upper, &work)
        .expect("mount the overlay");

    // The lower is visible through the overlay ...
    assert_eq!(
        std::fs::read_to_string(f.at("mnt/newroot/etc/marker")).unwrap(),
        "from the lower\n"
    );
    // ... a new file can be created on a filesystem whose lower is read-only ...
    std::fs::write(f.at("mnt/newroot/etc/created"), "new\n").expect("create through the overlay");
    // ... and an existing one can be rewritten, which is the copy-up path.
    std::fs::write(f.at("mnt/newroot/etc/marker"), "rewritten\n").expect("copy-up through the overlay");

    assert_eq!(
        std::fs::read_to_string(f.at("mnt/newroot/etc/marker")).unwrap(),
        "rewritten\n"
    );
    // The property the design rests on: the erofs is unchanged underneath.
    assert_eq!(
        std::fs::read_to_string(f.at("mnt/lower/etc/marker")).unwrap(),
        "from the lower\n",
        "the read-only lower was modified"
    );
    // And the writes are on the persistence filesystem, which is what makes
    // them survive a reboot rather than living in page cache.
    assert!(upper.join("etc/created").exists(), "new file not in the upper");
    assert!(upper.join("etc/marker").exists(), "copy-up not in the upper");
}

/// The degraded path: no usable persistence partition, so the upper is a
/// tmpfs. The root must still come up writable -- a forgetful boot, not a
/// failed one.
#[test]
fn a_tmpfs_upper_also_yields_a_writable_root() {
    if !is_root() {
        eprintln!("skip: needs root to mount");
        return;
    }
    let (Some(mkfs_erofs), Some(mke2fs)) = (have("mkfs.erofs"), have("mke2fs")) else {
        eprintln!("skip: mkfs.erofs or mke2fs not present");
        return;
    };
    enter_private_mount_namespace();
    let f = Fixture::new(&mkfs_erofs, &mke2fs);

    let lower_dev = Loop::attach(&f.at("lower.erofs"));
    mount::mount(
        &lower_dev.node.to_string_lossy(),
        &f.at("mnt/lower"),
        "erofs",
        libc::MS_RDONLY,
        "",
    )
    .expect("mount the lower");
    mount::tmpfs(&f.at("mnt/persist")).expect("mount the tmpfs upper");

    let upper = f.at("mnt/persist/upper");
    let work = f.at("mnt/persist/work");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    mount::overlay(&f.at("mnt/newroot"), &f.at("mnt/lower"), &upper, &work)
        .expect("mount the overlay on tmpfs");

    std::fs::write(f.at("mnt/newroot/etc/created"), "new\n").expect("write to a tmpfs-backed root");
    assert_eq!(
        std::fs::read_to_string(f.at("mnt/newroot/etc/marker")).unwrap(),
        "from the lower\n"
    );
}

/// move_mount is what carries the lower and the persistence mount across the
/// switch_root. If it did not work the booted system would be running from a
/// filesystem it could no longer see.
#[test]
fn a_mount_can_be_moved_to_where_the_new_root_will_see_it() {
    if !is_root() {
        eprintln!("skip: needs root to mount");
        return;
    }
    let Some(mkfs_erofs) = have("mkfs.erofs") else {
        eprintln!("skip: mkfs.erofs not present");
        return;
    };
    enter_private_mount_namespace();
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("marker"), "moved\n").unwrap();
    let img = dir.path().join("x.erofs");
    assert!(
        Command::new(&mkfs_erofs)
            .arg("-T1")
            .arg("--all-root")
            .arg(&img)
            .arg(&tree)
            .output()
            .unwrap()
            .status
            .success()
    );

    let from = dir.path().join("from");
    let to = dir.path().join("to");
    std::fs::create_dir_all(&from).unwrap();
    std::fs::create_dir_all(&to).unwrap();
    let dev = Loop::attach(&img);
    mount::mount(&dev.node.to_string_lossy(), &from, "erofs", libc::MS_RDONLY, "").unwrap();
    mount::move_mount(&from, &to).expect("move the mount");

    assert_eq!(std::fs::read_to_string(to.join("marker")).unwrap(), "moved\n");
    assert!(
        !from.join("marker").exists(),
        "the mount is still at its old location"
    );
}
