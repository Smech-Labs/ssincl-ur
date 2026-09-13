//! The XFS and btrfs root shapes, against real filesystems.
//!
//! Gated on root and on the tools, and inert without either: a checkout on a
//! machine with no xfsprogs still runs the suite, it just reports the skip.
//! Root is needed twice over -- `mkfs.btrfs --rootdir` and `mkfs.xfs -p` copy
//! the staging tree's ownership, and nothing short of mounting the result
//! shows whether the subvolumes are really there.
//!
//! Mounting is a *test* liberty, not a composer one. compose-disk never
//! mounts anything, which is what lets it run inside the build sandbox; these
//! tests mount because "mkfs exited 0" says nothing about what is in the
//! image.
//!
//! To run them for real:
//!
//! ```text
//! cargo test -p compose-disk --test live_root_fs --no-run
//! sudo ./target/debug/deps/live_root_fs-<hash> --test-threads=1 --nocapture
//! ```
//!
//! Building first and running the produced binary under `sudo` keeps
//! `target/` free of root-owned files.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::Composer;
use compose_disk::{
    assemble_raw, build_btrfs_image, build_xfs_image, cmdline_for, Bootloader, DiskImageSpec,
    DiskSize, GptLayout, GuestConfig, RepoIndex, RootShape, WritableImage,
};

const MIB: u64 = 1024 * 1024;

/// One GiB, split so the root clears XFS' 300 MiB floor with room to spare
/// while the ESP still clears the FAT32 cluster floor.
const DISK_BYTES: u64 = 1024 * MIB;
const ESP_BYTES: u64 = 260 * MIB;

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn have(tool: &str, flag: &str) -> bool {
    Command::new(tool)
        .arg(flag)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `Some(())` when this test can run; `None` after printing why not.
fn gate(what: &str, tools: &[(&str, &str)]) -> Option<()> {
    if !is_root() {
        eprintln!("skip {what}: needs root (build with --no-run and run the binary under sudo)");
        return None;
    }
    for (tool, flag) in tools {
        if !have(tool, flag) {
            eprintln!("skip {what}: {tool} not present");
            return None;
        }
    }
    Some(())
}

const XFS_TOOLS: [(&str, &str); 1] = [("mkfs.xfs", "-V")];
const BTRFS_TOOLS: [(&str, &str); 2] = [("mkfs.btrfs", "--version"), ("btrfs", "--version")];
const IMAGE_TOOLS: [(&str, &str); 4] = [
    ("sgdisk", "--version"),
    ("mkfs.fat", "--help"),
    ("mcopy", "-V"),
    ("mount", "--version"),
];

fn xfs_gate(what: &str) -> Option<()> {
    gate(what, &[XFS_TOOLS.as_slice(), IMAGE_TOOLS.as_slice()].concat())
}

fn btrfs_gate(what: &str) -> Option<()> {
    gate(what, &[BTRFS_TOOLS.as_slice(), IMAGE_TOOLS.as_slice()].concat())
}

/// Scratch on real disk, never the tmpfs `/tmp`: a 1 GiB image is sparse but
/// a filesystem build touches enough of one to matter.
fn scratch(tag: &str) -> PathBuf {
    let base = std::env::var_os("COMPOSE_DISK_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"));
    let d = base.join(format!("compose-disk-rootfs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

/// A staged tree with something recognisable in each of the places the two
/// shapes treat differently: `/usr` goes into the root subvolume, `/home`
/// into its own one, and the symlink and the mode prove the copy is not a
/// plain content dump.
fn staging_tree(dir: &Path) -> PathBuf {
    let staging = dir.join("staging");
    std::fs::create_dir_all(staging.join("usr/bin")).expect("usr");
    std::fs::create_dir_all(staging.join("home/live/.config")).expect("home");
    std::fs::create_dir_all(staging.join("etc")).expect("etc");
    std::fs::write(staging.join("usr/bin/marker"), b"composed\n").expect("marker");
    std::fs::write(staging.join("etc/os-release"), b"NAME=ur\n").expect("os-release");
    std::fs::write(staging.join("home/live/.config/settings"), b"kept\n").expect("settings");
    std::os::unix::fs::symlink("bin", staging.join("usr/sbin")).expect("symlink");
    std::fs::set_permissions(
        staging.join("usr/bin/marker"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("chmod");
    staging
}

fn layout() -> GptLayout {
    GptLayout::new(DISK_BYTES, ESP_BYTES).expect("layout")
}

fn compose(dir: &Path, staging: &Path, root: RootShape) -> (PathBuf, GptLayout) {
    let raw = dir.join("disk.raw");
    let layout = layout();
    assemble_raw(&WritableImage {
        raw: &raw,
        layout: &layout,
        staging,
        work: dir,
        bootloader: Bootloader::SystemdBoot,
        esp_label: "ESP",
        root_label: "ur-root",
        root,
    })
    .expect("assemble");
    (raw, layout)
}

/// The root partition of `image`, mounted at a fresh directory and unmounted
/// on drop. `mount -o loop,offset=,sizelimit=` sets the loop device up and
/// tears it down itself, so there is no losetup to leak.
struct Mounted {
    dir: PathBuf,
}

impl Mounted {
    fn root(image: &Path, layout: &GptLayout, fstype: &str, extra: &str) -> Mounted {
        let dir = image.with_extension(format!("mnt.{}", extra.replace(['=', ','], "-")));
        std::fs::create_dir_all(&dir).expect("mount point");
        let mut opts = format!(
            "ro,loop,offset={},sizelimit={}",
            layout.root_offset(),
            layout.root_len()
        );
        if !extra.is_empty() {
            opts.push(',');
            opts.push_str(extra);
        }
        let out = Command::new("mount")
            .arg("-t")
            .arg(fstype)
            .arg("-o")
            .arg(&opts)
            .arg(image)
            .arg(&dir)
            .output()
            .expect("mount");
        assert!(
            out.status.success(),
            "mount -t {fstype} -o {opts}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Mounted { dir }
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.join(rel)).unwrap_or_default()
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.dir).output();
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn btrfs_cmd(args: &[&str]) -> String {
    let out = Command::new("btrfs").args(args).output().expect("btrfs");
    assert!(
        out.status.success(),
        "btrfs {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The whole XFS shape: composed into the root partition at its offset, and
/// the tree really in it -- content, mode and symlink alike.
#[test]
fn an_xfs_root_carries_the_staged_tree() {
    let Some(()) = xfs_gate("xfs root") else {
        return;
    };
    let dir = scratch("xfs");
    let staging = staging_tree(&dir);
    let (raw, layout) = compose(&dir, &staging, RootShape::WritableXfs);

    let m = Mounted::root(&raw, &layout, "xfs", "");
    assert_eq!(m.read("usr/bin/marker"), "composed\n");
    assert_eq!(m.read("etc/os-release"), "NAME=ur\n");
    assert_eq!(m.read("home/live/.config/settings"), "kept\n");
    assert_eq!(
        std::fs::read_link(m.dir.join("usr/sbin")).expect("symlink"),
        Path::new("bin")
    );
    let mode: u32 = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(m.dir.join("usr/bin/marker")).expect("stat").permissions(),
    );
    assert_eq!(mode & 0o777, 0o755, "the mode has to survive the copy");

    // The intermediate mkfs.xfs had to write, because it cannot address an
    // offset inside the image, must not be left behind.
    assert!(!dir.join("root.fs").exists(), "the standalone image was not reaped");
    drop(m);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The two subvolumes, and which of them is the default. `@` being the
/// default is what makes the image mountable at all if the `rootflags=` ever
/// goes missing; `@home` being separate is the point of the shape.
#[test]
fn a_btrfs_root_has_at_as_the_default_subvolume_with_home_beside_it() {
    let Some(()) = btrfs_gate("btrfs root") else {
        return;
    };
    let dir = scratch("btrfs");
    let staging = staging_tree(&dir);
    let (raw, layout) = compose(&dir, &staging, RootShape::WritableBtrfs);

    {
        let top = Mounted::root(&raw, &layout, "btrfs", "subvolid=5");
        let list = btrfs_cmd(&["subvolume", "list", &top.dir.display().to_string()]);
        assert!(list.contains(" path @\n") || list.trim_end().ends_with(" path @"), "{list}");
        assert!(list.contains("path @home"), "{list}");

        let default = btrfs_cmd(&["subvolume", "get-default", &top.dir.display().to_string()]);
        assert!(
            default.contains("path @\n") || default.trim_end().ends_with("path @"),
            "@ must be the default subvolume: {default}"
        );
    }

    {
        let root = Mounted::root(&raw, &layout, "btrfs", "subvol=@");
        assert_eq!(root.read("usr/bin/marker"), "composed\n");
        assert_eq!(root.read("etc/os-release"), "NAME=ur\n");
        assert!(
            root.dir.join("home").is_dir(),
            "@ needs /home as a mount point or the fstab entry has nowhere to land"
        );
        assert_eq!(
            std::fs::read_dir(root.dir.join("home")).expect("home").count(),
            0,
            "/home in @ is a mount point, not a second copy of the home tree"
        );
    }

    {
        let home = Mounted::root(&raw, &layout, "btrfs", "subvol=@home");
        assert_eq!(home.read("live/.config/settings"), "kept\n");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// mkfs.btrfs reads its subvolumes out of subdirectories, so the build moves
/// the caller's tree. Moving it back is not tidiness: the composer's staging
/// directory is where every later step looks.
#[test]
fn a_btrfs_build_leaves_the_staging_tree_where_it_found_it() {
    let Some(()) = btrfs_gate("btrfs staging restore") else {
        return;
    };
    let dir = scratch("btrfs-restore");
    let staging = staging_tree(&dir);
    build_btrfs_image(&staging, &dir.join("root.fs"), 512 * MIB, "ur-root").expect("mkfs.btrfs");

    assert_eq!(
        std::fs::read_to_string(staging.join("home/live/.config/settings")).expect("home"),
        "kept\n"
    );
    assert!(staging.join("usr/bin/marker").is_file());
    assert!(
        !dir.join("staging.subvols").exists(),
        "the scratch rearrangement outlived the build"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// No payloads: these tests compose from a pre-populated staging tree.
struct NoStore;

impl compose_disk::PayloadStore for NoStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn std::io::Read + '_>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no payload {sha256}"),
        ))
    }
}

/// The composer end to end rather than the assembly step alone: the shape
/// dispatch, the work directory the standalone image needs, and the guest
/// facts, which for btrfs have to agree with the subvolumes or the image
/// boots to a root with no `/usr` in it.
#[test]
fn a_composed_btrfs_image_carries_the_fstab_and_cmdline_its_subvolumes_need() {
    let Some(()) = btrfs_gate("btrfs compose") else {
        return;
    };
    let dir = scratch("btrfs-compose");
    let staging = staging_tree(&dir);
    let spec = DiskImageSpec {
        size: DiskSize::Bytes(DISK_BYTES),
        esp_bytes: ESP_BYTES,
        root: RootShape::WritableBtrfs,
        guest: Some(GuestConfig::for_root(RootShape::WritableBtrfs)),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let out = compose_disk::open(spec, &staging, &repo, &NoStore)
        .finalize()
        .expect("finalize");

    let layout = layout();
    let m = Mounted::root(&out.artifact, &layout, "btrfs", "subvol=@");
    let fstab = m.read("etc/fstab");
    assert!(fstab.contains("subvol=@,x-systemd.growfs"), "{fstab}");
    assert!(fstab.contains("/home\tbtrfs\tdefaults,subvol=@home"), "{fstab}");
    assert_eq!(
        m.read("etc/kernel/cmdline").trim(),
        cmdline_for(RootShape::WritableBtrfs),
        "the baked cmdline is what boot-manager restamps on the next kernel"
    );
    assert!(
        m.read("usr/lib/repart.d/50-root.conf").contains("Type=root"),
        "the partition growth is filesystem-agnostic and must still be there"
    );
    drop(m);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Offsets at which two files of equal length disagree.
fn differing(a: &Path, b: &Path) -> Vec<u64> {
    let x = std::fs::read(a).expect("read a");
    let y = std::fs::read(b).expect("read b");
    assert_eq!(x.len(), y.len(), "two builds of one tree must be the same size");
    x.iter()
        .zip(y.iter())
        .enumerate()
        .filter(|(_, (p, q))| p != q)
        .map(|(i, _)| i as u64)
        .collect()
}

/// A ceiling, not a target: it is loose enough to survive the identifiers the
/// mkfs tools generate and tight enough that a timestamp or an ordering
/// drifting across the whole tree fails it.
fn assert_bounded(name: &str, len: u64, diff: &[u64]) {
    eprintln!(
        "{name}: {} of {len} bytes differ between two builds of one tree",
        diff.len()
    );
    assert!(
        (diff.len() as u64) * 1000 < len,
        "{name}: {} differing bytes is too many for tool-generated identifiers alone; \
         something else is not pinned",
        diff.len()
    );
}

/// What is pinned and what is not.
///
/// The filesystem UUID and the timestamps xfsprogs invents are both pinned,
/// which is what makes the superblock -- UUID, label, geometry -- byte-stable.
/// What is left is `di_gen`, the per-inode generation number libxfs draws
/// from `getrandom(2)` with no knob to pin it, plus the `di_crc` covering it
/// and the parent-pointer records that repeat a parent's generation. So an
/// XFS root is not byte-identical across builds, and the residue is bounded
/// by the inode count rather than by anything the composition controls.
#[test]
fn two_xfs_builds_of_one_tree_agree_everywhere_that_is_pinnable() {
    let Some(()) = gate("xfs reproducibility", &XFS_TOOLS) else {
        return;
    };
    let dir = scratch("xfs-repro");
    let staging = staging_tree(&dir);
    let (a, b) = (dir.join("a.xfs"), dir.join("b.xfs"));
    build_xfs_image(&staging, &a, 512 * MIB, "ur-root").expect("first");
    build_xfs_image(&staging, &b, 512 * MIB, "ur-root").expect("second");

    let diff = differing(&a, &b);
    if diff.is_empty() {
        eprintln!("xfs: byte-identical (xfsprogs stopped randomising di_gen)");
    }
    assert_bounded("xfs", 512 * MIB, &diff);
    assert!(
        diff.iter().all(|o| *o >= 4096),
        "the superblock carries the UUID, the label and the geometry, and must not move"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The btrfs equivalent, and a weaker result.
///
/// The fsid and the device UUID are pinned. mkfs.btrfs also generates a
/// `chunk_tree_uuid` that it stamps into every tree-block header and a UUID
/// per subvolume `root_item`, both from libuuid, and it stamps the wall clock
/// into the `ctime`/`otime` of the objects it invents -- and it reads no
/// `SOURCE_DATE_EPOCH`, so there is nothing to pin the clock to. Two builds
/// therefore differ by a little more than the XFS pair, and by more again
/// across a second boundary.
#[test]
fn two_btrfs_builds_of_one_tree_agree_everywhere_that_is_pinnable() {
    let Some(()) = gate("btrfs reproducibility", &BTRFS_TOOLS) else {
        return;
    };
    let dir = scratch("btrfs-repro");
    let staging = staging_tree(&dir);
    let (a, b) = (dir.join("a.btrfs"), dir.join("b.btrfs"));
    build_btrfs_image(&staging, &a, 512 * MIB, "ur-root").expect("first");
    build_btrfs_image(&staging, &b, 512 * MIB, "ur-root").expect("second");

    let diff = differing(&a, &b);
    if diff.is_empty() {
        eprintln!("btrfs: byte-identical (btrfs-progs stopped randomising)");
    }
    assert_bounded("btrfs", 512 * MIB, &diff);
    // The superblock is at 64 KiB and carries the pinned fsid, the pinned
    // device UUID and the label.
    assert!(
        diff.iter().all(|o| !(65536..69632).contains(o)),
        "the superblock must not move: {:?}",
        diff.iter().take(8).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
