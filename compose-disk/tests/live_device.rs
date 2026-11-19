//! Composing onto a real block device, against real loop devices.
//!
//! Gated on root and on the tools, and inert without either: a checkout on a
//! machine with no `losetup` still runs the suite, it just reports the skip.
//! The gate is deliberately narrow -- a loop device is a block device in every
//! way these code paths care about, so this needs no spare disk.
//!
//! What it is here to catch is the one class of bug that unit tests cannot:
//! `create_raw` deleting the device node, the layout being sized from
//! `size_mib` instead of from the device, and a refusal rule that reads sysfs
//! or `/proc` wrongly. Each of those is silent in a mock and destructive in
//! the field.
//!
//! To run them for real:
//!
//! ```text
//! cargo test -p compose-disk --test live_device --no-run
//! sudo ./target/debug/deps/live_device-<hash> --test-threads=1 --nocapture
//! ```
//!
//! Building first and running the produced binary under `sudo` keeps `target/`
//! free of root-owned files.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::Composer;
use compose_disk::{
    DiskImageSpec, DiskSize, Error, GptLayout, ImageTarget, Refusal, RepoIndex, RootShape,
};

const MIB: u64 = 1024 * 1024;

/// One GiB of sparse backing file. Big enough for an ESP that clears the
/// FAT32 cluster floor plus a root partition, small enough to be free.
const DISK_BYTES: u64 = 1024 * MIB;

/// An ESP over the ~258 MiB where `format_esp`'s FAT32 cluster floor starts
/// being satisfiable. The default 512 MiB would leave too little root here.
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

/// Everything the device path shells out to. `losetup` is the one that also
/// stands in for the privilege check being real.
fn tools_present() -> bool {
    have("losetup", "--version")
        && have("sgdisk", "--version")
        && have("mkfs.fat", "--help")
        && have("mcopy", "-V")
        && have("mke2fs", "-V")
}

/// `Some(())` when this test can run; `None` after printing why not.
fn gate(what: &str) -> Option<()> {
    if !is_root() {
        eprintln!("skip {what}: needs root (build with --no-run and run the binary under sudo)");
        return None;
    }
    if !tools_present() {
        eprintln!("skip {what}: losetup/sgdisk/mkfs.fat/mtools/mke2fs not all present");
        return None;
    }
    Some(())
}

/// Scratch on real disk, never the tmpfs `/tmp`: these backing files are
/// sparse but a filesystem build touches enough of one to matter.
fn scratch(tag: &str) -> PathBuf {
    let base = std::env::var_os("COMPOSE_DISK_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"));
    let d = base.join(format!("compose-disk-device-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

/// A loop device over a sparse backing file, detached on drop.
struct Loop {
    dev: PathBuf,
    backing: PathBuf,
    dir: PathBuf,
}

impl Loop {
    /// `partscan` asks the kernel to publish partition nodes, which is how the
    /// whole-disk rule gets something to refuse.
    fn new(tag: &str, bytes: u64, partscan: bool) -> Loop {
        let dir = scratch(tag);
        let backing = dir.join("backing.img");
        let f = std::fs::File::create(&backing).expect("backing file");
        f.set_len(bytes).expect("set_len");
        drop(f);

        let mut cmd = Command::new("losetup");
        cmd.arg("--find").arg("--show");
        if partscan {
            cmd.arg("-P");
        }
        let out = cmd.arg(&backing).output().expect("losetup");
        assert!(
            out.status.success(),
            "losetup: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dev = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
        assert!(dev.exists(), "losetup reported {dev:?}, which does not exist");
        Loop { dev, backing, dir }
    }

    fn backing_len(&self) -> u64 {
        std::fs::metadata(&self.backing).expect("backing").len()
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup").arg("-d").arg(&self.dev).output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(tool: &str, args: &[&str]) {
    let out = Command::new(tool).args(args).output().expect(tool);
    assert!(
        out.status.success(),
        "{tool} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A minimal GPT written straight onto a path, for the tests that only need
/// the device to look occupied.
fn write_a_table(path: &Path) {
    run(
        "sgdisk",
        &[
            "-a",
            "2048",
            "-n",
            "1:2048:10239",
            "-t",
            "1:8300",
            &path.display().to_string(),
        ],
    );
}

fn refusals(dev: &Path) -> Vec<Refusal> {
    compose_disk::inspect_device(dev).expect("inspect")
}

/// No payloads: assembly here works off a pre-populated staging tree.
struct NoStore;

impl compose_disk::PayloadStore for NoStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn std::io::Read + '_>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no payload {sha256}"),
        ))
    }
}

/// A loop device is exactly the kind `live-install`'s probe filters out of its
/// list, and it must still be composable: refusing on kind rather than on
/// state would leave this whole code path with no way to be tested.
#[test]
fn a_blank_loop_device_is_accepted_and_sized_from_the_kernel() {
    let Some(()) = gate("blank loop device") else {
        return;
    };
    let lo = Loop::new("blank", DISK_BYTES, false);

    let t = compose_disk::open_target(&lo.dev, false).expect("a blank loop device is a valid target");
    assert_eq!(t.bytes, DISK_BYTES, "the size must come from the device");
    assert!(t.overridden.is_empty(), "{:?}", t.overridden);
    assert_eq!(t.path, lo.dev);
}

/// The refusal that catches the ordinary mistake: a disk that already has
/// something on it.
#[test]
fn a_device_carrying_a_partition_table_is_refused_and_force_reports_it() {
    let Some(()) = gate("partition table") else {
        return;
    };
    let lo = Loop::new("table", DISK_BYTES, false);
    write_a_table(&lo.dev);

    let seen = refusals(&lo.dev);
    assert!(
        seen.contains(&Refusal::PartitionTable { kind: "GPT" }),
        "{seen:?}"
    );

    let r = compose_disk::open_target(&lo.dev, false);
    let Err(Error::DeviceRefused { detail, .. }) = &r else {
        panic!("a disk with a GPT must be refused: {r:?}");
    };
    assert!(detail.contains("GPT partition table"), "{detail}");

    let forced = compose_disk::open_target(&lo.dev, true).expect("--force writes it anyway");
    assert!(
        forced
            .overridden
            .contains(&Refusal::PartitionTable { kind: "GPT" }),
        "an override that is not reported is the one install.md forbids: {:?}",
        forced.overridden
    );
    assert_eq!(forced.bytes, DISK_BYTES);
}

/// The case the table check alone misses: somebody wiped the table and left
/// the filesystem under it.
#[test]
fn a_filesystem_with_no_table_above_it_is_still_refused() {
    let Some(()) = gate("bare filesystem") else {
        return;
    };
    let lo = Loop::new("bare-fs", DISK_BYTES, false);
    run("mke2fs", &["-q", "-F", "-t", "ext4", &lo.dev.display().to_string()]);

    let seen = refusals(&lo.dev);
    assert!(
        seen.iter()
            .any(|r| matches!(r, Refusal::Signature { name, .. } if *name == "ext2/3/4")),
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|r| matches!(r, Refusal::PartitionTable { .. })),
        "there is no table here, only a filesystem: {seen:?}"
    );
    assert!(compose_disk::open_target(&lo.dev, false).is_err());
    assert!(compose_disk::open_target(&lo.dev, true).is_ok());
}

/// Writing a GPT into a partition produces a disk whose real table still
/// describes something else.
#[test]
fn a_partition_is_refused_as_not_a_whole_disk() {
    let Some(()) = gate("whole disk") else {
        return;
    };
    let dir = scratch("partition");
    let backing = dir.join("backing.img");
    let f = std::fs::File::create(&backing).expect("backing");
    f.set_len(DISK_BYTES).expect("set_len");
    drop(f);
    // The table goes on the file, so the partition node exists the moment the
    // loop device is attached with -P.
    write_a_table(&backing);

    let out = Command::new("losetup")
        .args(["--find", "--show", "-P"])
        .arg(&backing)
        .output()
        .expect("losetup");
    assert!(out.status.success());
    let dev = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
    let part = PathBuf::from(format!("{}p1", dev.display()));
    let mut waited = 0;
    while !part.exists() && waited < 40 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        waited += 1;
    }
    let exists = part.exists();

    let seen = if exists { refusals(&part) } else { Vec::new() };
    let forced = if exists {
        compose_disk::open_target(&part, true).ok()
    } else {
        None
    };
    let refused = if exists {
        compose_disk::open_target(&part, false).is_err()
    } else {
        false
    };
    let _ = Command::new("losetup").arg("-d").arg(&dev).output();
    let _ = std::fs::remove_dir_all(&dir);

    if !exists {
        eprintln!("skip whole disk: the kernel published no partition node for {part:?}");
        return;
    }
    assert!(
        seen.iter().any(|r| matches!(r, Refusal::NotWholeDisk { .. })),
        "{seen:?}"
    );
    assert!(refused, "a partition must be refused as a device target");
    let forced = forced.expect("--force writes it anyway");
    assert!(
        forced
            .overridden
            .iter()
            .any(|r| matches!(r, Refusal::NotWholeDisk { .. })),
        "{:?}",
        forced.overridden
    );
}

#[test]
fn a_mounted_device_is_refused() {
    let Some(()) = gate("mounted") else {
        return;
    };
    if !have("mount", "--version") {
        eprintln!("skip mounted: no mount(8)");
        return;
    }
    let lo = Loop::new("mounted", DISK_BYTES, false);
    run("mke2fs", &["-q", "-F", "-t", "ext4", &lo.dev.display().to_string()]);
    let mnt = lo.dir.join("mnt");
    std::fs::create_dir_all(&mnt).expect("mnt");
    run("mount", &[&lo.dev.display().to_string(), &mnt.display().to_string()]);

    let seen = refusals(&lo.dev);
    let refused = compose_disk::open_target(&lo.dev, false).is_err();
    let forced = compose_disk::open_target(&lo.dev, true);
    let _ = Command::new("umount").arg(&mnt).output();

    assert!(
        seen.iter()
            .any(|r| matches!(r, Refusal::Mounted { at, .. } if at == &mnt.display().to_string())),
        "{seen:?}"
    );
    assert!(refused);
    let forced = forced.expect("--force writes it anyway");
    assert!(
        forced
            .overridden
            .iter()
            .any(|r| matches!(r, Refusal::Mounted { .. })),
        "{:?}",
        forced.overridden
    );
}

/// A holder is something that has the device as its backing store -- a dm
/// target here, an assembled md array or an LVM PV in the field. Nothing on
/// the device itself says so, which is why sysfs is asked.
#[test]
fn a_held_device_is_refused() {
    let Some(()) = gate("holders") else {
        return;
    };
    if !have("dmsetup", "--version") {
        eprintln!("skip holders: no dmsetup");
        return;
    }
    let lo = Loop::new("held", DISK_BYTES, false);
    let name = format!("compose-disk-test-{}", std::process::id());
    let table = format!("0 {} linear {} 0", DISK_BYTES / 512, lo.dev.display());
    let created = Command::new("dmsetup")
        .args(["create", &name, "--table", &table])
        .output()
        .expect("dmsetup");
    if !created.status.success() {
        eprintln!(
            "skip holders: dmsetup create failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );
        return;
    }

    let seen = refusals(&lo.dev);
    let refused = compose_disk::open_target(&lo.dev, false).is_err();
    let forced = compose_disk::open_target(&lo.dev, true);
    let _ = Command::new("dmsetup").args(["remove", &name]).output();

    assert!(
        seen.iter().any(|r| matches!(r, Refusal::Held { .. })),
        "{seen:?}"
    );
    assert!(refused);
    assert!(
        forced
            .expect("--force writes it anyway")
            .overridden
            .iter()
            .any(|r| matches!(r, Refusal::Held { .. }))
    );
}

/// The destructive bug this exists to prevent: `create_raw` does
/// `remove_file` + `File::create` + `set_len`, and as root `remove_file` on a
/// device node succeeds. Deleting the operator's `/dev/nvme0n1` would be a
/// perfectly quiet way to fail.
#[test]
fn create_raw_leaves_a_block_device_alone() {
    let Some(()) = gate("create_raw") else {
        return;
    };
    let lo = Loop::new("createraw", DISK_BYTES, false);
    // A size that has nothing to do with the device, to prove nothing is
    // resized either.
    let layout = GptLayout::new(4 * 1024 * MIB, ESP_BYTES).expect("layout");
    compose_disk::create_raw(&lo.dev, &layout).expect("create_raw on a device is a no-op");

    assert!(lo.dev.exists(), "the device node must survive");
    assert_eq!(lo.backing_len(), DISK_BYTES, "nothing may be truncated");
    assert_eq!(
        compose_disk::open_target(&lo.dev, false).expect("still blank").bytes,
        DISK_BYTES
    );
}

/// The whole seam, end to end: the device is written in place, its size comes
/// from the kernel rather than from the descriptor, and the partitions land at
/// the offsets the layout describes.
#[test]
fn composing_onto_a_device_writes_it_in_place_at_the_device_s_own_size() {
    let Some(()) = gate("compose onto a device") else {
        return;
    };
    // partscan: the whole point. Without it the loop device never publishes
    // /dev/loopNp1..3, and an install formats and mounts exactly those nodes.
    // A real /dev/vdb has its partitions the moment sgdisk writes the table.
    let lo = Loop::new("compose", DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");

    let spec = DiskImageSpec {
        // Deliberately not the device's size. A descriptor's size_mib is a
        // floor for a file and simply not the answer for a device: the backup
        // GPT belongs at the true end of the disk.
        size: DiskSize::Bytes(4 * 1024 * MIB),
        esp_bytes: ESP_BYTES,
        root: RootShape::WritableExt4,
        target: ImageTarget::Device(lo.dev.clone()),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
    composer
        .prepare()
        .expect("partition, format and mount the device");
    assert!(
        is_mountpoint(&root),
        "the root is installed into, so it is mounted first"
    );
    std::fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
    std::fs::write(root.join("usr/bin/marker"), b"composed\n").expect("marker");
    stage_sd_boot(&root);
    let out = composer.finalize().expect("finalize onto a device");
    assert!(
        !is_mountpoint(&root),
        "nothing may stay mounted after the install"
    );
    assert!(
        !lo.dir.join("root.work").exists(),
        "the work directory is removed"
    );

    assert_eq!(out.artifact, lo.dev, "the device is the artifact");
    assert!(lo.dev.exists(), "the device node must survive");
    assert_eq!(lo.backing_len(), DISK_BYTES);

    let layout = GptLayout::new(DISK_BYTES, ESP_BYTES).expect("layout");
    let last = sgdisk_last_sector(&lo.dev, 2);
    assert_eq!(
        last,
        (layout.root_offset() + layout.root_len()) / 512 - 1,
        "the root must end at the device's end, not at the descriptor's 4 GiB"
    );
    assert!(
        last * 512 < DISK_BYTES,
        "a table past the end of the device would not have been writable at all"
    );

    let esp = compose_disk::esp_list(&lo.dev, &layout).expect("mdir");
    assert!(esp.contains("EFI"), "the ESP was formatted and seeded: {esp}");

    let listing = debugfs_ls(&lo.dev, layout.root_offset(), "/usr/bin");
    assert!(listing.contains("marker"), "the staged tree is in the root: {listing}");

    // And now it is no longer an empty disk, which is the state the refusal
    // rules are there to notice.
    let again = refusals(&lo.dev);
    assert!(
        again
            .iter()
            .any(|r| matches!(r, Refusal::PartitionTable { .. })),
        "{again:?}"
    );
}

/// XFS and btrfs are made on the partition and installed into -- never built
/// as a root image beside a staging tree first, which is what ran the live
/// medium's scratch space out of room.
#[test]
fn an_xfs_root_is_installed_into_the_mounted_partition() {
    installs_into(RootShape::WritableXfs, ("mkfs.xfs", "-V"), "xfs", None);
}

#[test]
fn a_btrfs_root_is_installed_into_its_subvolumes() {
    installs_into(
        RootShape::WritableBtrfs,
        ("mkfs.btrfs", "--version"),
        "btrfs",
        Some("subvol=@"),
    );
}

fn installs_into(shape: RootShape, mkfs: (&str, &str), fstype: &str, subvol: Option<&str>) {
    let what = format!("{shape:?} onto a device");
    let Some(()) = gate(&what) else {
        return;
    };
    if !have(mkfs.0, mkfs.1) {
        eprintln!("skip {what}: no {}", mkfs.0);
        return;
    }
    let lo = Loop::new(&format!("{fstype}-install"), DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");
    let spec = DiskImageSpec {
        esp_bytes: ESP_BYTES,
        root: shape,
        target: ImageTarget::Device(lo.dev.clone()),
        // for_root, so the cmdline that lands on the disk is the one this
        // shape needs. The installer supplies its own and that is where this
        // went wrong once; see the cmdline assertion below.
        guest: Some(compose_disk::GuestConfig::for_root(shape)),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
    composer.prepare().expect("partition, format and mount");
    std::fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
    std::fs::write(root.join("usr/bin/marker"), b"composed\n").expect("marker");
    std::fs::create_dir_all(root.join("home/someone")).expect("home");
    stage_sd_boot(&root);
    composer.finalize().expect("finalize onto a device");
    assert!(
        !is_mountpoint(&root),
        "nothing may stay mounted after the install"
    );
    let left: Vec<_> = std::fs::read_dir(&lo.dir)
        .expect("scratch")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !left
            .iter()
            .any(|n| n == "root.fs" || n.ends_with(".subvols")),
        "no root image and no rearranged tree beside the install: {left:?}"
    );

    let node = format!("{}p2", lo.dev.display());
    let check = lo.dir.join("check");
    std::fs::create_dir_all(&check).expect("check");
    let check_s = check.display().to_string();
    let opts = subvol.map_or("ro".to_string(), |s| format!("ro,{s}"));
    run("mount", &["-t", fstype, "-o", &opts, &node, &check_s]);
    let marker = std::fs::read(check.join("usr/bin/marker"));
    let home_in_root = check.join("home/someone").exists();
    let cmdline = std::fs::read_to_string(check.join("etc/kernel/cmdline"));
    let _ = Command::new("umount").arg(&check).output();
    assert_eq!(
        marker.expect("the marker is on the root filesystem"),
        b"composed\n"
    );

    // The kernel is told what this filesystem is, on the disk, in the shape
    // it will be read in. Without it a root carrying mount data is offered to
    // every filesystem in turn and dies in the first that refuses the
    // parameter -- `ext3: unknown parameter subvol`, and a hung first boot.
    let cmdline = cmdline.expect("the guest facts were written to the installed root");
    assert!(
        cmdline.contains(&format!("rootfstype={fstype}")),
        "the installed cmdline names no filesystem: {cmdline}"
    );
    if let Some(s) = subvol {
        assert!(
            cmdline.contains(&format!("rootflags={s}")),
            "the installed cmdline names no subvolume: {cmdline}"
        );
    }

    if subvol.is_some() {
        assert!(
            !home_in_root,
            "/home is its own subvolume, so @ carries only the empty mount point"
        );
        run(
            "mount",
            &["-t", "btrfs", "-o", "ro,subvol=@home", &node, &check_s],
        );
        let in_home = check.join("someone").exists();
        let _ = Command::new("umount").arg(&check).output();
        assert!(in_home, "what was written under /home is in @home");
    }
}

/// A reinstall over a disk that held another filesystem: the root partition
/// must read as the new filesystem alone through its own node. A probe of the
/// reused partition, cached between the new table and the new filesystem, once
/// left `wipefs` showing the old xfs beside the new btrfs and blkid naming
/// neither. That was seen on a virtio disk and does not reproduce on a loop
/// device; this holds the outcome either way.
#[test]
fn a_reinstall_reads_as_the_new_filesystem_alone_through_the_partition_node() {
    let what = "reinstall over xfs";
    let Some(()) = gate(what) else {
        return;
    };
    if !have("mkfs.xfs", "-V") || !have("mkfs.btrfs", "--version") || !have("wipefs", "-V") {
        eprintln!("skip {what}: no mkfs.xfs, mkfs.btrfs or wipefs");
        return;
    }
    let lo = Loop::new("reinstall", DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");
    for shape in [RootShape::WritableXfs, RootShape::WritableBtrfs] {
        let spec = DiskImageSpec {
            esp_bytes: ESP_BYTES,
            root: shape,
            target: ImageTarget::Device(lo.dev.clone()),
            ..DiskImageSpec::default()
        };
        let repo = RepoIndex::new();
        let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
        composer.prepare().expect("partition, format and mount");
        stage_sd_boot(&root);
        composer.finalize().expect("finalize onto a device");
    }
    let node = format!("{}p2", lo.dev.display());
    let out = Command::new("wipefs")
        .args(["--no-act", "--noheadings", "--output", "TYPE", &node])
        .output()
        .expect("wipefs");
    let found = String::from_utf8_lossy(&out.stdout).to_string();
    let types: Vec<&str> = found
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(types, ["btrfs"], "{node} must read as btrfs alone: {found}");
}

/// Every mount is undone when a prepared install is abandoned, not only when
/// one finishes -- the failure path is where a leftover mount would appear.
#[test]
fn an_abandoned_install_leaves_nothing_mounted() {
    let Some(()) = gate("abandoned install") else {
        return;
    };
    let lo = Loop::new("abandoned", DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");
    let spec = DiskImageSpec {
        esp_bytes: ESP_BYTES,
        target: ImageTarget::Device(lo.dev.clone()),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
    composer.prepare().expect("partition, format and mount");
    assert!(is_mountpoint(&root));
    drop(composer);
    assert!(
        !is_mountpoint(&root),
        "dropping the composer unmounts the target"
    );
}

/// A baked seed cuts no partition and leaves what the target's own
/// instance-setup wrote on the installed root, after the mounts are gone.
#[test]
fn a_baked_seed_is_written_into_the_installed_root_with_no_partition() {
    let Some(()) = gate("baked seed install") else {
        return;
    };
    let lo = Loop::new("baked", DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");
    let spec = DiskImageSpec {
        esp_bytes: ESP_BYTES,
        root: RootShape::WritableExt4,
        target: ImageTarget::Device(lo.dev.clone()),
        seed: Some(compose_disk::SeedSpec::baked("#cloud-config\nusers: []\n")),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
    composer.prepare().expect("partition, format and mount");
    let bin = root.join(compose_disk::INSTANCE_SETUP_BIN);
    std::fs::create_dir_all(bin.parent().unwrap()).expect("usr/bin");
    std::fs::write(
        &bin,
        "#!/bin/sh\nmkdir -p \"$3/etc/userdb\"\ncp \"$5\" \"$3/etc/userdb/baked\"\n",
    )
    .expect("fake instance-setup");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    stage_sd_boot(&root);
    composer.finalize().expect("finalize onto a device");
    assert!(!is_mountpoint(&root), "nothing may stay mounted after the install");

    let layout = GptLayout::new(DISK_BYTES, ESP_BYTES).expect("layout");
    assert_eq!(layout.root_number(), 2);
    assert!(
        !Path::new(&format!("{}p3", lo.dev.display())).exists(),
        "a baked seed cuts no partition"
    );
    let listing = debugfs_ls(&lo.dev, layout.root_offset(), "/etc/userdb");
    assert!(listing.contains("baked"), "the bake landed on the root: {listing}");
}

/// An encrypted install: a LUKS2 root that its passphrase opens and nothing
/// else does, named on the cmdline and in fstab by the mapping systemd's
/// generator will make, with no mapping and no copy of the passphrase left.
#[test]
fn an_encrypted_root_is_installed_inside_luks2() {
    let Some(()) = gate("encrypted install") else {
        return;
    };
    if !have("cryptsetup", "--version") {
        eprintln!("skip encrypted install: no cryptsetup");
        return;
    }
    const PASS: &[u8] = b"correct horse battery staple";
    let lo = Loop::new("luks", DISK_BYTES, true);
    let root = lo.dir.join("root");
    std::fs::create_dir_all(&root).expect("mountpoint");
    let spec = DiskImageSpec {
        esp_bytes: ESP_BYTES,
        root: RootShape::WritableExt4,
        target: ImageTarget::Device(lo.dev.clone()),
        // No menu: dracut makes a missing boot-manager fatal, and the initrd
        // is dracut-ng's to build, tested in dracut_initrd.rs, not here.
        guest: Some(compose_disk::GuestConfig {
            initrd: compose_disk::Initrd::Dracut,
            seed_boot_entries: false,
            ..compose_disk::GuestConfig::for_root(RootShape::WritableExt4)
        }),
        encryption: Some(compose_disk::RootEncryption {
            passphrase: compose_disk::Passphrase::new(PASS).expect("passphrase"),
        }),
        ..DiskImageSpec::default()
    };
    let repo = RepoIndex::new();
    let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
    composer.prepare().expect("partition, encrypt, format and mount");
    std::fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
    std::fs::write(root.join("usr/bin/marker"), b"composed\n").expect("marker");
    std::fs::write(root.join("usr/bin/systemd-cryptsetup"), b"stand-in\n").expect("stand-in");
    stage_sd_boot(&root);
    composer.finalize().expect("finalize onto a device");
    assert!(!is_mountpoint(&root), "nothing may stay mounted after the install");

    let node = format!("{}p2", lo.dev.display());
    let luks = Command::new("cryptsetup").args(["luksDump", &node]).output().expect("luksDump");
    let dump = String::from_utf8_lossy(&luks.stdout);
    assert!(
        dump.lines().any(|l| l.starts_with("Version:") && l.trim_end().ends_with('2')),
        "not LUKS2: {dump}"
    );
    let uuid = Command::new("cryptsetup").args(["luksUUID", &node]).output().expect("luksUUID");
    let uuid = String::from_utf8_lossy(&uuid.stdout).trim().to_string();
    let mapped = compose_disk::mapper_node(&uuid);
    assert!(!mapped.exists(), "the install left its mapping open: {}", mapped.display());

    let open = |name: &str, pass: &[u8]| {
        use std::io::Write;
        let mut c = Command::new("cryptsetup")
            .args(["open", "--type", "luks2", "--key-file=-", &node, name])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("cryptsetup open");
        let _ = c.stdin.take().unwrap().write_all(pass);
        c.wait().expect("wait").success()
    };
    let name = format!("compose-disk-check-{}", std::process::id());
    assert!(!open(&name, b"wrong horse"), "a wrong passphrase opened the volume");
    assert!(open(&name, PASS), "the passphrase does not open the volume");

    let check = lo.dir.join("check");
    std::fs::create_dir_all(&check).expect("check");
    let check_s = check.display().to_string();
    let mapper = format!("/dev/mapper/{name}");
    run("mount", &["-t", "ext4", "-o", "ro", &mapper, &check_s]);
    let marker = std::fs::read(check.join("usr/bin/marker"));
    let cmdline = std::fs::read_to_string(check.join("etc/kernel/cmdline"));
    let fstab = std::fs::read_to_string(check.join("etc/fstab"));
    let crypttab = check.join("etc/crypttab").exists();
    let leaked = contains_bytes(&check, PASS) || contains_bytes(&lo.dir.join("root"), PASS);
    let _ = Command::new("umount").arg(&check).output();
    let _ = Command::new("cryptsetup").args(["close", &name]).output();

    assert_eq!(marker.expect("the marker is inside the volume"), b"composed\n");
    let cmdline = cmdline.expect("cmdline");
    assert!(
        cmdline.contains(&format!("rd.luks.uuid={uuid} root={}", mapped.display())),
        "{cmdline}"
    );
    assert!(!cmdline.contains("root=PARTUUID="), "{cmdline}");
    let fstab = fstab.expect("fstab");
    assert!(fstab.starts_with(&format!("{}\t/\text4\t", mapped.display())), "{fstab}");
    assert!(!crypttab, "an install seeds nothing into /etc");
    assert!(!leaked, "the passphrase was written into the install");
}

/// Whether any regular file under `dir` carries `needle`.
fn contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => contains_bytes(&p, needle),
            Ok(t) if t.is_file() => std::fs::read(&p)
                .is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle)),
            _ => false,
        }
    })
}

/// Two installs must not be the same disk, and neither may be the medium.
///
/// With the stick still attached, one shared set of GUIDs meant the firmware
/// resolved our own boot entry -- short-form HD(1,GPT,<esp guid>) -- to
/// whichever ESP it found first, and the kernel resolved root=PARTUUID= to
/// the medium's read-only erofs root, which it then panicked mounting rw.
#[test]
fn each_install_gets_its_own_identifiers() {
    let Some(()) = gate("install identity") else {
        return;
    };
    let mut seen: Vec<(String, String, String, String)> = Vec::new();
    for tag in ["identity-a", "identity-b"] {
        let lo = Loop::new(tag, DISK_BYTES, true);
        let root = lo.dir.join("root");
        std::fs::create_dir_all(&root).expect("mountpoint");
        let spec = DiskImageSpec {
            esp_bytes: ESP_BYTES,
            target: ImageTarget::Device(lo.dev.clone()),
            guest: Some(compose_disk::GuestConfig::default()),
            ..DiskImageSpec::default()
        };
        let repo = RepoIndex::new();
        let mut composer = compose_disk::open(spec, &root, &repo, &NoStore);
        composer.prepare().expect("partition, format and mount");
        stage_sd_boot(&root);
        composer.finalize().expect("finalize onto a device");

        let disk = sgdisk_disk_guid(&lo.dev);
        let esp = sgdisk_part_guid(&lo.dev, 1);
        let root_uuid = sgdisk_part_guid(&lo.dev, 2);
        assert_ne!(
            root_uuid,
            compose_disk::ROOT_PARTUUID,
            "an install must not carry the medium's root PARTUUID"
        );

        let mnt = lo.dir.join("check");
        std::fs::create_dir_all(&mnt).expect("check");
        run(
            "mount",
            &[
                "-t",
                "ext4",
                "-o",
                "ro",
                &format!("{}p2", lo.dev.display()),
                &mnt.display().to_string(),
            ],
        );
        let fstab = std::fs::read_to_string(mnt.join("etc/fstab"));
        let machine_id = std::fs::read_to_string(mnt.join("etc/machine-id"));
        let boot_cfg = std::fs::read_to_string(mnt.join("etc/boot-manager.toml"));
        let _ = Command::new("umount").arg(&mnt).output();
        let fstab = fstab.expect("the guest facts were written to the installed root");

        let machine_id = machine_id.expect("machine-id");
        assert!(
            machine_id.is_empty(),
            "systemd generates it on the first boot: {machine_id:?}"
        );
        let boot_cfg = boot_cfg.expect("boot-manager.toml");
        let token = boot_cfg
            .lines()
            .find_map(|l| l.strip_prefix("entry_token = "))
            .map(|v| v.trim().trim_matches('"').to_string())
            .expect("an entry token pins the BLS namespace");
        assert!(!token.is_empty());
        assert!(
            fstab.contains(&format!("PARTUUID={root_uuid}\t/")),
            "{fstab}"
        );
        assert!(fstab.contains(&format!("PARTUUID={esp}\t/boot")), "{fstab}");
        assert!(
            !fstab.contains("LABEL=ESP"),
            "the medium answers to that label too: {fstab}"
        );
        seen.push((disk, esp, root_uuid, token));
    }
    assert_ne!(seen[0], seen[1], "two installs must not share identifiers");
}

/// An install refuses a closure with no systemd-boot to put on the ESP; these
/// tests install no closure, so they place a stand-in where it would land.
fn stage_sd_boot(root: &Path) {
    let efi = root.join("usr/lib/systemd/boot/efi/systemd-bootx64.efi");
    std::fs::create_dir_all(efi.parent().unwrap()).expect("efi dir");
    std::fs::write(&efi, b"MZ stand-in\n").expect("sd-boot stand-in");
}

/// sgdisk prints GUIDs upper-cased; everything else here is lower-case.
fn sgdisk_field(out: &str, field: &str) -> String {
    out.lines()
        .find_map(|l| l.trim().strip_prefix(field))
        .map(|v| v.trim().to_lowercase())
        .unwrap_or_else(|| panic!("no {field:?} in:\n{out}"))
}

fn sgdisk_part_guid(dev: &Path, index: u32) -> String {
    let out = Command::new("sgdisk")
        .arg("-i")
        .arg(index.to_string())
        .arg(dev)
        .output()
        .expect("sgdisk -i");
    sgdisk_field(
        &String::from_utf8_lossy(&out.stdout),
        "Partition unique GUID: ",
    )
}

fn sgdisk_disk_guid(dev: &Path) -> String {
    let out = Command::new("sgdisk")
        .arg("-p")
        .arg(dev)
        .output()
        .expect("sgdisk -p");
    sgdisk_field(
        &String::from_utf8_lossy(&out.stdout),
        "Disk identifier (GUID): ",
    )
}

fn is_mountpoint(path: &Path) -> bool {
    let want = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .any(|m| Path::new(m) == want)
}

fn sgdisk_last_sector(dev: &Path, index: u32) -> u64 {
    let out = Command::new("sgdisk")
        .arg("-i")
        .arg(index.to_string())
        .arg(dev)
        .output()
        .expect("sgdisk -i");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix("Last sector: "))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no last sector in sgdisk -i {index}:\n{text}"))
}

fn debugfs_ls(dev: &Path, offset: u64, dir: &str) -> String {
    let out = Command::new("debugfs")
        .arg("-R")
        .arg(format!("ls -l {dir}"))
        .arg(format!("{}?offset={offset}", dev.display()))
        .output()
        .expect("debugfs");
    String::from_utf8_lossy(&out.stdout).to_string()
}
