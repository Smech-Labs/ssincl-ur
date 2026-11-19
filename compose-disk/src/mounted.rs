//! Installing onto a device by mounting it.
//!
//! A writable root on a device target is not staged and then imaged. The disk
//! is partitioned, every partition is formatted empty on its own node, the
//! root is mounted, and the composer extracts the closure straight onto it;
//! the ESP is mounted over `/boot` once the triggers have run.
//!
//! The file-target path stages because it has to build without privilege and
//! byte-reproducibly. A device install has neither constraint, and the scratch
//! it would stage into is the live medium's own: RAM, or a small persistence
//! partition, against a staged tree the size of the install -- and for XFS and
//! btrfs a second copy of it as a root image, which is what ran out first.
//!
//! This runs as real root. pkg puts the compose in a private mount namespace,
//! so a process killed part way leaves no mount behind; every mount is also
//! undone on drop, which covers every ending but a signal.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::crypt::{self, Mapping, RootEncryption};
use crate::error::Error;
use crate::gpt::{self, BTRFS_HOME_SUBVOL, BTRFS_ROOT_SUBVOL, DiskIdentity, GptLayout};
use crate::guest::RootShape;
use crate::seed::SeedSpec;

/// How long the kernel gets to publish the partition nodes of a new table.
const PARTITION_WAIT: Duration = Duration::from_secs(10);

/// When to stop waiting quietly and ask the kernel to re-read the table.
const PARTITION_NUDGE: Duration = Duration::from_secs(2);

/// FAT has no owners or modes. `quiet` makes the chown and chmod that a file
/// copy and boot-manager perform succeed as no-ops instead of failing EPERM.
const VFAT_OPTIONS: &str = "quiet";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountStep {
    pub source: PathBuf,
    pub target: PathBuf,
    pub fstype: &'static str,
    pub options: Option<String>,
}

impl MountStep {
    fn vfat(source: &Path, target: &Path) -> MountStep {
        MountStep {
            source: source.to_path_buf(),
            target: target.to_path_buf(),
            fstype: "vfat",
            options: Some(VFAT_OPTIONS.to_string()),
        }
    }

    fn argv(&self) -> Vec<String> {
        let mut v = vec!["-t".to_string(), self.fstype.to_string()];
        if let Some(o) = &self.options {
            v.push("-o".into());
            v.push(o.clone());
        }
        v.push(self.source.display().to_string());
        v.push(self.target.display().to_string());
        v
    }
}

/// The mounts that make `root` the installed system's `/`, in order.
///
/// btrfs mounts twice, `@` at the root and `@home` over its `/home` -- the
/// pair the guest's fstab names -- so extraction lands in the subvolume the
/// booted system will find it in.
pub(crate) fn root_mounts(shape: RootShape, node: &Path, root: &Path) -> Vec<MountStep> {
    let step = |target: PathBuf, fstype: &'static str, options: Option<String>| MountStep {
        source: node.to_path_buf(),
        target,
        fstype,
        options,
    };
    match shape {
        RootShape::WritableExt4 => vec![step(root.to_path_buf(), "ext4", None)],
        RootShape::WritableXfs => vec![step(root.to_path_buf(), "xfs", None)],
        RootShape::WritableBtrfs => vec![
            step(
                root.to_path_buf(),
                "btrfs",
                Some(format!("subvol={BTRFS_ROOT_SUBVOL}")),
            ),
            step(
                root.join("home"),
                "btrfs",
                Some(format!("subvol={BTRFS_HOME_SUBVOL}")),
            ),
        ],
        RootShape::ReadOnlyErofs | RootShape::LiveIso => Vec::new(),
    }
}

/// Everything [`Mounted::prepare`] needs.
pub(crate) struct Prepare<'a> {
    pub disk: &'a Path,
    pub layout: &'a GptLayout,
    pub shape: RootShape,
    /// The mountpoint, which becomes the composer's staging directory.
    pub root: &'a Path,
    /// Small scratch: boot-manager's offline config, the btrfs skeleton and
    /// the seed's mountpoint. Never anything the size of the install.
    pub work: &'a Path,
    pub esp_label: &'a str,
    pub root_label: &'a str,
    /// The identifiers this disk is to carry. See [`DiskIdentity`].
    pub identity: &'a DiskIdentity,
    /// LUKS2 around the root, keyed under `identity.luks`.
    pub encryption: Option<&'a RootEncryption>,
}

/// A device whose filesystems are made and mounted, and the record of how to
/// take them down again.
pub(crate) struct Mounted {
    root: PathBuf,
    work: PathBuf,
    esp: PathBuf,
    seed: Option<PathBuf>,
    seed_volume: Option<String>,
    /// Mountpoints in the order they were mounted.
    stack: Vec<PathBuf>,
    /// The open LUKS mapping the root is on. Its own drop closes it, and
    /// fields drop after [`Mounted`]'s Drop has unmounted what is on it.
    mapping: Option<Mapping>,
}

impl Mounted {
    /// Partition the disk, format every partition, and mount the root.
    pub(crate) fn prepare(p: &Prepare<'_>) -> Result<Mounted, Error> {
        refuse_occupied(p.root)?;
        std::fs::create_dir_all(p.work).map_err(|e| Error::io(p.work, e))?;

        gpt::partition_with(p.disk, p.layout, p.identity)?;
        let esp = wait_for_partition(p.disk, p.layout.esp_number())?;
        let seed = match p.layout.seed_number() {
            Some(n) => Some(wait_for_partition(p.disk, n)?),
            None => None,
        };
        let root_node = wait_for_partition(p.disk, p.layout.root_number())?;
        let mapping = match p.encryption {
            Some(enc) => {
                let uuid = p.identity.luks.as_deref().ok_or_else(|| {
                    Error::Layout("an encrypted root needs a LUKS UUID in the disk identity".into())
                })?;
                Some(crypt::format_and_open(&root_node, uuid, enc)?)
            }
            None => None,
        };
        let root_node = mapping.as_ref().map_or(root_node, |m| m.node().to_path_buf());

        gpt::format_esp_node(
            &esp,
            p.layout,
            p.esp_label,
            p.identity.esp_volume.as_deref(),
        )?;
        gpt::format_root_node(
            &root_node,
            p.layout,
            p.shape,
            p.root_label,
            p.work,
            p.identity,
        )?;

        let mut m = Mounted {
            root: p.root.to_path_buf(),
            work: p.work.to_path_buf(),
            esp,
            seed,
            seed_volume: p.identity.seed_volume.clone(),
            stack: Vec::new(),
            mapping,
        };
        for step in root_mounts(p.shape, &root_node, p.root) {
            m.mount(&step)?;
        }
        Ok(m)
    }

    pub(crate) fn work(&self) -> &Path {
        &self.work
    }

    fn mount(&mut self, step: &MountStep) -> Result<(), Error> {
        std::fs::create_dir_all(&step.target).map_err(|e| Error::io(&step.target, e))?;
        gpt::run("mount", &step.argv())?;
        self.stack.push(step.target.clone());
        Ok(())
    }

    /// Mount the ESP over the root's `/boot`.
    ///
    /// Whatever the packages and triggers left in `/boot` is moved onto the
    /// ESP first rather than shadowed by it: the booted system mounts the ESP
    /// there too, and anything underneath would be unreachable for good.
    pub(crate) fn mount_esp(&mut self) -> Result<(), Error> {
        let boot = self.root.join("boot");
        let held = self.root.join(".boot.compose");
        let occupied = std::fs::read_dir(&boot)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if occupied {
            std::fs::rename(&boot, &held).map_err(|e| Error::io(&boot, e))?;
        }
        let esp = self.esp.clone();
        self.mount(&MountStep::vfat(&esp, &boot))?;
        if occupied {
            copy_tree(&held, &boot)?;
            std::fs::remove_dir_all(&held).map_err(|e| Error::io(&held, e))?;
        }
        Ok(())
    }

    /// Write the seed, then take every mount down.
    ///
    /// An unmount that fails is an error rather than a warning: it is the
    /// step that flushes the filesystem, and a disk reported installed while
    /// its writes are still in the page cache is not.
    pub(crate) fn finish(mut self, seed: Option<&SeedSpec>) -> Result<(), Error> {
        if let (Some(node), Some(spec)) = (self.seed.clone(), seed) {
            gpt::format_seed_node(&node, &spec.label, self.seed_volume.as_deref())?;
            let dir = self.work.join("seed");
            self.mount(&MountStep::vfat(&node, &dir))?;
            for (name, body) in spec.documents() {
                let path = dir.join(name);
                std::fs::write(&path, body).map_err(|e| Error::io(&path, e))?;
            }
        }
        while let Some(target) = self.stack.last() {
            gpt::run("umount", &[target.display().to_string()])?;
            self.stack.pop();
        }
        if let Some(mapping) = self.mapping.take() {
            mapping.close()?;
        }
        let _ = std::fs::remove_dir_all(&self.work);
        Ok(())
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        while let Some(target) = self.stack.pop() {
            let unmounted = Command::new("umount")
                .arg(&target)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !unmounted {
                let _ = Command::new("umount").arg("--lazy").arg(&target).output();
            }
        }
    }
}

/// A mountpoint with something in it would have that content shadowed and
/// the install would look as if it had written it.
fn refuse_occupied(root: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(root).map_err(|e| Error::io(root, e))?;
    let occupied = std::fs::read_dir(root)
        .map_err(|e| Error::io(root, e))?
        .next()
        .is_some();
    if occupied {
        return Err(Error::Layout(format!(
            "{} is where the target's root is mounted, and it is not empty",
            root.display()
        )));
    }
    Ok(())
}

/// The node for partition `number` of `disk`, once the kernel has published it.
pub(crate) fn wait_for_partition(disk: &Path, number: u32) -> Result<PathBuf, Error> {
    let start = Instant::now();
    let mut nudged = false;
    loop {
        if let Some(node) = crate::device::partition_node(disk, number)? {
            if node.exists() {
                return Ok(node);
            }
        }
        let waited = start.elapsed();
        if waited >= PARTITION_WAIT {
            return Err(Error::Layout(format!(
                "the kernel published no node for partition {number} of {} within {} s \
                 of the partition table being written",
                disk.display(),
                PARTITION_WAIT.as_secs()
            )));
        }
        if waited >= PARTITION_NUDGE && !nudged {
            let _ = Command::new("partx").arg("--update").arg(disk).output();
            nudged = true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Copy a tree onto a FAT volume. Links are followed, since FAT has none,
/// which is what mcopy did on the imaged path.
fn copy_tree(from: &Path, to: &Path) -> Result<(), Error> {
    for ent in std::fs::read_dir(from).map_err(|e| Error::io(from, e))? {
        let ent = ent.map_err(|e| Error::io(from, e))?;
        let src = ent.path();
        let dest = to.join(ent.file_name());
        let meta = std::fs::metadata(&src).map_err(|e| Error::io(&src, e))?;
        if meta.is_dir() {
            std::fs::create_dir_all(&dest).map_err(|e| Error::io(&dest, e))?;
            copy_tree(&src, &dest)?;
        } else {
            std::fs::copy(&src, &dest).map_err(|e| Error::io(&dest, e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn an_occupied_mountpoint_is_refused_and_a_missing_one_is_made() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        refuse_occupied(&root).expect("missing is made");
        assert!(root.is_dir());
        refuse_occupied(&root).expect("empty is fine");
        std::fs::write(root.join("x"), b"x").unwrap();
        let r = refuse_occupied(&root);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("not empty")), "{r:?}");
    }

    #[test]
    fn ext4_and_xfs_mount_the_partition_once_at_the_root() {
        for (shape, fstype) in [
            (RootShape::WritableExt4, "ext4"),
            (RootShape::WritableXfs, "xfs"),
        ] {
            let steps = root_mounts(shape, Path::new("/dev/vdb3"), Path::new("/run/x.root"));
            assert_eq!(
                steps,
                [MountStep {
                    source: "/dev/vdb3".into(),
                    target: "/run/x.root".into(),
                    fstype,
                    options: None,
                }]
            );
        }
    }

    #[test]
    fn btrfs_mounts_the_root_subvolume_and_home_over_it() {
        let steps = root_mounts(
            RootShape::WritableBtrfs,
            Path::new("/dev/vdb3"),
            Path::new("/run/x.root"),
        );
        let argv: Vec<Vec<String>> = steps.iter().map(MountStep::argv).collect();
        assert_eq!(
            argv,
            [
                ["-t", "btrfs", "-o", "subvol=@", "/dev/vdb3", "/run/x.root"],
                [
                    "-t",
                    "btrfs",
                    "-o",
                    "subvol=@home",
                    "/dev/vdb3",
                    "/run/x.root/home"
                ],
            ]
        );
    }

    #[test]
    fn an_erofs_root_is_never_mounted_to_be_installed_into() {
        assert!(
            root_mounts(
                RootShape::ReadOnlyErofs,
                Path::new("/dev/x"),
                Path::new("/r")
            )
            .is_empty()
        );
        assert!(
            gpt::root_mkfs_argv(
                RootShape::ReadOnlyErofs,
                Path::new("/dev/x"),
                "l",
                Path::new("/s"),
                &DiskIdentity::pinned()
            )
            .is_err()
        );
    }

    #[test]
    fn fat_volumes_are_mounted_so_ownership_changes_are_no_ops() {
        let s = MountStep::vfat(Path::new("/dev/vdb1"), Path::new("/r/boot"));
        assert_eq!(
            s.argv(),
            ["-t", "vfat", "-o", "quiet", "/dev/vdb1", "/r/boot"]
        );
    }

    /// Made empty, on the node, with the identities the image builders pin --
    /// and none of their offset, size or population arguments.
    #[test]
    fn root_filesystems_are_made_empty_on_the_partition_node() {
        let node = Path::new("/dev/nvme0n1p3");
        let skel = Path::new("/run/x.work/btrfs-skeleton");
        // Population, offset and size, spelled per tool: mke2fs -d and -E
        // offset=, mkfs.xfs -p and -d file,name=, mkfs.btrfs -b.
        for (shape, banned) in [
            (RootShape::WritableExt4, &["-d", "-E"][..]),
            (RootShape::WritableXfs, &["-p", "-d"][..]),
            (RootShape::WritableBtrfs, &["-b"][..]),
        ] {
            let (_, args) =
                gpt::root_mkfs_argv(shape, node, "ur-root", skel, &DiskIdentity::pinned()).unwrap();
            assert_eq!(
                args.last().map(String::as_str),
                Some("/dev/nvme0n1p3"),
                "{shape:?}"
            );
            for &banned in banned {
                assert!(
                    !args.iter().any(|a| a == banned),
                    "{shape:?} passes {banned}: {args:?}"
                );
            }
            assert!(args.windows(2).any(|w| w == ["-L", "ur-root"]), "{shape:?}");
        }
        let (tool, btrfs) = gpt::root_mkfs_argv(
            RootShape::WritableBtrfs,
            node,
            "ur-root",
            skel,
            &DiskIdentity::pinned(),
        )
        .unwrap();
        assert_eq!(tool, "mkfs.btrfs");
        for pair in [
            ["--rootdir", "/run/x.work/btrfs-skeleton"],
            ["--subvol", "default:@"],
            ["--subvol", "rw:@home"],
        ] {
            assert!(btrfs.windows(2).any(|w| w == pair), "{pair:?} in {btrfs:?}");
        }
        assert_eq!(
            gpt::root_mkfs_argv(
                RootShape::WritableXfs,
                node,
                "ur-root",
                skel,
                &DiskIdentity::pinned()
            )
            .unwrap()
            .0,
            "mkfs.xfs"
        );
    }

    #[test]
    fn partition_numbers_follow_the_seed() {
        let plain = GptLayout::new(20 * GIB, GptLayout::DEFAULT_ESP_BYTES).unwrap();
        assert_eq!(
            (plain.esp_number(), plain.seed_number(), plain.root_number()),
            (1, None, 2)
        );
        let seeded =
            GptLayout::new_with_seed(20 * GIB, GptLayout::DEFAULT_ESP_BYTES, 16 * 1024 * 1024)
                .unwrap();
        assert_eq!(
            (
                seeded.esp_number(),
                seeded.seed_number(),
                seeded.root_number()
            ),
            (1, Some(2), 3)
        );
    }

    /// `/dev/vdb3`, `/dev/nvme0n1p3` and `/dev/loop0p3` are all partition 3,
    /// so the number is read from sysfs rather than the name being spelled.
    /// An install leaves the id for systemd to generate on the first boot,
    /// and pins the BLS namespace to this disk's own token so the entries
    /// composed onto its ESP survive that.
    #[test]
    fn an_install_blanks_the_machine_id_and_pins_its_own_entry_token() {
        let dir = tempfile::tempdir().unwrap();
        let id = DiskIdentity::fresh().unwrap();
        let cfg = crate::installed_guest(&crate::GuestConfig::default(), &id);
        crate::guest::apply(dir.path(), &cfg).unwrap();

        let machine_id = std::fs::read_to_string(dir.path().join("etc/machine-id")).unwrap();
        assert!(machine_id.is_empty(), "left for first boot: {machine_id:?}");

        let token = id.entry_token.clone().unwrap();
        let boot = std::fs::read_to_string(dir.path().join("etc/boot-manager.toml")).unwrap();
        assert!(
            boot.contains(&format!("entry_token = \"{token}\"")),
            "{boot}"
        );
        assert_ne!(token, crate::GuestConfig::default().entry_token);
    }

    #[test]
    fn a_partition_is_found_by_its_number_not_its_name() {
        let disk = tempfile::tempdir().unwrap();
        for (name, number, dev) in [("nvme0n1p1", "1", "259:1"), ("nvme0n1p3", "3", "259:3")] {
            let dir = disk.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("partition"), format!("{number}\n")).unwrap();
            std::fs::write(dir.join("dev"), format!("{dev}\n")).unwrap();
        }
        std::fs::create_dir(disk.path().join("queue")).unwrap();

        assert_eq!(
            crate::device::partition_name(disk.path(), 3).as_deref(),
            Some("nvme0n1p3")
        );
        assert_eq!(crate::device::partition_name(disk.path(), 2), None);
    }

    #[test]
    fn a_tree_is_copied_whole_with_links_followed() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("from"), t.path().join("to"));
        std::fs::create_dir_all(from.join("EFI/LINUX")).unwrap();
        std::fs::write(from.join("EFI/LINUX/k"), b"kernel").unwrap();
        std::os::unix::fs::symlink("EFI/LINUX/k", from.join("link")).unwrap();
        std::fs::create_dir(&to).unwrap();
        copy_tree(&from, &to).unwrap();
        assert_eq!(std::fs::read(to.join("EFI/LINUX/k")).unwrap(), b"kernel");
        let link = std::fs::symlink_metadata(to.join("link")).unwrap();
        assert!(link.is_file(), "FAT has no links: {link:?}");
    }
}
