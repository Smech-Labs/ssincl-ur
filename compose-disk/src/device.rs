//! Composing onto a block device instead of an image file.
//!
//! A writable root is installed into the mounted device -- see `mounted.rs`
//! -- and needs two things from here: the size, which comes from the device
//! rather than from `size_mib`, and the partition nodes the kernel publishes
//! once the table is written. A read-only root still stages and writes at
//! byte offsets, for which `create_raw` must not create, remove or truncate
//! the device. Either way there is no finalize copy: `to_raw`/`to_qcow2`
//! publish an intermediate at an operator's path, and a device has already
//! been written in place.
//!
//! ## Why the refusal lives here
//!
//! "Empty disks only" is enforced next to the write, not only in the GUI that
//! greys the row out. A GUI that is the only thing between a typo and
//! somebody's disk is one dialog away from eating it. `--force` is the single
//! override, per `docs/design/install.md`: everything it waives is named on
//! [`DeviceTarget::overridden`] so the operator is told what was bypassed
//! rather than discovering it later.
//!
//! ## Refused on state, never on kind
//!
//! `live-install`'s probe excludes `loop`, `ram`, `zram`, `dm-*` and `md*` by
//! name, but that is an installer-UX rule about what to *offer* in a list. It
//! is not a safety rule and it is not repeated here: a loop device is how any
//! of this gets tested, and refusing one by name would make the device path
//! untestable without a spare disk. What is refused is state -- mounted, held,
//! carrying a table or a filesystem, or not a whole disk.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::Error;

/// How much of the head is read looking for a filesystem signature. 128 KiB
/// rather than the 64 KiB `install.md` names, because btrfs puts its
/// superblock at 64 KiB + 64 and would sit exactly past a 64 KiB window.
const HEAD_BYTES: u64 = 128 * 1024;

/// How much of the tail is read. An md 0.90 superblock sits at the last
/// 64 KiB-aligned offset and an md 1.0 one 8 KiB from the end; both land here.
const TAIL_BYTES: u64 = 64 * 1024;

/// Why a device was refused as a compose target.
///
/// Every variant is overridable by `--force`, and every override is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The path exists but is not a block device node.
    NotBlockDevice,
    /// A partition, not a whole disk. Writing a GPT into one produces a disk
    /// whose real table still describes something else.
    NotWholeDisk { parent: String },
    /// The device, or one of its partitions, is mounted.
    Mounted { dev: String, at: String },
    /// Something has the device open as its backing store -- a dm target, an
    /// assembled md array, an active swap.
    Held { dev: String, by: String },
    /// LBA 0 or LBA 1 already describes partitions.
    PartitionTable { kind: &'static str },
    /// A filesystem, RAID or LVM signature, from the head or the tail.
    Signature { name: &'static str, offset: u64 },
    /// The mount table could not be read, so nothing says the disk is unmounted.
    MountStateUnknown { why: String },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotBlockDevice => write!(f, "not a block device"),
            Refusal::NotWholeDisk { parent } => {
                write!(f, "a partition of {parent}, not a whole disk")
            }
            Refusal::Mounted { dev, at } => write!(f, "{dev} is mounted at {at}"),
            Refusal::Held { dev, by } => write!(f, "{dev} is held by {by}"),
            Refusal::PartitionTable { kind } => write!(f, "carries a {kind} partition table"),
            Refusal::Signature { name, offset } => {
                write!(f, "carries a {name} signature at offset {offset}")
            }
            Refusal::MountStateUnknown { why } => write!(f, "mount state unknown: {why}"),
        }
    }
}

/// A device accepted as a compose target: where it is, how big it is, and
/// whatever `--force` waived to get here.
#[derive(Debug, Clone)]
pub struct DeviceTarget {
    pub path: PathBuf,
    pub bytes: u64,
    /// Refusals `--force` overrode. Empty on an ordinary accept. Never
    /// discarded: `install.md`'s first invariant is that overrides are
    /// reported, not silenced.
    pub overridden: Vec<Refusal>,
}

/// Check `path` and accept it as a compose target.
///
/// `force` turns every refusal into a reported override rather than an error.
pub fn open_target(path: &Path, force: bool) -> Result<DeviceTarget, Error> {
    let refusals = inspect(path)?;
    if !refusals.is_empty() && !force {
        let detail = refusals
            .iter()
            .map(|r| format!("  - {r}"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(Error::DeviceRefused {
            path: path.to_path_buf(),
            detail,
        });
    }
    Ok(DeviceTarget {
        path: path.to_path_buf(),
        bytes: size_bytes(path)?,
        overridden: refusals,
    })
}

/// Every reason `path` is not an empty whole disk, in the order they are
/// checked. An empty vector is an accept.
pub fn inspect(path: &Path) -> Result<Vec<Refusal>, Error> {
    let md = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
    let mut out = Vec::new();
    if !md.file_type().is_block_device() {
        // The sysfs-rooted checks have nothing to resolve against, but the
        // on-disk ones still do: a regular file forced as a target is still
        // refused for carrying a filesystem.
        out.push(Refusal::NotBlockDevice);
        out.extend(content_refusals(path)?);
        return Ok(out);
    }
    let sysfs = sysfs_dir(md.rdev());
    let name = device_name(&sysfs);

    if sysfs.join("partition").exists() {
        let parent = sysfs
            .parent()
            .map(device_name)
            .unwrap_or_else(|| "?".to_string());
        out.push(Refusal::NotWholeDisk { parent });
    }

    // The disk and every partition node the kernel has published for it. A
    // mounted /dev/sda1 refuses /dev/sda, which is the whole point of asking.
    let mut nodes = vec![(md.rdev(), name.clone(), sysfs.clone())];
    nodes.extend(partitions(&sysfs));

    let mounts = mountinfo(Path::new("/proc/self/mountinfo")).unwrap_or_else(|r| {
        out.push(r);
        Vec::new()
    });
    for (rdev, dev, dir) in &nodes {
        let key = (major(*rdev), minor(*rdev));
        if let Some(at) = mounts.iter().find(|(k, _)| *k == key).map(|(_, at)| at) {
            out.push(Refusal::Mounted {
                dev: dev.clone(),
                at: at.clone(),
            });
        }
        for by in holders(dir) {
            out.push(Refusal::Held {
                dev: dev.clone(),
                by,
            });
        }
    }

    out.extend(content_refusals(path)?);
    Ok(out)
}

/// The refusals that come from the bytes on the device rather than from the
/// kernel's view of it: a partition table, or a filesystem signature.
fn content_refusals(path: &Path) -> Result<Vec<Refusal>, Error> {
    let mut out = Vec::new();
    let total = size_bytes(path)?;
    let mut f = File::open(path).map_err(|e| Error::io(path, e))?;

    let head = read_at(&mut f, path, 0, HEAD_BYTES.min(total))?;
    if let Some(kind) = partition_table(&head) {
        out.push(Refusal::PartitionTable { kind });
    }
    for (name, offset) in head_signatures(&head) {
        out.push(Refusal::Signature { name, offset });
    }

    if total > HEAD_BYTES {
        let start = total.saturating_sub(TAIL_BYTES);
        let tail = read_at(&mut f, path, start, TAIL_BYTES)?;
        for (name, offset) in tail_signatures(&tail, start) {
            out.push(Refusal::Signature { name, offset });
        }
    }
    Ok(out)
}

/// The device's size in bytes.
///
/// `SEEK_END` on a block device returns what `BLKGETSIZE64` reports -- the
/// kernel sets the node's size from the same value -- and needs no ioctl, so
/// the crate keeps `#![forbid(unsafe_code)]` and takes no libc dependency.
pub fn size_bytes(path: &Path) -> Result<u64, Error> {
    let md = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
    if !md.file_type().is_block_device() {
        return Ok(md.len());
    }
    let mut f = File::open(path).map_err(|e| Error::io(path, e))?;
    f.seek(SeekFrom::End(0)).map_err(|e| Error::io(path, e))
}

/// Whether `path` is a block device node. `create_raw` asks so it can leave
/// one alone; a device must not be created, removed or truncated.
pub fn is_block_device(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.file_type().is_block_device())
        .unwrap_or(false)
}

fn read_at(f: &mut File, path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, Error> {
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| Error::io(path, e))?;
    let mut buf = Vec::new();
    f.take(len)
        .read_to_end(&mut buf)
        .map_err(|e| Error::io(path, e))?;
    Ok(buf)
}

// -- after the write --------------------------------------------------------

/// A re-read refused as busy is retried this many times, this far apart: what
/// holds a partition right after the last umount is usually udev's own probe.
const REREAD_TRIES: u32 = 5;
const REREAD_BACKOFF: Duration = Duration::from_millis(200);

/// Make every node of a written disk read what is on it, and have udev probe
/// it again. A no-op for anything but a block device.
///
/// The whole disk and each partition node have page caches of their own. A
/// probe of a reused partition, run when the new table appeared and before
/// its filesystem was written, can outlive the install: `wipefs` then reports
/// the previous filesystem beside the new one and blkid names neither. Done
/// once, after the last write, rather than also after the table is written:
/// that probe is asynchronous and lands after any flush there could, so only
/// a flush ordered after every write closes the race.
///
/// A failed flush fails the install, since nothing then vouches for what the
/// partitions read. A refused re-read only warns: the caches are already
/// flushed, so what is stale is udev's record, not the disk.
pub(crate) fn settle(disk: &Path) -> Result<(), Error> {
    let md = std::fs::metadata(disk).map_err(|e| Error::io(disk, e))?;
    if !md.file_type().is_block_device() {
        return Ok(());
    }
    for node in settle_nodes(disk, &sysfs_dir(md.rdev())) {
        if node.exists() {
            blockdev("--flushbufs", &node)?;
        }
    }
    if let Some(warning) = reread(disk) {
        eprintln!("warn: {warning}");
    }
    Ok(())
}

/// The disk itself, then the node of every partition sysfs lists under it.
fn settle_nodes(disk: &Path, sysfs: &Path) -> Vec<PathBuf> {
    let mut out = vec![disk.to_path_buf()];
    out.extend(
        partitions(sysfs)
            .into_iter()
            .map(|(_, name, _)| PathBuf::from("/dev").join(name)),
    );
    out
}

/// `blockdev(8)` rather than the ioctl: the crate forbids unsafe and takes no
/// libc, and util-linux is already what `partx`, `mount` and `umount` come from.
fn blockdev(op: &str, node: &Path) -> Result<(), Error> {
    let out = Command::new("blockdev")
        .arg(op)
        .arg(node)
        .output()
        .map_err(|e| crate::gpt::spawn_err("blockdev", e))?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: format!("blockdev {op} {}", node.display()),
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Re-read the table, falling back to `partx --update` (BLKPG, which works on
/// a busy disk but announces only what changed). `Some` is the warning.
fn reread(disk: &Path) -> Option<String> {
    reread_with(disk, || blockdev("--rereadpt", disk), REREAD_BACKOFF)
}

fn reread_with(
    disk: &Path,
    mut rereadpt: impl FnMut() -> Result<(), Error>,
    backoff: Duration,
) -> Option<String> {
    let mut refused = String::new();
    for attempt in 0..REREAD_TRIES {
        match rereadpt() {
            Ok(()) => return None,
            Err(e) => refused = e.to_string(),
        }
        if !refused.contains("busy") || attempt + 1 == REREAD_TRIES {
            break;
        }
        std::thread::sleep(backoff);
    }
    let partx = match Command::new("partx").arg("--update").arg(disk).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    };
    Some(reread_warning(disk, &refused, partx))
}

fn reread_warning(disk: &Path, refused: &str, partx: Result<(), String>) -> String {
    let fallback = match partx {
        Ok(()) => "partx --update ran instead".to_string(),
        Err(e) => format!("partx --update failed too: {e}"),
    };
    format!(
        "{} was written and its caches flushed, but the kernel did not re-read its \
         partition table ({refused}); {fallback}. What is on the disk is current; udev's \
         record of its partitions may not be until the next boot or `udevadm trigger`.",
        disk.display()
    )
}

// -- sysfs ------------------------------------------------------------------

/// glibc's `major(3)`/`minor(3)`/`makedev(3)`, which is the encoding
/// `st_rdev` carries. Both accessors truncate to 32 bits the way the macros'
/// `unsigned int` casts do; without that a major above 0xfff leaks into the
/// minor.
pub(crate) fn major(rdev: u64) -> u64 {
    ((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xffff_f000)
}

pub(crate) fn minor(rdev: u64) -> u64 {
    (rdev & 0xff) | ((rdev >> 12) & 0xffff_ff00)
}

pub(crate) fn makedev(maj: u64, min: u64) -> u64 {
    ((maj & 0xfff) << 8) | (min & 0xff) | ((maj & !0xfffu64) << 32) | ((min & !0xffu64) << 12)
}

fn sysfs_dir(rdev: u64) -> PathBuf {
    PathBuf::from(format!("/sys/dev/block/{}:{}", major(rdev), minor(rdev)))
}

/// The kernel's name for a block device directory, e.g. `sda1`, `loop0`.
/// `/sys/dev/block/<maj>:<min>` is a symlink, so the link target is what
/// carries the name.
fn device_name(dir: &Path) -> String {
    std::fs::canonicalize(dir)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| dir.display().to_string())
}

/// `(rdev, name, sysfs dir)` for each partition node the kernel has published
/// under `disk`.
fn partitions(disk: &Path) -> Vec<(u64, String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(disk) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let dir = ent.path();
        if !dir.join("partition").exists() {
            continue;
        }
        let Some(rdev) = read_dev(&dir.join("dev")) else {
            continue;
        };
        out.push((rdev, device_name(&dir), dir));
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

/// The node the kernel published for partition `number` of `disk`, if any.
///
/// Found through sysfs rather than by spelling a name: `/dev/vdb3`,
/// `/dev/nvme0n1p3` and `/dev/loop0p3` are all partition 3.
pub(crate) fn partition_node(disk: &Path, number: u32) -> Result<Option<PathBuf>, Error> {
    let meta = std::fs::metadata(disk).map_err(|e| Error::io(disk, e))?;
    Ok(partition_name(&sysfs_dir(meta.rdev()), number).map(|n| PathBuf::from("/dev").join(n)))
}

/// Which partition under a sysfs disk directory carries number `number`.
pub(crate) fn partition_name(disk_dir: &Path, number: u32) -> Option<String> {
    partitions(disk_dir).into_iter().find_map(|(_, name, dir)| {
        let n = std::fs::read_to_string(dir.join("partition")).ok()?;
        (n.trim().parse::<u32>().ok()? == number).then_some(name)
    })
}

/// A sysfs `dev` file holds `major:minor`; re-encode it the way `st_rdev`
/// does so the two can be compared.
fn read_dev(path: &Path) -> Option<u64> {
    let body = std::fs::read_to_string(path).ok()?;
    let (maj, min) = body.trim().split_once(':')?;
    let maj: u64 = maj.parse().ok()?;
    let min: u64 = min.parse().ok()?;
    Some(makedev(maj, min))
}

fn holders(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir.join("holders")) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

type Mount = ((u64, u64), String);

/// `(major, minor)` -> mount point, from `/proc/self/mountinfo`.
///
/// Field 3 is the device's `major:minor`, which is what makes this immune to
/// the spelling in field 10: `/dev/sda1`, `/dev/disk/by-uuid/...` and a
/// bind mount of the same filesystem all resolve to one pair.
fn mountinfo(path: &Path) -> Result<Vec<Mount>, Refusal> {
    std::fs::read_to_string(path)
        .map(|body| parse_mountinfo(&body))
        .map_err(|e| Refusal::MountStateUnknown {
            why: format!("cannot read {}: {e}", path.display()),
        })
}

fn parse_mountinfo(body: &str) -> Vec<Mount> {
    let mut out = Vec::new();
    for line in body.lines() {
        let mut f = line.split_whitespace();
        let (Some(_id), Some(_parent), Some(devno), Some(_root), Some(at)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Some((maj, min)) = devno.split_once(':') else {
            continue;
        };
        let (Ok(maj), Ok(min)) = (maj.parse::<u64>(), min.parse::<u64>()) else {
            continue;
        };
        out.push(((maj, min), at.to_string()));
    }
    out
}

// -- on-disk signatures -----------------------------------------------------

/// GPT first, because a GPT disk also carries a protective MBR and naming the
/// MBR would be the less useful half of the truth.
fn partition_table(head: &[u8]) -> Option<&'static str> {
    for lba1 in [512usize, 4096] {
        if head.len() >= lba1 + 8 && &head[lba1..lba1 + 8] == b"EFI PART" {
            return Some("GPT");
        }
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xaa {
        for i in 0..4 {
            let e = 446 + i * 16;
            // The type byte. A zeroed entry is an empty slot, not a partition.
            if head[e + 4] != 0 {
                return Some("MBR");
            }
        }
    }
    None
}

/// `(offset, magic, name)`. Enough of what `blkid` knows to catch a disk
/// somebody wiped the table off but not the filesystem underneath it, which
/// is the case the table check alone misses.
const HEAD_SIGNATURES: &[(u64, &[u8], &str)] = &[
    (0, b"XFSB", "xfs"),
    (0, b"hsqs", "squashfs"),
    (0, b"LUKS\xba\xbe", "LUKS"),
    (0, b"LABELONE", "LVM2"),
    (0x200, b"LABELONE", "LVM2"),
    (0x400, b"LABELONE", "LVM2"),
    (0x600, b"LABELONE", "LVM2"),
    (0, &[0xfc, 0x4e, 0x2b, 0xa9], "linux_raid"),
    (0x1000, &[0xfc, 0x4e, 0x2b, 0xa9], "linux_raid"),
    (3, b"NTFS    ", "ntfs"),
    (3, b"EXFAT   ", "exfat"),
    (0x36, b"FAT1", "vfat"),
    (0x52, b"FAT32", "vfat"),
    (0x400, &[0xe2, 0xe1, 0xf5, 0xe0], "erofs"),
    (0x400, &[0x10, 0x20, 0xf5, 0xf2], "f2fs"),
    (0x438, &[0x53, 0xef], "ext2/3/4"),
    (0xff6, b"SWAPSPACE2", "swap"),
    (0x8001, b"CD001", "iso9660"),
    (0x10040, b"_BHRfS_M", "btrfs"),
];

fn head_signatures(head: &[u8]) -> Vec<(&'static str, u64)> {
    let mut out = Vec::new();
    for (offset, magic, name) in HEAD_SIGNATURES {
        let at = *offset as usize;
        if head.len() >= at + magic.len() && &head[at..at + magic.len()] == *magic {
            out.push((*name, *offset));
        }
    }
    out.dedup();
    out
}

/// An md superblock in the tail is the one signature that a head scan cannot
/// see: versions 0.90 and 1.0 both live at the end of the member device, so a
/// disk pulled out of an array looks pristine from the front.
fn tail_signatures(tail: &[u8], base: u64) -> Vec<(&'static str, u64)> {
    const MD: [u8; 4] = [0xfc, 0x4e, 0x2b, 0xa9];
    let mut out = Vec::new();
    for (i, sector) in tail.chunks(512).enumerate() {
        if sector.starts_with(&MD) {
            out.push(("linux_raid", base + (i * 512) as u64));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeros(n: usize) -> Vec<u8> {
        vec![0u8; n]
    }

    #[test]
    fn a_blank_head_carries_no_table_and_no_signature() {
        let head = zeros(HEAD_BYTES as usize);
        assert_eq!(partition_table(&head), None);
        assert!(head_signatures(&head).is_empty());
    }

    #[test]
    fn a_gpt_is_named_gpt_and_not_its_protective_mbr() {
        let mut head = zeros(HEAD_BYTES as usize);
        head[510] = 0x55;
        head[511] = 0xaa;
        head[446 + 4] = 0xee;
        head[512..520].copy_from_slice(b"EFI PART");
        assert_eq!(partition_table(&head), Some("GPT"));
    }

    #[test]
    fn a_bare_mbr_with_one_used_slot_is_a_table() {
        let mut head = zeros(1024);
        head[510] = 0x55;
        head[511] = 0xaa;
        head[446 + 3 * 16 + 4] = 0x83;
        assert_eq!(partition_table(&head), Some("MBR"));
    }

    /// A boot signature with four empty slots is what a freshly zapped disk
    /// looks like; calling it a table would refuse a disk that is in fact
    /// empty.
    #[test]
    fn an_mbr_with_no_used_slot_is_not_a_table() {
        let mut head = zeros(1024);
        head[510] = 0x55;
        head[511] = 0xaa;
        assert_eq!(partition_table(&head), None);
    }

    /// The case the table check alone misses: the table is gone, the
    /// filesystem under it is not.
    #[test]
    fn an_ext4_superblock_is_found_with_no_table_above_it() {
        let mut head = zeros(HEAD_BYTES as usize);
        head[0x438] = 0x53;
        head[0x439] = 0xef;
        assert_eq!(partition_table(&head), None);
        assert_eq!(head_signatures(&head), vec![("ext2/3/4", 0x438)]);
    }

    /// btrfs puts its superblock at 64 KiB + 64, which is why the head window
    /// is 128 KiB and not the 64 KiB install.md names.
    #[test]
    fn a_btrfs_superblock_past_sixty_four_kib_is_still_in_the_window() {
        let mut head = zeros(HEAD_BYTES as usize);
        head[0x10040..0x10040 + 8].copy_from_slice(b"_BHRfS_M");
        assert_eq!(head_signatures(&head), vec![("btrfs", 0x10040)]);
    }

    #[test]
    fn an_md_superblock_in_the_tail_is_found() {
        let mut tail = zeros(TAIL_BYTES as usize);
        tail[0x1000..0x1004].copy_from_slice(&[0xfc, 0x4e, 0x2b, 0xa9]);
        assert_eq!(
            tail_signatures(&tail, 1_000_000),
            vec![("linux_raid", 1_000_000 + 0x1000)]
        );
    }

    #[test]
    fn an_unreadable_mount_table_is_a_refusal_not_an_empty_one() {
        let r = mountinfo(Path::new("/nonexistent/mountinfo"));
        assert!(
            matches!(&r, Err(Refusal::MountStateUnknown { why }) if why.contains("/nonexistent")),
            "{r:?}"
        );
    }

    #[test]
    fn mountinfo_is_read_by_device_number_not_by_the_source_spelling() {
        let body = "\
25 30 0:22 / /proc rw,nosuid - proc proc rw
36 25 8:1 / /boot rw,relatime - ext4 /dev/disk/by-uuid/abc rw
41 25 7:0 / /mnt/loop ro - erofs /dev/loop0 ro
";
        let m = parse_mountinfo(body);
        assert!(m.contains(&((8, 1), "/boot".to_string())));
        assert!(m.contains(&((7, 0), "/mnt/loop".to_string())));
    }

    /// The encoding sysfs `dev` files are re-packed into has to match what
    /// `st_rdev` carries, or nothing ever compares equal.
    #[test]
    fn the_sysfs_dev_encoding_round_trips_through_major_and_minor() {
        for (maj, min) in [(8u64, 0u64), (7, 15), (259, 1), (4095, 255), (4096, 1048575)] {
            let packed = makedev(maj, min);
            assert_eq!(major(packed), maj, "major of {maj}:{min}");
            assert_eq!(minor(packed), min, "minor of {maj}:{min}");
        }
    }

    #[test]
    fn a_missing_path_is_an_io_error_and_not_a_refusal() {
        let r = inspect(Path::new("/nonexistent/compose-disk/device"));
        assert!(matches!(r, Err(Error::Io { .. })), "{r:?}");
    }

    /// A regular file is not a device target, but `--force` says so out loud
    /// rather than silently composing into it.
    #[test]
    fn a_regular_file_is_refused_and_force_reports_what_it_overrode() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("not-a-disk");
        std::fs::write(&f, vec![0u8; 4096]).unwrap();

        let r = open_target(&f, false);
        assert!(matches!(r, Err(Error::DeviceRefused { .. })), "{r:?}");

        let ok = open_target(&f, true).expect("force accepts");
        assert_eq!(ok.overridden, vec![Refusal::NotBlockDevice]);
        assert_eq!(ok.bytes, 4096);
    }

    /// An image file has one view of its bytes; settling it must not reach
    /// blockdev, which would refuse a regular file.
    #[test]
    fn settling_a_regular_file_is_a_no_op() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("img");
        std::fs::write(&f, vec![0u8; 4096]).unwrap();
        settle(&f).expect("a regular file is left alone");
        assert_eq!(std::fs::read(&f).unwrap(), vec![0u8; 4096]);
    }

    #[test]
    fn settling_a_missing_path_is_an_io_error() {
        let r = settle(Path::new("/nonexistent/compose-disk/device"));
        assert!(matches!(r, Err(Error::Io { .. })), "{r:?}");
    }

    /// The disk first, then each partition sysfs lists under it, by name;
    /// anything without a `partition` file -- queue/, holders/ -- is not one.
    #[test]
    fn settle_covers_the_disk_and_every_partition_sysfs_lists() {
        let t = tempfile::tempdir().unwrap();
        let disk = t.path().join("vdb");
        for (name, no) in [("vdb2", "2"), ("vdb1", "1"), ("vdb3", "3")] {
            let dir = disk.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("partition"), no).unwrap();
            std::fs::write(dir.join("dev"), format!("253:{no}\n")).unwrap();
        }
        std::fs::create_dir_all(disk.join("queue")).unwrap();
        std::fs::create_dir_all(disk.join("holders")).unwrap();

        assert_eq!(
            settle_nodes(Path::new("/dev/vdb"), &disk),
            ["/dev/vdb", "/dev/vdb1", "/dev/vdb2", "/dev/vdb3"]
                .map(PathBuf::from)
                .to_vec()
        );
    }

    #[test]
    fn a_disk_with_no_partitions_settles_only_itself() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(
            settle_nodes(Path::new("/dev/loop0"), t.path()),
            vec![PathBuf::from("/dev/loop0")]
        );
    }

    #[test]
    fn a_refused_reread_warning_names_the_disk_both_failures_and_the_remedy() {
        let w = reread_warning(
            Path::new("/dev/vdb"),
            "Device or resource busy",
            Err("partx: /dev/vdb: failed".into()),
        );
        assert!(w.contains("/dev/vdb was written"), "{w}");
        assert!(w.contains("Device or resource busy"), "{w}");
        assert!(
            w.contains("partx --update failed too: partx: /dev/vdb: failed"),
            "{w}"
        );
        assert!(w.contains("udevadm trigger"), "{w}");

        let w = reread_warning(Path::new("/dev/vdb"), "busy", Ok(()));
        assert!(w.contains("partx --update ran instead"), "{w}");
    }

    #[test]
    fn size_of_a_regular_file_is_its_length() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("img");
        std::fs::write(&f, vec![0u8; 8192]).unwrap();
        assert_eq!(size_bytes(&f).unwrap(), 8192);
        assert!(!is_block_device(&f));
    }

    #[test]
    fn a_refusal_names_the_device_and_the_reason() {
        let r = Refusal::Mounted {
            dev: "sda1".into(),
            at: "/boot".into(),
        };
        assert_eq!(r.to_string(), "sda1 is mounted at /boot");
        assert_eq!(
            Refusal::Held {
                dev: "sdb".into(),
                by: "md0".into()
            }
            .to_string(),
            "sdb is held by md0"
        );
        assert_eq!(
            Refusal::NotWholeDisk {
                parent: "nvme0n1".into()
            }
            .to_string(),
            "a partition of nvme0n1, not a whole disk"
        );
    }

    fn file_of(dir: &Path, len: u64, at: &[(u64, &[u8])]) -> PathBuf {
        use std::io::Write;
        let p = dir.join("disk");
        let mut f = File::create(&p).unwrap();
        f.set_len(len).unwrap();
        for (off, bytes) in at {
            f.seek(SeekFrom::Start(*off)).unwrap();
            f.write_all(bytes).unwrap();
        }
        p
    }

    const MD_MAGIC: &[u8] = &[0xfc, 0x4e, 0x2b, 0xa9];

    #[test]
    fn a_file_is_refused_for_its_table_and_its_signatures() {
        let t = tempfile::tempdir().unwrap();
        let p = file_of(t.path(), 1 << 20, &[(512, b"EFI PART"), ((1 << 20) - 512, MD_MAGIC)]);
        assert_eq!(
            inspect(&p).unwrap(),
            [
                Refusal::NotBlockDevice,
                Refusal::PartitionTable { kind: "GPT" },
                Refusal::Signature { name: "linux_raid", offset: (1 << 20) - 512 },
            ]
        );
    }

    #[test]
    fn the_tail_is_scanned_only_past_the_head() {
        let t = tempfile::tempdir().unwrap();
        let p = file_of(t.path(), HEAD_BYTES, &[(HEAD_BYTES - TAIL_BYTES, MD_MAGIC)]);
        assert_eq!(content_refusals(&p).unwrap(), []);
        let p = file_of(t.path(), 0, &[]);
        assert_eq!(content_refusals(&p).unwrap(), []);
    }

    #[test]
    fn read_at_returns_what_is_there_and_stops_at_the_end() {
        let t = tempfile::tempdir().unwrap();
        let p = file_of(t.path(), 8, &[(0, b"abcdefgh")]);
        let mut f = File::open(&p).unwrap();
        assert_eq!(read_at(&mut f, &p, 2, 3).unwrap(), b"cde");
        assert_eq!(read_at(&mut f, &p, 6, 10).unwrap(), b"gh");
        assert_eq!(read_at(&mut f, &p, 9, 4).unwrap(), b"");
    }

    #[test]
    fn an_md_superblock_is_found_on_sector_boundaries_only() {
        let mut tail = zeros(4 * 512 + 2);
        tail[512..516].copy_from_slice(MD_MAGIC);
        tail[3 * 512..3 * 512 + 4].copy_from_slice(MD_MAGIC);
        tail[2 * 512 + 8..2 * 512 + 12].copy_from_slice(MD_MAGIC);
        assert_eq!(
            tail_signatures(&tail, 1000),
            [("linux_raid", 1512), ("linux_raid", 2536)]
        );
    }

    fn mbr(slot: usize, sig: (u8, u8)) -> Vec<u8> {
        let mut head = zeros(HEAD_BYTES as usize);
        head[446 + slot * 16 + 4] = 0x83;
        head[510] = sig.0;
        head[511] = sig.1;
        head
    }

    #[test]
    fn an_mbr_needs_both_signature_bytes_and_a_used_slot() {
        assert_eq!(partition_table(&mbr(3, (0x55, 0xaa))), Some("MBR"));
        assert_eq!(partition_table(&mbr(1, (0x55, 0xaa))), Some("MBR"));
        assert_eq!(partition_table(&mbr(3, (0x55, 0))), None);
        assert_eq!(partition_table(&mbr(3, (0, 0xaa))), None);
        assert_eq!(partition_table(&mbr(3, (0, 0))), None);
    }

    #[test]
    fn sysfs_names_a_device_by_its_major_and_minor() {
        assert_eq!(sysfs_dir(makedev(259, 3)), Path::new("/sys/dev/block/259:3"));
        let t = tempfile::tempdir().unwrap();
        let dev = t.path().join("dev");
        std::fs::write(&dev, "259:3\n").unwrap();
        assert_eq!(read_dev(&dev), Some(makedev(259, 3)));
        std::fs::create_dir_all(t.path().join("holders/dm-1")).unwrap();
        std::fs::create_dir_all(t.path().join("holders/dm-0")).unwrap();
        assert_eq!(holders(t.path()), ["dm-0", "dm-1"]);
        assert!(holders(&t.path().join("absent")).is_empty());
    }

    #[test]
    fn a_regular_file_has_no_partition_nodes() {
        let t = tempfile::tempdir().unwrap();
        let p = file_of(t.path(), 512, &[]);
        assert_eq!(partition_node(&p, 1).unwrap(), None);
        assert!(blockdev("--getsize64", &t.path().join("absent")).is_err());
    }

    fn busy() -> Result<(), Error> {
        Err(Error::Tool {
            tool: "blockdev".into(),
            code: 1,
            stderr: "Device or resource busy".into(),
        })
    }

    #[test]
    fn a_busy_reread_is_retried_and_any_other_refusal_is_not() {
        let t = tempfile::tempdir().unwrap();
        let disk = t.path().join("absent");
        let calls = std::cell::Cell::new(0);
        let count = |r: fn() -> Result<(), Error>| {
            calls.set(0);
            let w = reread_with(&disk, || { calls.set(calls.get() + 1); r() }, Duration::ZERO);
            (calls.get(), w)
        };
        assert_eq!(count(|| Ok(())), (1, None));
        let (n, w) = count(busy);
        assert_eq!(n, REREAD_TRIES);
        let w = w.expect("a warning");
        assert!(w.contains("busy") && w.contains(&disk.display().to_string()), "{w}");
        assert!(w.contains("partx --update failed too"), "{w}");
        let (n, w) = count(|| Err(Error::Layout("no such ioctl".into())));
        assert_eq!(n, 1);
        assert!(w.expect("a warning").contains("no such ioctl"));
    }

    #[test]
    fn a_gpt_header_is_found_in_a_head_too_short_for_the_second_lba() {
        let mut head = zeros(520);
        head[512..520].copy_from_slice(b"EFI PART");
        assert_eq!(partition_table(&head), Some("GPT"));
    }

    #[test]
    fn a_reread_that_cannot_run_is_a_warning_naming_the_disk() {
        let t = tempfile::tempdir().unwrap();
        let disk = t.path().join("absent");
        let w = reread(&disk).expect("a warning");
        assert!(w.contains(&disk.display().to_string()), "{w}");
        assert!(w.contains("partx --update failed too"), "{w}");
    }
}
