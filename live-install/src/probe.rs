//! Which disks the installer is willing to write to, and why not the rest.
//!
//! Split three ways on purpose, because only one third needs privilege and
//! only one third needs a real disk:
//!
//! - [`survey`] reads sysfs facts. Testable against a fixture tree.
//! - [`inspect`] reads the device itself. Needs a real block device; that is
//!   what the loop-device tests are for.
//! - [`verdict`] decides. Pure, and where every rule actually lives.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Error;

/// sysfs reports every disk's size in 512-byte units regardless of the
/// device's own logical block size.
const SYSFS_SECTOR: u64 = 512;

/// Enough of the head to reach the btrfs superblock at 0x10040.
const HEAD: usize = 128 * 1024;

/// Enough of the tail for a backup GPT header and an md 1.0 superblock.
const TAIL: usize = 64 * 1024;

/// GPT overhead: the protective MBR, both headers, and both entry arrays,
/// at the 1 MiB alignment the layout uses.
pub const GPT_OVERHEAD: u64 = 2 * 1024 * 1024;

/// A disk, and whether it can be installed onto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    pub node: PathBuf,
    pub name: String,
    pub model: String,
    pub bytes: u64,
    pub removable: bool,
    pub verdict: Verdict,
}

impl Disk {
    pub fn eligible(&self) -> bool {
        self.verdict == Verdict::Eligible
    }
}

/// Why a disk is or is not offered.
///
/// Every non-`Eligible` variant carries enough to render a reason, because a
/// row the installer refuses without saying why is indistinguishable from a
/// bug to the person looking at it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    Eligible,
    NotWholeDisk,
    ExcludedKind { kind: String },
    Held { by: Vec<String> },
    HasPartitions { count: u32 },
    LiveMedium,
    LiveMediumUnknown,
    Mounted,
    HasPartitionTable { kind: String, entries: u32 },
    HasSignature { kind: String },
    TooSmall { need: u64 },
    Unreadable { reason: String },
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Eligible => write!(f, "ready to install"),
            Verdict::NotWholeDisk => write!(f, "is a partition, not a whole disk"),
            Verdict::ExcludedKind { kind } => write!(f, "is a {kind} device, not real storage"),
            Verdict::Held { by } => write!(f, "is in use by {}", by.join(", ")),
            Verdict::HasPartitions { count } => {
                write!(f, "already carries {count} partition(s)")
            }
            Verdict::LiveMedium => write!(f, "is the medium this session booted from"),
            Verdict::LiveMediumUnknown => write!(
                f,
                "cannot be offered: the medium this session booted from could not be identified"
            ),
            Verdict::Mounted => write!(f, "has a filesystem mounted from it"),
            Verdict::HasPartitionTable { kind, entries } => {
                write!(f, "contains a {kind} with {entries} partition(s)")
            }
            Verdict::HasSignature { kind } => write!(f, "contains a {kind} filesystem"),
            Verdict::TooSmall { need } => {
                write!(f, "too small (needs at least {})", human(*need))
            }
            Verdict::Unreadable { reason } => write!(f, "could not be read: {reason}"),
        }
    }
}

/// Bytes as a person reads a disk size: decimal, matching what is printed on
/// the label rather than what the kernel counts in.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// The sysfs facts about one block device, before anything is decided.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Block {
    pub name: String,
    pub bytes: u64,
    pub removable: bool,
    pub model: String,
    pub holders: Vec<String>,
    pub partitions: Vec<String>,
    /// `major:minor` of the disk and of each of its partitions.
    pub devnos: Vec<String>,
}

/// What the first and last bytes of a device say is already on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Empty,
    PartitionTable { kind: &'static str, entries: u32 },
    Signature(&'static str),
}

/// Read every whole disk sysfs knows about.
pub fn survey(sys: &Path) -> Result<Vec<Block>, Error> {
    let mut out = Vec::new();
    let dir = sys.join("block");
    for entry in fs::read_dir(&dir).map_err(|e| Error::io(&dir, e))? {
        let entry = entry.map_err(|e| Error::io(&dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push(block_facts(sys, &name)?);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn block_facts(sys: &Path, name: &str) -> Result<Block, Error> {
    let base = sys.join("block").join(name);
    let bytes = read_trim(&base.join("size"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_mul(SYSFS_SECTOR);
    let mut devnos = Vec::new();
    if let Some(d) = read_trim(&base.join("dev")) {
        devnos.push(d);
    }
    let mut partitions = Vec::new();
    if let Ok(rd) = fs::read_dir(&base) {
        for e in rd.flatten() {
            let child = e.file_name().to_string_lossy().into_owned();
            if e.path().join("partition").exists() {
                if let Some(d) = read_trim(&e.path().join("dev")) {
                    devnos.push(d);
                }
                partitions.push(child);
            }
        }
    }
    partitions.sort();
    Ok(Block {
        name: name.to_string(),
        bytes,
        removable: read_trim(&base.join("removable")).as_deref() == Some("1"),
        // virtio and loop devices have no `device/model`; the name is all
        // there is to show, and showing the name twice is better than blank.
        model: read_trim(&base.join("device/model")).unwrap_or_else(|| name.to_string()),
        holders: list_dir(&base.join("holders")),
        partitions,
        devnos,
    })
}

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn list_dir(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Device kinds that are never install targets, recognised by name before
/// anything is read from them.
pub fn excluded_kind(name: &str) -> Option<&'static str> {
    const KINDS: &[(&str, &str)] = &[
        ("loop", "loopback"),
        ("ram", "ramdisk"),
        ("zram", "compressed-ram"),
        ("dm-", "device-mapper"),
        ("md", "software-RAID"),
        ("sr", "optical"),
        ("fd", "floppy"),
        ("nbd", "network-block"),
        ("zd", "zvol"),
    ];
    // zram before ram, dm- before nothing: longest prefix wins, so the table
    // is scanned by descending prefix length rather than in written order.
    let mut best: Option<&'static str> = None;
    let mut best_len = 0;
    for (prefix, kind) in KINDS {
        if name.starts_with(prefix) && prefix.len() > best_len {
            best = Some(kind);
            best_len = prefix.len();
        }
    }
    best
}

/// The device this session booted from, or `None` if it cannot be determined.
///
/// `live-init` writes the answer to `/run/live/disk` on the erofs+overlay
/// shape, having read the GPT to find its partitions at all. The ext4 shape
/// carries no initramfs and so no such file, and the disk has to be walked
/// back from the root mount instead.
pub fn live_device(run_live_disk: &Path, sys: &Path, root: &Path) -> Option<PathBuf> {
    if let Some(s) = read_trim(run_live_disk) {
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    let dev = stat_dev(root)?;
    disk_of_devno(sys, dev.0, dev.1)
}

fn stat_dev(p: &Path) -> Option<(u32, u32)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c` is a valid NUL-terminated path and `st` is fully written by
    // a successful stat(2); we read it only on the zero return.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::stat(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        Some((libc::major(st.st_dev), libc::minor(st.st_dev)))
    }
}

/// Resolve `major:minor` to the whole disk containing it.
pub fn disk_of_devno(sys: &Path, major: u32, minor: u32) -> Option<PathBuf> {
    let link = sys.join("dev/block").join(format!("{major}:{minor}"));
    let target = fs::canonicalize(&link).ok()?;
    let dir = if target.join("partition").exists() {
        target.parent()?.to_path_buf()
    } else {
        target
    };
    Some(PathBuf::from("/dev").join(dir.file_name()?))
}

/// Read the head and tail of a device and say what is already on it.
pub fn inspect(node: &Path) -> Result<Content, Error> {
    use std::io::{Seek, SeekFrom};
    let mut f = fs::File::open(node).map_err(|e| Error::io(node, e))?;
    let len = f.seek(SeekFrom::End(0)).map_err(|e| Error::io(node, e))?;
    f.rewind().map_err(|e| Error::io(node, e))?;

    let mut head = vec![0u8; HEAD.min(len as usize)];
    read_full(&mut f, &mut head).map_err(|e| Error::io(node, e))?;

    let mut tail = Vec::new();
    if len > TAIL as u64 {
        f.seek(SeekFrom::End(-(TAIL as i64)))
            .map_err(|e| Error::io(node, e))?;
        tail = vec![0u8; TAIL];
        read_full(&mut f, &mut tail).map_err(|e| Error::io(node, e))?;
    }
    Ok(classify_bytes(&head, &tail))
}

fn read_full(f: &mut fs::File, buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    let mut done = 0;
    while done < buf.len() {
        match f.read(&mut buf[done..])? {
            0 => break,
            n => done += n,
        }
    }
    Ok(())
}

/// The content rules, separated from the reading so they can be tested with
/// byte arrays instead of devices.
pub fn classify_bytes(head: &[u8], tail: &[u8]) -> Content {
    if at(head, 512, b"EFI PART") {
        return Content::PartitionTable {
            kind: "GPT",
            entries: gpt_entries(head),
        };
    }
    if let Some(n) = mbr_entries(head) {
        return Content::PartitionTable {
            kind: "MBR partition table",
            entries: n,
        };
    }
    // A wipefs of the front leaves the backup header, and sgdisk will happily
    // recover the table from it. A disk in that state is not empty.
    if tail.windows(8).any(|w| w == b"EFI PART") {
        return Content::PartitionTable {
            kind: "GPT (backup header only)",
            entries: 0,
        };
    }
    if tail.windows(4).any(|w| w == MD_MAGIC) {
        return Content::Signature("Linux RAID");
    }
    for sig in SIGNATURES {
        if at(head, sig.offset, sig.magic) {
            return Content::Signature(sig.name);
        }
    }
    Content::Empty
}

const MD_MAGIC: &[u8] = &[0xfc, 0x4e, 0x2b, 0xa9];

struct Signature {
    offset: usize,
    magic: &'static [u8],
    name: &'static str,
}

const SIGNATURES: &[Signature] = &[
    Signature {
        offset: 0,
        magic: &[0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe],
        name: "LUKS",
    },
    Signature {
        offset: 0,
        magic: b"XFSB",
        name: "XFS",
    },
    Signature {
        offset: 0,
        magic: b"hsqs",
        name: "SquashFS",
    },
    Signature {
        offset: 3,
        magic: b"NTFS    ",
        name: "NTFS",
    },
    Signature {
        offset: 3,
        magic: b"EXFAT   ",
        name: "exFAT",
    },
    Signature {
        offset: 54,
        magic: b"FAT1",
        name: "FAT",
    },
    Signature {
        offset: 82,
        magic: b"FAT32   ",
        name: "FAT32",
    },
    Signature {
        offset: 512,
        magic: b"LABELONE",
        name: "LVM2 member",
    },
    Signature {
        offset: 1024,
        magic: &[0xe2, 0xe1, 0xf5, 0xe0],
        name: "EROFS",
    },
    Signature {
        offset: 1024,
        magic: &[0x10, 0x20, 0xf5, 0xf2],
        name: "F2FS",
    },
    Signature {
        offset: 1080,
        magic: &[0x53, 0xef],
        name: "ext2/3/4",
    },
    Signature {
        offset: 4086,
        magic: b"SWAPSPACE2",
        name: "swap",
    },
    Signature {
        offset: 4096,
        magic: MD_MAGIC,
        name: "Linux RAID",
    },
    Signature {
        offset: 0x8001,
        magic: b"CD001",
        name: "ISO9660",
    },
    Signature {
        offset: 0x10040,
        magic: b"_BHRfS_M",
        name: "Btrfs",
    },
];

fn at(buf: &[u8], offset: usize, magic: &[u8]) -> bool {
    buf.len() >= offset + magic.len() && &buf[offset..offset + magic.len()] == magic
}

fn gpt_entries(head: &[u8]) -> u32 {
    let count = le32(head, 512 + 80);
    let size = le32(head, 512 + 84) as usize;
    let lba = le64(head, 512 + 72) as usize;
    if size < 16 || count == 0 {
        return 0;
    }
    let mut used = 0;
    for i in 0..count as usize {
        let off = lba * 512 + i * size;
        if off + 16 > head.len() {
            break;
        }
        if head[off..off + 16].iter().any(|&b| b != 0) {
            used += 1;
        }
    }
    used
}

/// `None` when there is no MBR at all. A protective MBR (one entry, type
/// 0xEE) is reported as zero rather than one: the GPT check above already
/// caught the real table, and reaching here with only a protective entry
/// means the GPT it protects is gone.
fn mbr_entries(head: &[u8]) -> Option<u32> {
    if !at(head, 510, &[0x55, 0xaa]) {
        return None;
    }
    let mut n = 0;
    for i in 0..4 {
        let off = 446 + i * 16;
        if head.len() < off + 16 {
            break;
        }
        match head[off + 4] {
            0x00 | 0xee => {}
            _ => n += 1,
        }
    }
    Some(n)
}

fn le32(b: &[u8], off: usize) -> u32 {
    if b.len() < off + 4 {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
    if b.len() < off + 8 {
        return 0;
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(v)
}

/// Everything the decision needs, so that the decision itself is pure.
pub struct Facts<'a> {
    pub block: &'a Block,
    pub content: Option<Result<Content, String>>,
    pub mounted: bool,
    pub live: Option<&'a Path>,
    pub floor_bytes: u64,
}

/// Decide. Every eligibility rule in the design lives here and nowhere else.
///
/// Order matters: the cheap structural refusals come before the ones that
/// needed a read, so a disk that was never going to be offered is never
/// reported as unreadable.
pub fn verdict(f: &Facts<'_>) -> Verdict {
    let name = f.block.name.as_str();
    if let Some(kind) = excluded_kind(name) {
        return Verdict::ExcludedKind { kind: kind.into() };
    }
    let node = PathBuf::from("/dev").join(name);
    match f.live {
        Some(live) if live == node => return Verdict::LiveMedium,
        // A removable disk with the boot medium unidentified could BE the boot
        // medium. A fixed disk could not, so it stays offerable.
        None if f.block.removable => return Verdict::LiveMediumUnknown,
        _ => {}
    }
    if !f.block.holders.is_empty() {
        return Verdict::Held {
            by: f.block.holders.clone(),
        };
    }
    if f.mounted {
        return Verdict::Mounted;
    }
    if !f.block.partitions.is_empty() {
        return Verdict::HasPartitions {
            count: f.block.partitions.len() as u32,
        };
    }
    match &f.content {
        Some(Err(reason)) => {
            return Verdict::Unreadable {
                reason: reason.clone(),
            };
        }
        Some(Ok(Content::PartitionTable { kind, entries })) => {
            return Verdict::HasPartitionTable {
                kind: (*kind).into(),
                entries: *entries,
            };
        }
        Some(Ok(Content::Signature(kind))) => {
            return Verdict::HasSignature {
                kind: (*kind).into(),
            };
        }
        Some(Ok(Content::Empty)) | None => {}
    }
    // Last, so that a disk refused for content does not also have to be big
    // enough for the reason to be the useful one.
    let need = f.floor_bytes.saturating_add(GPT_OVERHEAD);
    if f.block.bytes < need {
        return Verdict::TooSmall { need };
    }
    Verdict::Eligible
}

/// Every `major:minor` with something mounted from it.
pub fn mounted_devnos(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .map(|s| s.to_string())
        .collect()
}

/// The full scan: sysfs, then a read of each disk that survived it.
pub fn probe(floor_bytes: u64) -> Result<Vec<Disk>, Error> {
    let sys = Path::new("/sys");
    let live = live_device(Path::new("/run/live/disk"), sys, Path::new("/"));
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounted = mounted_devnos(&mountinfo);

    let mut out = Vec::new();
    for block in survey(sys)? {
        let node = PathBuf::from("/dev").join(&block.name);
        let structurally_out = excluded_kind(&block.name).is_some()
            || !block.holders.is_empty()
            || !block.partitions.is_empty();
        let content = if structurally_out {
            None
        } else {
            Some(inspect(&node).map_err(|e| e.to_string()))
        };
        let verdict = verdict(&Facts {
            block: &block,
            content,
            mounted: block.devnos.iter().any(|d| mounted.contains(d)),
            live: live.as_deref(),
            floor_bytes,
        });
        out.push(Disk {
            node,
            name: block.name,
            model: block.model,
            bytes: block.bytes,
            removable: block.removable,
            verdict,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_with(pairs: &[(usize, &[u8])]) -> Vec<u8> {
        let mut v = vec![0u8; HEAD];
        for (off, bytes) in pairs {
            v[*off..*off + bytes.len()].copy_from_slice(bytes);
        }
        v
    }

    fn block(name: &str, bytes: u64) -> Block {
        Block {
            name: name.into(),
            bytes,
            model: "Test Disk".into(),
            ..Block::default()
        }
    }

    fn facts<'a>(b: &'a Block, content: Option<Content>) -> Facts<'a> {
        Facts {
            block: b,
            content: content.map(Ok),
            mounted: false,
            live: None,
            floor_bytes: 0,
        }
    }

    #[test]
    fn an_empty_disk_of_sufficient_size_is_eligible() {
        let b = block("sda", 64 << 30);
        assert_eq!(verdict(&facts(&b, Some(Content::Empty))), Verdict::Eligible);
    }

    #[test]
    fn zram_is_matched_as_zram_and_not_as_ram() {
        assert_eq!(excluded_kind("zram0"), Some("compressed-ram"));
        assert_eq!(excluded_kind("ram3"), Some("ramdisk"));
        assert_eq!(excluded_kind("md127"), Some("software-RAID"));
        assert_eq!(excluded_kind("sda"), None);
        assert_eq!(excluded_kind("nvme0n1"), None);
    }

    /// The whole point of the rule: the reason has to survive to the row.
    #[test]
    fn every_refusal_renders_a_reason() {
        let cases = [
            Verdict::NotWholeDisk,
            Verdict::ExcludedKind {
                kind: "loopback".into(),
            },
            Verdict::Held {
                by: vec!["dm-0".into()],
            },
            Verdict::HasPartitions { count: 3 },
            Verdict::LiveMedium,
            Verdict::LiveMediumUnknown,
            Verdict::Mounted,
            Verdict::HasPartitionTable {
                kind: "GPT".into(),
                entries: 3,
            },
            Verdict::HasSignature {
                kind: "ext2/3/4".into(),
            },
            Verdict::TooSmall { need: 1 << 30 },
            Verdict::Unreadable {
                reason: "EIO".into(),
            },
        ];
        for c in cases {
            let s = c.to_string();
            assert!(s.len() > 8, "{c:?} rendered as {s:?}");
            assert!(!s.contains("Verdict"), "{c:?} rendered its debug form");
        }
    }

    #[test]
    fn a_removable_disk_is_refused_when_the_live_medium_is_unknown() {
        let mut b = block("sdb", 64 << 30);
        b.removable = true;
        assert_eq!(
            verdict(&facts(&b, Some(Content::Empty))),
            Verdict::LiveMediumUnknown
        );
    }

    /// A fixed disk cannot be the stick, so an unidentified live medium must
    /// not take the machine's actual install target off the list.
    #[test]
    fn a_fixed_disk_survives_an_unknown_live_medium() {
        let b = block("nvme0n1", 64 << 30);
        assert_eq!(verdict(&facts(&b, Some(Content::Empty))), Verdict::Eligible);
    }

    #[test]
    fn the_live_medium_is_refused_by_node() {
        let b = block("sdb", 64 << 30);
        let live = PathBuf::from("/dev/sdb");
        let f = Facts {
            live: Some(&live),
            ..facts(&b, Some(Content::Empty))
        };
        assert_eq!(verdict(&f), Verdict::LiveMedium);
    }

    #[test]
    fn structural_refusals_come_before_content_ones() {
        let mut b = block("sda", 64 << 30);
        b.partitions = vec!["sda1".into(), "sda2".into()];
        let f = Facts {
            content: Some(Err("should not have been read".into())),
            ..facts(&b, None)
        };
        assert_eq!(verdict(&f), Verdict::HasPartitions { count: 2 });
    }

    /// The direction every read failure has to fail in. An unreadable disk
    /// that came back eligible would be offered, partitioned, and written.
    #[test]
    fn a_disk_that_could_not_be_read_is_never_eligible() {
        let b = block("sda", 64 << 30);
        let f = Facts {
            content: Some(Err("Permission denied".into())),
            ..facts(&b, None)
        };
        assert_eq!(
            verdict(&f),
            Verdict::Unreadable {
                reason: "Permission denied".into()
            }
        );
    }

    #[test]
    fn too_small_is_measured_against_the_floor_plus_gpt_overhead() {
        let b = block("sda", 4 << 30);
        let f = Facts {
            floor_bytes: 4 << 30,
            ..facts(&b, Some(Content::Empty))
        };
        assert_eq!(
            verdict(&f),
            Verdict::TooSmall {
                need: (4 << 30) + GPT_OVERHEAD
            }
        );
    }

    #[test]
    fn a_gpt_is_read_with_its_used_entry_count() {
        let mut pairs: Vec<(usize, &[u8])> = vec![
            (512, b"EFI PART"),
            (512 + 72, &[2, 0, 0, 0, 0, 0, 0, 0]),
            (512 + 80, &[128, 0, 0, 0]),
            (512 + 84, &[128, 0, 0, 0]),
        ];
        let type_guid: &[u8] = &[0x28; 16];
        for i in 0..3 {
            pairs.push((1024 + i * 128, type_guid));
        }
        let head = head_with(&pairs);
        assert_eq!(
            classify_bytes(&head, &[]),
            Content::PartitionTable {
                kind: "GPT",
                entries: 3
            }
        );
    }

    /// A protective MBR with no GPT behind it is a leftover, not a table with
    /// a partition in it.
    #[test]
    fn a_protective_mbr_entry_is_not_counted() {
        let head = head_with(&[(510, &[0x55, 0xaa]), (446 + 4, &[0xee])]);
        assert_eq!(
            classify_bytes(&head, &[]),
            Content::PartitionTable {
                kind: "MBR partition table",
                entries: 0
            }
        );
    }

    #[test]
    fn an_mbr_with_two_real_entries_counts_them() {
        let head = head_with(&[
            (510, &[0x55, 0xaa]),
            (446 + 4, &[0x83]),
            (446 + 16 + 4, &[0x07]),
        ]);
        assert_eq!(
            classify_bytes(&head, &[]),
            Content::PartitionTable {
                kind: "MBR partition table",
                entries: 2
            }
        );
    }

    #[test]
    fn filesystem_signatures_are_found_at_their_offsets() {
        for (off, magic, name) in [
            (1080usize, &[0x53u8, 0xef][..], "ext2/3/4"),
            (0, b"XFSB", "XFS"),
            (0x10040, b"_BHRfS_M", "Btrfs"),
            (3, b"NTFS    ", "NTFS"),
            (512, b"LABELONE", "LVM2 member"),
            (4086, b"SWAPSPACE2", "swap"),
        ] {
            let head = head_with(&[(off, magic)]);
            assert_eq!(
                classify_bytes(&head, &[]),
                Content::Signature(name),
                "{name} at {off}"
            );
        }
    }

    /// wipefs clears the front and leaves this behind; sgdisk then recovers
    /// the table from it.
    #[test]
    fn a_backup_gpt_header_alone_still_means_not_empty() {
        let mut tail = vec![0u8; TAIL];
        tail[4096..4104].copy_from_slice(b"EFI PART");
        assert_eq!(
            classify_bytes(&vec![0u8; HEAD], &tail),
            Content::PartitionTable {
                kind: "GPT (backup header only)",
                entries: 0
            }
        );
    }

    #[test]
    fn a_zeroed_disk_is_empty() {
        assert_eq!(
            classify_bytes(&vec![0u8; HEAD], &vec![0u8; TAIL]),
            Content::Empty
        );
    }

    #[test]
    fn a_short_read_does_not_panic() {
        for len in [0usize, 1, 511, 513, 1023, 4095] {
            classify_bytes(&vec![0u8; len], &[]);
        }
    }

    #[test]
    fn mountinfo_yields_the_source_devnos() {
        let s = "\
25 30 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
26 25 0:22 / /proc rw,nosuid - proc proc rw
27 25 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw
";
        assert_eq!(mounted_devnos(s), vec!["8:2", "0:22", "259:1"]);
    }

    #[test]
    fn sizes_render_the_way_a_label_reads() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(512), "512 B");
        assert_eq!(human(14_664 * 1024 * 1024), "15.4 GB");
        assert_eq!(human(1_000_204_886_016), "1.0 TB");
    }
}
