//! Reading a GPT off a block device, to resolve a PARTUUID without udev.
//!
//! An initramfs has no udev, so `/dev/disk/by-partuuid` does not exist and a
//! `PARTUUID=` reference cannot be looked up the way it can on a live system.
//! What does exist is devtmpfs: the kernel creates a node for every block
//! device it enumerates, named by kernel name. So the resolution is ours to
//! do -- read each disk's partition table and match the entry GUID.
//!
//! Only what that needs is implemented: the header at LBA 1, its entry array,
//! and the mixed-endian GUID encoding. No writing, no CRC repair, no MBR.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Fixed logical sector size. Matches `compose_disk::gpt::SECTOR`: both this
/// and the composer assume 512 for an image file, and a 4Kn device is not a
/// medium these images target.
pub const SECTOR: u64 = 512;

/// The signature at the head of a GPT header, `"EFI PART"`.
const SIGNATURE: &[u8; 8] = b"EFI PART";

/// Refuse an entry array larger than this. A conforming table is 128 entries
/// of 128 bytes; the cap keeps a corrupt header from asking for a huge read.
const MAX_ENTRY_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    NoSignature,
    Malformed(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::NoSignature => write!(f, "no GPT signature"),
            Error::Malformed(what) => write!(f, "malformed GPT: {what}"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// One partition entry, reduced to what resolution needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// 1-based index in the entry array, which is also the number the kernel
    /// appends to the disk name (`sda` + 3 -> `sda3`).
    pub index: u32,
    /// The entry's unique GUID, lowercase hyphenated -- what `PARTUUID=`
    /// names.
    pub partuuid: String,
    pub first_lba: u64,
    pub last_lba: u64,
}

/// Read the partition entries of the GPT on `reader`.
///
/// Returns `Err(Error::NoSignature)` for a device with no GPT, which is the
/// common case while scanning every block device the kernel enumerated and is
/// therefore not treated as a failure by callers.
pub fn read_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<Partition>, Error> {
    let mut header = [0u8; 92];
    reader.seek(SeekFrom::Start(SECTOR))?;
    reader.read_exact(&mut header)?;
    if &header[0..8] != SIGNATURE {
        return Err(Error::NoSignature);
    }

    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let entry_count = u32::from_le_bytes(header[80..84].try_into().unwrap()) as u64;
    let entry_size = u32::from_le_bytes(header[84..88].try_into().unwrap()) as u64;

    if entry_size < 128 {
        return Err(Error::Malformed("entry size below 128"));
    }
    if entry_count.saturating_mul(entry_size) > MAX_ENTRY_BYTES {
        return Err(Error::Malformed("entry array too large"));
    }

    let mut out = Vec::new();
    for i in 0..entry_count {
        let mut entry = vec![0u8; entry_size as usize];
        reader.seek(SeekFrom::Start(entries_lba * SECTOR + i * entry_size))?;
        reader.read_exact(&mut entry)?;

        // An all-zero type GUID marks an unused slot. Entries are not
        // guaranteed to be densely packed, so this is a skip, not a stop.
        if entry[0..16].iter().all(|b| *b == 0) {
            continue;
        }
        out.push(Partition {
            index: (i + 1) as u32,
            partuuid: format_guid(&entry[16..32]),
            first_lba: u64::from_le_bytes(entry[32..40].try_into().unwrap()),
            last_lba: u64::from_le_bytes(entry[40..48].try_into().unwrap()),
        });
    }
    Ok(out)
}

/// Render a 16-byte mixed-endian GUID as the lowercase hyphenated form.
///
/// The first three fields are little-endian and the last two big-endian --
/// the layout every GPT tool prints, and the one `PARTUUID=` values are
/// written in. Getting this wrong yields a plausible-looking string that
/// matches nothing.
pub fn format_guid(raw: &[u8]) -> String {
    debug_assert_eq!(raw.len(), 16);
    let d1 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(raw[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(raw[6..8].try_into().unwrap());
    let mut s = format!("{d1:08x}-{d2:04x}-{d3:04x}-");
    for b in &raw[8..10] {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('-');
    for b in &raw[10..16] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Every block device the kernel has enumerated, as `/dev/<name>` paths.
///
/// Read from sysfs rather than by globbing `/dev`, because sysfs lists whole
/// disks and their partitions distinguishably and devtmpfs does not. Only
/// whole disks are returned: a partition carries no GPT of its own.
pub fn block_devices(sys_block: &Path, dev: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(sys_block)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // A partition's sysfs directory carries `partition`; a whole disk's
        // does not. Skipping loop/ram/zram by name would be guesswork, but
        // they simply carry no GPT and fall out at the signature check.
        if entry.path().join("partition").exists() {
            continue;
        }
        out.push(dev.join(name.as_ref()));
    }
    out.sort();
    Ok(out)
}

/// The device node for partition `index` of the disk at `disk`.
///
/// `sda` + 3 -> `sda3`, but `nvme0n1` + 3 -> `nvme0n1p3` and `mmcblk0` + 3 ->
/// `mmcblk0p3`: a `p` is inserted when the disk name ends in a digit, or the
/// partition number would run into it.
pub fn partition_node(disk: &Path, index: u32) -> PathBuf {
    let name = disk
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sep = if name.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    disk.with_file_name(format!("{name}{sep}{index}"))
}

/// The whole-disk node a partition node belongs to: the inverse of
/// [`partition_node`].
///
/// Needed because the booted system has to be told which disk to repartition,
/// and the only component that knows is this one -- systemd-repart derives its
/// target from the block device backing the root filesystem, and an overlay
/// root has none.
///
/// Returns `None` when `node` does not look like a partition, rather than
/// guessing: naming the wrong disk to a repartitioning tool is worse than
/// naming none.
pub fn disk_of(node: &Path) -> Option<PathBuf> {
    let name = node.file_name()?.to_string_lossy().into_owned();
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if stem.len() == name.len() || stem.is_empty() {
        return None;
    }
    // "nvme0n1p3" -> "nvme0n1p" -> "nvme0n1"; "sda2" -> "sda", untouched.
    let stem = match stem.strip_suffix('p') {
        Some(before) if before.ends_with(|c: char| c.is_ascii_digit()) => before,
        _ => stem,
    };
    if stem.is_empty() {
        return None;
    }
    Some(node.with_file_name(stem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn disk_of_inverts_partition_node() {
        for disk in ["/dev/sda", "/dev/nvme0n1", "/dev/mmcblk0", "/dev/vdb"] {
            let d = Path::new(disk);
            for index in [1u32, 4, 12] {
                let part = partition_node(d, index);
                assert_eq!(
                    disk_of(&part).as_deref(),
                    Some(d),
                    "{part:?} did not map back to {disk}"
                );
            }
        }
    }

    #[test]
    fn a_whole_disk_node_is_not_mistaken_for_a_partition() {
        assert_eq!(disk_of(Path::new("/dev/sda")), None);
        assert_eq!(disk_of(Path::new("/dev/loop0")), Some(PathBuf::from("/dev/loop")));
    }

    /// A GPT header plus a two-entry array, laid out the way a real table is.
    fn table(entry_size: u32, guids: &[[u8; 16]]) -> Vec<u8> {
        let entries_lba = 2u64;
        let mut img = vec![0u8; (SECTOR * 34) as usize];
        let h = SECTOR as usize;
        img[h..h + 8].copy_from_slice(SIGNATURE);
        img[h + 72..h + 80].copy_from_slice(&entries_lba.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&(guids.len() as u32).to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&entry_size.to_le_bytes());
        for (i, guid) in guids.iter().enumerate() {
            let at = (entries_lba * SECTOR) as usize + i * entry_size as usize;
            // A non-zero type GUID is what marks the slot used.
            img[at..at + 16].copy_from_slice(&[0xff; 16]);
            img[at + 16..at + 32].copy_from_slice(guid);
            img[at + 32..at + 40].copy_from_slice(&(2048u64 + i as u64).to_le_bytes());
            img[at + 40..at + 48].copy_from_slice(&(4095u64 + i as u64).to_le_bytes());
        }
        img
    }

    #[test]
    fn a_guid_renders_first_three_fields_little_endian_and_the_rest_big() {
        let raw = [
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ];
        assert_eq!(format_guid(&raw), "12345678-1234-5678-9abc-def012345678");
    }

    #[test]
    fn a_device_with_no_signature_is_reported_as_such_not_as_an_error() {
        let mut img = Cursor::new(vec![0u8; (SECTOR * 34) as usize]);
        assert!(matches!(
            read_partitions(&mut img),
            Err(Error::NoSignature)
        ));
    }

    #[test]
    fn the_entries_are_read_with_their_one_based_index() {
        let a = [0x11u8; 16];
        let b = [0x22u8; 16];
        let img = table(128, &[a, b]);
        let parts = read_partitions(&mut Cursor::new(img)).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].index, 1);
        assert_eq!(parts[1].index, 2);
        assert_eq!(parts[0].first_lba, 2048);
        assert_eq!(parts[1].first_lba, 2049);
    }

    /// An entry array whose stride is larger than 128 is legal; reading it at
    /// a fixed 128 would walk off into the next entry's bytes.
    #[test]
    fn an_oversized_entry_stride_is_honoured() {
        let a = [0xaau8; 16];
        let b = [0xbbu8; 16];
        let img = table(256, &[a, b]);
        let parts = read_partitions(&mut Cursor::new(img)).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].partuuid, format_guid(&b));
    }

    #[test]
    fn an_unused_slot_is_skipped_without_ending_the_scan() {
        let mut img = table(128, &[[0x11; 16], [0x22; 16]]);
        // Zero the first entry's type GUID: slot 1 unused, slot 2 still live.
        let at = (2 * SECTOR) as usize;
        img[at..at + 16].fill(0);
        let parts = read_partitions(&mut Cursor::new(img)).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].index, 2);
    }

    #[test]
    fn an_absurd_entry_array_is_refused_rather_than_allocated() {
        let mut img = table(128, &[[0x11; 16]]);
        let h = SECTOR as usize;
        img[h + 80..h + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            read_partitions(&mut Cursor::new(img)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn a_partition_node_gains_a_p_only_when_the_disk_ends_in_a_digit() {
        assert_eq!(partition_node(Path::new("/dev/sda"), 3), Path::new("/dev/sda3"));
        assert_eq!(
            partition_node(Path::new("/dev/nvme0n1"), 3),
            Path::new("/dev/nvme0n1p3")
        );
        assert_eq!(
            partition_node(Path::new("/dev/mmcblk0"), 1),
            Path::new("/dev/mmcblk0p1")
        );
    }

    #[test]
    fn only_whole_disks_are_enumerated() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("sys");
        for (name, is_part) in [("sda", false), ("sda1", true), ("sdb", false)] {
            let d = sys.join(name);
            std::fs::create_dir_all(&d).unwrap();
            if is_part {
                std::fs::write(d.join("partition"), "1\n").unwrap();
            }
        }
        let found = block_devices(&sys, Path::new("/dev")).unwrap();
        assert_eq!(found, vec![PathBuf::from("/dev/sda"), PathBuf::from("/dev/sdb")]);
    }
}
