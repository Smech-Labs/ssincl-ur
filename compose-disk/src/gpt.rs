//! GPT + ESP disk assembly.
//!
//! The pieces `DiskImageComposer` assembles, also usable on their own: a
//! two-partition GPT (FAT32 ESP +
//! writable root), each filesystem written *in place* at its partition offset
//! rather than built separately and copied in. `mke2fs -E offset=`,
//! `mkfs.fat --offset=` and mtools' `image@@offset` all address a partition
//! inside a larger file, so a 20 GiB image never costs a 20 GiB copy.
//!
//! Layout (1 MiB aligned, deterministic GUIDs so the same closure yields the
//! same bytes):
//!
//! ```text
//! 0                1 MiB          + esp_bytes    + seed_bytes    total - 1 MiB
//! | protective MBR | p1 EF00 ESP  | p2 0700 seed | p3 8304 root  | backup GPT |
//! ```
//!
//! The root partition carries the discoverable-partitions type GUID for x86-64
//! root (`8304`), so systemd's gpt-auto-generator can find the root without a
//! `root=` argument once the image boots through a bootloader.
//!
//! ## The read-only-root shape
//!
//! [`GptLayout::new_with_persist`] adds a fourth partition and inverts how the
//! root is sized:
//!
//! ```text
//! | MBR | p1 ESP | p2 seed | p3 root erofs | p4 persist | free | backup GPT |
//! ```
//!
//! In the writable-root shape the partition is cut first and the filesystem is
//! built to fill it. A compressed erofs cannot work that way -- it is built
//! from the closure and comes out whatever size it comes out -- so there the
//! image is sized to the content instead of the content to the image.
//!
//! The persistence partition is created at [`GptLayout::DEFAULT_PERSIST_BYTES`]
//! and no larger, because every block of it is a real block in the published
//! image. systemd-repart extends it to the end of the actual medium on first
//! boot, which is also what relocates the backup GPT: an image smaller than the
//! stick it is written to has its backup header in the middle of the device
//! until repart moves it. That is why the free tail above is deliberate rather
//! than a rounding artefact.
//!
//! The seed partition is optional (`seed_bytes == 0` omits it entirely, and the
//! remaining offsets are then byte-identical to the two-partition layout). It
//! exists for images that must provision themselves with no config drive
//! attached -- a USB stick booted on bare metal is the case. instance-setup
//! finds its seed by *filesystem label* via `/dev/disk/by-label`, and a label
//! needs a filesystem on a block device: there is no way to hand it content
//! baked into the root at compose time, because its credential sink is
//! `/run/credstore`, a tmpfs recreated empty on every boot. So the seed has to
//! be a real partition. Making it a separate one rather than a directory on the
//! ESP also means it mounts as its own volume when the stick is plugged into
//! another machine, which is how an operator edits `user-data`.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::Error;
use crate::guest::RootShape;

/// Logical sector size. Fixed at 512: both `sgdisk` and the firmware assume it
/// for a plain image file.
pub const SECTOR: u64 = 512;

/// Partition alignment, and the size of the reserved head (protective MBR +
/// primary GPT) and tail (backup GPT).
pub const ALIGN: u64 = 1024 * 1024;

/// GPT type code for an EFI system partition.
const TYPE_ESP: &str = "EF00";

/// GPT type code for a discoverable x86-64 root partition.
const TYPE_ROOT_X86_64: &str = "8304";

/// GPT type code for Microsoft basic data, which is what a plain FAT data
/// partition is. Deliberately NOT an ESP type: firmware must not consider the
/// seed a boot volume, and systemd's gpt-auto-generator must not mount it.
const TYPE_SEED: &str = "0700";

/// Fixed identifiers. The real composer derives these from the closure hash
/// (PATH-TO-BOOTABLE-VM Q6); pinning them keeps the bring-up image
/// byte-reproducible in the meantime.
const DISK_GUID: &str = "55524c49-4e55-4d00-0000-000000000000";
const ESP_GUID: &str = "55524c49-4e55-4d00-0000-000000000001";
pub(crate) const ESP_VOLUME_ID: &str = "55524c49";

/// The root partition's GUID, which is also its `PARTUUID`. A kernel with no
/// initramfs cannot resolve `root=LABEL=` -- that needs udev -- but it does
/// resolve `root=PARTUUID=`, so this is what belongs on the command line.
pub const ROOT_PARTUUID: &str = "55524c49-4e55-4d00-0000-000000000002";

/// The seed partition's GUID. Nothing resolves the seed by PARTUUID --
/// instance-setup goes by filesystem label -- but a pinned value keeps the
/// image byte-reproducible, same as the other three.
const SEED_GUID: &str = "55524c49-4e55-4d00-0000-000000000003";
const SEED_VOLUME_ID: &str = "5524c149";

/// The filesystem UUID every root image carries, whatever the filesystem.
///
/// Pinned for the same reason the partition GUIDs above are: a UUID drawn
/// from the kernel's entropy pool makes the image a different file on every
/// build. Nothing resolves the root by UUID -- the cmdline names a PARTUUID,
/// because a kernel with no initramfs cannot resolve either a label or a
/// filesystem UUID -- so the value is free to be a constant.
///
/// The cost is that two disks composed by this pipeline present the same
/// filesystem UUID. For ext4 and XFS that is a refused second mount; for
/// btrfs it is worse, since its device scanner groups by fsid and reads two
/// such disks as one multi-device filesystem. Anything that installs an image
/// onto a disk it means to keep should give it a fresh one (`tune2fs -U`,
/// `xfs_admin -U`, `btrfstune -U`) as part of the install.
const ROOT_FS_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// btrfs' per-device UUID, which is a second identifier beside the fsid and
/// is generated independently of it.
const BTRFS_DEVICE_UUID: &str = "00000000-0000-0000-0000-000000000005";

/// XFS gets a pinned UUID of its own because it will not take the null one:
/// the kernel refuses the mount outright with "Filesystem has null UUID -
/// can't mount", which ext4 and btrfs both accept. Same purpose as
/// [`ROOT_FS_UUID`] and the same caveat about two disks carrying it.
const XFS_FS_UUID: &str = "55524c49-4e55-5846-5300-000000000000";

/// The ext4 htree hash seed (`s_hash_seed`), which mke2fs otherwise draws at
/// random on every run. Not [`ROOT_FS_UUID`]: mke2fs treats a null seed as
/// unset and draws one anyway.
const EXT4_HASH_SEED: &str = "55524c49-4e55-5848-5300-000000000000";

/// GPT type code for generic Linux filesystem data. Deliberately not one of
/// the discoverable-partitions types: `8304` would make gpt-auto-generator
/// treat the persistence partition as a second root, and the `/var` type would
/// have systemd mount it at `/var` behind the overlay's back. This partition
/// has exactly one consumer -- the init, by PARTUUID -- and systemd must leave
/// it alone.
const TYPE_PERSIST: &str = "8300";

/// The persistence partition's GUID, and so its `PARTUUID`. The init resolves
/// it by reading the GPT directly, because an initramfs has no udev and
/// therefore no `/dev/disk/by-partuuid`.
pub const PERSIST_PARTUUID: &str = "55524c49-4e55-4d00-0000-000000000004";

/// The identifiers a disk carries: its GPT GUIDs, and the filesystem UUIDs
/// and FAT volume ids of what is on it.
///
/// Pinned for an image, because a published artifact has to rebuild to the
/// same bytes. Fresh for an install, because the alternative is what an
/// installed disk actually did: it carried the medium's identifiers, and with
/// the stick still plugged in the firmware resolved our own boot entry --
/// short-form `HD(1,GPT,<esp guid>)`, which efibootmgr writes by default --
/// to whichever disk matched first, while `root=PARTUUID=` matched the
/// medium's read-only erofs root and the kernel panicked mounting it `rw`.
/// `LABEL=ESP` and the `cidata` seed label are ambiguous the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskIdentity {
    pub disk: String,
    pub esp: String,
    pub seed: String,
    pub root: String,
    pub persist: String,
    /// `None` leaves the id to mkfs, which draws a random one. That is what
    /// an install wants and what an image must not have.
    pub root_fs: Option<String>,
    pub btrfs_device: Option<String>,
    pub xfs_fs: Option<String>,
    pub esp_volume: Option<String>,
    pub seed_volume: Option<String>,
    /// boot-manager's BLS namespace. `None` leaves the caller's, which for an
    /// image is its pinned machine-id. An install takes its own, because its
    /// `/etc/machine-id` is blanked for systemd to generate on first boot and
    /// the entries written now have to keep their names when it does.
    pub entry_token: Option<String>,
    /// The LUKS2 header UUID of an encrypted root. Only an install has one.
    pub luks: Option<String>,
}

impl DiskIdentity {
    /// What every image carries, and what the tests assert.
    pub fn pinned() -> DiskIdentity {
        DiskIdentity {
            disk: DISK_GUID.into(),
            esp: ESP_GUID.into(),
            seed: SEED_GUID.into(),
            root: ROOT_PARTUUID.into(),
            persist: PERSIST_PARTUUID.into(),
            root_fs: Some(ROOT_FS_UUID.into()),
            btrfs_device: Some(BTRFS_DEVICE_UUID.into()),
            xfs_fs: Some(XFS_FS_UUID.into()),
            esp_volume: Some(ESP_VOLUME_ID.into()),
            seed_volume: Some(SEED_VOLUME_ID.into()),
            entry_token: None,
            luks: None,
        }
    }

    /// Identifiers of this disk's own, for an install.
    pub fn fresh() -> Result<DiskIdentity, Error> {
        Ok(DiskIdentity {
            disk: random_uuid()?,
            esp: random_uuid()?,
            seed: random_uuid()?,
            root: random_uuid()?,
            persist: random_uuid()?,
            root_fs: None,
            btrfs_device: None,
            xfs_fs: None,
            esp_volume: None,
            seed_volume: None,
            // 32 hex digits, the shape boot-manager and systemd both read a
            // machine-id-like token in.
            entry_token: Some(random_uuid()?.replace('-', "")),
            luks: None,
        })
    }
}

/// A random version-4 UUID, from the kernel's pool.
///
/// Read rather than pulled in as a dependency: sixteen bytes and two masks
/// against a crate this composition layer would otherwise not need.
pub(crate) fn random_uuid() -> Result<String, Error> {
    use std::io::Read;

    const URANDOM: &str = "/dev/urandom";
    let mut b = [0u8; 16];
    std::fs::File::open(URANDOM)
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Error::io(URANDOM, e))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Where each partition sits inside the image file.
///
/// Pure arithmetic -- no I/O -- so the offsets the formatters and the mounters
/// use are one testable definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptLayout {
    total_bytes: u64,
    esp_bytes: u64,
    /// Zero means no seed partition at all, not a zero-length one.
    seed_bytes: u64,
    /// An explicit root size. `None` means the root fills everything between
    /// the seed and the reserved tail -- the writable-root shape, where the
    /// filesystem is created to fit the partition. A read-only root is the
    /// other way round: the erofs exists first and the partition is cut to it.
    root_bytes: Option<u64>,
    /// Zero means no persistence partition.
    persist_bytes: u64,
}

impl GptLayout {
    /// A comfortable ESP: room for several kernels plus their initrds, which
    /// is what boot-manager's keep-set mirrors there.
    pub const DEFAULT_ESP_BYTES: u64 = 512 * 1024 * 1024;

    /// Smallest seed partition worth formatting. Under this a FAT16 cannot
    /// reach the 4085 clusters that make it a FAT16 rather than a FAT12, and
    /// the seed documents are a few KiB in any case.
    pub const MIN_SEED_BYTES: u64 = 4 * 1024 * 1024;

    /// Smallest persistence partition worth formatting. Under this an ext4's
    /// own metadata crowds out the data blocks; it is a floor, not a target,
    /// because this partition is created small on purpose and grown to the
    /// medium on first boot.
    pub const MIN_PERSIST_BYTES: u64 = 32 * 1024 * 1024;

    /// What the persistence partition is created as. Deliberately tiny: every
    /// block of it costs real bytes in the published image, and systemd-repart
    /// extends it to the end of the actual device on first boot. Sizing it to
    /// the image here would spend hundreds of MiB on ext4 metadata describing
    /// space that the stick may not even have.
    pub const DEFAULT_PERSIST_BYTES: u64 = 64 * 1024 * 1024;

    /// Both sizes must be whole MiB, and the root partition must have room
    /// left after the ESP and the reserved head/tail.
    pub fn new(total_bytes: u64, esp_bytes: u64) -> Result<Self, Error> {
        Self::new_with_seed(total_bytes, esp_bytes, 0)
    }

    /// As [`GptLayout::new`], plus a seed partition between the ESP and the
    /// root. `seed_bytes == 0` yields exactly the two-partition layout.
    pub fn new_with_seed(
        total_bytes: u64,
        esp_bytes: u64,
        seed_bytes: u64,
    ) -> Result<Self, Error> {
        if total_bytes % ALIGN != 0 || esp_bytes % ALIGN != 0 || seed_bytes % ALIGN != 0 {
            return Err(Error::Layout(format!(
                "total ({total_bytes}), ESP ({esp_bytes}) and seed ({seed_bytes}) sizes must be whole MiB"
            )));
        }
        if seed_bytes != 0 && seed_bytes < Self::MIN_SEED_BYTES {
            return Err(Error::Layout(format!(
                "seed partition of {seed_bytes} bytes is under the {} minimum; 0 omits it entirely",
                Self::MIN_SEED_BYTES
            )));
        }
        let overhead = (ALIGN * 2).saturating_add(esp_bytes).saturating_add(seed_bytes);
        if total_bytes <= overhead {
            return Err(Error::Layout(format!(
                "total {total_bytes} leaves no room for a root partition after {overhead} of ESP, seed and GPT overhead"
            )));
        }
        Ok(GptLayout {
            total_bytes,
            esp_bytes,
            seed_bytes,
            root_bytes: None,
            persist_bytes: 0,
        })
    }

    /// The read-only-root shape: a root partition cut to an exact size, and a
    /// persistence partition after it that a live system grows onto the medium.
    ///
    /// The root size is an input rather than a result because a compressed
    /// erofs is built before it is placed -- its size is a property of the
    /// closure, not of the disk. Everything after `persist_bytes` is left
    /// unpartitioned on purpose: that free tail is what systemd-repart claims
    /// on first boot, and it is why the published image can be a fraction of
    /// the medium it is written to.
    pub fn new_with_persist(
        total_bytes: u64,
        esp_bytes: u64,
        seed_bytes: u64,
        root_bytes: u64,
        persist_bytes: u64,
    ) -> Result<Self, Error> {
        if [total_bytes, esp_bytes, seed_bytes, root_bytes, persist_bytes]
            .iter()
            .any(|b| b % ALIGN != 0)
        {
            return Err(Error::Layout(format!(
                "total ({total_bytes}), ESP ({esp_bytes}), seed ({seed_bytes}), root \
                 ({root_bytes}) and persist ({persist_bytes}) sizes must be whole MiB"
            )));
        }
        if seed_bytes != 0 && seed_bytes < Self::MIN_SEED_BYTES {
            return Err(Error::Layout(format!(
                "seed partition of {seed_bytes} bytes is under the {} minimum; 0 omits it entirely",
                Self::MIN_SEED_BYTES
            )));
        }
        if root_bytes == 0 {
            return Err(Error::Layout(
                "a read-only root partition needs an explicit non-zero size".into(),
            ));
        }
        if persist_bytes < Self::MIN_PERSIST_BYTES {
            return Err(Error::Layout(format!(
                "persistence partition of {persist_bytes} bytes is under the {} minimum",
                Self::MIN_PERSIST_BYTES
            )));
        }
        let needed = Self::minimum_total(esp_bytes, seed_bytes, root_bytes, persist_bytes);
        if total_bytes < needed {
            return Err(Error::Layout(format!(
                "total {total_bytes} is under the {needed} this layout needs for a \
                 {esp_bytes}-byte ESP, a {seed_bytes}-byte seed, a {root_bytes}-byte root, \
                 a {persist_bytes}-byte persistence partition and GPT overhead"
            )));
        }
        Ok(GptLayout {
            total_bytes,
            esp_bytes,
            seed_bytes,
            root_bytes: Some(root_bytes),
            persist_bytes,
        })
    }

    /// Smallest image that holds these partitions back to back with nothing
    /// left over. What a caller sizing an image to its content asks for.
    pub fn minimum_total(
        esp_bytes: u64,
        seed_bytes: u64,
        root_bytes: u64,
        persist_bytes: u64,
    ) -> u64 {
        [esp_bytes, seed_bytes, root_bytes, persist_bytes]
            .into_iter()
            .fold(ALIGN * 2, u64::saturating_add)
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn esp_offset(&self) -> u64 {
        ALIGN
    }

    pub fn esp_len(&self) -> u64 {
        self.esp_bytes
    }

    /// True when this layout carries a seed partition.
    pub fn has_seed(&self) -> bool {
        self.seed_bytes != 0
    }

    pub fn seed_offset(&self) -> u64 {
        ALIGN + self.esp_bytes
    }

    pub fn seed_len(&self) -> u64 {
        self.seed_bytes
    }

    pub fn root_offset(&self) -> u64 {
        ALIGN + self.esp_bytes + self.seed_bytes
    }

    /// The root partition's size: the explicit one when the root is an image
    /// placed into the disk, otherwise everything between the seed and the
    /// reserved tail so that a filesystem built in place fills it exactly.
    pub fn root_len(&self) -> u64 {
        self.root_bytes
            .unwrap_or(self.total_bytes - self.root_offset() - ALIGN)
    }

    /// True when this layout carries a persistence partition.
    pub fn has_persist(&self) -> bool {
        self.persist_bytes != 0
    }

    pub fn persist_offset(&self) -> u64 {
        self.root_offset() + self.root_len()
    }

    pub fn persist_len(&self) -> u64 {
        self.persist_bytes
    }

    /// Space past the last partition and before the reserved tail.
    ///
    /// Not waste: this is the room systemd-repart grows the persistence
    /// partition into on first boot. It is normally zero in the image, because
    /// an image sized to its own content has nothing spare -- the free space
    /// that matters appears when the image is written to a medium larger than
    /// itself, which is the whole point of publishing a small one.
    pub fn free_tail(&self) -> u64 {
        self.total_bytes - self.persist_offset() - self.persist_len() - ALIGN
    }

    /// The ESP's partition number. Always the first.
    pub fn esp_number(&self) -> u32 {
        1
    }

    /// The seed's partition number, when the layout carries one.
    pub fn seed_number(&self) -> Option<u32> {
        self.has_seed().then_some(2)
    }

    /// The root's partition number. It comes after the seed, so it moves
    /// with the seed's presence.
    pub fn root_number(&self) -> u32 {
        if self.has_seed() { 3 } else { 2 }
    }

    fn esp_first_sector(&self) -> u64 {
        self.esp_offset() / SECTOR
    }

    fn esp_last_sector(&self) -> u64 {
        (self.esp_offset() + self.esp_len()) / SECTOR - 1
    }

    fn seed_first_sector(&self) -> u64 {
        self.seed_offset() / SECTOR
    }

    fn seed_last_sector(&self) -> u64 {
        (self.seed_offset() + self.seed_len()) / SECTOR - 1
    }

    fn root_first_sector(&self) -> u64 {
        self.root_offset() / SECTOR
    }

    fn root_last_sector(&self) -> u64 {
        (self.root_offset() + self.root_len()) / SECTOR - 1
    }

    fn persist_first_sector(&self) -> u64 {
        self.persist_offset() / SECTOR
    }

    fn persist_last_sector(&self) -> u64 {
        (self.persist_offset() + self.persist_len()) / SECTOR - 1
    }
}

/// Create (or re-create) the image file as a sparse file of the layout's size.
///
/// A block device is left exactly alone: it exists already, it must not be
/// removed, and `set_len` on one is either a no-op or an error depending on
/// the driver. Guarding here rather than at each call site means every
/// assembly path -- both root shapes, and anything added later -- inherits it.
pub fn create_raw(image: &Path, layout: &GptLayout) -> Result<(), Error> {
    if crate::device::is_block_device(image) {
        return Ok(());
    }
    if image.exists() {
        std::fs::remove_file(image).map_err(|e| Error::io(image, e))?;
    }
    let f = std::fs::File::create(image).map_err(|e| Error::io(image, e))?;
    f.set_len(layout.total_bytes())
        .map_err(|e| Error::io(image, e))?;
    Ok(())
}

/// Write the GPT: an ESP, an optional seed partition, and a discoverable
/// x86-64 root partition.
pub fn partition(image: &Path, layout: &GptLayout) -> Result<(), Error> {
    partition_with(image, layout, &DiskIdentity::pinned())
}

/// As [`partition`], with the identifiers this disk is to carry. See
/// [`DiskIdentity`]: an install passes fresh ones so that it does not answer
/// to the medium's.
pub fn partition_with(image: &Path, layout: &GptLayout, id: &DiskIdentity) -> Result<(), Error> {
    run("sgdisk", &["-Z".into(), image.display().to_string()])?;
    run("sgdisk", &partition_argv(image, layout, id))
}

fn partition_argv(image: &Path, layout: &GptLayout, id: &DiskIdentity) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-a".into(),
        (ALIGN / SECTOR).to_string(),
        "-n".into(),
        format!(
            "1:{}:{}",
            layout.esp_first_sector(),
            layout.esp_last_sector()
        ),
        "-t".into(),
        format!("1:{TYPE_ESP}"),
        "-c".into(),
        "1:esp".into(),
        "-u".into(),
        format!("1:{}", id.esp),
    ];
    // The root is the LAST partition either way, so its number moves with the
    // seed's presence. Nothing resolves the root by partition number -- the
    // cmdline names ROOT_PARTUUID and the type GUID is what gpt-auto-generator
    // reads -- so the shift costs nothing.
    let root_no = layout.root_number();
    if layout.has_seed() {
        args.extend([
            "-n".into(),
            format!(
                "2:{}:{}",
                layout.seed_first_sector(),
                layout.seed_last_sector()
            ),
            "-t".into(),
            format!("2:{TYPE_SEED}"),
            "-c".into(),
            "2:seed".into(),
            "-u".into(),
            format!("2:{}", id.seed),
        ]);
    }
    args.extend([
        "-n".into(),
        format!(
            "{root_no}:{}:{}",
            layout.root_first_sector(),
            layout.root_last_sector()
        ),
        "-t".into(),
        format!("{root_no}:{TYPE_ROOT_X86_64}"),
        "-c".into(),
        format!("{root_no}:root"),
        "-u".into(),
        format!("{root_no}:{}", id.root),
    ]);
    if layout.has_persist() {
        let no = root_no + 1;
        args.extend([
            "-n".into(),
            format!(
                "{no}:{}:{}",
                layout.persist_first_sector(),
                layout.persist_last_sector()
            ),
            "-t".into(),
            format!("{no}:{TYPE_PERSIST}"),
            "-c".into(),
            format!("{no}:persist"),
            "-u".into(),
            format!("{no}:{}", id.persist),
        ]);
    }
    args.extend(["-U".into(), id.disk.clone(), image.display().to_string()]);
    args
}

/// Below this, a volume is not FAT32 no matter what its BPB says. The FAT
/// type is *derived* from the cluster count (Microsoft's FAT spec, and what
/// edk2's FatPkg implements); it is not a field anyone gets to declare.
const FAT32_MIN_CLUSTERS: u64 = 65525;

/// 8 sectors = 4 KiB per cluster. Stated rather than left to mkfs.fat: on a
/// 512 MiB ESP it picks 32 sectors (16 KiB), which yields 32750 clusters --
/// under [`FAT32_MIN_CLUSTERS`], so the volume claims FAT32 in the BPB while
/// its geometry says FAT16.
///
/// Linux's vfat mounts that contradiction without complaint, so the guest
/// gets a working /boot and mtools and libguestfs both read it. Firmware does
/// not: edk2 recomputes the type, decides FAT16, finds `RootEntCnt == 0` and
/// `FATSz16 == 0` (impossible for FAT16) and refuses the volume. With no
/// filesystem there is no partition node to boot from, and OVMF reports the
/// disk as a bare "UEFI Misc Device ... Not Found" -- which reads like a
/// missing bootloader rather than an unreadable filesystem, and cost an
/// evening chasing the GPT, the PE and libvirt in turn.
const ESP_SECTORS_PER_CLUSTER: u64 = 8;

/// Data clusters a FAT32 of `esp_len` bytes holds at [`ESP_SECTORS_PER_CLUSTER`].
///
/// Deliberately an underestimate: the FAT itself is sized from the cluster
/// count it describes, so solving exactly is circular. Charging the whole
/// reservation against the data area errs toward reporting fewer clusters
/// than exist, which is the safe direction for a floor check.
fn esp_cluster_estimate(esp_len: u64) -> u64 {
    const RESERVED_SECTORS: u64 = 32;
    const FATS: u64 = 2;
    let sectors = esp_len / SECTOR;
    let clusters = sectors / ESP_SECTORS_PER_CLUSTER;
    // 4 bytes per FAT entry, rounded up to whole sectors, once per FAT.
    let fat_sectors = FATS * clusters.div_ceil(SECTOR / 4);
    sectors
        .saturating_sub(RESERVED_SECTORS + fat_sectors)
        / ESP_SECTORS_PER_CLUSTER
}

/// Format the ESP in place as FAT32.
///
/// `mkfs.fat`'s block count is in 1 KiB units, and `--offset` is in 512-byte
/// sectors -- two different units in one command line, hence the conversions.
/// `mkfs.fat`'s safety check has to be waived on a device, and only there.
///
/// Both FAT volumes are written at a byte offset inside the target, which is
/// how the whole assembly works. On a regular file that is unremarkable. On a
/// block device the kernel has already read the GPT `partition()` just wrote
/// and published /dev/<dev>1..N, so mkfs.fat sees "partitions on device" and
/// refuses outright rather than scribble over someone's disk:
///
///   mkfs.fat: Partitions or virtual mappings on device '/dev/vdb',
///             not making filesystem (use -I to override)
///
/// Which is the right default for a tool invoked by hand and the wrong one
/// here: the partition it is being pointed inside is the one we cut a moment
/// ago, at an offset we computed. `-I` says so. Gated on the target actually
/// being a device so the file path keeps the safety check it costs nothing.
fn fat_force(image: &Path) -> Vec<String> {
    if crate::device::is_block_device(image) {
        vec!["-I".into()]
    } else {
        Vec::new()
    }
}

/// Smallest ESP that is a FAT32 rather than a FAT16 wearing its BPB.
///
/// Derived rather than stated, because the answer moves with
/// [`ESP_SECTORS_PER_CLUSTER`] and a constant would silently stop agreeing
/// with it. Exported so a descriptor can be refused for this at parse time,
/// where the author is still looking at the line they wrote, rather than
/// after a closure has been installed and the layout is being cut.
pub fn min_esp_bytes() -> u64 {
    const MIB: u64 = 1024 * 1024;
    // Monotonic in the size, so the first MiB that clears the floor is the
    // floor. Whole MiB because every other size in a layout is. Bounded so a
    // broken estimate panics instead of searching forever.
    (1..=65536)
        .map(|mib| mib * MIB)
        .find(|&n| esp_cluster_estimate(n) >= FAT32_MIN_CLUSTERS)
        .expect("a FAT32 fits in some number of MiB")
}

fn check_esp_clusters(layout: &GptLayout) -> Result<(), Error> {
    let clusters = esp_cluster_estimate(layout.esp_len());
    if clusters < FAT32_MIN_CLUSTERS {
        return Err(Error::Layout(format!(
            "ESP of {} MiB holds only ~{clusters} clusters at {} KiB each, under the \
             {FAT32_MIN_CLUSTERS} a FAT32 must have; firmware would refuse the volume even \
             though Linux would mount it. Grow the ESP or shrink the cluster size.",
            layout.esp_len() / (1024 * 1024),
            ESP_SECTORS_PER_CLUSTER * SECTOR / 1024,
        )));
    }
    Ok(())
}

/// Format the ESP on its own partition node, as FAT32: the device-install
/// counterpart of [`format_esp`], with the same geometry and volume id.
pub fn format_esp_node(
    node: &Path,
    layout: &GptLayout,
    label: &str,
    volume_id: Option<&str>,
) -> Result<(), Error> {
    check_esp_clusters(layout)?;
    let mut args: Vec<String> = vec![
        "-F".into(),
        "32".into(),
        "-s".into(),
        ESP_SECTORS_PER_CLUSTER.to_string(),
        "-n".into(),
        label.into(),
    ];
    // No `-i` leaves mkfs.fat to pick one, which is what an install wants:
    // two volumes carrying one id are two volumes the firmware cannot tell
    // apart.
    if let Some(v) = volume_id {
        args.extend(["-i".to_string(), v.to_string()]);
    }
    args.push(node.display().to_string());
    run("mkfs.fat", &args)
}

/// Format the seed partition on its own node, as FAT16: the device-install
/// counterpart of [`format_seed`].
pub fn format_seed_node(node: &Path, label: &str, volume_id: Option<&str>) -> Result<(), Error> {
    let mut args: Vec<String> = vec!["-F".into(), "16".into(), "-n".into(), label.into()];
    if let Some(v) = volume_id {
        args.extend(["-i".to_string(), v.to_string()]);
    }
    args.push(node.display().to_string());
    run("mkfs.fat", &args)
}

pub fn format_esp(image: &Path, layout: &GptLayout, label: &str) -> Result<(), Error> {
    check_esp_clusters(layout)?;
    run_pinned("mkfs.fat", &esp_mkfs_argv(image, layout, label))
}

fn esp_mkfs_argv(image: &Path, layout: &GptLayout, label: &str) -> Vec<String> {
    let mut args = fat_force(image);
    args.extend([
            "--invariant".into(),
            "-F".into(),
            "32".into(),
            "-s".into(),
            ESP_SECTORS_PER_CLUSTER.to_string(),
            "-n".into(),
            label.into(),
            "-i".into(),
            ESP_VOLUME_ID.into(),
            format!("--offset={}", layout.esp_offset() / SECTOR),
            image.display().to_string(),
            (layout.esp_len() / 1024).to_string(),
    ]);
    args
}

/// Format the seed partition in place as FAT16, labelled `label`.
///
/// FAT16, not FAT32: the FAT type is derived from the cluster count, and a
/// partition this small cannot reach [`FAT32_MIN_CLUSTERS`] (see
/// [`format_esp`], where getting that wrong made firmware refuse the volume).
/// Nothing here is read by firmware, so the only reader that matters is the
/// kernel's vfat driver, which handles FAT16 identically. Cluster size is left
/// to mkfs.fat: it derives one deterministically from the volume size, and
/// pinning a value risks tripping the FAT16 ceiling instead of its floor.
pub fn format_seed(image: &Path, layout: &GptLayout, label: &str) -> Result<(), Error> {
    if !layout.has_seed() {
        return Err(Error::Layout(
            "format_seed on a layout with no seed partition".into(),
        ));
    }
    run_pinned("mkfs.fat", &seed_mkfs_argv(image, layout, label))
}

fn seed_mkfs_argv(image: &Path, layout: &GptLayout, label: &str) -> Vec<String> {
    let mut args = fat_force(image);
    args.extend([
            "--invariant".into(),
            "-F".into(),
            "16".into(),
            "-n".into(),
            label.into(),
            "-i".into(),
            SEED_VOLUME_ID.into(),
            format!("--offset={}", layout.seed_offset() / SECTOR),
            image.display().to_string(),
            (layout.seed_len() / 1024).to_string(),
    ]);
    args
}

/// Copy a host file onto the seed partition at `dest` (an absolute FAT path).
pub fn seed_copy(image: &Path, layout: &GptLayout, src: &Path, dest: &str) -> Result<(), Error> {
    run_mtools(
        "mcopy",
        &[
            "-i".into(),
            seed_spec(image, layout),
            "-o".into(),
            src.display().to_string(),
            format!("::{dest}"),
        ],
    )
}

/// List the seed partition, for verification after a build.
pub fn seed_list(image: &Path, layout: &GptLayout) -> Result<String, Error> {
    mdir(&seed_spec(image, layout))
}

fn seed_spec(image: &Path, layout: &GptLayout) -> String {
    format!("{}@@{}", image.display(), layout.seed_offset())
}

/// Create directories on the ESP, parents first. Existing ones are not an
/// error, so this is safe to re-run.
pub fn esp_mkdir(image: &Path, layout: &GptLayout, dirs: &[&str]) -> Result<(), Error> {
    let spec = esp_spec(image, layout);
    for dir in dirs {
        let path = format!("::{dir}");
        // `-D s` resolves a name clash as skip. Without it mmd has no default
        // for one and asks -- see mtools() for why asking is fatal here.
        let out = mtools("mmd")
            .arg("-D")
            .arg("s")
            .arg("-i")
            .arg(&spec)
            .arg(&path)
            .output()
            .map_err(|e| spawn_err("mmd", e))?;
        // mmd exits 1 on an existing directory and, as of mtools 4.0.49, says
        // nothing at all -- so the only way to tell that apart from a real
        // failure is to go and look. An earlier revision matched "already
        // exists" in stderr, which that release never prints.
        if !out.status.success() && !mtools_exists(&spec, &path) {
            return Err(Error::Tool {
                tool: "mmd".into(),
                code: compose_core::exit_code(&out.status),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
    }
    Ok(())
}

/// Copy a host file onto the ESP at `dest` (an absolute FAT path).
pub fn esp_copy(image: &Path, layout: &GptLayout, src: &Path, dest: &str) -> Result<(), Error> {
    run_mtools(
        "mcopy",
        &[
            "-i".into(),
            esp_spec(image, layout),
            "-o".into(),
            src.display().to_string(),
            format!("::{dest}"),
        ],
    )
}

/// Copy `src` -- a file, or a directory with whatever is in it -- onto the
/// FAT image at `spec`, keeping its mtime.
///
/// The reproducible counterpart of [`esp_mkdir`] and [`esp_copy`], which stamp
/// what they create with the wall clock: `mmd` always, `mcopy` without `-m`.
/// So a directory is made by copying an empty one of the same name, and the
/// caller pins every mtime first. `TZ=UTC` because mtools converts to the
/// local time FAT stores, and a date the caller pinned should not move with
/// the host's zone.
pub(crate) fn fat_put(spec: &str, src: &Path, dest: &str) -> Result<(), Error> {
    let args: Vec<String> = vec![
        "-s".into(),
        "-m".into(),
        "-o".into(),
        "-Q".into(),
        "-i".into(),
        spec.into(),
        src.display().to_string(),
        format!("::{dest}"),
    ];
    let mut cmd = mtools("mcopy");
    cmd.env("TZ", "UTC");
    run_cmd(cmd, "mcopy", &args)
}

/// Create `dirs` on the ESP with a pinned timestamp.
///
/// [`esp_mkdir`] shells out to `mmd`, which stamps the entry with the wall
/// clock and has no flag that does not, so an ESP built with it differs
/// between two composes of one closure. The ISO path already works around
/// that by copying an *empty directory of the same name* in with `mcopy -m`;
/// this is that trick for the disk. `work` holds the empty directory and must
/// not be inside the tree being imaged.
pub(crate) fn esp_mkdir_pinned(
    image: &Path,
    layout: &GptLayout,
    work: &Path,
    dirs: &[&str],
) -> Result<(), Error> {
    let spec = esp_spec(image, layout);
    let work = work.join("esp-mkdir");
    std::fs::create_dir_all(&work).map_err(|e| Error::io(&work, e))?;
    for d in dirs {
        let d = d.trim_start_matches('/');
        let (parent, name) = d.rsplit_once('/').unwrap_or(("", d));
        let one = work.join(name);
        let _ = std::fs::remove_dir_all(&one);
        std::fs::create_dir(&one).map_err(|e| Error::io(&one, e))?;
        crate::mtime::pin_mtimes(&one, crate::mtime::FAT_EPOCH_SECS)?;
        fat_put(&spec, &one, &format!("{parent}/"))?;
        std::fs::remove_dir(&one).map_err(|e| Error::io(&one, e))?;
    }
    Ok(())
}

/// Copy `src` onto the ESP at `dest`, pinning its mtime first.
///
/// [`esp_copy`] runs `mcopy` without `-m`, which dates the entry `now`. This
/// pins the source and copies with `-m`, so the entry is a function of the
/// content rather than of when the compose ran.
pub(crate) fn esp_put_pinned(
    image: &Path,
    layout: &GptLayout,
    src: &Path,
    dest: &str,
) -> Result<(), Error> {
    crate::mtime::pin_mtimes(src, crate::mtime::FAT_EPOCH_SECS)?;
    fat_put(&esp_spec(image, layout), src, dest)
}

/// Copy `src` onto the seed partition at `dest`, pinning its mtime first.
///
/// Same reasoning as [`esp_put_pinned`]. The seed documents are written fresh
/// into a scratch directory by every compose, so their mtime is always `now`
/// unless it is pinned.
pub(crate) fn seed_put_pinned(
    image: &Path,
    layout: &GptLayout,
    src: &Path,
    dest: &str,
) -> Result<(), Error> {
    crate::mtime::pin_mtimes(src, crate::mtime::FAT_EPOCH_SECS)?;
    fat_put(&seed_spec(image, layout), src, dest)
}

/// List the ESP, for verification after a build.
pub fn esp_list(image: &Path, layout: &GptLayout) -> Result<String, Error> {
    mdir(&esp_spec(image, layout))
}

/// An mtools command that cannot ask the operator anything.
///
/// mtools prompts by opening `/dev/tty` directly -- not stdin -- and in a
/// raw-terminal build it then reads a single character in a loop that EOF does
/// not break. A compose run from a shell therefore blocks forever on the first
/// question, while the same run from a service or a test harness, which has no
/// controlling terminal, takes mtools' silent fallback and looks fine. That
/// asymmetry is what hid this: not one test here has a tty.
///
/// A new session has no controlling terminal, so `open("/dev/tty")` returns
/// ENXIO; with stdin on /dev/null `isatty(0)` is false as well, and mtools sets
/// its own `notty` flag and decides every question non-interactively. This is
/// structural -- it holds for questions no call site here anticipates, which
/// matters because mtools has prompts no command-line flag can pre-answer.
///
/// `setsid(1)` rather than `setsid(2)`: the crate forbids unsafe, and a wrapper
/// process is legible in `ps`, which is how this was diagnosed. `-w` is
/// load-bearing -- without it setsid exits 0 as soon as it forks, and every
/// mtools failure would read as success.
fn mtools(tool: &str) -> Command {
    let mut cmd = Command::new("setsid");
    cmd.arg("-w").arg(tool).stdin(Stdio::null());
    cmd
}

/// Whether `path` (an mtools `::`-rooted path) exists on the volume at `spec`.
fn mtools_exists(spec: &str, path: &str) -> bool {
    mtools("mdir")
        .arg("-i")
        .arg(spec)
        .arg("-b")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|st| st.success())
        .unwrap_or(false)
}

/// Recursive listing of an mtools image spec.
fn mdir(spec: &str) -> Result<String, Error> {
    let out = mtools("mdir")
        .arg("-i")
        .arg(spec)
        .arg("-/")
        .arg("::/")
        .output()
        .map_err(|e| spawn_err("mdir", e))?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: "mdir".into(),
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn esp_spec(image: &Path, layout: &GptLayout) -> String {
    format!("{}@@{}", image.display(), layout.esp_offset())
}

/// Build the root ext4 in place at the layout's root partition, populated from
/// `staging` (`mke2fs -d`). Run under `fakeroot` for a root-owned tree.
pub fn build_root_ext4(
    image: &Path,
    layout: &GptLayout,
    staging: &Path,
    label: &str,
) -> Result<(), Error> {
    let args = ext4_argv(
        image,
        label,
        ROOT_FS_UUID,
        layout.root_offset(),
        layout.root_len(),
        Some(staging),
    );
    run_mke2fs(Command::new("mke2fs"), &args)
}

/// mke2fs' block count is in filesystem blocks; pin 4 KiB so the count is
/// derived, not assumed.
const EXT4_BLOCK_SIZE: u64 = 4096;

/// An ext4 of `bytes` at `offset` inside `image`, populated from `staging`
/// (`mke2fs -d`) when there is one.
fn ext4_argv(
    image: &Path,
    label: &str,
    uuid: &str,
    offset: u64,
    bytes: u64,
    staging: Option<&Path>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        &EXT4_BLOCK_SIZE.to_string(),
        "-L",
        label,
        "-U",
        uuid,
        "-E",
        &format!("offset={offset},hash_seed={EXT4_HASH_SEED}"),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    if let Some(dir) = staging {
        args.push("-d".into());
        args.push(dir.into());
    }
    args.push(image.into());
    args.push((bytes / EXT4_BLOCK_SIZE).to_string().into());
    args
}

/// Run mke2fs with the clock pinned. Every ext4 here carries the clock in its
/// superblock (`s_mkfs_time`, `s_mtime`), and `-d` also stamps every directory
/// it creates; mke2fs reads SOURCE_DATE_EPOCH for all of them.
fn run_mke2fs(mut cmd: Command, args: &[OsString]) -> Result<(), Error> {
    let out = cmd
        .env("SOURCE_DATE_EPOCH", ROOT_SOURCE_DATE_EPOCH)
        .args(args)
        .output()
        .map_err(|e| spawn_err("mke2fs", e))?;
    if !out.status.success() {
        return Err(Error::Mke2fs {
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Round `bytes` up to the next partition alignment boundary.
pub fn align_up(bytes: u64) -> u64 {
    bytes.div_ceil(ALIGN) * ALIGN
}

/// Round `bytes` down to a partition alignment boundary.
///
/// For a size that is a physical fact rather than a choice: a disk reports
/// whatever its sector count says -- 2048408248320 bytes for the common 2 TB
/// drive, 344 KiB past a MiB boundary -- and the layout may only claim the
/// whole MiB it can align to.
pub fn align_down(bytes: u64) -> u64 {
    bytes / ALIGN * ALIGN
}

/// Default erofs compression for a root image.
///
/// Measured on this distribution's own 2.3 GiB root tree, one run each:
///
/// ```text
/// lz4hc          1342 MiB     6s
/// zstd,level=3   1148 MiB     4s
/// zstd,level=9   1123 MiB    26s
/// zstd,level=15  1082 MiB    76s
/// ```
///
/// zstd rather than lz4hc is the decision that matters, and it is free: zstd
/// at its lowest useful level is both smaller and faster to produce than
/// lz4hc, and decompresses faster too -- which is the cost a read-only root
/// pays on every page fault for the life of the system, as against a
/// compression cost paid once per build.
///
/// The level is a much smaller lever than it looks. Past level 3 the curve is
/// a grind rather than a knee: 6% more for twenty times the time, because the
/// payload is largely firmware blobs, fonts and already-compressed data. 9 is
/// the middle -- it takes 84% of what is available for 26 seconds, which fits
/// inside the compose budget an automatic recompose loop has.
///
/// Requires `CONFIG_EROFS_FS_ZIP_ZSTD` in the kernel that mounts it. That is
/// not a given -- it is off in the upstream defconfig, and erofs-utils will
/// happily produce an image no kernel here can read.
pub const DEFAULT_ROOT_COMPRESSION: &str = "zstd,level=9";

/// Build a compressed erofs of `staging` at `out`, returning its size.
///
/// Separate from placing it in the image because the size is not known until
/// the image exists: a compressed erofs comes out whatever size the closure
/// makes it, and the partition is cut to that. So this runs first and
/// [`GptLayout::new_with_persist`] takes its result.
///
/// Determinism matches compose-slice's uncompressed build: fixed timestamp,
/// zero UUID. Compression does not change that -- the encoder is
/// deterministic at a given level -- but the thread count would if it
/// affected the output, so it is left at the tool's default rather than
/// pinned to this host's core count. Owners are the staging tree's, which
/// extraction set from each manifest; `--all-root` would make a setgid-tty
/// file setgid root.
pub fn build_erofs_image(staging: &Path, out: &Path, compression: &str) -> Result<u64, Error> {
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    let args: [OsString; 6] = [
        format!("-z{compression}").into(),
        format!("-T{}", crate::mtime::ROOT_EPOCH_SECS).into(),
        "-U".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        out.into(),
        staging.into(),
    ];
    run("mkfs.erofs", &args)?;
    Ok(std::fs::metadata(out).map_err(|e| Error::io(out, e))?.len())
}

/// Fixed timestamp for anything a root filesystem builder invents.
///
/// `mkfs.xfs` honours `SOURCE_DATE_EPOCH` for the inodes it creates itself and
/// for the atime of every inode it populates, since `atime=0` asks it not to
/// copy the source's. Left to the wall clock those move on every build. The
/// value matches the `-T1` [`build_erofs_image`] pins.
///
/// `mkfs.btrfs` does not read it -- the string is not in the binary -- so the
/// btrfs shape has no equivalent. See [`build_btrfs_image`].
///
/// The value is [`crate::mtime::ROOT_EPOCH_SECS`], spelled as a string
/// because this is handed to a child process as an environment variable.
/// `root_epoch_agrees_with_the_env_string` holds the two together; the
/// constant that carries the reasoning is the one in `mtime`.
pub const ROOT_SOURCE_DATE_EPOCH: &str = "1";

/// XFS refuses to make a filesystem under this, and says so in a usage dump
/// that does not mention the partition. Checked here so the message names the
/// number the descriptor has to change.
const XFS_MIN_BYTES: u64 = 300 * 1024 * 1024;

fn xfs_too_small(bytes: u64) -> Error {
    Error::Layout(format!(
        "an XFS root needs at least {} MiB and this partition is {} MiB; \
         grow the disk or the root",
        XFS_MIN_BYTES / (1024 * 1024),
        bytes / (1024 * 1024),
    ))
}

/// Build a standalone XFS of `bytes` at `out`, populated from `staging`.
///
/// Standalone and then dropped in by [`place_root_image`], because mkfs.xfs
/// has no counterpart to `mke2fs -E offset=` and cannot address a partition
/// inside a larger file. Size `bytes` to [`GptLayout::root_len`].
///
/// Population is xfsprogs' own `-p <dir>`, not the `xfs_protofile` route: the
/// protofile generator is a Python script, and it only re-encodes the same
/// tree walk mkfs.xfs already does natively.
///
/// XFS grows and never shrinks, which is what makes it safe under the
/// `x-systemd.growfs` half of the repart policy and unusable for anything
/// that would want the reverse. Nothing here relies on shrinking.
///
/// Determinism: the filesystem UUID is pinned ([`XFS_FS_UUID`], since XFS is
/// the one filesystem here that refuses a null one) and
/// [`ROOT_SOURCE_DATE_EPOCH`] pins the timestamps xfsprogs invents. What is
/// left unpinnable is `di_gen`, the per-inode generation number, which libxfs
/// draws from `getrandom(2)` with no knob -- eight bytes per inode (`di_gen`
/// plus the `di_crc` covering it), and a few more wherever a parent pointer
/// records a parent's generation. Two builds of one tree differ there and
/// nowhere else. See STATUS.toml.
pub fn build_xfs_image(staging: &Path, out: &Path, bytes: u64, label: &str) -> Result<(), Error> {
    if bytes < XFS_MIN_BYTES {
        return Err(xfs_too_small(bytes));
    }
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    let args = [
        "-q".into(),
        "-f".into(),
        "-m".into(),
        format!("uuid={XFS_FS_UUID}"),
        "-L".into(),
        label.into(),
        // atime=0: an access time copied from the staging tree is a timestamp
        // that changes when something merely reads the tree.
        "-p".into(),
        format!("{},atime=0", staging.display()),
        "-d".into(),
        format!("file,name={},size={bytes}", out.display()),
    ];
    run_pinned("mkfs.xfs", &args)
}

/// The subvolume names the btrfs root shape uses.
///
/// Not names of our own: grub-btrfs, snapper and timeshift all look for
/// exactly these, and spelling them differently opts out of every one of
/// those tools for nothing.
pub const BTRFS_ROOT_SUBVOL: &str = "@";
pub const BTRFS_HOME_SUBVOL: &str = "@home";

/// Build a standalone btrfs of `bytes` at `out` from `staging`, with
/// [`BTRFS_ROOT_SUBVOL`] as the default subvolume and `/home` split out into
/// [`BTRFS_HOME_SUBVOL`].
///
/// Standalone and then placed, for the same reason as [`build_xfs_image`]:
/// mkfs.btrfs cannot write at an offset inside a larger file.
///
/// `mkfs.btrfs --subvol` names a *subdirectory of `--rootdir`*, so the tree
/// has to be presented one level down, with `@home` beside `@` rather than
/// inside it. The staging tree is moved there and moved back rather than
/// copied -- two renames instead of a walk over the whole closure -- and it is
/// restored even when mkfs fails, since the caller still owns it.
///
/// Determinism: the fsid and the device UUID are pinned, and neither is
/// enough. mkfs.btrfs also generates a `chunk_tree_uuid` that it stamps into
/// every tree-block header, and a UUID per subvolume `root_item` that is also
/// the key of its entry in the UUID tree, both from libuuid with no knob; and
/// it stamps the wall clock into the `ctime`/`otime` of the objects it invents,
/// with no `SOURCE_DATE_EPOCH` support to pin. So a btrfs root is *not*
/// byte-reproducible with btrfs-progs 7.1. Measured on a small tree: ~2.1 KiB
/// of a 512 MiB image differs between two builds in the same second, ~2.2 KiB
/// across a second boundary. See STATUS.toml.
pub fn build_btrfs_image(
    staging: &Path,
    out: &Path,
    bytes: u64,
    label: &str,
) -> Result<(), Error> {
    let tree = SubvolTree::stage(staging)?;
    let built = mkfs_btrfs(&tree.rootdir, out, bytes, label);
    // Restore first and report its failure ahead of mkfs's: a staging tree
    // left renamed away is the worse of the two problems.
    tree.restore().and(built)
}

fn mkfs_btrfs(rootdir: &Path, out: &Path, bytes: u64, label: &str) -> Result<(), Error> {
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    std::fs::File::create(out)
        .and_then(|f| f.set_len(bytes))
        .map_err(|e| Error::io(out, e))?;
    let args: [OsString; 17] = [
        "-q".into(),
        "-f".into(),
        "-U".into(),
        ROOT_FS_UUID.into(),
        "--device-uuid".into(),
        BTRFS_DEVICE_UUID.into(),
        "-L".into(),
        label.into(),
        "-b".into(),
        bytes.to_string().into(),
        "--rootdir".into(),
        rootdir.into(),
        "--subvol".into(),
        format!("default:{BTRFS_ROOT_SUBVOL}").into(),
        "--subvol".into(),
        format!("rw:{BTRFS_HOME_SUBVOL}").into(),
        out.into(),
    ];
    run("mkfs.btrfs", &args)
}

/// The staging tree, temporarily rearranged into the `@` / `@home` shape
/// `mkfs.btrfs --subvol` reads, and the record of how to put it back.
#[derive(Debug)]
struct SubvolTree {
    staging: std::path::PathBuf,
    rootdir: std::path::PathBuf,
    /// Whether `<staging>/home` was there before the split. Without this,
    /// restoring a tree that had no `/home` would invent one.
    had_home: bool,
}

impl SubvolTree {
    fn stage(staging: &Path) -> Result<SubvolTree, Error> {
        let parent = staging.parent().ok_or_else(|| {
            Error::Layout(format!(
                "a btrfs root needs scratch space beside {}, which has no parent directory",
                staging.display()
            ))
        })?;
        let name = staging.file_name().map(|n| n.to_string_lossy().into_owned());
        let rootdir = parent.join(format!("{}.subvols", name.unwrap_or_else(|| "root".into())));
        // Never cleared blind: a directory left behind by a crashed build has
        // the whole closure inside it, one level down.
        if rootdir.exists() {
            return Err(Error::Layout(format!(
                "{} already exists; a previous btrfs build left the staging tree inside it, \
                 so move it back rather than letting this one delete it",
                rootdir.display()
            )));
        }
        let home = staging.join("home");
        let had_home = match std::fs::symlink_metadata(&home) {
            Ok(m) if m.is_dir() => true,
            Ok(_) => {
                return Err(Error::Layout(format!(
                    "{} is not a directory, so it cannot become the @home subvolume",
                    home.display()
                )))
            }
            Err(_) => false,
        };

        std::fs::create_dir_all(&rootdir).map_err(|e| Error::io(&rootdir, e))?;
        let at = rootdir.join(BTRFS_ROOT_SUBVOL);
        std::fs::rename(staging, &at).map_err(|e| Error::io(staging, e))?;
        let tree = SubvolTree {
            staging: staging.to_path_buf(),
            rootdir,
            had_home,
        };
        let at_home = tree.rootdir.join(BTRFS_HOME_SUBVOL);
        let moved = if had_home {
            std::fs::rename(at.join("home"), &at_home)
        } else {
            std::fs::create_dir(&at_home)
        }
        // The mount point `@home` mounts onto. `@` is populated from this
        // directory, so an absent one leaves the guest's fstab naming a path
        // that does not exist.
        .and_then(|()| std::fs::create_dir(at.join("home")));
        if let Err(e) = moved {
            let _ = tree.restore();
            return Err(Error::io(at.join("home"), e));
        }
        Ok(tree)
    }

    /// Put the tree back exactly as it was found. Runs on every path,
    /// including the failures, so `@` reaches `staging` again even when the
    /// `@home` half cannot be undone -- that is the difference between a
    /// failed build and a lost closure.
    fn restore(&self) -> Result<(), Error> {
        let at = self.rootdir.join(BTRFS_ROOT_SUBVOL);
        let home = at.join("home");
        let at_home = self.rootdir.join(BTRFS_HOME_SUBVOL);
        let _ = std::fs::remove_dir(&home);
        let mut failed = None;
        if self.had_home && at_home.exists() {
            if let Err(e) = std::fs::rename(&at_home, &home) {
                failed = Some(Error::io(&at_home, e));
            }
        } else {
            let _ = std::fs::remove_dir(&at_home);
        }
        std::fs::rename(&at, &self.staging).map_err(|e| Error::io(&at, e))?;
        let _ = std::fs::remove_dir(&self.rootdir);
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// The mkfs that makes an empty root filesystem on the root partition's own
/// node, for a device install that mounts it and extracts into it.
///
/// The identities match the image builders -- label, pinned UUIDs, and for
/// btrfs `@` as the default subvolume with `@home` beside it -- with no
/// offset, size or population: the node is the whole filesystem. btrfs still
/// takes a `--rootdir`, because `--subvol` is the only way mkfs.btrfs makes a
/// subvolume; `skeleton` holds nothing but the empty directories it needs.
pub(crate) fn root_mkfs_argv(
    shape: RootShape,
    node: &Path,
    label: &str,
    skeleton: &Path,
    id: &DiskIdentity,
) -> Result<(&'static str, Vec<String>), Error> {
    fn push(args: &mut Vec<String>, v: &[&str]) {
        args.extend(v.iter().map(|s| s.to_string()));
    }
    let mut args: Vec<String> = Vec::new();
    // A `None` id is left to mkfs, which draws a random one. Two roots
    // carrying one filesystem UUID is a refused second mount for ext4 and
    // XFS, and for btrfs a scanner that reads the two disks as one
    // filesystem.
    let tool = match shape {
        RootShape::WritableExt4 => {
            push(
                &mut args,
                &["-q", "-F", "-t", "ext4", "-b", "4096", "-L", label],
            );
            if let Some(u) = &id.root_fs {
                push(&mut args, &["-U", u]);
            }
            "mke2fs"
        }
        RootShape::WritableXfs => {
            push(&mut args, &["-q", "-f", "-L", label]);
            if let Some(u) = &id.xfs_fs {
                push(&mut args, &["-m", &format!("uuid={u}")]);
            }
            "mkfs.xfs"
        }
        RootShape::WritableBtrfs => {
            push(&mut args, &["-q", "-f", "-L", label]);
            if let Some(u) = &id.root_fs {
                push(&mut args, &["-U", u]);
            }
            if let Some(u) = &id.btrfs_device {
                push(&mut args, &["--device-uuid", u]);
            }
            push(
                &mut args,
                &[
                    "--rootdir",
                    &skeleton.display().to_string(),
                    "--subvol",
                    &format!("default:{BTRFS_ROOT_SUBVOL}"),
                    "--subvol",
                    &format!("rw:{BTRFS_HOME_SUBVOL}"),
                ],
            );
            "mkfs.btrfs"
        }
        RootShape::ReadOnlyErofs | RootShape::LiveIso => {
            return Err(Error::Layout(
                "a read-only erofs root is built and placed, not made on its partition \
                 and installed into"
                    .into(),
            ));
        }
    };
    args.push(node.display().to_string());
    Ok((tool, args))
}

/// Make the empty root filesystem on its partition node. See [`root_mkfs_argv`].
pub(crate) fn format_root_node(
    node: &Path,
    layout: &GptLayout,
    shape: RootShape,
    label: &str,
    work: &Path,
    id: &DiskIdentity,
) -> Result<(), Error> {
    if shape == RootShape::WritableXfs && layout.root_len() < XFS_MIN_BYTES {
        return Err(xfs_too_small(layout.root_len()));
    }
    let skeleton = work.join("btrfs-skeleton");
    if shape == RootShape::WritableBtrfs {
        for dir in [
            skeleton.join(BTRFS_ROOT_SUBVOL).join("home"),
            skeleton.join(BTRFS_HOME_SUBVOL),
        ] {
            std::fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
        }
    }
    let (tool, args) = root_mkfs_argv(shape, node, label, &skeleton, id)?;
    let made = run(tool, &args);
    let _ = std::fs::remove_dir_all(&skeleton);
    made
}

/// Write a prebuilt filesystem image into the root partition.
///
/// The counterpart to [`build_root_ext4`] for a filesystem that cannot be
/// built in place. Refuses an image that does not fit rather than truncating
/// it: a short erofs mounts and then fails on the first read past the end,
/// which surfaces as unrelated corruption much later.
///
/// An image file was created sparse and still reads as zeros at the root
/// partition, so an all-zero MiB of the source is skipped there rather than
/// written: an XFS or btrfs root image is mostly holes, and copying them
/// turned a sparse disk image into a full one. A block device gets every byte,
/// since nothing says what it held before.
pub fn place_root_image(image: &Path, layout: &GptLayout, src: &Path) -> Result<(), Error> {
    use std::io::{Read, Seek, SeekFrom, Write};

    let len = std::fs::metadata(src).map_err(|e| Error::io(src, e))?.len();
    if len > layout.root_len() {
        return Err(Error::Layout(format!(
            "root image of {len} bytes does not fit the {} byte root partition",
            layout.root_len()
        )));
    }
    let skip_zeros = !crate::device::is_block_device(image);
    let mut from = std::fs::File::open(src).map_err(|e| Error::io(src, e))?;
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .open(image)
        .map_err(|e| Error::io(image, e))?;
    to.seek(SeekFrom::Start(layout.root_offset()))
        .map_err(|e| Error::io(image, e))?;
    let mut buf = Vec::with_capacity(ALIGN as usize);
    loop {
        buf.clear();
        let n = (&mut from)
            .take(ALIGN)
            .read_to_end(&mut buf)
            .map_err(|e| Error::io(src, e))?;
        if n == 0 {
            break;
        }
        if skip_zeros && buf[..n].iter().all(|&b| b == 0) {
            to.seek(SeekFrom::Current(n as i64))
                .map_err(|e| Error::io(image, e))?;
        } else {
            to.write_all(&buf[..n]).map_err(|e| Error::io(image, e))?;
        }
    }
    to.sync_all().map_err(|e| Error::io(image, e))?;
    Ok(())
}

/// Format the persistence partition in place as an empty ext4.
///
/// Empty and small: it holds the overlay's upper and work directories, both of
/// which the init creates, and systemd-growfs extends the filesystem to the
/// partition once systemd-repart has extended the partition to the medium.
///
/// It has to be pre-formatted here rather than left to repart's `Format=`
/// because mke2fs is not in the image -- systemd-repart would have nothing to
/// call. Growing needs no such tool: systemd-growfs speaks to the kernel's own
/// online-resize ioctl.
pub fn format_persist(image: &Path, layout: &GptLayout, label: &str) -> Result<(), Error> {
    if !layout.has_persist() {
        return Err(Error::Layout(
            "format_persist on a layout with no persistence partition".into(),
        ));
    }
    // Without the pinned clock run_mke2fs sets, the superblock carries `now`
    // and two composes of one closure differ by 8 bytes in a partition that
    // is otherwise empty.
    let args = ext4_argv(
        image,
        label,
        "00000000-0000-0000-0000-000000000001",
        layout.persist_offset(),
        layout.persist_len(),
        None,
    );
    run_mke2fs(Command::new("mke2fs"), &args)
}

/// Publish the assembled raw image as raw bytes at `out`.
///
/// Raw is what a physical medium takes: `dd` and every USB writer expect the
/// image to *be* the disk, byte for byte, and qcow2 written to a stick boots
/// nothing. A copy rather than a rename because the raw intermediate stays put
/// -- it is what mtools and debugfs inspect at an offset, which is how the
/// image gets verified after the fact.
///
/// A hard link when it can, a copy when it cannot. The two names are
/// byte-identical *by definition* here -- unlike the qcow2 case, where the
/// output is a different encoding of the same image -- so a second copy buys
/// nothing and costs the image's whole allocated size. Measured on an 8 GiB
/// live-USB build: two inodes at 7578808 blocks each, 3.7 GiB spent to produce
/// a twin of a file that was already correct.
///
/// The fallback is `cp` rather than `std::fs::copy`, for `--sparse=always`:
/// the image is mostly holes, and a dense copy costs its full apparent size in
/// real blocks and the time to write them. `--reflink=auto` makes it free on
/// btrfs and xfs. The link fails and the copy runs when `out` is on another
/// filesystem, which is the ordinary case for publishing onto removable media.
pub fn to_raw(raw: &Path, out: &Path) -> Result<(), Error> {
    if raw == out {
        return Ok(());
    }
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    if std::fs::hard_link(raw, out).is_ok() {
        return Ok(());
    }
    run(
        "cp",
        &[
            "--reflink=auto".into(),
            "--sparse=always".into(),
            raw.display().to_string(),
            out.display().to_string(),
        ],
    )
}

/// Convert the assembled raw image to qcow2 (the shape libvirt wants).
pub fn to_qcow2(raw: &Path, out: &Path) -> Result<(), Error> {
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    run(
        "qemu-img",
        &[
            "convert".into(),
            "-f".into(),
            "raw".into(),
            "-O".into(),
            "qcow2".into(),
            raw.display().to_string(),
            out.display().to_string(),
        ],
    )
}

pub(crate) fn run<S: AsRef<OsStr>>(tool: &str, args: &[S]) -> Result<(), Error> {
    run_cmd(Command::new(tool), tool, args)
}

/// [`run`] for an mtools command, which needs no controlling terminal.
fn run_mtools(tool: &str, args: &[String]) -> Result<(), Error> {
    run_cmd(mtools(tool), tool, args)
}

/// [`run`] with `SOURCE_DATE_EPOCH` pinned.
///
/// `mkfs.fat` dates the volume label's own directory entry from the clock.
/// That entry is not a file anyone lists, so it survives every check that
/// compares trees: two composes of one closure agreed on all 35,286 files and
/// differed in the four bytes holding its write time. `--invariant` is the
/// other half -- it is what makes mkfs.fat read the variable at all.
pub(crate) fn run_pinned<S: AsRef<OsStr>>(tool: &str, args: &[S]) -> Result<(), Error> {
    let mut cmd = Command::new(tool);
    cmd.env("SOURCE_DATE_EPOCH", ROOT_SOURCE_DATE_EPOCH);
    run_cmd(cmd, tool, args)
}

fn run_cmd<S: AsRef<OsStr>>(mut cmd: Command, tool: &str, args: &[S]) -> Result<(), Error> {
    let out = cmd
        .args(args)
        .output()
        .map_err(|e| spawn_err(tool, e))?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: tool.to_string(),
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

pub(crate) fn spawn_err(tool: &str, e: std::io::Error) -> Error {
    if compose_core::spawn_missing(&e) {
        Error::ToolMissing(tool.to_string())
    } else {
        Error::io(tool, e)
    }
}

/// An image whose ESP and seed are FAT volumes made by mformat, for the tests
/// that need one on a host without mkfs.fat.
#[cfg(test)]
pub(crate) fn fat_test_disk(dir: &Path) -> Option<(std::path::PathBuf, GptLayout)> {
    let l = GptLayout::new_with_seed(32 * ALIGN, 8 * ALIGN, 4 * ALIGN).unwrap();
    let img = dir.join("d.raw");
    create_raw(&img, &l).unwrap();
    for (off, len) in [(l.esp_offset(), l.esp_len()), (l.seed_offset(), l.seed_len())] {
        let made = mtools("mformat")
            .arg("-i")
            .arg(format!("{}@@{off}", img.display()))
            .arg("-T")
            .arg((len / SECTOR).to_string())
            .arg("-h")
            .arg("16")
            .arg("-s")
            .arg("32")
            .arg("::")
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            eprintln!("skip: mformat not present");
            return None;
        }
    }
    Some((img, l))
}

#[cfg(test)]
mod tests {
    /// The root epoch is spelled three ways -- a number for `pin_mtimes`, a
    /// string for the child's `SOURCE_DATE_EPOCH`, and an `mkfs.erofs -T`
    /// argument. The argument is now built from the number, and this holds the
    /// string to it.
    ///
    /// Worth a test because the failure is silent: a filesystem stamped at one
    /// epoch and a tree pinned at another still composes, still boots, and is
    /// simply not reproducible -- and the reproducibility gate compares two
    /// builds against each other, so both would carry the same skew and agree.
    #[test]
    fn root_epoch_agrees_with_the_env_string() {
        assert_eq!(
            super::ROOT_SOURCE_DATE_EPOCH,
            crate::mtime::ROOT_EPOCH_SECS.to_string(),
        );
    }

    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn layout() -> GptLayout {
        GptLayout::new(20 * GIB, GptLayout::DEFAULT_ESP_BYTES).unwrap()
    }

    #[test]
    fn partitions_are_contiguous_and_fill_the_disk() {
        let l = layout();
        assert_eq!(l.esp_offset(), ALIGN);
        assert_eq!(l.esp_offset() + l.esp_len(), l.root_offset());
        assert_eq!(l.root_offset() + l.root_len() + ALIGN, l.total_bytes());
    }

    #[test]
    fn sector_bounds_are_inclusive_and_aligned() {
        let l = layout();
        assert_eq!(l.esp_first_sector(), 2048);
        assert_eq!(l.esp_last_sector(), 2048 + l.esp_len() / SECTOR - 1);
        assert_eq!(l.root_first_sector(), l.esp_last_sector() + 1);
        assert_eq!(l.root_first_sector() % (ALIGN / SECTOR), 0);
        assert_eq!(l.root_last_sector(), l.total_bytes() / SECTOR - ALIGN / SECTOR - 1);
    }

    fn seeded() -> GptLayout {
        GptLayout::new_with_seed(20 * GIB, GptLayout::DEFAULT_ESP_BYTES, 16 * ALIGN).unwrap()
    }

    #[test]
    fn a_seedless_layout_has_the_offsets_it_had_before_seeds_existed() {
        let l = layout();
        assert!(!l.has_seed());
        assert_eq!(l.seed_len(), 0);
        assert_eq!(l.root_offset(), ALIGN + l.esp_len());
    }

    #[test]
    fn the_seed_sits_between_the_esp_and_the_root_and_nothing_overlaps() {
        let l = seeded();
        assert!(l.has_seed());
        assert_eq!(l.esp_offset() + l.esp_len(), l.seed_offset());
        assert_eq!(l.seed_offset() + l.seed_len(), l.root_offset());
        assert_eq!(l.root_offset() + l.root_len() + ALIGN, l.total_bytes());
    }

    #[test]
    fn a_seed_takes_its_space_from_the_root_not_from_the_disk() {
        let plain = layout();
        let with_seed = seeded();
        assert_eq!(plain.total_bytes(), with_seed.total_bytes());
        assert_eq!(plain.esp_len(), with_seed.esp_len());
        assert_eq!(plain.root_len() - with_seed.root_len(), with_seed.seed_len());
    }

    #[test]
    fn seed_sector_bounds_are_inclusive_and_aligned() {
        let l = seeded();
        assert_eq!(l.seed_first_sector(), l.esp_last_sector() + 1);
        assert_eq!(l.seed_last_sector(), l.root_first_sector() - 1);
        assert_eq!(l.seed_first_sector() % (ALIGN / SECTOR), 0);
    }

    #[test]
    fn a_seed_under_the_minimum_is_refused_rather_than_rounded_up() {
        let under = GptLayout::MIN_SEED_BYTES - ALIGN;
        assert!(GptLayout::new_with_seed(20 * GIB, GptLayout::DEFAULT_ESP_BYTES, under).is_err());
        assert!(GptLayout::new_with_seed(
            20 * GIB,
            GptLayout::DEFAULT_ESP_BYTES,
            GptLayout::MIN_SEED_BYTES
        )
        .is_ok());
    }

    #[test]
    fn a_seed_that_leaves_no_room_for_a_root_is_refused() {
        let esp = 16 * ALIGN;
        // Head + tail + ESP + seed exactly fills the disk: no root fits.
        assert!(GptLayout::new_with_seed(esp + 2 * ALIGN + 8 * ALIGN, esp, 8 * ALIGN).is_err());
        assert!(GptLayout::new_with_seed(esp + 3 * ALIGN + 8 * ALIGN, esp, 8 * ALIGN).is_ok());
    }

    #[test]
    fn a_seed_size_that_is_not_whole_mib_is_refused() {
        assert!(
            GptLayout::new_with_seed(20 * GIB, GptLayout::DEFAULT_ESP_BYTES, 16 * ALIGN + 1)
                .is_err()
        );
    }

    #[test]
    fn rejects_sizes_that_are_not_whole_mib() {
        assert!(GptLayout::new(20 * GIB + 1, GptLayout::DEFAULT_ESP_BYTES).is_err());
        assert!(GptLayout::new(20 * GIB, GptLayout::DEFAULT_ESP_BYTES + 1).is_err());
    }

    #[test]
    fn rejects_a_disk_with_no_room_for_root() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        assert!(GptLayout::new(esp + 2 * ALIGN, esp).is_err());
        assert!(GptLayout::new(esp + 3 * ALIGN, esp).is_ok());
    }

    /// The session id of a process, from /proc/<pid>/stat. Parsed after the
    /// last ')' because the comm field is parenthesized and may hold spaces.
    fn session_of(stat: &str) -> &str {
        let tail = &stat[stat.rfind(')').expect("comm field") + 1..];
        tail.split_whitespace().nth(2).expect("session field")
    }

    /// mtools asks its questions on /dev/tty, which stdin redirection cannot
    /// reach and which no command-line flag can pre-answer in every case. A
    /// process in a fresh session has no controlling terminal, so the open
    /// fails and mtools decides non-interactively instead of blocking forever.
    ///
    /// Asserted on the session rather than on /dev/tty because the test runner
    /// has no controlling terminal either, which would make a direct check
    /// pass for the wrong reason -- the same blind spot that let a wedged mmd
    /// ship.
    #[test]
    fn an_mtools_child_runs_in_a_session_of_its_own() {
        let out = mtools("sh")
            .arg("-c")
            .arg("cat /proc/self/stat")
            .output()
            .expect("spawn");
        assert!(out.status.success(), "{out:?}");
        let child = String::from_utf8_lossy(&out.stdout).to_string();
        let ours = std::fs::read_to_string("/proc/self/stat").expect("own stat");
        assert_ne!(
            session_of(&child),
            session_of(&ours),
            "the mtools child stayed in our session and can still reach /dev/tty"
        );
    }

    #[test]
    fn esp_spec_addresses_the_partition_offset() {
        let l = layout();
        assert_eq!(
            esp_spec(Path::new("/tmp/d.raw"), &l),
            format!("/tmp/d.raw@@{}", ALIGN)
        );
    }

    #[test]
    fn esp_mkdir_pinned_never_touches_a_same_named_directory_in_work() {
        let dir = tempfile::tempdir().unwrap();
        let keep = dir.path().join("EFI/keep");
        std::fs::create_dir_all(&keep).unwrap();
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        let _ = esp_mkdir_pinned(&dir.path().join("absent.raw"), &l, dir.path(), &["/EFI"]);
        assert!(keep.is_dir());
    }

    fn check_invariants(l: &GptLayout) {
        let parts = [
            (l.esp_offset(), l.esp_len()),
            (l.seed_offset(), l.seed_len()),
            (l.root_offset(), l.root_len()),
            (l.persist_offset(), l.persist_len()),
        ];
        let mut at = ALIGN;
        for (off, len) in parts {
            assert_eq!(off % ALIGN, 0);
            assert_eq!(len % ALIGN, 0);
            assert_eq!(off, at, "partitions are back to back");
            at = off + len;
        }
        assert!(l.root_len() > 0);
        assert_eq!(at + l.free_tail() + ALIGN, l.total_bytes());
    }

    fn mib_or_any() -> impl proptest::strategy::Strategy<Value = u64> {
        use proptest::prelude::*;
        prop_oneof![(0u64..1 << 20).prop_map(|m| m * ALIGN), any::<u64>()]
    }

    proptest::proptest! {
        #[test]
        fn a_seeded_layout_is_aligned_ordered_and_fits_or_is_refused(
            total in mib_or_any(),
            esp in mib_or_any(),
            seed in mib_or_any(),
        ) {
            if let Ok(l) = GptLayout::new_with_seed(total, esp, seed) {
                check_invariants(&l);
            }
        }

        #[test]
        fn a_persist_layout_is_aligned_ordered_and_fits_or_is_refused(
            total in mib_or_any(),
            esp in mib_or_any(),
            seed in mib_or_any(),
            root in mib_or_any(),
            persist in mib_or_any(),
        ) {
            if let Ok(l) = GptLayout::new_with_persist(total, esp, seed, root, persist) {
                check_invariants(&l);
            }
            let min = GptLayout::minimum_total(esp, seed, root, persist);
            proptest::prop_assert!(min >= 2 * ALIGN);
        }
    }

    #[test]
    fn sizes_near_the_top_of_u64_are_refused_rather_than_wrapped() {
        let top = u64::MAX / ALIGN * ALIGN;
        assert!(GptLayout::new_with_seed(top, top, 0).is_err());
        assert!(GptLayout::new_with_persist(top, ALIGN, 0, top, top).is_err());
        assert_eq!(GptLayout::minimum_total(top, top, 0, 0), u64::MAX);
    }

    #[test]
    fn create_raw_sizes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("d.raw");
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        create_raw(&img, &l).unwrap();
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 64 * ALIGN);
    }

    // The shipped ESP must clear the FAT32 floor. At mkfs.fat's own default
    // cluster size (32 sectors) a 512 MiB ESP lands on 32750 clusters, which
    // is a FAT16 volume with a FAT32 BPB: Linux mounts it, edk2 refuses it,
    // and the image looks like it has no bootloader.
    #[test]
    fn alignment_rounds_to_whole_mib_and_keeps_exact_boundaries() {
        assert_eq!(ALIGN, 1024 * 1024);
        for (bytes, up, down) in [
            (0, 0, 0),
            (1, ALIGN, 0),
            (ALIGN - 1, ALIGN, 0),
            (ALIGN, ALIGN, ALIGN),
            (ALIGN + 1, 2 * ALIGN, ALIGN),
            (2_048_408_248_320, 2_048_408_248_320 - 352_256 + ALIGN, 2_048_408_248_320 - 352_256),
        ] {
            assert_eq!(align_up(bytes), up, "align_up({bytes})");
            assert_eq!(align_down(bytes), down, "align_down({bytes})");
        }
    }

    #[test]
    fn min_esp_bytes_is_the_first_whole_mib_over_the_fat32_floor() {
        let min = min_esp_bytes();
        assert_eq!(min % ALIGN, 0);
        assert!(esp_cluster_estimate(min) >= FAT32_MIN_CLUSTERS);
        assert!(esp_cluster_estimate(min - ALIGN) < FAT32_MIN_CLUSTERS);
        assert!(min <= GptLayout::DEFAULT_ESP_BYTES);
    }

    #[test]
    fn default_esp_clears_the_fat32_cluster_floor() {
        let clusters = esp_cluster_estimate(GptLayout::DEFAULT_ESP_BYTES);
        assert!(
            clusters >= FAT32_MIN_CLUSTERS,
            "default ESP holds only {clusters} clusters, under {FAT32_MIN_CLUSTERS}"
        );
    }

    // The floor is a real constraint, not a formality -- a small ESP must be
    // rejected rather than formatted into something firmware cannot read.
    #[test]
    fn a_too_small_esp_falls_under_the_fat32_floor() {
        assert!(esp_cluster_estimate(64 * 1024 * 1024) < FAT32_MIN_CLUSTERS);
        assert!(esp_cluster_estimate(512 * 1024 * 1024) >= FAT32_MIN_CLUSTERS);
    }

    fn persisted() -> GptLayout {
        // 1 GiB root, the shape a compressed erofs of this closure lands near.
        GptLayout::new_with_persist(
            4 * GIB,
            GptLayout::DEFAULT_ESP_BYTES,
            16 * ALIGN,
            GIB,
            GptLayout::DEFAULT_PERSIST_BYTES,
        )
        .unwrap()
    }

    #[test]
    fn a_persistence_partition_follows_the_root_and_leaves_the_tail_free() {
        let l = persisted();
        assert!(l.has_persist());
        assert_eq!(l.root_offset() + l.root_len(), l.persist_offset());
        assert_eq!(l.root_len(), GIB, "the root is cut to the size it was given");
        assert_eq!(l.persist_len(), GptLayout::DEFAULT_PERSIST_BYTES);
        assert_eq!(
            l.persist_offset() + l.persist_len() + l.free_tail() + ALIGN,
            l.total_bytes()
        );
        assert!(l.free_tail() > 0, "this layout was given room to spare");
    }

    #[test]
    fn persist_sector_bounds_are_inclusive_and_aligned() {
        let l = persisted();
        assert_eq!(l.persist_first_sector(), l.root_last_sector() + 1);
        assert_eq!(l.persist_first_sector() % (ALIGN / SECTOR), 0);
        assert_eq!(
            l.persist_last_sector() - l.persist_first_sector() + 1,
            l.persist_len() / SECTOR
        );
    }

    // The whole point of the shape: the image is sized to its content, so the
    // published bytes do not scale with the medium.
    #[test]
    fn an_image_sized_to_its_content_has_no_free_tail() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        let seed = 16 * ALIGN;
        let root = GIB;
        let persist = GptLayout::DEFAULT_PERSIST_BYTES;
        let total = GptLayout::minimum_total(esp, seed, root, persist);
        let l = GptLayout::new_with_persist(total, esp, seed, root, persist).unwrap();
        assert_eq!(l.free_tail(), 0);
        assert_eq!(l.persist_last_sector(), total / SECTOR - ALIGN / SECTOR - 1);
    }

    #[test]
    fn a_total_under_the_minimum_is_refused() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        let persist = GptLayout::DEFAULT_PERSIST_BYTES;
        let min = GptLayout::minimum_total(esp, 0, GIB, persist);
        assert!(GptLayout::new_with_persist(min - ALIGN, esp, 0, GIB, persist).is_err());
        assert!(GptLayout::new_with_persist(min, esp, 0, GIB, persist).is_ok());
    }

    #[test]
    fn a_persistence_partition_under_the_minimum_is_refused() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        let under = GptLayout::MIN_PERSIST_BYTES - ALIGN;
        assert!(GptLayout::new_with_persist(4 * GIB, esp, 0, GIB, under).is_err());
        assert!(
            GptLayout::new_with_persist(4 * GIB, esp, 0, GIB, GptLayout::MIN_PERSIST_BYTES).is_ok()
        );
    }

    #[test]
    fn a_zero_length_root_is_refused_rather_than_filling_the_disk() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        assert!(
            GptLayout::new_with_persist(4 * GIB, esp, 0, 0, GptLayout::DEFAULT_PERSIST_BYTES)
                .is_err()
        );
    }

    // The existing shape must be untouched by the fields the new one added.
    #[test]
    fn a_writable_root_layout_still_has_no_persistence_partition() {
        let l = seeded();
        assert!(!l.has_persist());
        assert_eq!(l.persist_len(), 0);
        assert_eq!(l.root_len(), l.total_bytes() - l.root_offset() - ALIGN);
        assert_eq!(l.persist_offset() + ALIGN, l.total_bytes());
    }

    #[test]
    fn create_raw_replaces_an_existing_image() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("d.raw");
        std::fs::write(&img, b"stale").unwrap();
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        create_raw(&img, &l).unwrap();
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 64 * ALIGN);
    }

    fn a_tree(dir: &Path, with_home: bool) -> std::path::PathBuf {
        let staging = dir.join("staging");
        std::fs::create_dir_all(staging.join("usr/bin")).unwrap();
        std::fs::write(staging.join("usr/bin/marker"), b"x").unwrap();
        if with_home {
            std::fs::create_dir_all(staging.join("home/live")).unwrap();
            std::fs::write(staging.join("home/live/.profile"), b"y").unwrap();
        }
        staging
    }

    /// mkfs.btrfs reads `--subvol` as a subdirectory of `--rootdir`, so both
    /// subvolumes have to be siblings one level above the tree. `/home` has
    /// to survive as a mount point inside `@` as well, or the guest's fstab
    /// names a path that does not exist.
    #[test]
    fn a_staging_tree_is_presented_as_two_sibling_subvolumes() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), true);
        let tree = SubvolTree::stage(&staging).unwrap();

        assert!(!staging.exists(), "the tree moved into the rootdir");
        let at = tree.rootdir.join("@");
        assert!(at.join("usr/bin/marker").is_file());
        assert!(
            tree.rootdir.join("@home/live/.profile").is_file(),
            "/home must move out of @ into @home"
        );
        assert!(at.join("home").is_dir(), "@ still needs /home to mount onto");
        assert_eq!(std::fs::read_dir(at.join("home")).unwrap().count(), 0);
    }

    #[test]
    fn restoring_leaves_the_tree_exactly_as_it_was_found() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), true);
        SubvolTree::stage(&staging).unwrap().restore().unwrap();

        assert!(staging.join("usr/bin/marker").is_file());
        assert!(staging.join("home/live/.profile").is_file());
        assert!(
            !dir.path().join("staging.subvols").exists(),
            "the scratch directory must not outlive the build"
        );
    }

    /// A tree with no `/home` must not come back with one: the split is
    /// reversible or it is a mutation of the caller's closure.
    #[test]
    fn a_tree_without_home_gets_an_empty_subvolume_and_no_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), false);
        let tree = SubvolTree::stage(&staging).unwrap();
        assert!(tree.rootdir.join("@home").is_dir());
        tree.restore().unwrap();
        assert!(staging.join("usr/bin/marker").is_file());
        assert!(!staging.join("home").exists());
    }

    /// The scratch directory holds the whole closure while mkfs runs, so a
    /// leftover from a crashed build is a tree to rescue, never one to clear.
    #[test]
    fn a_leftover_scratch_directory_is_refused_rather_than_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), true);
        let stale = dir.path().join("staging.subvols");
        std::fs::create_dir_all(stale.join("@/usr")).unwrap();

        let r = SubvolTree::stage(&staging);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("already exists")), "{r:?}");
        assert!(stale.join("@/usr").is_dir(), "the leftover must survive");
        assert!(staging.is_dir(), "and so must the tree that was refused");
    }

    #[test]
    fn a_home_that_is_not_a_directory_is_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), false);
        std::os::unix::fs::symlink("/var/home", staging.join("home")).unwrap();
        let r = SubvolTree::stage(&staging);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("@home")), "{r:?}");
        assert!(staging.is_dir());
    }

    /// 300 MiB is xfsprogs' own floor. Caught here so the message names the
    /// partition size the descriptor has to change, rather than arriving as a
    /// mkfs usage dump.
    #[test]
    fn an_xfs_root_under_the_floor_is_refused_before_mkfs_runs() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), false);
        let r = build_xfs_image(&staging, &dir.path().join("r.xfs"), 64 * ALIGN, "ur-root");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("300 MiB")), "{r:?}");
        assert!(
            !dir.path().join("r.xfs").exists(),
            "a refused build must leave no partial image"
        );
    }

    #[test]
    fn a_fresh_uuid_is_a_random_version_4_uuid() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let u = random_uuid().unwrap();
            let groups: Vec<&str> = u.split('-').collect();
            assert_eq!(
                groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
                [8, 4, 4, 4, 12],
                "{u}"
            );
            assert!(u.chars().all(|c| c == '-' || c.is_ascii_hexdigit()), "{u}");
            assert_eq!(&groups[2][..1], "4", "version nibble of {u}");
            assert!("89ab".contains(&groups[3][..1]), "variant bits of {u}");
            seen.insert(groups[2][1..2].to_string());
            seen.insert(groups[3][1..2].to_string());
            seen.insert(groups[3][..1].to_string());
        }
        assert!(seen.len() > 8, "the masked bytes keep their random bits: {seen:?}");
    }

    #[test]
    fn a_persist_layout_holds_its_seed_to_the_same_floor() {
        let esp = GptLayout::DEFAULT_ESP_BYTES;
        let persist = GptLayout::MIN_PERSIST_BYTES;
        let min = GptLayout::MIN_SEED_BYTES;
        assert!(GptLayout::new_with_persist(4 * GIB, esp, min, GIB, persist).is_ok());
        let r = GptLayout::new_with_persist(4 * GIB, esp, min - ALIGN, GIB, persist);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("seed")), "{r:?}");
    }

    fn small_persisted() -> GptLayout {
        GptLayout::new_with_persist(64 * ALIGN, 16 * ALIGN, 4 * ALIGN, 8 * ALIGN, 32 * ALIGN)
            .unwrap()
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_partition_table_argv_names_every_partition_by_sector() {
        let argv = partition_argv(Path::new("/tmp/d.raw"), &small_persisted(), &DiskIdentity::pinned());
        assert_eq!(
            argv,
            strings(&[
                "-a", "2048",
                "-n", "1:2048:34815", "-t", "1:EF00", "-c", "1:esp",
                "-u", "1:55524c49-4e55-4d00-0000-000000000001",
                "-n", "2:34816:43007", "-t", "2:0700", "-c", "2:seed",
                "-u", "2:55524c49-4e55-4d00-0000-000000000003",
                "-n", "3:43008:59391", "-t", "3:8304", "-c", "3:root",
                "-u", "3:55524c49-4e55-4d00-0000-000000000002",
                "-n", "4:59392:124927", "-t", "4:8300", "-c", "4:persist",
                "-u", "4:55524c49-4e55-4d00-0000-000000000004",
                "-U", "55524c49-4e55-4d00-0000-000000000000", "/tmp/d.raw",
            ])
        );
    }

    #[test]
    fn a_seedless_table_puts_the_root_second_and_fills_to_the_tail() {
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        let argv = partition_argv(Path::new("/tmp/d.raw"), &l, &DiskIdentity::pinned());
        assert_eq!(
            argv,
            strings(&[
                "-a", "2048",
                "-n", "1:2048:34815", "-t", "1:EF00", "-c", "1:esp",
                "-u", "1:55524c49-4e55-4d00-0000-000000000001",
                "-n", "2:34816:129023", "-t", "2:8304", "-c", "2:root",
                "-u", "2:55524c49-4e55-4d00-0000-000000000002",
                "-U", "55524c49-4e55-4d00-0000-000000000000", "/tmp/d.raw",
            ])
        );
    }

    #[test]
    fn the_fat_argvs_address_their_partitions_in_sectors_and_kib() {
        let img = Path::new("/tmp/d.raw");
        assert_eq!(
            esp_mkfs_argv(img, &small_persisted(), "ESP"),
            strings(&[
                "--invariant", "-F", "32", "-s", "8", "-n", "ESP", "-i", "55524c49",
                "--offset=2048", "/tmp/d.raw", "16384",
            ])
        );
        assert_eq!(
            seed_mkfs_argv(img, &small_persisted(), "SEED"),
            strings(&[
                "--invariant", "-F", "16", "-n", "SEED", "-i", "5524c149",
                "--offset=34816", "/tmp/d.raw", "4096",
            ])
        );
    }

    #[test]
    fn a_file_target_keeps_mkfs_fat_safety_check() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("d.raw");
        std::fs::write(&img, b"").unwrap();
        assert!(fat_force(&img).is_empty());
    }

    #[test]
    fn the_ext4_argv_counts_blocks_and_places_the_volume_at_its_offset() {
        let os = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            ext4_argv(Path::new("/tmp/d.raw"), "root", "u-1", 3 * ALIGN, 46 * ALIGN, Some(Path::new("/s"))),
            os(&[
                "-q", "-F", "-t", "ext4", "-b", "4096", "-L", "root", "-U", "u-1", "-E",
                "offset=3145728,hash_seed=55524c49-4e55-5848-5300-000000000000",
                "-d", "/s", "/tmp/d.raw", "11776",
            ])
        );
        assert_eq!(
            ext4_argv(Path::new("/tmp/d.raw"), "p", "u-2", 59392 * SECTOR, 32 * ALIGN, None),
            os(&[
                "-q", "-F", "-t", "ext4", "-b", "4096", "-L", "p", "-U", "u-2", "-E",
                "offset=30408704,hash_seed=55524c49-4e55-5848-5300-000000000000",
                "/tmp/d.raw", "8192",
            ])
        );
    }

    #[test]
    fn mke2fs_runs_with_the_pinned_clock_and_reports_its_own_failure() {
        let mut ok = Command::new("sh");
        ok.arg("-c").arg("test \"$SOURCE_DATE_EPOCH\" = 1");
        run_mke2fs(ok, &[]).unwrap();
        let r = run_mke2fs(Command::new("false"), &[]);
        assert!(matches!(&r, Err(Error::Mke2fs { code: 1, .. })), "{r:?}");
    }

    #[test]
    fn a_tool_that_fails_is_an_error_and_one_that_succeeds_is_not() {
        run("true", &[] as &[String]).unwrap();
        let r = run("false", &[] as &[String]);
        assert!(matches!(&r, Err(Error::Tool { tool, code: 1, .. }) if tool == "false"), "{r:?}");
        let r = run_mtools("false", &[]);
        assert!(matches!(&r, Err(Error::Tool { code: 1, .. })), "{r:?}");
        run_mtools("true", &[]).unwrap();
        run_pinned("sh", &strings(&["-c", "test \"$SOURCE_DATE_EPOCH\" = 1"])).unwrap();
        assert!(run_pinned("false", &[] as &[String]).is_err());
        let r = run("compose-disk-no-such-tool", &[] as &[String]);
        assert!(matches!(&r, Err(Error::ToolMissing(t)) if t == "compose-disk-no-such-tool"), "{r:?}");
    }

    #[test]
    fn the_cluster_estimate_is_pinned_at_known_sizes() {
        assert_eq!(esp_cluster_estimate(512 * ALIGN), 130_812);
        assert_eq!(esp_cluster_estimate(257 * ALIGN), 65_659);
        assert_eq!(esp_cluster_estimate(256 * ALIGN), 65_404);
        assert_eq!(esp_cluster_estimate(0), 0);
        assert_eq!(min_esp_bytes(), 257 * ALIGN);
    }

    fn esp_of(bytes: u64) -> GptLayout {
        GptLayout {
            total_bytes: bytes + 4 * ALIGN,
            esp_bytes: bytes,
            seed_bytes: 0,
            root_bytes: None,
            persist_bytes: 0,
        }
    }

    #[test]
    fn the_cluster_check_admits_the_floor_itself_and_nothing_under_it() {
        let at = (256 * 2048..257 * 2048)
            .map(|s| s * SECTOR)
            .find(|&b| esp_cluster_estimate(b) == FAT32_MIN_CLUSTERS)
            .expect("a size that lands exactly on the floor");
        check_esp_clusters(&esp_of(at)).unwrap();
        let under = check_esp_clusters(&esp_of(at - 8 * SECTOR));
        assert!(matches!(&under, Err(Error::Layout(m)) if m.contains("FAT32")), "{under:?}");
        check_esp_clusters(&esp_of(GptLayout::DEFAULT_ESP_BYTES)).unwrap();
        assert!(check_esp_clusters(&esp_of(16 * ALIGN)).is_err());
    }

    fn missing(dir: &Path) -> std::path::PathBuf {
        dir.join("no-such-dir/d.raw")
    }

    fn not_layout(r: &Result<(), Error>) -> bool {
        r.is_err() && !matches!(r, Err(Error::Layout(_)))
    }

    #[test]
    fn every_formatter_fails_on_a_target_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let img = missing(dir.path());
        let l = small_persisted();
        let big = GptLayout::new(1024 * ALIGN, 512 * ALIGN).unwrap();
        assert!(not_layout(&partition(&img, &l)));
        assert!(not_layout(&partition_with(&img, &l, &DiskIdentity::pinned())));
        assert!(not_layout(&format_esp(&img, &big, "ESP")));
        assert!(not_layout(&format_esp_node(&img, &big, "ESP", None)));
        assert!(not_layout(&format_seed_node(&img, "SEED", None)));
        assert!(not_layout(&format_seed(&img, &l, "SEED")));
        assert!(not_layout(&format_persist(&img, &l, "persist")));
        assert!(not_layout(&build_root_ext4(&img, &l, dir.path(), "root")));
    }

    #[test]
    fn a_formatter_refuses_a_partition_the_layout_does_not_have() {
        let dir = tempfile::tempdir().unwrap();
        let img = missing(dir.path());
        let plain = GptLayout::new(1024 * ALIGN, 512 * ALIGN).unwrap();
        let r = format_seed(&img, &plain, "SEED");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("no seed")), "{r:?}");
        let r = format_persist(&img, &plain, "persist");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("no persistence")), "{r:?}");
        let small = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        let r = format_esp(&img, &small, "ESP");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("FAT32")), "{r:?}");
        let r = format_esp_node(&img, &small, "ESP", None);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("FAT32")), "{r:?}");
    }

    #[test]
    fn an_xfs_root_exactly_at_the_floor_goes_on_to_mkfs() {
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), false);
        let r = build_xfs_image(&staging, &missing(dir.path()), XFS_MIN_BYTES, "ur-root");
        assert!(not_layout(&r), "{r:?}");
    }

    #[test]
    fn the_xfs_floor_on_a_partition_node_binds_xfs_alone() {
        let dir = tempfile::tempdir().unwrap();
        let node = missing(dir.path());
        let id = DiskIdentity::pinned();
        let small = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        let at = GptLayout::new(18 * ALIGN + XFS_MIN_BYTES, 16 * ALIGN).unwrap();
        assert_eq!(at.root_len(), XFS_MIN_BYTES);
        let fmt = |l: &GptLayout, shape| format_root_node(&node, l, shape, "r", dir.path(), &id);
        let r = fmt(&small, RootShape::WritableXfs);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("300 MiB")), "{r:?}");
        assert!(not_layout(&fmt(&at, RootShape::WritableXfs)));
        assert!(not_layout(&fmt(&small, RootShape::WritableExt4)));
        let r = fmt(&small, RootShape::ReadOnlyErofs);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("erofs")), "{r:?}");
    }

    fn have(tool: &str) -> bool {
        let ok = Command::new(tool)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        if !ok {
            eprintln!("skip: {tool} not present");
        }
        ok
    }

    fn at(path: &Path, off: u64, len: usize) -> Vec<u8> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path).unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        let mut b = vec![0u8; len];
        f.read_exact(&mut b).unwrap();
        b
    }

    const BTRFS_MAGIC_AT: u64 = 0x10040;

    #[test]
    fn a_btrfs_image_is_built_and_the_tree_put_back() {
        if !have("mkfs.btrfs") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), true);
        let out = dir.path().join("r.btrfs");
        std::fs::write(&out, b"stale").unwrap();
        build_btrfs_image(&staging, &out, 128 * ALIGN, "ur-root").unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 128 * ALIGN);
        assert_eq!(at(&out, BTRFS_MAGIC_AT, 8), b"_BHRfS_M");
        assert!(staging.join("home").is_dir());
        let r = build_btrfs_image(&staging, &out, 128 * ALIGN, &"x".repeat(300));
        assert!(matches!(&r, Err(Error::Tool { tool, .. }) if tool == "mkfs.btrfs"), "{r:?}");
    }

    #[test]
    fn a_btrfs_partition_node_gets_its_subvolume_skeleton() {
        if !have("mkfs.btrfs") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("node");
        std::fs::File::create(&node).unwrap().set_len(128 * ALIGN).unwrap();
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        let id = DiskIdentity::pinned();
        format_root_node(&node, &l, RootShape::WritableBtrfs, "r", dir.path(), &id).unwrap();
        assert_eq!(at(&node, BTRFS_MAGIC_AT, 8), b"_BHRfS_M");
        assert!(!dir.path().join("btrfs-skeleton").exists());
    }

    #[test]
    fn an_erofs_image_reports_its_own_size() {
        if !have("mkfs.erofs") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let staging = a_tree(dir.path(), true);
        let out = dir.path().join("r.erofs");
        std::fs::write(&out, b"stale").unwrap();
        let n = build_erofs_image(&staging, &out, "lz4").unwrap();
        assert_eq!(n, std::fs::metadata(&out).unwrap().len());
        assert!(n > 1024);
        assert_eq!(at(&out, 1024, 4), 0xE0F5_E1E2u32.to_le_bytes());
        let r = build_erofs_image(&missing(dir.path()), &out, "lz4");
        assert!(matches!(&r, Err(Error::Tool { tool, .. }) if tool == "mkfs.erofs"), "{r:?}");
    }

    #[test]
    fn an_erofs_image_keeps_the_staged_owners() {
        use std::os::unix::fs::MetadataExt;
        if !have("mkfs.erofs") || !have("dump.erofs") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("s");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("f"), b"x").unwrap();
        let md = std::fs::metadata(staging.join("f")).unwrap();
        let out = dir.path().join("r.erofs");
        build_erofs_image(&staging, &out, "lz4").unwrap();
        let dump = std::process::Command::new("dump.erofs")
            .arg("--path=/f")
            .arg(&out)
            .output()
            .unwrap();
        let dump = String::from_utf8_lossy(&dump.stdout);
        let want = format!("Uid: {}   Gid: {}", md.uid(), md.gid());
        assert!(dump.contains(&want), "want {want:?} in {dump}");
    }

    #[test]
    fn a_raw_image_is_published_as_the_same_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("d.raw");
        let out = dir.path().join("out.raw");
        std::fs::write(&raw, b"image").unwrap();
        std::fs::write(&out, b"stale").unwrap();
        to_raw(&raw, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"image");
        to_raw(&raw, &raw).unwrap();
        assert_eq!(std::fs::read(&raw).unwrap(), b"image");
    }

    #[test]
    fn a_qcow2_is_converted_from_the_raw_image() {
        if !have("qemu-img") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("d.raw");
        let out = dir.path().join("d.qcow2");
        std::fs::File::create(&raw).unwrap().set_len(ALIGN).unwrap();
        std::fs::write(&out, b"stale").unwrap();
        to_qcow2(&raw, &out).unwrap();
        assert_eq!(at(&out, 0, 4), b"QFI\xfb");
    }

    fn root_disk(dir: &Path) -> (std::path::PathBuf, GptLayout) {
        let l = GptLayout::new_with_persist(39 * ALIGN, ALIGN, 0, 4 * ALIGN, 32 * ALIGN).unwrap();
        let img = dir.join("d.raw");
        create_raw(&img, &l).unwrap();
        (img, l)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 + 1).collect()
    }

    #[test]
    fn a_root_image_lands_at_its_offset_and_its_zeros_stay_holes() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let (img, l) = root_disk(dir.path());
        let a = ALIGN as usize;
        let mut src = pattern(a);
        src.extend(vec![0u8; 2 * a]);
        src.extend(pattern(a / 2));
        let src_path = dir.path().join("root.img");
        std::fs::write(&src_path, &src).unwrap();
        place_root_image(&img, &l, &src_path).unwrap();
        assert_eq!(at(&img, l.root_offset(), src.len()), src);
        assert!(at(&img, l.root_offset() - ALIGN, a).iter().all(|&b| b == 0));
        let tail = l.root_offset() + src.len() as u64;
        assert!(at(&img, tail, a / 2).iter().all(|&b| b == 0));
        let allocated = std::fs::metadata(&img).unwrap().blocks() * 512;
        assert!(allocated < 2 * ALIGN, "{allocated} bytes allocated for 1.5 MiB of data");
    }

    #[test]
    fn a_root_image_may_fill_its_partition_but_not_overrun_it() {
        let dir = tempfile::tempdir().unwrap();
        let (img, l) = root_disk(dir.path());
        let src = dir.path().join("root.img");
        let mut exact = vec![0u8; l.root_len() as usize];
        *exact.last_mut().unwrap() = 7;
        std::fs::write(&src, &exact).unwrap();
        place_root_image(&img, &l, &src).unwrap();
        assert_eq!(at(&img, l.persist_offset() - 1, 2), [7, 0]);
        exact.push(9);
        std::fs::write(&src, &exact).unwrap();
        let r = place_root_image(&img, &l, &src);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("does not fit")), "{r:?}");
        assert_eq!(at(&img, l.persist_offset(), 1), [0]);
    }


    #[test]
    fn esp_mkdir_is_rerunnable_and_still_fails_on_a_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let Some((img, l)) = fat_test_disk(dir.path()) else { return };
        esp_mkdir(&img, &l, &["/EFI", "/EFI/BOOT"]).unwrap();
        esp_mkdir(&img, &l, &["/EFI", "/EFI/BOOT"]).unwrap();
        assert!(esp_list(&img, &l).unwrap().contains("Directory for ::/EFI/BOOT"));
        let r = esp_mkdir(&img, &l, &["/NOPE/X"]);
        assert!(matches!(&r, Err(Error::Tool { tool, .. }) if tool == "mmd"), "{r:?}");
    }

    #[test]
    fn copies_land_on_the_partition_they_name_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let Some((img, l)) = fat_test_disk(dir.path()) else { return };
        let f = dir.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        esp_copy(&img, &l, &f, "/ONESP.TXT").unwrap();
        seed_copy(&img, &l, &f, "/ONSEED.TXT").unwrap();
        let esp = esp_list(&img, &l).unwrap();
        let seed = seed_list(&img, &l).unwrap();
        assert!(esp.contains("ONESP") && !esp.contains("ONSEED"), "{esp}");
        assert!(seed.contains("ONSEED") && !seed.contains("ONESP"), "{seed}");
        assert_eq!(seed_spec(&img, &l), format!("{}@@{}", img.display(), 9 * ALIGN));
    }

    #[test]
    fn pinned_entries_carry_the_fat_epoch_rather_than_now() {
        let dir = tempfile::tempdir().unwrap();
        let Some((img, l)) = fat_test_disk(dir.path()) else { return };
        let work = dir.path().join("work");
        let f = dir.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        esp_mkdir_pinned(&img, &l, &work, &["/EFI", "/EFI/BOOT"]).unwrap();
        esp_put_pinned(&img, &l, &f, "/EFI/BOOT/A.EFI").unwrap();
        seed_put_pinned(&img, &l, &f, "/B.TXT").unwrap();
        let esp = esp_list(&img, &l).unwrap();
        let seed = seed_list(&img, &l).unwrap();
        for (listing, name) in [(&esp, "BOOT "), (&esp, "A        EFI"), (&seed, "B        TXT")] {
            let line = listing
                .lines()
                .find(|s| s.starts_with(name))
                .unwrap_or_else(|| panic!("{name} missing from {listing}"));
            assert!(line.contains("1980-01-02"), "{line}");
        }
    }

    #[test]
    fn listing_a_volume_that_is_not_fat_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (img, l) = root_disk(dir.path());
        if !have("mdir") {
            return;
        }
        let r = esp_list(&img, &l);
        assert!(matches!(&r, Err(Error::Tool { tool, .. }) if tool == "mdir"), "{r:?}");
    }
}
