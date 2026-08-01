//! GPT + ESP disk assembly.
//!
//! The pieces the spec disk layout needs, usable on their own while
//! `DiskImageComposer` is still scaffold: a two-partition GPT (FAT32 ESP +
//! writable root), each filesystem written *in place* at its partition offset
//! rather than built separately and copied in. `mke2fs -E offset=`,
//! `mkfs.fat --offset=` and mtools' `image@@offset` all address a partition
//! inside a larger file, so a 20 GiB image never costs a 20 GiB copy.
//!
//! Layout (1 MiB aligned, deterministic GUIDs so the same closure yields the
//! same bytes):
//!
//! ```text
//! 0                 1 MiB            1 MiB + esp_bytes      total - 1 MiB
//! | protective MBR  | p1 EF00 ESP    | p2 8304 root         | backup GPT |
//! ```
//!
//! Partition 2 carries the discoverable-partitions type GUID for x86-64 root
//! (`8304`), so systemd's gpt-auto-generator can find the root without a
//! `root=` argument once the image boots through a bootloader.

use std::path::Path;
use std::process::Command;

use crate::error::Error;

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

/// Fixed identifiers. The real composer derives these from the closure hash
/// (PATH-TO-BOOTABLE-VM Q6); pinning them keeps the bring-up image
/// byte-reproducible in the meantime.
const DISK_GUID: &str = "55524c49-4e55-4d00-0000-000000000000";
const ESP_GUID: &str = "55524c49-4e55-4d00-0000-000000000001";
const ESP_VOLUME_ID: &str = "55524c49";

/// The root partition's GUID, which is also its `PARTUUID`. A kernel with no
/// initramfs cannot resolve `root=LABEL=` -- that needs udev -- but it does
/// resolve `root=PARTUUID=`, so this is what belongs on the command line.
pub const ROOT_PARTUUID: &str = "55524c49-4e55-4d00-0000-000000000002";

/// Where each partition sits inside the image file.
///
/// Pure arithmetic -- no I/O -- so the offsets the formatters and the mounters
/// use are one testable definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptLayout {
    total_bytes: u64,
    esp_bytes: u64,
}

impl GptLayout {
    /// A comfortable ESP: room for several kernels plus their initrds, which
    /// is what boot-manager's keep-set mirrors there.
    pub const DEFAULT_ESP_BYTES: u64 = 512 * 1024 * 1024;

    /// Both sizes must be whole MiB, and the root partition must have room
    /// left after the ESP and the reserved head/tail.
    pub fn new(total_bytes: u64, esp_bytes: u64) -> Result<Self, Error> {
        if total_bytes % ALIGN != 0 || esp_bytes % ALIGN != 0 {
            return Err(Error::Layout(format!(
                "total ({total_bytes}) and ESP ({esp_bytes}) sizes must be whole MiB"
            )));
        }
        let overhead = ALIGN * 2 + esp_bytes;
        if total_bytes <= overhead {
            return Err(Error::Layout(format!(
                "total {total_bytes} leaves no room for a root partition after {overhead} of ESP and GPT overhead"
            )));
        }
        Ok(GptLayout {
            total_bytes,
            esp_bytes,
        })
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

    pub fn root_offset(&self) -> u64 {
        ALIGN + self.esp_bytes
    }

    /// Everything between the ESP and the reserved tail, so the filesystem
    /// fills its partition exactly.
    pub fn root_len(&self) -> u64 {
        self.total_bytes - self.root_offset() - ALIGN
    }

    fn esp_first_sector(&self) -> u64 {
        self.esp_offset() / SECTOR
    }

    fn esp_last_sector(&self) -> u64 {
        (self.esp_offset() + self.esp_len()) / SECTOR - 1
    }

    fn root_first_sector(&self) -> u64 {
        self.root_offset() / SECTOR
    }

    fn root_last_sector(&self) -> u64 {
        (self.root_offset() + self.root_len()) / SECTOR - 1
    }
}

/// Create (or re-create) the image file as a sparse file of the layout's size.
pub fn create_raw(image: &Path, layout: &GptLayout) -> Result<(), Error> {
    if image.exists() {
        std::fs::remove_file(image).map_err(|e| Error::io(image, e))?;
    }
    let f = std::fs::File::create(image).map_err(|e| Error::io(image, e))?;
    f.set_len(layout.total_bytes())
        .map_err(|e| Error::io(image, e))?;
    Ok(())
}

/// Write the GPT: an ESP and a discoverable x86-64 root partition.
pub fn partition(image: &Path, layout: &GptLayout) -> Result<(), Error> {
    run(
        "sgdisk",
        &[
            "-Z".into(),
            image.display().to_string(),
        ],
    )?;
    run(
        "sgdisk",
        &[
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
            format!("1:{ESP_GUID}"),
            "-n".into(),
            format!(
                "2:{}:{}",
                layout.root_first_sector(),
                layout.root_last_sector()
            ),
            "-t".into(),
            format!("2:{TYPE_ROOT_X86_64}"),
            "-c".into(),
            "2:root".into(),
            "-u".into(),
            format!("2:{ROOT_PARTUUID}"),
            "-U".into(),
            DISK_GUID.into(),
            image.display().to_string(),
        ],
    )
}

/// Format the ESP in place as FAT32.
///
/// `mkfs.fat`'s block count is in 1 KiB units, and `--offset` is in 512-byte
/// sectors -- two different units in one command line, hence the conversions.
pub fn format_esp(image: &Path, layout: &GptLayout, label: &str) -> Result<(), Error> {
    run(
        "mkfs.fat",
        &[
            "-F".into(),
            "32".into(),
            "-n".into(),
            label.into(),
            "-i".into(),
            ESP_VOLUME_ID.into(),
            format!("--offset={}", layout.esp_offset() / SECTOR),
            image.display().to_string(),
            (layout.esp_len() / 1024).to_string(),
        ],
    )
}

/// Create directories on the ESP, parents first. Existing ones are not an
/// error, so this is safe to re-run.
pub fn esp_mkdir(image: &Path, layout: &GptLayout, dirs: &[&str]) -> Result<(), Error> {
    for dir in dirs {
        let out = Command::new("mmd")
            .arg("-i")
            .arg(esp_spec(image, layout))
            .arg(format!("::{dir}"))
            .output()
            .map_err(|e| spawn_err("mmd", e))?;
        // mmd fails on an existing directory; every other failure is real.
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("already exists") {
                return Err(Error::Tool {
                    tool: "mmd".into(),
                    code: compose_core::exit_code(&out.status),
                    stderr: stderr.trim().to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Copy a host file onto the ESP at `dest` (an absolute FAT path).
pub fn esp_copy(image: &Path, layout: &GptLayout, src: &Path, dest: &str) -> Result<(), Error> {
    run(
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

/// List the ESP, for verification after a build.
pub fn esp_list(image: &Path, layout: &GptLayout) -> Result<String, Error> {
    let out = Command::new("mdir")
        .arg("-i")
        .arg(esp_spec(image, layout))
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
    // mke2fs' block count is in filesystem blocks; pin 4 KiB so the count is
    // derived, not assumed.
    const BLOCK_SIZE: u64 = 4096;
    let blocks = layout.root_len() / BLOCK_SIZE;
    let out = Command::new("mke2fs")
        .arg("-q")
        .arg("-F")
        .arg("-t")
        .arg("ext4")
        .arg("-b")
        .arg(BLOCK_SIZE.to_string())
        .arg("-L")
        .arg(label)
        .arg("-U")
        .arg("00000000-0000-0000-0000-000000000000")
        .arg("-E")
        .arg(format!("offset={}", layout.root_offset()))
        .arg("-d")
        .arg(staging)
        .arg(image)
        .arg(blocks.to_string())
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

fn run(tool: &str, args: &[String]) -> Result<(), Error> {
    let out = Command::new(tool)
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

fn spawn_err(tool: &str, e: std::io::Error) -> Error {
    if compose_core::spawn_missing(&e) {
        Error::ToolMissing(tool.to_string())
    } else {
        Error::io(tool, e)
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn esp_spec_addresses_the_partition_offset() {
        let l = layout();
        assert_eq!(
            esp_spec(Path::new("/tmp/d.raw"), &l),
            format!("/tmp/d.raw@@{}", ALIGN)
        );
    }

    #[test]
    fn create_raw_sizes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("d.raw");
        let l = GptLayout::new(64 * ALIGN, 16 * ALIGN).unwrap();
        create_raw(&img, &l).unwrap();
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 64 * ALIGN);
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
}
