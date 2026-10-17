//! Assemble a read-only-root image from a real staged tree.
//!
//! Gated on `UR_LIVE_STAGING` naming a populated FHS tree, because the input
//! is a whole distribution -- gigabytes, and a repo to resolve -- which no
//! ordinary test run should be asked to produce. What it verifies is the part
//! unit tests cannot: that the pieces compose into an image whose partitions
//! hold what they claim, at the offsets the layout published.
//!
//! Run it as:
//!
//! ```text
//! UR_LIVE_STAGING=/path/to/tree cargo test -p compose-disk --test live_erofs_image -- --nocapture
//! ```
//!
//! The tree is treated as read-only input and copied first, since assembly
//! rewrites /etc and empties /boot.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_disk::{
    assemble_live_raw, DiskSize, GptLayout, GuestConfig, LiveImage, RootShape, ALIGN,
    DEFAULT_ROOT_COMPRESSION, LIVE_INITRAMFS, LIVE_INIT_BIN, PERSIST_PARTUUID, ROOT_PARTUUID,
};

fn staging_source() -> Option<PathBuf> {
    std::env::var_os("UR_LIVE_STAGING").map(PathBuf::from)
}

fn have(tool: &str) -> bool {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(tool).exists())
}

#[test]
fn a_staged_tree_becomes_an_image_sized_to_its_own_content() {
    let Some(src) = staging_source() else {
        eprintln!("skipping: set UR_LIVE_STAGING to a staged FHS tree");
        return;
    };
    for tool in ["mkfs.erofs", "mke2fs", "sgdisk", "mkfs.fat", "mcopy"] {
        if !have(tool) {
            eprintln!("skipping: {tool} not present");
            return;
        }
    }
    let work = std::env::temp_dir().join(format!("compose-disk-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");

    // Copy, because assembly rewrites /etc and empties /boot.
    let staging = work.join("staging");
    let cp = Command::new("cp")
        .arg("-a")
        .arg(&src)
        .arg(&staging)
        .status()
        .expect("cp -a");
    assert!(cp.success(), "could not copy the staging tree");
    assert!(
        staging.join(LIVE_INIT_BIN).exists(),
        "the tree must carry {LIVE_INIT_BIN}"
    );

    let cfg = GuestConfig {
        cmdline: compose_disk::live_cmdline(),
        root: RootShape::ReadOnlyErofs,
        autologin_console: Some("ttyS0".into()),
        graphical_autologin: None,
        ..GuestConfig::default()
    };
    compose_disk::build_initramfs(&staging.join(LIVE_INITRAMFS), &staging.join(LIVE_INIT_BIN))
        .expect("initramfs");
    compose_disk::apply_guest_config(&staging, &cfg).expect("guest config");
    compose_disk::seed_boot_entries(&staging, &work, &cfg).expect("boot entries");
    let entries = staging.join("boot/loader/entries");
    let with_initrd = std::fs::read_dir(&entries)
        .expect("entries")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .filter(|b| b.lines().any(|l| l.starts_with("initrd")))
        .count();
    assert!(with_initrd > 0, "no BLS entry got an initrd; the image would boot without one");

    let raw = work.join("live.raw");
    let layout = assemble_live_raw(&LiveImage {
        raw: &raw,
        staging: &staging,
        work: &work,
        bootloader: compose_disk::Bootloader::SystemdBoot,
        size: DiskSize::Smallest,
        esp_bytes: GptLayout::DEFAULT_ESP_BYTES,
        seed_bytes: 0,
        esp_label: "ESP",
        compression: DEFAULT_ROOT_COMPRESSION,
    })
    .expect("assemble");

    // Sized to content: the whole point. An image that still spans the medium
    // has silently fallen back to the old shape.
    assert_eq!(layout.free_tail(), 0, "DiskSize::Smallest left slack");
    let apparent = std::fs::metadata(&raw).unwrap().len();
    assert_eq!(apparent, layout.total_bytes());
    eprintln!(
        "image {} MiB apparent: esp {} MiB, root {} MiB, persist {} MiB",
        apparent / ALIGN,
        layout.esp_len() / ALIGN,
        layout.root_len() / ALIGN,
        layout.persist_len() / ALIGN
    );

    // The root partition must actually hold an erofs, at the offset published.
    let mut magic = [0u8; 4];
    read_at(&raw, layout.root_offset() + 1024, &mut magic);
    assert_eq!(
        magic,
        [0xe2, 0xe1, 0xf5, 0xe0],
        "no erofs superblock at the root partition offset"
    );

    // And the persistence partition an ext4.
    let mut ext = [0u8; 2];
    read_at(&raw, layout.persist_offset() + 1024 + 56, &mut ext);
    assert_eq!(
        ext,
        [0x53, 0xef],
        "no ext4 superblock at the persistence partition offset"
    );

    // The bootloader, a kernel and an initrd all reached the ESP.
    let listing = compose_disk::esp_list(&raw, &layout).expect("esp_list");
    assert!(listing.contains("BOOTX64"), "no bootloader on the ESP:\n{listing}");
    assert!(
        listing.to_lowercase().contains("linux") || listing.contains("vmlinuz"),
        "no kernel on the ESP:\n{listing}"
    );
    assert!(
        listing.to_lowercase().contains("initrd"),
        "no initrd on the ESP, so live-init never runs:\n{listing}"
    );

    // The fstab must not claim the overlay root, and the cmdline must name the
    // persistence partition; both are inside the erofs by now, so read them
    // back out of the tree that produced it.
    let fstab = std::fs::read_to_string(staging.join("etc/fstab")).unwrap();
    assert!(!fstab.contains("\t/\t"), "fstab claims the overlay root:\n{fstab}");
    let cmdline = std::fs::read_to_string(staging.join("etc/kernel/cmdline")).unwrap();
    assert!(cmdline.contains(&format!("ur.persist=PARTUUID={PERSIST_PARTUUID}")), "{cmdline}");
    assert!(cmdline.contains(&format!("root=PARTUUID={ROOT_PARTUUID}")), "{cmdline}");
    assert!(
        staging.join("usr/lib/repart.d/70-persist.conf").exists(),
        "no repart drop-in, so the persistence partition would never grow"
    );

    eprintln!("image at {}", raw.display());
    // Deliberately not removed: the point of running this is to boot the
    // result. The work dir names the pid, so runs do not collide.
}

fn read_at(path: &Path, offset: u64, buf: &mut [u8]) {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).expect("open image");
    f.seek(SeekFrom::Start(offset)).expect("seek");
    f.read_exact(buf).expect("read");
}
