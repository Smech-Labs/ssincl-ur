//! The read-only-root partition table, built with the real sgdisk.
//!
//! Gated on the tool rather than on a repo: this exercises only `sgdisk`,
//! needs no artifacts and no privilege, and the image is a sparse file. It is
//! inert on a host without it.
//!
//! What the `GptLayout` unit tests cannot catch is whether the arithmetic they
//! agree on survives contact with sgdisk -- that a fourth partition is really
//! written, at the offsets the layout claims, with the PARTUUID the init will
//! look for and a type code that keeps systemd's hands off it. Every one of
//! those is load-bearing at boot and silent if wrong: a persistence partition
//! at the wrong offset, or carrying a discoverable type, fails as a strange
//! boot rather than as a build error.

use std::path::Path;
use std::process::Command;

use compose_disk::{GptLayout, ALIGN, PERSIST_PARTUUID, ROOT_PARTUUID};

const ESP_BYTES: u64 = 512 * 1024 * 1024;
const SEED_BYTES: u64 = 16 * 1024 * 1024;
const ROOT_BYTES: u64 = 256 * 1024 * 1024;

fn have_sgdisk() -> bool {
    Command::new("sgdisk")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// One partition as sgdisk reports it: first sector, last sector, type GUID,
/// unique GUID.
fn sgdisk_info(image: &Path, index: u32) -> (u64, u64, String, String) {
    let out = Command::new("sgdisk")
        .arg("-i")
        .arg(index.to_string())
        .arg(image)
        .output()
        .expect("run sgdisk -i");
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |prefix: &str| -> String {
        text.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {prefix:?} in sgdisk -i {index}:\n{text}"))
            .trim()
            .to_string()
    };
    // "First sector: 2048 (at 1024.0 KiB)"
    let num = |s: &str| -> u64 {
        s.split_whitespace().next().unwrap().parse().expect("sector")
    };
    (
        num(&field("First sector: ")),
        num(&field("Last sector: ")),
        field("Partition GUID code: ")
            .split_whitespace()
            .next()
            .unwrap()
            .to_ascii_lowercase(),
        field("Partition unique GUID: ").to_ascii_lowercase(),
    )
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("compose-disk-persist-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

#[test]
fn sgdisk_writes_the_four_partitions_the_layout_describes() {
    if !have_sgdisk() {
        eprintln!("skipping: sgdisk not present");
        return;
    }
    let dir = scratch("four");
    let raw = dir.join("disk.raw");
    // Deliberately larger than the minimum, so there is a free tail to assert
    // on -- that tail is what repart grows the persistence partition into.
    let total = GptLayout::minimum_total(
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    ) + 512 * ALIGN;
    let layout = GptLayout::new_with_persist(
        total,
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    )
    .expect("layout");
    compose_disk::create_raw(&raw, &layout).expect("create_raw");
    compose_disk::partition(&raw, &layout).expect("partition");

    let sector = compose_disk::SECTOR;
    let (root_first, root_last, root_type, root_uuid) = sgdisk_info(&raw, 3);
    assert_eq!(root_first, layout.root_offset() / sector);
    assert_eq!(root_last, (layout.root_offset() + layout.root_len()) / sector - 1);
    assert_eq!(root_uuid, ROOT_PARTUUID);
    assert_eq!(
        root_type, "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
        "the root must stay the discoverable x86-64 root type"
    );

    let (p_first, p_last, p_type, p_uuid) = sgdisk_info(&raw, 4);
    assert_eq!(
        p_first,
        root_last + 1,
        "the persistence partition must start where the root ends"
    );
    assert_eq!(p_first, layout.persist_offset() / sector);
    assert_eq!(p_last - p_first + 1, layout.persist_len() / sector);
    assert_eq!(
        p_uuid, PERSIST_PARTUUID,
        "the init resolves this partition by exactly this PARTUUID"
    );
    // Generic Linux filesystem data. Not a discoverable-partitions type: if it
    // were, gpt-auto-generator would mount it and the overlay would find its
    // upper directory already in use.
    assert_eq!(p_type, "0fc63daf-8483-4772-8e79-3d69d8477de4");

    // The tail is unallocated on purpose.
    let last_usable = total / sector - ALIGN / sector - 1;
    assert!(
        p_last < last_usable,
        "expected free space after the persistence partition, but it ends at {p_last} \
         of {last_usable}"
    );
    assert_eq!(
        (last_usable - p_last) * sector,
        layout.free_tail(),
        "the free tail sgdisk leaves and the one the layout reports must agree"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An image sized to its own content is the shape that actually ships: no
/// slack, and the persistence partition ends at the last usable sector.
#[test]
fn an_image_sized_to_its_content_partitions_end_to_end() {
    if !have_sgdisk() {
        eprintln!("skipping: sgdisk not present");
        return;
    }
    let dir = scratch("tight");
    let raw = dir.join("disk.raw");
    let total = GptLayout::minimum_total(
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    );
    let layout = GptLayout::new_with_persist(
        total,
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    )
    .expect("layout");
    compose_disk::create_raw(&raw, &layout).expect("create_raw");
    compose_disk::partition(&raw, &layout).expect("partition");

    let sector = compose_disk::SECTOR;
    let (_, p_last, _, _) = sgdisk_info(&raw, 4);
    assert_eq!(p_last, total / sector - ALIGN / sector - 1);
    assert_eq!(layout.free_tail(), 0);

    // sgdisk must consider the table sound; a partition running past the last
    // usable sector is exactly the failure this shape risks.
    let out = Command::new("sgdisk")
        .arg("-v")
        .arg(&raw)
        .output()
        .expect("run sgdisk -v");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("No problems found"),
        "sgdisk -v reported problems:\n{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn have_mke2fs() -> bool {
    Command::new("mke2fs")
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Both ext4 volumes of an image rebuild byte-identically: the UUID, the
/// clock and the htree hash seed are all pinned. An unpinned hash seed alone
/// is 16 bytes in every superblock copy plus their checksums.
#[test]
fn two_ext4_builds_of_one_tree_are_byte_identical() {
    if !have_mke2fs() {
        eprintln!("skipping: mke2fs not present");
        return;
    }
    let dir = scratch("ext4-repro");
    let staging = dir.join("staging");
    std::fs::create_dir_all(staging.join("usr/bin")).expect("staging");
    std::fs::write(staging.join("usr/bin/marker"), b"composed\n").expect("marker");
    let total = GptLayout::minimum_total(
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    );
    let layout = GptLayout::new_with_persist(
        total,
        ESP_BYTES,
        SEED_BYTES,
        ROOT_BYTES,
        GptLayout::DEFAULT_PERSIST_BYTES,
    )
    .expect("layout");
    let build = |name: &str| {
        let raw = dir.join(name);
        compose_disk::create_raw(&raw, &layout).expect("create_raw");
        compose_disk::build_root_ext4(&raw, &layout, &staging, "ur-root").expect("root ext4");
        compose_disk::format_persist(&raw, &layout, "ur-persist").expect("persist ext4");
        raw
    };
    let (a, b) = (build("a.raw"), build("b.raw"));
    let out = Command::new("cmp").arg(&a).arg(&b).output().expect("run cmp");
    assert!(
        out.status.success(),
        "two ext4 builds differ: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
