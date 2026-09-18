//! The seed partition, built with the real tools.
//!
//! Gated on the tools themselves rather than on a repo: this exercises only
//! `sgdisk`, `mkfs.fat` and `mtools`, needs no artifacts and no privilege, and
//! the whole image is 1 GiB of sparse file. It is inert on a host missing
//! any of them.
//!
//! What it is here to catch is the thing unit tests over `GptLayout` cannot:
//! that the arithmetic the layout hands `sgdisk` and `mkfs.fat` actually
//! produces a third partition those tools agree on, that the filesystem lands
//! at the offset the layout claims, and that the label reaches the volume --
//! because the label is the entire mechanism by which instance-setup finds
//! this partition at boot.

use std::path::Path;
use std::process::Command;

use compose_disk::{GptLayout, SeedSpec, ALIGN, NOCLOUD_LABEL};

/// The ESP has a hard floor: below ~512 MiB at 4 KiB clusters a FAT32 cannot
/// reach the 65525 clusters that make it a FAT32, and `format_esp` refuses
/// rather than hand firmware a volume it will not read. Sizing this test's ESP
/// under that floor is how the floor got rediscovered.
const ESP_BYTES: u64 = 512 * 1024 * 1024;
const SEED_BYTES: u64 = 16 * 1024 * 1024;
const TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--help")
        .output()
        .map(|o| o.status.code().is_some())
        .unwrap_or(false)
}

fn tools_present() -> bool {
    ["sgdisk", "mkfs.fat", "mcopy", "mdir"].iter().all(|t| have(t))
}

fn build(dir: &Path) -> (std::path::PathBuf, GptLayout) {
    let raw = dir.join("disk.raw");
    let layout = GptLayout::new_with_seed(TOTAL_BYTES, ESP_BYTES, SEED_BYTES).expect("layout");
    compose_disk::create_raw(&raw, &layout).expect("create_raw");
    compose_disk::partition(&raw, &layout).expect("partition");
    compose_disk::format_esp(&raw, &layout, "ESP").expect("format_esp");
    (raw, layout)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("compose-disk-seed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

#[test]
fn the_seed_partition_carries_its_documents_and_its_label() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("documents");
    let (raw, layout) = build(&dir);

    let spec = SeedSpec {
        layout: compose_disk::SeedLayout::NoCloud,
        bytes: SEED_BYTES,
        label: NOCLOUD_LABEL.to_string(),
        meta_data: Some("instance-id: ur-live\nlocal-hostname: ur-live\n".into()),
        user_data: Some("#cloud-config\nusers:\n  - name: live-usb-user\n".into()),
        network_config: None,
    };
    compose_disk::write_seed(&raw, &layout, &dir.join("work"), &spec).expect("write_seed");

    let listing = compose_disk::seed_list(&raw, &layout).expect("seed_list");
    assert!(listing.contains("meta-data"), "meta-data missing:\n{listing}");
    assert!(listing.contains("user-data"), "user-data missing:\n{listing}");
    assert!(
        !listing.contains("network-config"),
        "an absent document was written anyway:\n{listing}"
    );

    // The label is the whole mechanism: instance-setup resolves the seed
    // through /dev/disk/by-label, so a volume without it is invisible no
    // matter how correct its contents are. FAT stores it upper-cased.
    assert!(
        listing.to_lowercase().contains(NOCLOUD_LABEL),
        "volume label missing:\n{listing}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sgdisk_reads_back_three_partitions_at_the_layout_offsets() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("table");
    let (raw, layout) = build(&dir);

    let out = Command::new("sgdisk")
        .arg("-p")
        .arg(&raw)
        .output()
        .expect("sgdisk -p");
    let table = String::from_utf8_lossy(&out.stdout).to_string();

    // Sector numbers, because that is the unit sgdisk prints and the unit the
    // layout computes; a byte-offset assertion would be testing the test.
    let seed_first = layout.seed_offset() / compose_disk::SECTOR;
    let root_first = layout.root_offset() / compose_disk::SECTOR;
    assert!(
        table.contains(&seed_first.to_string()),
        "no partition starts at the seed offset {seed_first}:\n{table}"
    );
    assert!(
        table.contains(&root_first.to_string()),
        "no partition starts at the root offset {root_first}:\n{table}"
    );
    assert!(
        table.contains("EF00") && table.contains("0700") && table.contains("8304"),
        "expected ESP + basic-data seed + discoverable root type codes:\n{table}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_seedless_image_still_partitions_into_exactly_two() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("seedless");
    let raw = dir.join("disk.raw");
    let layout = GptLayout::new(TOTAL_BYTES, ESP_BYTES).expect("layout");
    compose_disk::create_raw(&raw, &layout).expect("create_raw");
    compose_disk::partition(&raw, &layout).expect("partition");

    let out = Command::new("sgdisk")
        .arg("-p")
        .arg(&raw)
        .output()
        .expect("sgdisk -p");
    let table = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !table.contains("0700"),
        "a seedless layout emitted a seed partition:\n{table}"
    );
    // The root is partition 2 again, and starts immediately after the ESP.
    let root_first = (ALIGN + ESP_BYTES) / compose_disk::SECTOR;
    assert!(
        table.contains(&root_first.to_string()),
        "root not at {root_first}:\n{table}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_raw_publish_is_byte_identical_and_costs_nothing() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("raw");
    let (raw, _layout) = build(&dir);
    let out = dir.join("published.img");
    compose_disk::to_raw(&raw, &out).expect("to_raw");

    // Byte-identical: a stick is written from this file verbatim, so any
    // transformation at all is a bug.
    let a = std::fs::read(&raw).expect("read raw");
    let b = std::fs::read(&out).expect("read published");
    assert_eq!(a.len(), b.len(), "published image changed size");
    assert!(a == b, "published image is not byte-identical to the raw one");

    // And it costs nothing. Same filesystem here, so this must be a link
    // rather than a second copy: the two names are byte-identical by
    // definition, and copying spends the image's whole allocated size to
    // produce a twin of a file that was already correct. Measured at 3.7 GiB
    // on an 8 GiB build before this was a link.
    use std::os::unix::fs::MetadataExt;
    let a_meta = std::fs::metadata(&raw).expect("metadata raw");
    let b_meta = std::fs::metadata(&out).expect("metadata published");
    assert_eq!(a_meta.ino(), b_meta.ino(), "published image is a second copy");

    // Sparse either way -- asserted on the copy path's behalf too, since a
    // dense fallback would be just as wrong when the link cannot be made.
    assert!(
        b_meta.blocks() * 512 < b_meta.len(),
        "published image is dense: {} allocated for {} apparent",
        b_meta.blocks() * 512,
        b_meta.len()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `esp_mkdir` documents itself as safe to re-run, and `copy_tree_to_esp`
/// depends on that: it walks a boot tree whose top-level directories the
/// initial ESP seeding already made.
///
/// The old implementation only pretended. mmd exits 1 on an existing directory
/// and, as of mtools 4.0.49, prints nothing, so the `stderr.contains("already
/// exists")` test never matched and every re-run was an error. Worse, mmd asks
/// what to do about the clash by reading `/dev/tty` -- so on a host with a
/// controlling terminal it never exited at all. No test here has a tty, which
/// is exactly why this went unnoticed until a compose was run from a shell.
#[test]
fn making_a_directory_that_already_exists_is_not_an_error() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("mkdir");
    let (raw, layout) = build(&dir);
    let dirs = ["/EFI", "/EFI/BOOT", "/loader", "/loader/entries"];

    compose_disk::esp_mkdir(&raw, &layout, &dirs).expect("first esp_mkdir");
    compose_disk::esp_mkdir(&raw, &layout, &dirs).expect("second esp_mkdir");

    let listing = compose_disk::esp_list(&raw, &layout).expect("esp_list");
    for d in dirs {
        let leaf = d.rsplit('/').next().unwrap();
        assert!(listing.contains(leaf), "{d} missing from the ESP:\n{listing}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Idempotence must not have been bought by swallowing failures: a directory
/// whose parent does not exist is still a hard error, and it names mmd.
#[test]
fn a_directory_with_no_parent_is_still_refused() {
    if !tools_present() {
        eprintln!("skipping: sgdisk/mkfs.fat/mtools not all present");
        return;
    }
    let dir = scratch("mkdir-orphan");
    let (raw, layout) = build(&dir);

    let err = compose_disk::esp_mkdir(&raw, &layout, &["/nosuch/child"])
        .expect_err("a missing parent must not be silently skipped");
    assert!(format!("{err}").contains("mmd"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}
