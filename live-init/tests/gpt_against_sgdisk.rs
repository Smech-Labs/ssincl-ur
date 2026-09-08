//! Cross-check the GPT reader against an independent implementation.
//!
//! The unit tests in `src/gpt.rs` build their tables with the same
//! understanding of the format that the reader has, so they cannot catch a
//! shared misreading -- the mixed-endian GUID encoding being the one that
//! silently produces a plausible string matching nothing. Here sgdisk writes
//! the table and sgdisk says what is in it, so agreement means something.
//!
//! Skips cleanly when sgdisk (gptfdisk) is absent, matching how
//! `compose-slice`'s tests treat a missing mkfs.erofs.

use std::path::Path;
use std::process::Command;

fn have_sgdisk() -> bool {
    Command::new("sgdisk")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// What sgdisk reports for one partition's unique GUID.
fn sgdisk_partuuid(image: &Path, index: u32) -> String {
    let out = Command::new("sgdisk")
        .arg("-i")
        .arg(index.to_string())
        .arg(image)
        .output()
        .expect("run sgdisk -i");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix("Partition unique GUID: "))
        .unwrap_or_else(|| panic!("no unique GUID in sgdisk -i {index}:\n{text}"))
        .trim()
        .to_ascii_lowercase()
}

#[test]
fn the_reader_agrees_with_sgdisk_on_a_table_sgdisk_wrote() {
    if !have_sgdisk() {
        eprintln!("skip: sgdisk not present");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let image = tmp.path().join("disk.img");
    // 64 MiB is ample for three partitions and costs nothing sparse.
    std::fs::File::create(&image)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();

    // Deliberately not sequential GUIDs, and deliberately mixed case on the
    // command line, so a byte-order or case bug cannot pass by coincidence.
    let wanted = [
        (1u32, "12345678-1234-5678-9abc-def012345678", "EF00"),
        (2, "AABBCCDD-EEFF-0011-2233-445566778899", "0700"),
        (3, "0fc63daf-8483-4772-8e79-3d69d8477de4", "8304"),
    ];
    let mut cmd = Command::new("sgdisk");
    for (i, guid, type_code) in &wanted {
        cmd.arg(format!("-n{i}:0:+8M"))
            .arg(format!("-t{i}:{type_code}"))
            .arg(format!("-u{i}:{guid}"));
    }
    let out = cmd.arg(&image).output().expect("run sgdisk");
    assert!(
        out.status.success(),
        "sgdisk failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut f = std::fs::File::open(&image).unwrap();
    let parts = live_init::gpt::read_partitions(&mut f).expect("read the table sgdisk wrote");
    assert_eq!(parts.len(), wanted.len());

    for (i, guid, _) in &wanted {
        let mine = parts
            .iter()
            .find(|p| p.index == *i)
            .unwrap_or_else(|| panic!("no entry at index {i}"));
        assert_eq!(
            mine.partuuid,
            guid.to_ascii_lowercase(),
            "index {i}: reader and the GUID sgdisk was told to write disagree"
        );
        assert_eq!(
            mine.partuuid,
            sgdisk_partuuid(&image, *i),
            "index {i}: reader and sgdisk disagree"
        );
    }
}

/// A whole-disk image with no partition table must be reported as such, not
/// mistaken for an empty one -- the scan relies on telling those apart to
/// keep looking at the next disk.
#[test]
fn an_unpartitioned_image_has_no_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let image = tmp.path().join("blank.img");
    std::fs::write(&image, vec![0u8; 1024 * 1024]).unwrap();
    let mut f = std::fs::File::open(&image).unwrap();
    assert!(matches!(
        live_init::gpt::read_partitions(&mut f),
        Err(live_init::gpt::Error::NoSignature)
    ));
}
