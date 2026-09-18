//! Assemble a hybrid ISO from a small synthetic tree with the real tools.
//!
//! Skipped when mkfs.erofs, mkfs.fat, mtools or xorriso is not on PATH. What it
//! verifies is the container, not a boot: the volume id live-init matches, the
//! tree both loaders read, the appended ESP partition, and that two builds of
//! one tree are the same bytes.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_disk::{
    assemble_iso, Firmware, IsoImage, DEFAULT_ISO_LABEL, DEFAULT_ROOT_COMPRESSION,
};

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

fn tools_present() -> bool {
    for tool in ["mkfs.erofs", "mkfs.fat", "mcopy", "mmd", "xorriso"] {
        if !on_path(tool) {
            eprintln!("skipping: {tool} not on PATH");
            return false;
        }
    }
    true
}

fn put(root: &Path, rel: &str, body: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn staged_tree(dir: &Path) -> PathBuf {
    let s = dir.join("staging");
    put(&s, "usr/bin/hello", b"#!/bin/sh\necho hello\n");
    put(&s, "usr/lib/systemd/boot/efi/systemd-bootx64.efi", &[0x4d; 4096]);
    put(&s, "usr/lib/syslinux/bios/isolinux.bin", &[0x90; 4096]);
    put(&s, "usr/lib/syslinux/bios/ldlinux.c32", &[0x7f; 4096]);
    put(&s, "usr/lib/syslinux/bios/isohdpfx.bin", &[0x33; 432]);
    put(&s, "boot/loader/loader.conf", b"timeout 5\n");
    put(
        &s,
        "boot/loader/entries/tok-7.2.6.conf",
        b"title t\nlinux /tok/7.2.6/linux\ninitrd /tok/7.2.6/initrd\n\
          options root=live:LABEL=UR_LIVE ro rootfstype=erofs\n",
    );
    put(&s, "boot/tok/7.2.6/linux", &[0xaa; 64 * 1024]);
    put(&s, "boot/tok/7.2.6/initrd", &[0xbb; 16 * 1024]);
    s
}

fn build(dir: &Path, firmware: Firmware) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let staging = staged_tree(dir);
    let out = dir.join("live.iso");
    assemble_iso(&IsoImage {
        out: &out,
        staging: &staging,
        work: &dir.join("work"),
        firmware,
        label: DEFAULT_ISO_LABEL,
        esp_label: "ESP",
        compression: DEFAULT_ROOT_COMPRESSION,
        timeout_secs: 5,
    })
    .expect("assemble_iso");
    out
}

fn volume_id(iso: &Path) -> String {
    let bytes = std::fs::read(iso).unwrap();
    let pvd = &bytes[0x8000..0x8800];
    assert_eq!(pvd[0], 1, "primary volume descriptor");
    assert_eq!(&pvd[1..6], b"CD001");
    String::from_utf8_lossy(&pvd[40..72]).trim_end().to_string()
}

fn iso_files(iso: &Path) -> String {
    let out = Command::new("xorriso")
        .args(["-indev"])
        .arg(iso)
        .args(["-find", "/", "-type", "f"])
        .output()
        .expect("xorriso -find");
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn a_hybrid_iso_carries_both_loaders_and_rebuilds_byte_identically() {
    if !tools_present() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let a = build(&t.path().join("a"), Firmware::Hybrid);
    // Past FAT's two-second granularity, so a date taken from the clock
    // differs between the two.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let b = build(&t.path().join("b"), Firmware::Hybrid);

    assert_eq!(volume_id(&a), DEFAULT_ISO_LABEL);
    let files = iso_files(&a);
    for f in [
        "/live/root.erofs",
        "/isolinux/isolinux.bin",
        "/isolinux/ldlinux.c32",
        "/isolinux/isolinux.cfg",
        "/isolinux/vmlinuz",
        "/isolinux/initrd",
    ] {
        assert!(files.contains(&format!("'{f}'")), "{f} missing from:\n{files}");
    }

    let bytes = std::fs::read(&a).unwrap();
    assert_eq!(&bytes[510..512], &[0x55, 0xaa], "an MBR a stick boots from");
    assert_eq!(&bytes[512..520], b"EFI PART", "a GPT for the appended ESP");

    assert!(
        std::fs::read(&a).unwrap() == std::fs::read(&b).unwrap(),
        "two builds of one tree differ"
    );
}

#[test]
fn a_uefi_only_iso_has_no_bios_loader() {
    if !tools_present() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let iso = build(t.path(), Firmware::Uefi);
    let files = iso_files(&iso);
    assert!(files.contains("'/live/root.erofs'"), "{files}");
    assert!(!files.contains("isolinux"), "{files}");
}
