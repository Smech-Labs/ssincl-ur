//! Promote onto a filesystem mounted *below* the rootfs.
//!
//! The staging tree lives under rootfs so the promote step's per-file
//! `rename(2)` is same-filesystem -- but only for paths on the rootfs
//! filesystem. A real image has mounts below it: the generic-cloud
//! composition bakes an fstab with the FAT ESP on `/boot`, so a payload
//! file destined there is a cross-device move and `rename` answers EXDEV.
//! Before the copy-into-destination fallback, that aborted the whole
//! transaction with "invalid cross-device link".
//!
//! Reproducing it needs a real second filesystem, so the test re-executes
//! itself under `unshare --user --map-root-user --mount` and mounts a
//! tmpfs on `<rootfs>/boot`. It skips cleanly where unprivileged userns
//! is unavailable, matching the triggers-runner and pkg-sandbox
//! convention.

mod common;

use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use common::MapStore;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature, SymlinkEntry,
};
use pkg_install::{Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

/// Set on the re-executed child. The two tests below are one test split
/// across a namespace boundary: each is inert on the wrong side of it.
const INNER: &str = "PKG_INSTALL_PROMOTE_SUBMOUNT_INNER";

const KERNEL: &[u8] = b"\x7fELF not really a kernel\n";
const TOOL: &[u8] = b"#!/bin/sh\necho tool\n";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn regular(path: &str, mode: u32, content: &[u8]) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

/// A kernel-shaped package: one file on the rootfs filesystem, one file
/// and one symlink on the mount below it.
fn kernel_manifest() -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "linux-kernel-test".into(),
            subpkg: "boot".into(),
            version: "7.1.10".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "GPL-2.0-only".into(),
            files: vec![],
        },
        files: vec![
            regular("/usr/bin/kernel-install-test", 0o755, TOOL),
            regular("/boot/vmlinuz-7.1.10", 0o644, KERNEL),
            FileEntry::Symlink(SymlinkEntry {
                path: "/boot/vmlinuz".into(),
                target: "vmlinuz-7.1.10".into(),
                uid: 0,
                gid: 0,
            }),
        ],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut manifest: Manifest) -> (Manifest, Vec<u8>) {
    let staging = tempdir().unwrap();
    for entry in &manifest.files {
        let staged = staging.path().join(entry.path().trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        match entry {
            FileEntry::Regular(r) => {
                let content = if r.path.starts_with("/boot/") { KERNEL } else { TOOL };
                std::fs::write(&staged, content).unwrap();
                std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(r.mode)).unwrap();
            }
            FileEntry::Symlink(s) => std::os::unix::fs::symlink(&s.target, &staged).unwrap(),
            FileEntry::Directory(_) => std::fs::create_dir_all(&staged).unwrap(),
        }
    }

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

fn userns_available() -> bool {
    Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn install_promotes_onto_a_mount_below_the_rootfs() {
    if std::env::var(INNER).is_ok() {
        return;
    }
    if !userns_available() {
        eprintln!("skipping: unprivileged userns not available on this host");
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let status = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "--mount"])
        .arg(&exe)
        .args([
            "--exact",
            "inner_install_promotes_onto_a_mount_below_the_rootfs",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INNER, "1")
        .status()
        .unwrap();
    assert!(status.success(), "re-executed inner test failed: {status:?}");
}

/// The body of the test above, running as root in its own mount
/// namespace. Inert when invoked directly by the outer harness.
#[test]
fn inner_install_promotes_onto_a_mount_below_the_rootfs() {
    if std::env::var(INNER).is_err() {
        return;
    }

    let state_root = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let boot = rootfs.path().join("boot");
    std::fs::create_dir(&boot).unwrap();
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "none"])
        .arg(&boot)
        .status()
        .unwrap();
    assert!(mounted.success(), "could not mount tmpfs on {boot:?}");

    let (manifest, payload_bytes) = build_payload(kernel_manifest());
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "linux-kernel-test",
            "boot",
        )))])
        .unwrap();
    engine.apply(plan).unwrap();

    // The mount really is a different filesystem, or the test proves nothing.
    let root_dev = std::fs::metadata(rootfs.path()).unwrap().dev();
    assert_ne!(root_dev, std::fs::metadata(&boot).unwrap().dev());

    let vmlinuz = boot.join("vmlinuz-7.1.10");
    assert_eq!(std::fs::read(&vmlinuz).unwrap(), KERNEL);
    assert_eq!(
        std::fs::metadata(&vmlinuz).unwrap().permissions().mode() & 0o7777,
        0o644
    );
    assert_eq!(
        std::fs::read_link(boot.join("vmlinuz")).unwrap(),
        std::path::Path::new("vmlinuz-7.1.10")
    );
    // The rootfs-filesystem file took the plain rename and still landed.
    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/kernel-install-test")).unwrap(),
        TOOL
    );
    // Nothing left staged: the cross-device path removes its source and
    // its temporary alike.
    assert!(!rootfs.path().join(".pkg-install-staging").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&boot)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().starts_with(".pkg-install."))
        .collect();
    assert!(leftovers.is_empty(), "temporaries left on the mount: {leftovers:?}");
}
