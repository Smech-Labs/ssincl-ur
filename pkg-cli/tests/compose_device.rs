//! `pkg compose --target <device>`: composing a disk composition straight
//! onto a block device.
//!
//! The invocation the installer makes is fixed -- `pkg -vvv compose
//! --composition <file> --target /dev/nvme0n1` (docs/design/installer.md) --
//! so that exact shape is what these assert.
//!
//! The end-to-end case needs root and a loop device and skips cleanly without
//! them. To run it for real:
//!
//! ```text
//! cargo test -p pkg-cli --test compose_device --no-run
//! sudo ./target/debug/deps/compose_device-<hash> --test-threads=1 --nocapture
//! ```

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pkg_format::Manifest;
use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

const MIB: u64 = 1024 * 1024;
const DISK_BYTES: u64 = 1024 * MIB;

fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = support::sha256_hex(&buf);
    (manifest, buf)
}

/// A one-package repo plus a `type = "disk"` descriptor naming it. Returns
/// the descriptor path and the trust key the closure is signed with.
fn fixture(dir: &Path) -> (PathBuf, String) {
    let repo_root = dir.join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"#!/bin/sh\necho composed\n";
    let (mut manifest, payload) = build_payload(
        support::manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = support::sign_in_place(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let desc = dir.join("install.toml");
    std::fs::write(
        &desc,
        "[composition]\n\
         name = \"device-test\"\n\
         type = \"disk\"\n\
         \n\
         [packages]\n\
         needed = [\"hello\"]\n\
         \n\
         [disk]\n\
         size_mib = 4096\n\
         esp_mib = 260\n\
         format = \"raw\"\n",
    )
    .unwrap();
    (desc, trust_key)
}

/// Not a device, and carrying an ext4 superblock besides: refused twice over
/// by the real check, so it stands in for a disk somebody should not write.
fn decoy(dir: &Path) -> PathBuf {
    let p = dir.join("decoy.img");
    let mut bytes = vec![0u8; 64 * 1024];
    bytes[0x438] = 0x53;
    bytes[0x439] = 0xef;
    std::fs::write(&p, &bytes).unwrap();
    p
}

fn compose(repo: &Path, args: &[&str]) -> Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", repo.to_str().unwrap(), "compose"])
        .args(args)
        .output()
        .expect("spawn pkg")
}

#[test]
fn output_and_target_are_mutually_exclusive() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, _key) = fixture(tmp.path());
    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--output",
            "/tmp/x.raw",
            "--target",
            "/dev/null",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot be used with"),
        "clap must refuse both at once: {stderr}"
    );
}

/// The dry run is the installer's network pre-flight and its size floor, and
/// it happens while the operator is still choosing a disk. It must therefore
/// resolve the closure and return without reading, let alone writing, the
/// target -- so a target that would be refused outright still dry-runs.
#[test]
fn dry_run_resolves_the_closure_without_touching_the_target() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());

    let decoy = decoy(tmp.path());
    let before = std::fs::read(&decoy).unwrap();

    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--target",
            decoy.to_str().unwrap(),
            "--trust-key",
            &key,
            "--dry-run",
        ],
    );
    assert!(
        out.status.success(),
        "dry run must not consult the target: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("hello"), "the plan is still printed: {stdout}");
    assert!(
        stdout.contains(&decoy.display().to_string()),
        "the plan names the target, not a default output path: {stdout}"
    );
    assert_eq!(std::fs::read(&decoy).unwrap(), before, "byte-for-byte untouched");
}

/// The refusal is compose-disk's and this only relays it, but relaying it is
/// the whole value: an operator who typed the wrong path needs the reason.
#[test]
fn a_target_that_is_not_an_empty_disk_is_refused_with_its_reasons() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    let decoy = decoy(tmp.path());

    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--target",
            decoy.to_str().unwrap(),
            "--trust-key",
            &key,
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not a block device"), "{stderr}");
    assert!(stderr.contains("ext2/3/4 signature"), "{stderr}");
    assert!(stderr.contains("--force"), "the way past it must be named: {stderr}");
}

/// install.md's second invariant: `--force` never implies `--yes`. It is the
/// one input that makes an otherwise-quiet command prompt, and with no
/// terminal to prompt on the run stops rather than proceeding.
#[test]
fn force_does_not_imply_yes() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    let decoy = decoy(tmp.path());

    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--target",
            decoy.to_str().unwrap(),
            "--trust-key",
            &key,
            "--force",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--yes"),
        "--force must raise the confirmation, not wave it through: {stderr}"
    );
    // And what it would have overridden is named before the prompt, so the
    // operator approves the damage rather than discovering it.
    assert!(stderr.contains("--force overrides on"), "{stderr}");
    assert!(stderr.contains("not a block device"), "{stderr}");
}

/// Overrides are reported, never silenced -- install.md's first invariant.
#[test]
fn force_with_yes_proceeds_and_names_every_override() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    let decoy = decoy(tmp.path());

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .env("PKG_COMPOSE_SCRATCH", tmp.path())
        .args(["--repo", tmp.path().join("repo").to_str().unwrap(), "compose"])
        .args([
            "--composition",
            desc.to_str().unwrap(),
            "--target",
            decoy.to_str().unwrap(),
            "--trust-key",
            &key,
            "--force",
            "--yes",
        ])
        .output()
        .expect("spawn pkg");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--force overrides on"), "{stderr}");
    assert!(stderr.contains("not a block device"), "{stderr}");
    assert!(stderr.contains("ext2/3/4 signature"), "{stderr}");
    assert!(
        !stderr.contains("--yes"),
        "the gate is past, so nothing should still be asking: {stderr}"
    );
}

/// `--target` only means anything for a disk composition; a slice or an OCI
/// layout has nothing to write onto a device.
#[test]
fn a_target_is_refused_for_a_composition_that_is_not_a_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let (_desc, key) = fixture(tmp.path());
    let slice = tmp.path().join("slice.toml");
    std::fs::write(
        &slice,
        "[composition]\nname = \"s\"\ntype = \"slice\"\n[packages]\nneeded = [\"hello\"]\n",
    )
    .unwrap();

    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            slice.to_str().unwrap(),
            "--target",
            "/dev/null",
            "--trust-key",
            &key,
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("only type = \"disk\""), "{stderr}");
}

/// The fixture's descriptor with a baked seed beside it, which is the shape
/// the installer emits: `[seed] layout = "baked"` and no seed partition.
fn baked_fixture(dir: &Path) -> (PathBuf, String) {
    let (desc, key) = fixture(dir);
    let seed = dir.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::write(seed.join("user-data"), "#cloud-config\nusers: []\n").unwrap();
    let mut body = std::fs::read_to_string(&desc).unwrap();
    body.push_str("\n[seed]\nlayout = \"baked\"\npath = \"seed\"\n");
    std::fs::write(&desc, body).unwrap();
    (desc, key)
}

/// Baking needs a root installed onto a device, so an image file is refused
/// before anything is resolved or written.
#[test]
fn a_baked_seed_is_refused_without_a_target() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = baked_fixture(tmp.path());
    let img = tmp.path().join("out.raw");
    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--output",
            img.to_str().unwrap(),
            "--trust-key",
            &key,
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("baked") && stderr.contains("--target"), "{stderr}");
    assert!(!img.exists(), "nothing is written");
}

/// The installer's dry run names no disk, and a baked descriptor must still
/// dry-run: it is how the size floor is read before a disk is chosen.
#[test]
fn a_baked_seed_dry_runs_without_a_target() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = baked_fixture(tmp.path());
    let out = compose(
        &tmp.path().join("repo"),
        &[
            "--composition",
            desc.to_str().unwrap(),
            "--trust-key",
            &key,
            "--dry-run",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// -- the privileged end-to-end case ----------------------------------------

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn have(tool: &str, flag: &str) -> bool {
    Command::new(tool)
        .arg(flag)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

struct Loop {
    dev: PathBuf,
    backing: PathBuf,
    dir: PathBuf,
}

impl Loop {
    fn new(bytes: u64) -> Loop {
        let dir = PathBuf::from("/var/tmp").join(format!(
            "pkg-compose-device-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("scratch");
        let backing = dir.join("backing.img");
        let f = std::fs::File::create(&backing).expect("backing");
        f.set_len(bytes).expect("set_len");
        drop(f);
        let out = Command::new("losetup")
            .args(["--find", "--show"])
            .arg(&backing)
            .output()
            .expect("losetup");
        assert!(
            out.status.success(),
            "losetup: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Loop {
            dev: PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string()),
            backing,
            dir,
        }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup").arg("-d").arg(&self.dev).output();
        let _ = std::fs::remove_dir_all(&self.dir);
        // pkg puts a device target's staging tree under /var/tmp, named after
        // the device; nothing else will come back for it.
        if let Some(name) = self.dev.file_name() {
            let _ = std::fs::remove_dir_all(
                PathBuf::from("/var/tmp").join(format!("pkg-compose-{}.staging", name.to_string_lossy())),
            );
        }
    }
}

/// Exactly the invocation `live-install` execs, against a real block device.
#[test]
fn the_installer_s_invocation_composes_onto_a_real_device() {
    if !is_root() {
        eprintln!("skip: needs root (build with --no-run and run the binary under sudo)");
        return;
    }
    for (tool, flag) in [
        ("losetup", "--version"),
        ("sgdisk", "--version"),
        ("mkfs.fat", "--help"),
        ("mcopy", "-V"),
        ("mke2fs", "-V"),
    ] {
        if !have(tool, flag) {
            eprintln!("skip: {tool} not present");
            return;
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    let lo = Loop::new(DISK_BYTES);

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", tmp.path().join("repo").to_str().unwrap()])
        .arg("-vvv")
        .args(["compose", "--composition"])
        .arg(&desc)
        .arg("--target")
        .arg(&lo.dev)
        .args(["--trust-key", &key])
        .output()
        .expect("spawn pkg");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "compose onto {:?} failed:\n{stderr}", lo.dev);

    // -vvv is what the installer streams as its progress indicator, so the
    // device path must not be quieter than the file path.
    assert!(stderr.contains("resolve closure"), "{stderr}");
    assert!(stderr.contains("materialize"), "{stderr}");
    assert!(
        stderr.contains(&format!("check {}", lo.dev.display())),
        "the device check owes a phase line: {stderr}"
    );
    assert!(stdout.contains("written in place"), "{stdout}");
    assert!(
        !stdout.contains("raw intermediate"),
        "a device target publishes nothing: {stdout}"
    );

    assert!(lo.dev.exists(), "the device node must survive");
    assert_eq!(
        std::fs::metadata(&lo.backing).unwrap().len(),
        DISK_BYTES,
        "nothing may be truncated"
    );

    // The descriptor says 4096 MiB and the disk is 1024; the table must
    // describe the disk.
    let table = Command::new("sgdisk")
        .arg("-p")
        .arg(&lo.dev)
        .output()
        .expect("sgdisk -p");
    let table = String::from_utf8_lossy(&table.stdout);
    assert!(table.contains("esp"), "{table}");
    assert!(table.contains("root"), "{table}");

    // And the closure really landed in the root filesystem.
    let listing = Command::new("debugfs")
        .arg("-R")
        .arg("ls -l /usr/bin")
        .arg(format!("{}?offset={}", lo.dev.display(), 261 * MIB))
        .output()
        .expect("debugfs");
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(listing.contains("hello"), "the closure is on the disk: {listing}");
}
