//! Cross-check the cpio writer against an independent reader.
//!
//! The unit tests in `src/initramfs.rs` verify the archive against the same
//! understanding of newc that wrote it, so they cannot catch a shared
//! misreading of the format. The padding rule is the one that bites: the name
//! is padded relative to the start of the 110-byte header, not on its own, and
//! getting it wrong produces an archive that looks plausible and that the
//! kernel silently refuses -- which at boot is an empty initramfs and a panic
//! with no init, several layers away from the cause.
//!
//! Skips cleanly when cpio is absent.

use std::path::Path;
use std::process::Command;

fn have_cpio() -> bool {
    Command::new("cpio")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("compose-disk-cpio-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

/// The bytes an init binary would have. Not an ELF -- the archive does not
/// care -- but long enough that a truncation or a padding slip shows up.
fn payload() -> Vec<u8> {
    (0..8000u32).map(|i| (i % 251) as u8).collect()
}

#[test]
fn the_system_cpio_reads_back_what_the_writer_produced() {
    if !have_cpio() {
        eprintln!("skipping: cpio not present");
        return;
    }
    let dir = scratch("roundtrip");
    let init = dir.join("live-init");
    std::fs::write(&init, payload()).expect("write init");
    let archive = dir.join("initramfs.img");
    let size = compose_disk::build_initramfs(&archive, &init).expect("build");
    assert!(size > payload().len() as u64);

    let listing = cpio(&archive, &["-t"], &dir);
    for want in ["init", "dev", "proc", "sys", "lower", "persist", "newroot"] {
        assert!(
            listing.lines().any(|l| l.trim() == want),
            "cpio -t did not list {want:?}:\n{listing}"
        );
    }
    assert!(
        !listing.contains("TRAILER"),
        "the trailer must terminate the archive, not appear as a member:\n{listing}"
    );

    // Extract and compare bytes: a padding error can produce a listing that
    // reads correctly and content that is shifted.
    let extract = dir.join("out");
    std::fs::create_dir_all(&extract).unwrap();
    cpio(&archive, &["-i", "-d"], &extract);
    assert_eq!(
        std::fs::read(extract.join("init")).expect("extracted init"),
        payload(),
        "the extracted init does not match what went in"
    );

    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(extract.join("init"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode, 0o755, "the init must be executable or the kernel cannot run it");
    assert!(extract.join("dev").is_dir(), "dev did not extract as a directory");
    let _ = std::fs::remove_dir_all(&dir);
}

fn cpio(archive: &Path, args: &[&str], cwd: &Path) -> String {
    let input = std::fs::read(archive).expect("read archive");
    use std::io::Write;
    let mut child = Command::new("cpio")
        .args(args)
        .arg("--quiet")
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn cpio");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&input)
        .expect("feed cpio");
    let out = child.wait_with_output().expect("wait cpio");
    assert!(
        out.status.success(),
        "cpio {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}
