//! Pinning timestamps, so two composes of one closure are two identical files.
//!
//! Every filesystem this crate builds is written fresh by every build, and
//! three of the tools that write them take the time from the clock rather than
//! from the content: `mcopy` stamps a FAT directory entry with the source
//! file's mtime, `mke2fs` stamps the superblock with `now`, and `mkfs.erofs`
//! would do the same without `-T`. None of that is visible in the composed
//! tree -- the files are identical, the container is not -- so it survives any
//! check that compares contents rather than bytes.
//!
//! The ISO path found this first and solved it for itself; this module is that
//! solution lifted out so the disk path can use it too. See
//! `check_reproducible_root`, which refuses xfs and btrfs for an image file on
//! exactly this ground.

use std::path::Path;

use crate::error::Error;

/// What a root filesystem's own timestamps are pinned to.
///
/// 1, not 0: a zero mtime reads as "unset" to enough tools that it is worth
/// avoiding, and erofs's `-T` takes it literally either way. It is prebake's
/// epoch, not merely equal to it: fc-cache records the mtimes prebake set, and
/// a root dated otherwise ships every font cache stale.
pub const ROOT_EPOCH_SECS: u64 = compose_core::STAGED_EPOCH_SECS;

/// What a FAT volume's entries are dated.
///
/// FAT dates start in 1980, so [`ROOT_EPOCH_SECS`] cannot be written into one:
/// mcopy clamps it and the clamp is not obviously the same in every time zone.
/// 1980-01-02 is clear of the floor everywhere.
pub const FAT_EPOCH_SECS: u64 = 315_619_200;

/// Set every entry under `dir`, and `dir` itself, to `secs`.
///
/// Measured on the ISO before this moved here: two builds a second apart
/// differed in 32 bytes, and none once the tree was pinned.
pub fn pin_mtimes(dir: &Path, secs: u64) -> Result<(), Error> {
    let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    let times = std::fs::FileTimes::new().set_accessed(when).set_modified(when);
    let kind = std::fs::symlink_metadata(dir).map_err(|e| Error::io(dir, e))?.file_type();
    // A symlink may point out of the tree, at the host; an in-tree target is
    // pinned on its own visit.
    if kind.is_symlink() {
        return Ok(());
    }
    if kind.is_dir() {
        for e in std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))? {
            pin_mtimes(&e.map_err(|e| Error::io(dir, e))?.path(), secs)?;
        }
    }
    // Directories are opened read-only and still take futimens, so one arm
    // covers both.
    std::fs::File::open(dir)
        .and_then(|f| f.set_times(times))
        .map_err(|e| Error::io(dir, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs_of(p: &Path) -> u64 {
        std::fs::metadata(p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn a_tree_is_pinned_to_its_leaves() {
        let d = std::env::temp_dir().join(format!("pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a"), b"a").unwrap();
        std::fs::write(d.join("sub/b"), b"b").unwrap();

        pin_mtimes(&d, FAT_EPOCH_SECS).unwrap();

        for p in [d.clone(), d.join("a"), d.join("sub"), d.join("sub/b")] {
            assert_eq!(secs_of(&p), FAT_EPOCH_SECS, "{}", p.display());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// FAT cannot represent a date before 1980, so the root epoch is not a
    /// legal value for the volumes mcopy writes into.
    ///
    /// This guards the constant the rest of the crate now derives from --
    /// `mkfs.erofs -T`, the `SOURCE_DATE_EPOCH` handed to child processes and
    /// the ISO tree's own pin all trace back to `ROOT_EPOCH_SECS`. It used to
    /// guard a constant nothing used, so moving the real epoch above the FAT
    /// floor would have left it passing.
    #[test]
    fn the_fat_epoch_clears_the_1980_floor() {
        const { assert!(FAT_EPOCH_SECS > 315_532_800, "1980-01-01 UTC is the floor") };
        const { assert!(ROOT_EPOCH_SECS < 315_532_800, "the root epoch is below it") };
    }

    #[test]
    fn symlinks_out_of_the_tree_and_loops_are_not_followed() {
        let t = tempfile::tempdir().unwrap();
        let (tree, outside) = (t.path().join("tree"), t.path().join("outside"));
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("f"), b"f").unwrap();
        let before = secs_of(&outside.join("f"));
        std::os::unix::fs::symlink(&outside, tree.join("dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("f"), tree.join("file")).unwrap();
        std::os::unix::fs::symlink(&tree, tree.join("loop")).unwrap();

        pin_mtimes(&tree, FAT_EPOCH_SECS).unwrap();

        assert_eq!(secs_of(&tree), FAT_EPOCH_SECS);
        assert_eq!(secs_of(&outside.join("f")), before);
        assert_ne!(secs_of(&outside), FAT_EPOCH_SECS);
    }

    #[test]
    fn a_missing_path_is_an_io_error_naming_it() {
        let err = pin_mtimes(Path::new("/nonexistent/pin-target"), 1).expect_err("should fail");
        assert!(format!("{err}").contains("pin-target"), "{err}");
    }
}
