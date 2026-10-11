//! Turning a staged tree into a disk image.
//!
//! The staging tree is a plain FHS root by the time this runs: the closure is
//! extracted, the triggers are prebaked, and whatever guest configuration the
//! caller wanted is in place. What is left is mechanical -- lay out the
//! partitions, format them, move `/boot` onto the ESP, and write the root
//! filesystem in place.
//!
//! One ordering rule is load-bearing and easy to get backwards. The ESP mounts
//! over `/boot` in the booted system, so anything still in `<staging>/boot`
//! when the root filesystem is built is baked into the ext4 *and permanently
//! shadowed* -- invisible, unreachable, and 16 MiB of it a kernel. `/boot` is
//! therefore mirrored to the ESP and then cleared before the root image is
//! built, never after.
//!
//! Lifted from `tests/live_vm_disk.rs`, which proved the sequence against real
//! images before it was API.

use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::gpt::{self, GptLayout};
use crate::guest::RootShape;
use crate::{Bootloader, DiskSize};

/// Directories systemd-boot and boot-manager expect to find on the ESP.
/// boot-manager writes loader.conf and the per-kernel entries into them.
pub(crate) const ESP_DIRS: [&str; 4] = ["/EFI", "/EFI/BOOT", "/loader", "/loader/entries"];

/// Where sd-boot lives in a staged tree, and where it has to land on the ESP
/// for the firmware's fallback path to find it.
pub(crate) const SD_BOOT_SRC: &str = "usr/lib/systemd/boot/efi/systemd-bootx64.efi";
pub(crate) const SD_BOOT_DEST: &str = "/EFI/BOOT/BOOTX64.EFI";

/// Mirror `<staging>/boot` onto the ESP, then clear it.
///
/// Returns how many files were copied. Clearing is not tidiness: see the
/// module note on shadowing.
pub fn copy_boot_to_esp(
    raw: &Path,
    layout: &GptLayout,
    staging: &Path,
    work: &Path,
) -> Result<usize, Error> {
    let boot = staging.join("boot");
    if !boot.is_dir() {
        return Ok(0);
    }
    let n = copy_tree_to_esp(raw, layout, &boot, work)?;

    std::fs::remove_dir_all(&boot).map_err(|source| Error::Io {
        path: boot.clone(),
        source,
    })?;
    std::fs::create_dir(&boot).map_err(|source| Error::Io {
        path: boot.clone(),
        source,
    })?;

    Ok(n)
}

/// Copy everything under `tree` onto the ESP, preserving structure.
///
/// Split out from [`copy_boot_to_esp`] because the read-only shape cannot
/// clear `/boot` and copy it in one step: the ESP does not exist yet when the
/// boot tree has to leave the staging directory, since the image is sized to
/// an erofs that must be built without a kernel in it.
/// `work` is scratch for the pinned-directory trick and must not be inside
/// the tree being imaged: a stray directory left in `staging` would be baked
/// into the root filesystem.
pub fn copy_tree_to_esp(
    raw: &Path,
    layout: &GptLayout,
    tree: &Path,
    work: &Path,
) -> Result<usize, Error> {
    if !tree.is_dir() {
        return Ok(0);
    }
    // Pinned before the walk, so every entry mcopy reads has the same date.
    // Without this the ESP carries the wall clock and two composes of one
    // closure differ -- measured on live-usb, 2026-09-21.
    crate::mtime::pin_mtimes(tree, crate::mtime::FAT_EPOCH_SECS)?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    walk_boot(tree, tree, &mut dirs, &mut files)?;

    // Parents before children: mtools does not create intermediates.
    dirs.sort();
    // /EFI and /loader already exist from the initial ESP seeding, which is
    // success rather than a clash, so a failure here is a real one --
    // discarding it was how a wedged mmd stayed invisible.
    for d in &dirs {
        gpt::esp_mkdir_pinned(raw, layout, work, &[d.as_str()])?;
    }

    files.sort();
    for (src, dest) in &files {
        gpt::esp_put_pinned(raw, layout, src, dest)?;
    }
    Ok(files.len())
}

/// Collect every directory and file under `dir`, as ESP-rooted paths.
pub(crate) fn walk_boot(
    root: &Path,
    dir: &Path,
    dirs: &mut Vec<String>,
    files: &mut Vec<(PathBuf, String)>,
) -> Result<(), Error> {
    let entries = std::fs::read_dir(dir).map_err(|source| Error::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for ent in entries.flatten() {
        let path = ent.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel = format!("/{}", rel.display());
        let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            dirs.push(rel);
            walk_boot(root, &path, dirs, files)?;
        } else {
            files.push((path, rel));
        }
    }
    Ok(())
}

/// Everything [`assemble_raw`] needs. A struct for the same reason
/// [`LiveImage`] is one: the positional form was already at six arguments,
/// three of them strings.
pub struct WritableImage<'a> {
    pub raw: &'a Path,
    pub layout: &'a GptLayout,
    pub staging: &'a Path,
    /// Scratch for the shapes whose mkfs cannot write at an offset. Must not
    /// be inside `staging`, which is about to be imaged.
    pub work: &'a Path,
    pub bootloader: Bootloader,
    pub esp_label: &'a str,
    pub root_label: &'a str,
    /// Which writable root to build. [`RootShape::ReadOnlyErofs`] is refused:
    /// that shape sizes its partition to the filesystem rather than the other
    /// way round, so it cannot take a layout it did not produce.
    pub root: RootShape,
}

/// Lay out, format and fill a raw disk image from a staged tree.
///
/// The steps in order: create the backing file, write the GPT, format the ESP,
/// mirror `/boot` onto it, then build the root filesystem into its partition.
pub fn assemble_raw(img: &WritableImage) -> Result<(), Error> {
    if !img.root.is_writable() {
        return Err(Error::Layout(format!(
            "assemble_raw builds a writable root and was given {:?}; \
             the read-only shape goes through assemble_live_raw",
            img.root
        )));
    }
    gpt::create_raw(img.raw, img.layout)?;
    gpt::partition(img.raw, img.layout)?;
    gpt::format_esp(img.raw, img.layout, img.esp_label)?;
    gpt::esp_mkdir_pinned(img.raw, img.layout, img.work, &ESP_DIRS)?;
    install_bootloader(img.raw, img.layout, img.staging, img.bootloader)?;
    copy_boot_to_esp(img.raw, img.layout, img.staging, img.work)?;
    build_root(img)
}

/// Put the root filesystem in the root partition.
///
/// ext4 is written straight into the image at its offset, which is what
/// `mke2fs -E offset=` is for. Neither mkfs.xfs nor mkfs.btrfs has an
/// equivalent, so those two go through an intermediate the size of the root
/// partition -- sparse, and removed as soon as it is placed.
fn build_root(img: &WritableImage) -> Result<(), Error> {
    match img.root {
        RootShape::WritableExt4 => {
            gpt::build_root_ext4(img.raw, img.layout, img.staging, img.root_label)
        }
        RootShape::WritableXfs => place_standalone(img, |out, bytes| {
            gpt::build_xfs_image(img.staging, out, bytes, img.root_label)
        }),
        RootShape::WritableBtrfs => place_standalone(img, |out, bytes| {
            gpt::build_btrfs_image(img.staging, out, bytes, img.root_label)
        }),
        RootShape::ReadOnlyErofs | RootShape::LiveIso => {
            Err(Error::Unimplemented("erofs root through assemble_raw"))
        }
    }
}

fn place_standalone(
    img: &WritableImage,
    build: impl FnOnce(&Path, u64) -> Result<(), Error>,
) -> Result<(), Error> {
    std::fs::create_dir_all(img.work).map_err(|source| Error::Io {
        path: img.work.to_path_buf(),
        source,
    })?;
    let out = img.work.join("root.fs");
    let built = build(&out, img.layout.root_len())
        .and_then(|()| gpt::place_root_image(img.raw, img.layout, &out));
    let _ = std::fs::remove_file(&out);
    built
}

/// Filesystem label for the persistence partition. Nothing resolves it by
/// label -- live-init goes by PARTUUID, because an initramfs has no udev --
/// but a labelled volume is what an operator sees when the stick is plugged
/// into another machine.
pub const PERSIST_LABEL: &str = "persist";

/// Add an initrd to every BLS entry in `boot`, copying `initramfs` in beside
/// each entry's kernel. Returns how many entries were amended.
///
/// boot-manager would normally do this through its host initrd tier, but it
/// refuses that tier under `--offline`: the compose pass extracts only
/// vmlinuz, so a generator would find an empty module tree. That is a sound
/// refusal in general and an unnecessary one for a template that reads no
/// modules, and not a distinction boot-manager can make from outside. So the
/// compose pass asks for no initrd and this fills it in.
///
/// The destination is derived from each entry's own `linux` line rather than
/// rebuilt from the machine-id and the kernel version. Those are the same
/// thing until boot-manager changes its layout, and then only one of the two
/// would follow.
pub fn attach_initrd(boot: &Path, initramfs: &Path) -> Result<usize, Error> {
    let entries = boot.join("loader/entries");
    if !entries.is_dir() {
        return Ok(0);
    }
    let mut amended = 0;
    let mut dir: Vec<PathBuf> = std::fs::read_dir(&entries)
        .map_err(|source| Error::Io {
            path: entries.clone(),
            source,
        })?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "conf"))
        .collect();
    dir.sort();

    for conf in dir {
        let body = std::fs::read_to_string(&conf).map_err(|source| Error::Io {
            path: conf.clone(),
            source,
        })?;
        if body.lines().any(|l| l.starts_with("initrd")) {
            continue;
        }
        let Some(kernel) = body
            .lines()
            .find_map(|l| l.strip_prefix("linux").map(str::trim))
        else {
            continue;
        };
        // The BLS path is ESP-absolute; the file lands beside the kernel.
        let rel = kernel.trim_start_matches('/');
        let dest = boot.join(rel).with_file_name("initrd");
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|source| Error::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        std::fs::copy(initramfs, &dest).map_err(|source| Error::Io {
            path: dest.clone(),
            source,
        })?;
        let esp_path = format!("/{}", rel.rsplit_once('/').map_or("initrd", |(d, _)| d));
        let line = format!("initrd    {esp_path}/initrd\n");
        let mut out = body;
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line);
        std::fs::write(&conf, out).map_err(|source| Error::Io {
            path: conf.clone(),
            source,
        })?;
        amended += 1;
    }
    Ok(amended)
}

/// Everything [`assemble_live_raw`] needs. A struct rather than nine
/// positional arguments, four of which are sizes.
pub struct LiveImage<'a> {
    pub raw: &'a Path,
    pub staging: &'a Path,
    /// Scratch space for the intermediate erofs and the stashed boot tree.
    /// Must not be inside `staging`, which is about to be imaged.
    pub work: &'a Path,
    pub bootloader: Bootloader,
    pub size: DiskSize,
    pub esp_bytes: u64,
    pub seed_bytes: u64,
    pub esp_label: &'a str,
    pub compression: &'a str,
}

/// Assemble the read-only-root image, returning the layout it resolved to.
///
/// The ordering differs from [`assemble_raw`] in one structural way: there,
/// the partitions are cut first and the root filesystem is built to fill the
/// one it is given. Here the root filesystem is built first, because a
/// compressed erofs is whatever size the closure makes it, and the partition
/// is then cut to fit -- so no layout exists until the erofs does, which is
/// also what makes [`DiskSize::Smallest`] meaningful for this shape and not
/// for the other.
///
/// That forces the boot tree out of the staging directory before the ESP it
/// belongs on has been formatted. It is set aside rather than copied, for the
/// reason in the module note: a kernel left in `<staging>/boot` is baked into
/// the root image and then permanently shadowed by the ESP mount.
pub fn assemble_live_raw(img: &LiveImage) -> Result<GptLayout, Error> {
    let stash = stash_boot(img.staging, img.work)?;

    let erofs = img.work.join("root.erofs");
    let built = gpt::build_erofs_image(img.staging, &erofs, img.compression)?;
    let root_bytes = gpt::align_up(built);

    let persist_bytes = GptLayout::DEFAULT_PERSIST_BYTES;
    let total = match img.size {
        DiskSize::Smallest => {
            GptLayout::minimum_total(img.esp_bytes, img.seed_bytes, root_bytes, persist_bytes)
        }
        DiskSize::Bytes(n) => n,
    };
    let layout = GptLayout::new_with_persist(
        total,
        img.esp_bytes,
        img.seed_bytes,
        root_bytes,
        persist_bytes,
    )?;

    gpt::create_raw(img.raw, &layout)?;
    gpt::partition(img.raw, &layout)?;
    gpt::format_esp(img.raw, &layout, img.esp_label)?;
    gpt::esp_mkdir_pinned(img.raw, &layout, img.work, &ESP_DIRS)?;
    install_bootloader(img.raw, &layout, img.staging, img.bootloader)?;
    copy_tree_to_esp(img.raw, &layout, &stash, img.work)?;
    gpt::place_root_image(img.raw, &layout, &erofs)?;
    gpt::format_persist(img.raw, &layout, PERSIST_LABEL)?;

    // The erofs is now in the image twice over; a gigabyte of work directory
    // is worth reclaiming. The stash stays -- it is small, and it is what
    // shows which kernel went on the ESP if the image turns out not to boot.
    let _ = std::fs::remove_file(&erofs);
    Ok(layout)
}

/// Move `<staging>/boot` to `<work>/boot-stash`, leaving an empty `/boot`
/// behind, and return the stash.
///
/// For the shapes whose root is imaged before the ESP exists: the boot tree
/// has to be out of the staging directory first, and set aside rather than
/// copied, or the kernel is baked into the root image as well and then
/// permanently shadowed by the ESP mount.
pub(crate) fn stash_boot(staging: &Path, work: &Path) -> Result<PathBuf, Error> {
    let boot = staging.join("boot");
    let stash = work.join("boot-stash");
    if stash.exists() {
        std::fs::remove_dir_all(&stash).map_err(|e| Error::io(&stash, e))?;
    }
    if boot.is_dir() {
        std::fs::create_dir_all(work).map_err(|e| Error::io(work, e))?;
        std::fs::rename(&boot, &stash).map_err(|e| Error::io(&boot, e))?;
        std::fs::create_dir(&boot).map_err(|e| Error::io(&boot, e))?;
    }
    Ok(stash)
}

/// Create the menu's directories and put systemd-boot on an ESP mounted at
/// `esp`: the device-install counterpart of the initial ESP seeding plus
/// [`install_bootloader`].
pub(crate) fn install_bootloader_into(
    esp: &Path,
    staging: &Path,
    bootloader: Bootloader,
) -> Result<(), Error> {
    if bootloader == Bootloader::Grub {
        return Err(Error::Unimplemented("Bootloader::Grub"));
    }
    let src = staged_sd_boot(staging, "an installed disk")?;
    for dir in ESP_DIRS {
        let d = esp.join(dir.trim_start_matches('/'));
        std::fs::create_dir_all(&d).map_err(|e| Error::io(&d, e))?;
    }
    let dest = esp.join(SD_BOOT_DEST.trim_start_matches('/'));
    std::fs::copy(&src, &dest).map_err(|e| Error::io(&dest, e))?;
    Ok(())
}

/// Put systemd-boot on the ESP.
///
/// A staged tree without it is an error: the image would compose cleanly and
/// then not boot under UEFI, which only a boot test would notice.
pub fn install_bootloader(
    raw: &Path,
    layout: &GptLayout,
    staging: &Path,
    bootloader: Bootloader,
) -> Result<(), Error> {
    match bootloader {
        Bootloader::SystemdBoot => {}
        // Tracked in the spec, not MVP. Refused by name rather than silently
        // producing an image with no bootloader on it.
        Bootloader::Grub => return Err(Error::Unimplemented("Bootloader::Grub")),
    }
    let src = staged_sd_boot(staging, "a disk image")?;
    gpt::esp_put_pinned(raw, layout, &src, SD_BOOT_DEST)?;
    Ok(())
}

/// The staged sd-boot binary, or the error naming what `what` lacks.
pub(crate) fn staged_sd_boot(staging: &Path, what: &str) -> Result<PathBuf, Error> {
    let src = staging.join(SD_BOOT_SRC);
    if !src.exists() {
        return Err(Error::Layout(format!(
            "{what} boots UEFI through systemd-boot, and the staged closure has no {SD_BOOT_SRC} \
             (is systemd/boot in the package set?)"
        )));
    }
    Ok(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!(
                "compose-disk-assemble-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).expect("scratch");
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn walk_reports_esp_rooted_paths_parents_included() {
        let s = Scratch::new("walk");
        let boot = s.0.join("boot");
        std::fs::create_dir_all(boot.join("EFI/BOOT")).expect("mkdir");
        std::fs::write(boot.join("EFI/BOOT/BOOTX64.EFI"), b"x").expect("write");
        std::fs::write(boot.join("loader.conf"), b"y").expect("write");

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        walk_boot(&boot, &boot, &mut dirs, &mut files).expect("walk");
        dirs.sort();
        files.sort();

        assert_eq!(dirs, vec!["/EFI".to_string(), "/EFI/BOOT".to_string()]);
        let dests: Vec<&str> = files.iter().map(|(_, d)| d.as_str()).collect();
        assert_eq!(dests, vec!["/EFI/BOOT/BOOTX64.EFI", "/loader.conf"]);
    }

    /// Sorting is what puts parents before children, since mtools will not
    /// create intermediates. Assert the property rather than the sort call.
    #[test]
    fn sorted_dirs_place_every_parent_before_its_children() {
        let s = Scratch::new("order");
        let boot = s.0.join("boot");
        std::fs::create_dir_all(boot.join("a/b/c")).expect("mkdir");
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        walk_boot(&boot, &boot, &mut dirs, &mut files).expect("walk");
        dirs.sort();
        for (i, d) in dirs.iter().enumerate() {
            if let Some((parent, _)) = d.rsplit_once('/') {
                if !parent.is_empty() {
                    assert!(
                        dirs[..i].iter().any(|p| p == parent),
                        "{d} precedes its parent {parent} in {dirs:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn grub_is_refused_by_name_rather_than_silently_skipped() {
        let s = Scratch::new("grub");
        let layout = GptLayout::new(64 * 1024 * 1024, 16 * 1024 * 1024).expect("layout");
        let r = install_bootloader(&s.0.join("disk.raw"), &layout, &s.0, Bootloader::Grub);
        assert!(matches!(&r, Err(Error::Unimplemented(w)) if w.contains("Grub")), "{r:?}");
    }

    /// The image would compose and then not boot; refuse it at compose time.
    #[test]
    fn a_tree_without_sd_boot_is_refused() {
        let s = Scratch::new("nosdboot");
        let layout = GptLayout::new(64 * 1024 * 1024, 16 * 1024 * 1024).expect("layout");
        let r = install_bootloader(&s.0.join("disk.raw"), &layout, &s.0, Bootloader::SystemdBoot);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains(SD_BOOT_SRC)), "{r:?}");
        let r = install_bootloader_into(&s.0.join("esp"), &s.0, Bootloader::SystemdBoot);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("installed disk")), "{r:?}");
        assert!(!s.0.join("esp").exists(), "nothing laid out before the refusal");
    }

    fn entry(boot: &Path, name: &str, body: &str) -> PathBuf {
        let dir = boot.join("loader/entries");
        std::fs::create_dir_all(&dir).expect("entries");
        std::fs::write(dir.join(name), body).expect("entry");
        dir.join(name)
    }

    #[test]
    fn attach_initrd_amends_only_entries_without_one_beside_their_kernel() {
        let s = Scratch::new("attach");
        let boot = s.0.join("boot");
        let init = s.0.join("initramfs.img");
        std::fs::write(&init, b"cpio").expect("initramfs");
        let a = entry(&boot, "tok-7.1.conf", "title a\nlinux /tok/7.1/linux\noptions ro");
        let b = entry(&boot, "tok-7.2.conf", "title b\nlinux /tok/7.2/linux\n");
        let has = "title c\nlinux /tok/7.0/linux\ninitrd /tok/7.0/initrd\n";
        let c = entry(&boot, "tok-7.0.conf", has);
        let none = entry(&boot, "nolinux.conf", "title d\n");
        entry(&boot, "readme.txt", "linux /x\n");

        assert_eq!(attach_initrd(&boot, &init).expect("attach"), 2);

        let read = |p: &Path| std::fs::read_to_string(p).expect("read");
        let amended = "title a\nlinux /tok/7.1/linux\noptions ro\ninitrd    /tok/7.1/initrd\n";
        assert_eq!(read(&a), amended);
        assert_eq!(read(&b), "title b\nlinux /tok/7.2/linux\ninitrd    /tok/7.2/initrd\n");
        assert_eq!(read(&c), has);
        assert_eq!(read(&none), "title d\n");
        assert_eq!(std::fs::read(boot.join("tok/7.1/initrd")).expect("copied"), b"cpio");
        assert!(boot.join("tok/7.2/initrd").is_file());
        assert!(!boot.join("tok/7.0/initrd").exists());
        assert_eq!(attach_initrd(&boot, &init).expect("again"), 0, "idempotent");
    }

    #[test]
    fn attach_initrd_with_no_entries_amends_nothing() {
        let s = Scratch::new("attachnone");
        assert_eq!(attach_initrd(&s.0.join("boot"), &s.0.join("x")).expect("attach"), 0);
    }

    #[test]
    fn stash_boot_moves_the_tree_aside_and_leaves_an_empty_boot() {
        let s = Scratch::new("stash");
        let (staging, work) = (s.0.join("staging"), s.0.join("work"));
        std::fs::create_dir_all(staging.join("boot/EFI")).expect("mkdir");
        std::fs::write(staging.join("boot/EFI/k"), b"k").expect("write");
        std::fs::create_dir_all(work.join("boot-stash/stale")).expect("stale");

        let stash = stash_boot(&staging, &work).expect("stash");

        assert_eq!(stash, work.join("boot-stash"));
        assert_eq!(std::fs::read(stash.join("EFI/k")).expect("moved"), b"k");
        assert!(!stash.join("stale").exists());
        assert_eq!(std::fs::read_dir(staging.join("boot")).expect("boot").count(), 0);
    }

    /// A tree with no /boot is not an error: not every staged tree has one.
    #[test]
    fn a_staging_tree_without_boot_copies_nothing() {
        let s = Scratch::new("noboot");
        let layout = GptLayout::new(64 * 1024 * 1024, 16 * 1024 * 1024).expect("layout");
        let raw = s.0.join("disk.raw");
        assert_eq!(
            copy_boot_to_esp(&raw, &layout, &s.0, &s.0.join("work")).expect("copy"),
            0,
            "no /boot means nothing to mirror"
        );
    }

    #[test]
    fn the_boot_tree_is_mirrored_onto_the_esp_and_cleared() {
        let s = Scratch::new("mirror");
        let Some((raw, l)) = gpt::fat_test_disk(&s.0) else { return };
        let (staging, work) = (s.0.join("staging"), s.0.join("work"));
        assert_eq!(copy_boot_to_esp(&raw, &l, &staging, &work).expect("no boot"), 0);
        std::fs::create_dir_all(staging.join("boot/EFI/LINUX")).expect("mkdir");
        std::fs::write(staging.join("boot/EFI/LINUX/K.EFI"), b"k").expect("write");
        std::fs::write(staging.join("boot/LOADER.CNF"), b"l").expect("write");
        assert_eq!(copy_boot_to_esp(&raw, &l, &staging, &work).expect("mirror"), 2);
        assert_eq!(std::fs::read_dir(staging.join("boot")).expect("boot").count(), 0);
        let listing = gpt::esp_list(&raw, &l).expect("list");
        for name in ["Directory for ::/EFI/LINUX", "K        EFI", "LOADER   CNF"] {
            assert!(listing.contains(name), "{name} missing from {listing}");
        }
    }

    #[test]
    fn a_tree_that_is_not_there_copies_nothing() {
        let s = Scratch::new("notree");
        let l = GptLayout::new(64 * gpt::ALIGN, 16 * gpt::ALIGN).expect("layout");
        let n = copy_tree_to_esp(&s.0.join("d.raw"), &l, &s.0.join("absent"), &s.0.join("w"));
        assert_eq!(n.expect("absent tree"), 0);
    }

    fn writable<'a>(raw: &'a Path, layout: &'a GptLayout, root: RootShape) -> WritableImage<'a> {
        let dir = raw.parent().expect("parent");
        WritableImage {
            raw,
            layout,
            staging: dir,
            work: dir,
            bootloader: Bootloader::SystemdBoot,
            esp_label: "ESP",
            root_label: "ur-root",
            root,
        }
    }

    #[test]
    fn assemble_raw_takes_a_writable_root_only() {
        let s = Scratch::new("rawshape");
        let l = GptLayout::new(1024 * gpt::ALIGN, 512 * gpt::ALIGN).expect("layout");
        let raw = s.0.join("no-such-dir/d.raw");
        let r = assemble_raw(&writable(&raw, &l, RootShape::ReadOnlyErofs));
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("assemble_live_raw")), "{r:?}");
        let r = assemble_raw(&writable(&raw, &l, RootShape::WritableExt4));
        assert!(r.is_err() && !matches!(&r, Err(Error::Layout(_))), "{r:?}");
        let r = build_root(&writable(&raw, &l, RootShape::ReadOnlyErofs));
        assert!(matches!(&r, Err(Error::Unimplemented(_))), "{r:?}");
        assert!(build_root(&writable(&raw, &l, RootShape::WritableExt4)).is_err());
    }

    #[test]
    fn a_standalone_root_is_built_and_placed_into_its_partition() {
        if std::process::Command::new("mkfs.btrfs").arg("--version").output().is_err() {
            eprintln!("skip: mkfs.btrfs not present");
            return;
        }
        let s = Scratch::new("standalone");
        let staging = s.0.join("staging");
        std::fs::create_dir_all(staging.join("usr")).expect("mkdir");
        let l = GptLayout::new(146 * gpt::ALIGN, 16 * gpt::ALIGN).expect("layout");
        let raw = s.0.join("d.raw");
        gpt::create_raw(&raw, &l).expect("raw");
        let work = s.0.join("work");
        let img = WritableImage {
            staging: &staging,
            work: &work,
            ..writable(&raw, &l, RootShape::WritableBtrfs)
        };
        build_root(&img).expect("btrfs root");
        let bytes = std::fs::read(&raw).expect("read");
        let magic = (l.root_offset() + 0x10040) as usize;
        assert_eq!(&bytes[magic..magic + 8], b"_BHRfS_M");
        assert!(!s.0.join("work/root.fs").exists());
    }
}
