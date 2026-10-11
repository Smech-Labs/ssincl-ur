//! The hybrid ISO: the live shape's erofs, boot menu and initramfs in an
//! ISO9660 container that boots as a CD and from a stick, under UEFI and BIOS.
//!
//! The ISO9660 tree carries the root as `/live/root.erofs`, which live-init
//! finds by the volume id (`root=live:LABEL=`), and for BIOS isolinux with the
//! kernel and initrd beside it. UEFI boots a FAT image holding systemd-boot and
//! the seeded BLS entries: the El Torito EFI entry on a CD, and the same bytes
//! appended as a GPT `EF00` partition on a stick.

use std::path::{Path, PathBuf};

use crate::assemble::{stash_boot, staged_sd_boot, walk_boot, ESP_DIRS, SD_BOOT_DEST};
use crate::error::Error;
// run_pinned: xorriso derives its dates and UUIDs from SOURCE_DATE_EPOCH.
use crate::gpt::{self, run_pinned, ESP_VOLUME_ID};

/// Where the root image sits in the ISO9660 tree. live-init's default for
/// `ur.live.image=`, so the cmdline need not say it.
pub const ISO_ROOT_IMAGE: &str = "live/root.erofs";

/// The BIOS loader, from `syslinux/data` in the closure.
const SYSLINUX_DIR: &str = "usr/lib/syslinux/bios";
const ISOLINUX_FILES: [&str; 2] = ["isolinux.bin", "ldlinux.c32"];
const ISOHYBRID_MBR: &str = "isohdpfx.bin";

/// The EFI System Partition type GUID, as xorriso takes it for an appended
/// GPT partition.
const ESP_TYPE_GUID: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

use crate::mtime::{pin_mtimes, FAT_EPOCH_SECS};

/// Which firmware the medium boots under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Firmware {
    /// UEFI only: systemd-boot from the ESP.
    #[default]
    Uefi,
    /// UEFI and BIOS legacy. Implemented for an ISO only, where isolinux is
    /// the BIOS loader.
    Hybrid,
}

/// Everything [`assemble_iso`] needs.
pub struct IsoImage<'a> {
    pub out: &'a Path,
    pub staging: &'a Path,
    /// Scratch space for the ISO tree and the FAT image. Must not be inside
    /// `staging`, which is about to be imaged.
    pub work: &'a Path,
    pub firmware: Firmware,
    /// The ISO volume id, which the cmdline's `root=live:LABEL=` names.
    pub label: &'a str,
    pub esp_label: &'a str,
    pub compression: &'a str,
    /// How long isolinux's prompt waits. Zero boots at once.
    pub timeout_secs: u32,
}

/// The one boot entry the BIOS loader is given, read out of the seeded BLS
/// entries so both loaders boot the same kernel with the same cmdline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BootEntry {
    pub linux: PathBuf,
    pub initrd: Option<PathBuf>,
    pub options: String,
}

/// Assemble the ISO at `img.out`.
///
/// Same order as the live disk: the boot tree is stashed and the root imaged
/// first, then the boot pieces are laid out around it.
pub fn assemble_iso(img: &IsoImage) -> Result<(), Error> {
    let stash = stash_boot(img.staging, img.work)?;
    let tree = img.work.join("iso-tree");
    if tree.exists() {
        std::fs::remove_dir_all(&tree).map_err(|e| Error::io(&tree, e))?;
    }
    let root_image = tree.join(ISO_ROOT_IMAGE);
    mkdir(root_image.parent().unwrap_or(&tree))?;
    gpt::build_erofs_image(img.staging, &root_image, img.compression)?;

    let efi = img.work.join("efi.img");
    build_efi_image(&efi, img.staging, &stash, img.work, img.esp_label)?;

    let mbr = match img.firmware {
        Firmware::Uefi => None,
        Firmware::Hybrid => {
            let entry = boot_entry(&stash)?;
            Some(stage_isolinux(img.staging, &tree, &entry, img.timeout_secs)?)
        }
    };

    if img.out.exists() {
        std::fs::remove_file(img.out).map_err(|e| Error::io(img.out, e))?;
    }
    // The number, not a parse of the string: `unwrap_or(0)` would silently
    // pin the tree to a zero mtime, which is the one value ROOT_EPOCH_SECS
    // exists to avoid.
    pin_mtimes(&tree, crate::mtime::ROOT_EPOCH_SECS)?;
    let args = xorriso_args(img.out, &tree, &efi, img.label, mbr.as_deref());
    run_pinned("xorriso", &args)?;

    // The ISO holds the erofs now; a gigabyte of work directory is worth
    // reclaiming. The stash stays, as on the disk path.
    let _ = std::fs::remove_dir_all(&tree);
    let _ = std::fs::remove_file(&efi);
    Ok(())
}

/// A FAT image holding systemd-boot and the stashed boot tree, sized to them.
///
/// Not the disk ESP's FAT32 at `esp_mib`: El Torito wants the image small, and
/// the FAT32 cluster floor would force a quarter-gigabyte one. mkfs.fat picks
/// the FAT type from the size and declares it consistently, which is what
/// firmware checks.
///
/// Built from a pinned copy, in sorted order, with `--invariant`: mkfs.fat
/// otherwise dates the volume label from the clock, and mtools every entry it
/// creates. Two builds two seconds apart differed in exactly those bytes.
fn build_efi_image(
    out: &Path,
    staging: &Path,
    stash: &Path,
    work: &Path,
    label: &str,
) -> Result<(), Error> {
    let sd_boot = staged_sd_boot(staging, "an ISO")?;
    let root = fresh_dir(&work.join("efi-root"))?;
    for d in ESP_DIRS {
        mkdir(&root.join(d.trim_start_matches('/')))?;
    }
    copy(&sd_boot, &root.join(SD_BOOT_DEST.trim_start_matches('/')))?;
    copy_tree(stash, &root)?;
    pin_mtimes(&root, FAT_EPOCH_SECS)?;

    let bytes = efi_image_bytes(tree_bytes(&root)?);
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| Error::io(out, e))?;
    }
    run_pinned("mkfs.fat", &efi_mkfs_argv(out, label, bytes))?;

    let spec = out.display().to_string();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    walk_boot(&root, &root, &mut dirs, &mut files)?;
    dirs.sort();
    files.sort();
    let empty = fresh_dir(&work.join("efi-empty"))?;
    for d in &dirs {
        let (parent, name) = d.rsplit_once('/').unwrap_or(("", d));
        let one = empty.join(name);
        mkdir(&one)?;
        pin_mtimes(&one, FAT_EPOCH_SECS)?;
        gpt::fat_put(&spec, &one, &format!("{parent}/"))?;
        std::fs::remove_dir(&one).map_err(|e| Error::io(&one, e))?;
    }
    for (src, dest) in &files {
        gpt::fat_put(&spec, src, dest)?;
    }
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&empty);
    Ok(())
}

fn efi_mkfs_argv(out: &Path, label: &str, bytes: u64) -> [String; 8] {
    [
        "--invariant".into(),
        "-C".into(),
        "-n".into(),
        label.into(),
        "-i".into(),
        ESP_VOLUME_ID.into(),
        out.display().to_string(),
        (bytes / 1024).to_string(),
    ]
}

fn fresh_dir(dir: &Path) -> Result<PathBuf, Error> {
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    }
    mkdir(dir)?;
    Ok(dir.to_path_buf())
}

fn copy_tree(src: &Path, dest: &Path) -> Result<(), Error> {
    if !src.is_dir() {
        return Ok(());
    }
    for e in std::fs::read_dir(src).map_err(|e| Error::io(src, e))? {
        let path = e.map_err(|e| Error::io(src, e))?.path();
        let to = dest.join(path.file_name().unwrap_or_default());
        if path.is_dir() {
            mkdir(&to)?;
            copy_tree(&path, &to)?;
        } else {
            copy(&path, &to)?;
        }
    }
    Ok(())
}

/// Content plus a quarter and 2 MiB for the FAT's own structures, in whole
/// MiB.
fn efi_image_bytes(content: u64) -> u64 {
    gpt::align_up(content + content / 4 + 2 * gpt::ALIGN)
}

fn file_bytes(path: &Path) -> Result<u64, Error> {
    Ok(std::fs::metadata(path).map_err(|e| Error::io(path, e))?.len())
}

fn tree_bytes(dir: &Path) -> Result<u64, Error> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut total = 0;
    for e in std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))? {
        let path = e.map_err(|e| Error::io(dir, e))?.path();
        total += if path.is_dir() {
            tree_bytes(&path)?
        } else {
            file_bytes(&path)?
        };
    }
    Ok(total)
}

/// Runs of digits compare as numbers, so 7.10 sorts after 7.9.
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn chunks(s: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let (mut start, mut prev) = (0, None);
        for (i, c) in s.char_indices() {
            let digit = c.is_ascii_digit();
            if prev.is_some_and(|p| p != digit) {
                out.push(&s[start..i]);
                start = i;
            }
            prev = Some(digit);
        }
        out.push(&s[start..]);
        out
    }
    let number = |c: &str| c.bytes().all(|b| b.is_ascii_digit()) && !c.is_empty();
    for (x, y) in chunks(a).into_iter().zip(chunks(b)) {
        let o = if number(x) && number(y) {
            let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
            x.len().cmp(&y.len()).then_with(|| x.cmp(y))
        } else {
            x.cmp(y)
        };
        if o.is_ne() {
            return o;
        }
    }
    chunks(a).len().cmp(&chunks(b).len()).then_with(|| a.cmp(b))
}

/// The entry isolinux boots: the last BLS entry by version-aware name, which
/// for boot-manager's `<token>-<kver>` naming is the newest kernel.
pub(crate) fn boot_entry(boot: &Path) -> Result<BootEntry, Error> {
    let dir = boot.join("loader/entries");
    let mut confs: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect(),
        Err(_) => Vec::new(),
    };
    let stem = |p: &PathBuf| p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    confs.sort_by(|a, b| version_cmp(&stem(a), &stem(b)));
    let Some(conf) = confs.pop() else {
        return Err(Error::Layout(
            "a BIOS boot on an ISO takes its kernel from the seeded BLS entries, and there are \
             none; set [guest] seed_boot_entries"
                .into(),
        ));
    };
    let body = std::fs::read_to_string(&conf).map_err(|e| Error::io(&conf, e))?;
    let field = |key: &str| {
        body.lines().find_map(|l| {
            let (k, v) = l.split_once(char::is_whitespace)?;
            (k == key).then(|| v.trim().to_string())
        })
    };
    let on_esp = |p: String| boot.join(p.trim_start_matches('/'));
    let linux = field("linux").map(on_esp).ok_or_else(|| {
        Error::Layout(format!("{} names no linux", conf.display()))
    })?;
    Ok(BootEntry {
        linux,
        initrd: field("initrd").map(on_esp),
        options: field("options").unwrap_or_default(),
    })
}

/// isolinux's configuration: a plain prompt on VGA and the first serial port.
///
/// No menu module: its box drawing reaches a serial console as noise, and the
/// prompt reads the same on both.
pub(crate) fn isolinux_cfg(entry: &BootEntry, timeout_secs: u32) -> String {
    let initrd = if entry.initrd.is_some() {
        "initrd=/isolinux/initrd "
    } else {
        ""
    };
    let prompt = u32::from(timeout_secs > 0);
    format!(
        "SERIAL 0 115200\n\
         PROMPT {prompt}\n\
         TIMEOUT {}\n\
         DEFAULT live\n\
         LABEL live\n\
         \x20 KERNEL /isolinux/vmlinuz\n\
         \x20 APPEND {initrd}{}\n",
        timeout_secs * 10,
        entry.options
    )
}

/// Put isolinux, the kernel and the initrd in the ISO9660 tree, returning the
/// isohybrid MBR xorriso writes for a stick.
fn stage_isolinux(
    staging: &Path,
    tree: &Path,
    entry: &BootEntry,
    timeout_secs: u32,
) -> Result<PathBuf, Error> {
    let src = staging.join(SYSLINUX_DIR);
    let mbr = src.join(ISOHYBRID_MBR);
    for f in ISOLINUX_FILES.iter().chain([&ISOHYBRID_MBR]) {
        if !src.join(f).exists() {
            return Err(Error::Layout(format!(
                "firmware = hybrid boots BIOS through isolinux, and the staged closure has no \
                 /{SYSLINUX_DIR}/{f}; add syslinux/data to the composition"
            )));
        }
    }
    let dir = tree.join("isolinux");
    mkdir(&dir)?;
    for f in ISOLINUX_FILES {
        copy(&src.join(f), &dir.join(f))?;
    }
    copy(&entry.linux, &dir.join("vmlinuz"))?;
    if let Some(initrd) = &entry.initrd {
        copy(initrd, &dir.join("initrd"))?;
    }
    let cfg = dir.join("isolinux.cfg");
    std::fs::write(&cfg, isolinux_cfg(entry, timeout_secs)).map_err(|e| Error::io(&cfg, e))?;
    Ok(mbr)
}

/// xorriso's argv. UEFI always, through the FAT image appended as a GPT
/// partition and named as the El Torito EFI entry by its interval, so its
/// bytes are on the medium once. BIOS when `mbr` is given.
pub(crate) fn xorriso_args(
    out: &Path,
    tree: &Path,
    efi: &Path,
    label: &str,
    mbr: Option<&Path>,
) -> Vec<String> {
    let mut a: Vec<String> = [
        "-as",
        "mkisofs",
        "-iso-level",
        "3",
        "-rational-rock",
        "-joliet",
        "-joliet-long",
        "-full-iso9660-filenames",
        "-volid",
        label,
    ]
    .map(String::from)
    .to_vec();
    if let Some(mbr) = mbr {
        a.extend(
            [
                "-eltorito-boot",
                "isolinux/isolinux.bin",
                "-eltorito-catalog",
                "isolinux/boot.cat",
                "-no-emul-boot",
                "-boot-load-size",
                "4",
                "-boot-info-table",
                "-isohybrid-mbr",
            ]
            .map(String::from),
        );
        a.push(mbr.display().to_string());
        a.push("-eltorito-alt-boot".into());
    }
    a.extend(["-append_partition", "2", ESP_TYPE_GUID].map(String::from));
    a.push(efi.display().to_string());
    a.extend(
        [
            "-appended_part_as_gpt",
            "-e",
            "--interval:appended_partition_2:all::",
            "-no-emul-boot",
        ]
        .map(String::from),
    );
    if mbr.is_some() {
        a.push("-isohybrid-gpt-basdat".into());
    }
    a.push("-output".into());
    a.push(out.display().to_string());
    a.push(tree.display().to_string());
    a
}

fn mkdir(dir: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))
}

fn copy(src: &Path, dest: &Path) -> Result<(), Error> {
    std::fs::copy(src, dest).map(|_| ()).map_err(|e| Error::io(src, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "compose-disk-iso-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn write_entry(boot: &Path, name: &str, body: &str) {
        let dir = boot.join("loader/entries");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join(name), body).expect("write");
    }

    #[test]
    fn the_newest_entry_is_booted_with_its_paths_on_the_esp() {
        let boot = scratch("entry");
        write_entry(&boot, "tok-7.1.0.conf", "title a\nlinux /tok/7.1.0/linux\noptions old\n");
        write_entry(
            &boot,
            "tok-7.2.6.conf",
            "title b\nlinux   /tok/7.2.6/linux\ninitrd    /tok/7.2.6/initrd\noptions  root=live:LABEL=X ro\n",
        );
        let e = boot_entry(&boot).expect("entry");
        assert_eq!(e.linux, boot.join("tok/7.2.6/linux"));
        assert_eq!(e.initrd, Some(boot.join("tok/7.2.6/initrd")));
        assert_eq!(e.options, "root=live:LABEL=X ro");
        let _ = std::fs::remove_dir_all(&boot);
    }

    #[test]
    fn the_newest_entry_is_chosen_by_version_not_by_string() {
        for (older, newer) in [("7.9.0", "7.10.0"), ("7.10", "7.10.1"), ("6.19.9", "7.0.0")] {
            let boot = scratch("vercmp");
            write_entry(&boot, &format!("tok-{newer}.conf"), &format!("linux /tok/{newer}/linux\n"));
            write_entry(&boot, &format!("tok-{older}.conf"), &format!("linux /tok/{older}/linux\n"));
            let e = boot_entry(&boot).expect("entry");
            assert_eq!(e.linux, boot.join(format!("tok/{newer}/linux")), "{older} vs {newer}");
            let _ = std::fs::remove_dir_all(&boot);
        }
    }

    #[test]
    fn an_entry_without_an_initrd_boots_without_one() {
        let boot = scratch("noinitrd");
        write_entry(&boot, "a.conf", "linux /k\noptions x\n");
        let e = boot_entry(&boot).expect("entry");
        assert_eq!(e.initrd, None);
        assert!(!isolinux_cfg(&e, 5).contains("initrd="));
        let _ = std::fs::remove_dir_all(&boot);
    }

    #[test]
    fn no_seeded_entries_is_refused_by_naming_the_setting() {
        let boot = scratch("none");
        let r = boot_entry(&boot);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("seed_boot_entries")), "{r:?}");
        let _ = std::fs::remove_dir_all(&boot);
    }

    #[test]
    fn an_entry_naming_no_kernel_is_refused() {
        let boot = scratch("nolinux");
        write_entry(&boot, "a.conf", "title t\noptions x\n");
        assert!(matches!(boot_entry(&boot), Err(Error::Layout(m)) if m.contains("no linux")));
        let _ = std::fs::remove_dir_all(&boot);
    }

    #[test]
    fn isolinux_prompts_on_serial_and_passes_the_entrys_cmdline() {
        let e = BootEntry {
            linux: "/k".into(),
            initrd: Some("/i".into()),
            options: "root=live:LABEL=UR_LIVE ro console=tty0".into(),
        };
        let cfg = isolinux_cfg(&e, 5);
        assert!(cfg.starts_with("SERIAL 0 115200\n"));
        assert!(cfg.contains("PROMPT 1\nTIMEOUT 50\n"));
        assert!(cfg.contains(
            "  APPEND initrd=/isolinux/initrd root=live:LABEL=UR_LIVE ro console=tty0\n"
        ));
        assert!(!cfg.contains("UI "), "no menu module: {cfg}");
    }

    #[test]
    fn a_zero_timeout_boots_without_prompting() {
        let e = BootEntry {
            linux: "/k".into(),
            initrd: None,
            options: String::new(),
        };
        assert!(isolinux_cfg(&e, 0).contains("PROMPT 0\nTIMEOUT 0\n"));
    }

    #[test]
    fn uefi_only_appends_the_esp_and_writes_no_bios_boot() {
        let a = xorriso_args(
            Path::new("/o.iso"),
            Path::new("/t"),
            Path::new("/efi.img"),
            "UR_LIVE",
            None,
        );
        let s = a.join(" ");
        assert!(s.contains("-volid UR_LIVE"));
        assert!(s.contains(&format!("-append_partition 2 {ESP_TYPE_GUID} /efi.img")));
        assert!(s.contains("-e --interval:appended_partition_2:all:: -no-emul-boot"));
        assert!(!s.contains("isolinux"));
        assert!(!s.contains("-eltorito-alt-boot"));
        assert_eq!(a[a.len() - 3..], ["-output", "/o.iso", "/t"]);
    }

    #[test]
    fn hybrid_puts_isolinux_first_and_efi_as_the_alternate() {
        let a = xorriso_args(
            Path::new("/o.iso"),
            Path::new("/t"),
            Path::new("/efi.img"),
            "UR_LIVE",
            Some(Path::new("/mbr.bin")),
        );
        let s = a.join(" ");
        let bios = s.find("-eltorito-boot isolinux/isolinux.bin").expect("bios entry");
        let alt = s.find("-eltorito-alt-boot").expect("alt");
        let efi = s.find("-e --interval").expect("efi entry");
        assert!(bios < alt && alt < efi, "{s}");
        assert!(s.contains("-isohybrid-mbr /mbr.bin"));
        assert!(s.contains("-isohybrid-gpt-basdat"));
    }

    #[test]
    fn the_efi_image_leaves_room_and_is_whole_mib() {
        let b = efi_image_bytes(17 * 1024 * 1024 + 5);
        assert_eq!(b % gpt::ALIGN, 0);
        assert!(b >= 17 * 1024 * 1024 * 5 / 4 + 2 * gpt::ALIGN);
    }

    #[test]
    fn a_missing_syslinux_names_the_package() {
        let s = scratch("nosyslinux");
        let e = BootEntry {
            linux: s.join("k"),
            initrd: None,
            options: String::new(),
        };
        let r = stage_isolinux(&s.join("staging"), &s.join("tree"), &e, 5);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("syslinux/data")), "{r:?}");
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn a_missing_systemd_boot_is_refused() {
        let s = scratch("nosdboot");
        let r = build_efi_image(&s.join("efi.img"), &s, &s.join("stash"), &s.join("work"), "ESP");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("systemd-boot")), "{r:?}");
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn the_efi_image_is_sized_in_kib_and_carries_the_esp_volume_id() {
        assert_eq!(
            efi_mkfs_argv(Path::new("/w/efi.img"), "ESP", 3 * gpt::ALIGN),
            ["--invariant", "-C", "-n", "ESP", "-i", ESP_VOLUME_ID, "/w/efi.img", "3072"]
                .map(String::from)
        );
    }

    #[test]
    fn the_efi_image_is_content_plus_a_quarter_plus_two_mib() {
        assert_eq!(efi_image_bytes(4 * gpt::ALIGN), 7 * gpt::ALIGN);
        assert_eq!(efi_image_bytes(4 * gpt::ALIGN + 3), 8 * gpt::ALIGN);
        assert_eq!(efi_image_bytes(0), 2 * gpt::ALIGN);
    }

    #[test]
    fn a_tree_is_measured_and_copied_whole() {
        let s = scratch("tree");
        let src = s.join("src");
        std::fs::create_dir_all(src.join("a/b")).expect("mkdir");
        std::fs::write(src.join("top"), b"123").expect("write");
        std::fs::write(src.join("a/b/deep"), b"12345").expect("write");
        assert_eq!(tree_bytes(&src).expect("bytes"), 8);
        assert_eq!(tree_bytes(&src.join("top")).expect("file"), 0);
        assert_eq!(file_bytes(&src.join("a/b/deep")).expect("file"), 5);
        let dest = fresh_dir(&s.join("dest")).expect("fresh");
        assert_eq!(dest, s.join("dest"));
        copy_tree(&src, &dest).expect("copy");
        assert_eq!(std::fs::read(dest.join("a/b/deep")).expect("deep"), b"12345");
        assert_eq!(tree_bytes(&dest).expect("bytes"), 8);
        copy_tree(&src.join("top"), &s.join("never")).expect("a file copies nothing");
        assert!(!s.join("never").exists());
        let again = fresh_dir(&dest).expect("fresh again");
        assert_eq!(std::fs::read_dir(&again).expect("read").count(), 0);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn only_digit_runs_compare_as_numbers() {
        use std::cmp::Ordering::*;
        assert_eq!(version_cmp("ab", "b"), Less);
        assert_eq!(version_cmp("10", "a"), Less);
        assert_eq!(version_cmp("tok-7.10", "tok-7.9"), Greater);
        assert_eq!(version_cmp("007", "7"), Less);
    }

    #[test]
    fn an_iso_without_systemd_boot_fails_before_xorriso() {
        let s = scratch("noboot");
        let staging = s.join("staging");
        std::fs::create_dir_all(staging.join("usr")).expect("mkdir");
        let img = IsoImage {
            out: &s.join("out.iso"),
            staging: &staging,
            work: &s.join("work"),
            firmware: Firmware::Uefi,
            label: "UR_LIVE",
            esp_label: "ESP",
            compression: "lz4",
            timeout_secs: 0,
        };
        assert!(assemble_iso(&img).is_err());
        assert!(!s.join("out.iso").exists());
        let _ = std::fs::remove_dir_all(&s);
    }
}
