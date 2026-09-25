//! A writable root with `initrd = dracut`, seeded by a real boot-manager.
//!
//! Needs a boot-manager that generates initrds offline (`update --sysroot`),
//! named by BOOT_MANAGER_BIN, and erofs-utils to build the kernel image. The
//! dracut is a stand-in placed where the template looks for the target's own,
//! so what is checked is the wiring between the two: the argv boot-manager
//! hands dracut, the entry it writes, and the cache the guest will reuse.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_disk::{apply_guest_config, seed_boot_entries, GuestConfig, Initrd, DRACUT_TEMPLATE};

const KVER: &str = "7.2.6-stable";

fn boot_manager() -> Option<PathBuf> {
    let bin = PathBuf::from(std::env::var_os("BOOT_MANAGER_BIN")?);
    let help = Command::new(&bin).arg("--help").output().ok()?;
    String::from_utf8_lossy(&help.stderr)
        .contains("--sysroot")
        .then_some(bin)
}

fn have_erofs_tools() -> bool {
    Command::new("mkfs.erofs").arg("--help").output().is_ok()
}

fn stage_kernel(staging: &Path, scratch: &Path) {
    let src = scratch.join("kernel");
    let modules = src.join("lib/modules").join(KVER);
    std::fs::create_dir_all(modules.join("kernel/drivers/mmc/host")).unwrap();
    std::fs::write(src.join("vmlinuz"), b"KERNEL").unwrap();
    std::fs::write(
        modules.join("modules.dep"),
        b"kernel/drivers/mmc/host/sdhci.ko:\n",
    )
    .unwrap();
    std::fs::write(modules.join("kernel/drivers/mmc/host/sdhci.ko"), b"ko").unwrap();

    let kernels = staging.join("usr/lib/kernels");
    std::fs::create_dir_all(&kernels).unwrap();
    let out = Command::new("mkfs.erofs")
        .arg(kernels.join(format!("{KVER}.erofs")))
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    std::fs::write(
        kernels.join(format!("{KVER}.meta")),
        "type = \"stable\"\nrelease = 1\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(format!("{KVER}.erofs"), kernels.join("default-stable")).unwrap();
}

fn stage_dracut(staging: &Path) {
    let dracut = staging.join("usr/bin/dracut");
    std::fs::create_dir_all(dracut.parent().unwrap()).unwrap();
    // The output is the argument after --force; everything is recorded into
    // it, along with the module tree dracut was pointed at. The two --kmoddir
    // checks are dracut-ng's own, which it treats as fatal.
    std::fs::write(
        &dracut,
        "#!/bin/sh\nset -e\nargs=\"$*\"\nwhile [ \"$1\" != --force ]; do\n\
         [ \"$1\" = --kver ] && kver=\"$2\"\n\
         [ \"$1\" = --kmoddir ] && kmod=\"$2\"\nshift\ndone\n\
         [ \"${kmod##*/}\" = \"$kver\" ] || { echo \"kmoddir $kmod is not $kver\" >&2; exit 1; }\n\
         case \"${kmod%/*}/\" in */lib/modules/) ;; \
         *) echo \"kmoddir $kmod is not under /lib/modules/\" >&2; exit 1 ;; esac\n\
         { echo \"$args\"; cat \"$kmod/modules.dep\"; } > \"$2\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&dracut, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap();
}

#[test]
fn a_dracut_install_boots_with_an_initrd_the_guest_will_reuse() {
    let Some(_) = boot_manager() else {
        eprintln!("skip: BOOT_MANAGER_BIN unset or predates update --sysroot");
        return;
    };
    if !have_erofs_tools() {
        eprintln!("skip: erofs-utils not installed");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let staging = t.path().join("staging");
    let work = t.path().join("work");
    std::fs::create_dir_all(staging.join("boot")).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    stage_kernel(&staging, t.path());
    stage_dracut(&staging);

    let cfg = GuestConfig {
        initrd: Initrd::Dracut,
        ..GuestConfig::default()
    };
    apply_guest_config(&staging, &cfg).unwrap();
    assert!(seed_boot_entries(&staging, &work, &cfg).unwrap(), "menu not seeded");

    let entries: Vec<_> = std::fs::read_dir(staging.join("boot/loader/entries"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = std::fs::read_to_string(&entries[0]).unwrap();
    let line = entry
        .lines()
        .find(|l| l.starts_with("initrd"))
        .unwrap_or_else(|| panic!("no initrd line:\n{entry}"));
    let placed = staging
        .join("boot")
        .join(line.split_whitespace().nth(1).unwrap().trim_start_matches('/'));
    let initrd = std::fs::read_to_string(&placed).unwrap();
    assert!(
        initrd.contains(&format!("--sysroot {}", staging.display())),
        "dracut must build from the target: {initrd}"
    );
    assert!(initrd.contains("--no-hostonly"), "{initrd}");
    assert!(initrd.contains("sdhci.ko"), "dracut saw the real module tree: {initrd}");

    let cached = staging.join("var/lib/boot-manager/initrds").join(KVER);
    assert_eq!(
        std::fs::read_dir(&cached).unwrap().count(),
        1,
        "the guest's first update reuses this"
    );
    let guest = std::fs::read_to_string(staging.join("etc/boot-manager.toml")).unwrap();
    assert!(guest.contains(DRACUT_TEMPLATE), "{guest}");
}
