//! Guest configuration: the facts an image needs before it can boot itself.
//!
//! Everything here writes into the staged tree, between the trigger prebake
//! and the disk assembly. None of it is package content -- it is the per-image
//! identity and policy that no package can know: which partition is root,
//! which console autologs in, what the root password hash is, whether the
//! network comes up by DHCP.
//!
//! Two of these are load-bearing in ways that are easy to get wrong:
//!
//! - **`machine_id` is pinned.** It is boot-manager's default entry token, so
//!   leaving it to chance renames every BLS entry on each rebuild and breaks
//!   the reproducibility contract.
//! - **The cmdline must name the root by `PARTUUID`.** These images carry no
//!   initramfs, and a bare kernel cannot resolve a filesystem label -- that
//!   needs udev, which is not running yet.
//!
//! Lifted from `tests/live_vm_disk.rs`, which proved each of these against a
//! booting guest before any of it was API.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::Error;
use crate::gpt::{BTRFS_HOME_SUBVOL, BTRFS_ROOT_SUBVOL, PERSIST_PARTUUID, ROOT_PARTUUID};

/// Where the init binary and the initramfs live in the staged tree.
///
/// Both are inside `/usr`, so both are inside the erofs and are readable by
/// the guest's own boot-manager after an image update -- which is why the
/// initramfs is placed in the tree at all rather than only on the ESP.
pub const LIVE_INIT_BIN: &str = "usr/bin/live-init";
/// The statically linked build of the same init, from `live-init/bin-static`.
/// The initramfs carries no loader or libc, so this is the one that can run
/// there; [`LIVE_INIT_BIN`] is taken only when it is static itself.
pub const LIVE_INIT_STATIC: &str = "usr/lib/live-init/init";
pub const LIVE_INITRAMFS: &str = "usr/lib/live-init/initramfs.img";

/// The shape of the root filesystem.
///
/// One flag rather than three because the cmdline, the fstab and the repart
/// policy have to agree: a read-only root that is described in fstab as a
/// writable one produces a `-.mount` that fights the overlay, and the two
/// shapes grow different partitions -- the root itself, or the persistence
/// partition beside a root that can never grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootShape {
    /// A writable ext4 filling its partition. The kernel mounts it directly
    /// and no initramfs is involved.
    WritableExt4,
    /// A writable XFS filling its partition. Mounted directly like the ext4
    /// shape; it grows onto a larger medium and, unlike ext4, can never be
    /// shrunk back.
    WritableXfs,
    /// A writable btrfs filling its partition, with `/` on the `@` subvolume
    /// and `/home` on `@home`. Mounted directly, but the kernel has to be
    /// told which subvolume is the root -- see [`cmdline_for`].
    WritableBtrfs,
    /// A read-only compressed erofs with a writable overlay on top, assembled
    /// by live-init from an initramfs, and a persistence partition that grows
    /// onto the medium on first boot.
    ReadOnlyErofs,
    /// The same erofs carried as a file on a hybrid ISO, found by the ISO's
    /// volume id rather than a PARTUUID. Always volatile: a CD has nowhere to
    /// write, so there is no persistence, no repart policy and no `/boot`.
    LiveIso,
}

impl RootShape {
    /// Whether the root is a filesystem the kernel mounts read-write and
    /// systemd-repart grows in place. The erofs shape is the one that is not:
    /// its root is a fixed image and the partition beside it is what grows.
    pub fn is_writable(self) -> bool {
        !matches!(self, RootShape::ReadOnlyErofs | RootShape::LiveIso)
    }

    /// The name the kernel knows this filesystem by, as `rootfstype=` spells
    /// it.
    pub fn fs_name(self) -> &'static str {
        match self {
            RootShape::WritableExt4 => "ext4",
            RootShape::WritableXfs => "xfs",
            RootShape::WritableBtrfs => "btrfs",
            RootShape::ReadOnlyErofs | RootShape::LiveIso => "erofs",
        }
    }
}

/// Which initrd a writable root boots with. The read-only shapes always boot
/// live-init's own initramfs and take no choice here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Initrd {
    /// The kernel mounts the root unaided, so its storage and filesystem
    /// drivers must be built in.
    #[default]
    None,
    /// A generic initrd built by the target's dracut through boot-manager's
    /// host tier, at compose time and again on every kernel update. For
    /// hardware whose storage driver is a module, such as an sdhci eMMC.
    Dracut,
}

impl Initrd {
    /// Parse the descriptor spelling, refusing anything else by name.
    pub fn from_name(name: &str) -> Result<Initrd, Error> {
        match name {
            "none" => Ok(Initrd::None),
            "dracut" => Ok(Initrd::Dracut),
            other => Err(Error::Layout(format!("unknown initrd {other:?}; expected none or dracut"))),
        }
    }
}

/// boot-manager's host-tier template for [`Initrd::Dracut`], as a TOML array.
///
/// One string for both the compose-time run and the guest: boot-manager keys
/// its initrd cache on the unsubstituted template, so the installed system's
/// first update reuses the initrd its installer built. The dracut that runs
/// is the target's own, and `--sysroot` makes it read the target's modules
/// directory layout, udev rules and dracut.conf.d rather than the machine
/// doing the install. `--no-hostonly`: at install time hostonly would size
/// the initrd to the medium's root, not the disk being installed.
/// `--no-early-microcode`: boot-manager prepends its own to every tier.
pub const DRACUT_TEMPLATE: &str = "[\"{sysroot}/usr/bin/dracut\", \"--sysroot\", \"{sysroot}\", \
     \"--kver\", \"{kver}\", \"--kmoddir\", \"{modules_dir}\", \"--no-hostonly\", \
     \"--no-hostonly-cmdline\", \"--no-early-microcode\", \"--force\", \"{output}\"]";

/// boot-manager's host-tier template for the read-only shapes: copy the
/// initramfs this crate built, rather than generate one. Rooted at
/// `{sysroot}` for the same reason as [`DRACUT_TEMPLATE`]: one string, so the
/// compose-time pass and the guest share a cache key.
pub const LIVE_TEMPLATE: &str = "[\"cp\", \"{sysroot}/usr/lib/live-init/initramfs.img\", \"{output}\"]";

/// The machine-id an image carries, which is also its default BLS entry
/// token. An install overrides both.
const PINNED_MACHINE_ID: &str = "0ec1a5d4b7f24c0e9a3b6d8f10245c37";

/// Seconds the boot menu waits when the descriptor names no timeout.
pub(crate) const DEFAULT_BOOT_TIMEOUT: u32 = 2;

/// Per-image identity and policy.
#[derive(Debug, Clone)]
pub struct GuestConfig {
    /// boot-manager's entry token. Pinned for stable BLS entry names.
    pub machine_id: String,
    /// What boot-manager stamps into each BLS entry's `options` line.
    pub cmdline: String,
    /// crypt(5) hash for root. `None` leaves whatever the packages shipped,
    /// which for a locked-root image is the point.
    pub root_password_hash: Option<String>,
    /// Console to autologin root on, e.g. `ttyS0`. `None` installs no drop-in.
    pub autologin_console: Option<String>,
    /// User for gdm to log straight into on the graphical console. `None`
    /// leaves gdm's shipped `custom.conf` alone, which draws a login screen.
    ///
    /// The account itself is NOT created here -- instance-setup makes it from
    /// the seed. This only points gdm at the name, so the two have to agree.
    pub graphical_autologin: Option<String>,
    pub root_shell: String,
    /// Bring interfaces up by DHCP and enable systemd-networkd.
    pub dhcp: bool,
    pub esp_label: String,
    pub boot_timeout: u32,
    pub boot_extra: u32,
    /// Run the staged boot-manager to write loader.conf and the BLS entries.
    /// Without it the ESP carries no menu and firmware reports no bootable
    /// option, so this defaults on for anything that means to boot itself.
    pub seed_boot_entries: bool,
    /// Which root shape this image boots. See [`RootShape`].
    pub root: RootShape,
    /// The initrd a writable root boots with. See [`Initrd`].
    pub initrd: Initrd,
    /// The root partition's PARTUUID, which the cmdline and the fstab name.
    /// An installed disk is given its own, so that it does not resolve to the
    /// medium it was installed from.
    pub root_partuuid: String,
    /// What fstab mounts `/boot` from. `Some` names the ESP's PARTUUID, which
    /// is what an install needs; `None` falls back to `LABEL=<esp_label>`,
    /// which every disk this composer writes would answer to.
    pub esp_partuuid: Option<String>,
    /// boot-manager's entry token: the BLS namespace the compose-time run
    /// writes under and the guest keeps using, pinned in
    /// `/etc/boot-manager.toml` so it does not follow the machine-id.
    pub entry_token: String,
    /// Write `/etc/machine-id` empty rather than baking one in.
    ///
    /// systemd's documented first-boot marker: it generates and commits a
    /// unique id on the first boot. Right for an install, where a baked id
    /// means every machine installed from one medium claims the same
    /// identity; wrong for an image, which should be the same machine on
    /// every boot. Safe only because [`GuestConfig::entry_token`] pins the
    /// BLS namespace independently -- blanking the id alone would orphan the
    /// composed entry one kernel upgrade later.
    pub generate_machine_id: bool,
    /// The LUKS2 UUID of an encrypted root. fstab then mounts `/` from its
    /// mapping rather than the partition, and nothing grows the root: an
    /// encrypted root is only ever installed, already filling its device.
    pub luks_uuid: Option<String>,
}

impl GuestConfig {
    /// The default configuration for a root shape, carrying the cmdline that
    /// shape needs.
    ///
    /// Shape and cmdline are one decision, not two: `GuestConfig::default()`
    /// with `root` overwritten leaves an ext4 cmdline on a btrfs image, which
    /// [`apply`] refuses rather than composing something that cannot boot.
    pub fn for_root(root: RootShape) -> GuestConfig {
        GuestConfig {
            cmdline: cmdline_for(root),
            root,
            ..GuestConfig::default()
        }
    }

    /// Every string here lands in a line-oriented file or a unit path.
    fn validate(&self) -> Result<(), Error> {
        let bad = |field: &str, why: &str| Err(Error::Layout(format!("[guest] {field}: {why}")));
        let texts = [
            ("machine_id", Some(&self.machine_id)),
            ("cmdline", Some(&self.cmdline)),
            ("root_password_hash", self.root_password_hash.as_ref()),
            ("autologin_console", self.autologin_console.as_ref()),
            ("graphical_autologin", self.graphical_autologin.as_ref()),
            ("root_shell", Some(&self.root_shell)),
            ("esp_label", Some(&self.esp_label)),
            ("root_partuuid", Some(&self.root_partuuid)),
            ("esp_partuuid", self.esp_partuuid.as_ref()),
            ("entry_token", Some(&self.entry_token)),
            ("luks_uuid", self.luks_uuid.as_ref()),
        ];
        for (field, v) in texts {
            if v.is_some_and(|v| v.chars().any(char::is_control)) {
                return bad(field, "carries a control character");
            }
        }
        if self.root_password_hash.as_ref().is_some_and(|h| h.contains(':'))
            || self.root_shell.contains(':')
        {
            return bad("root_password_hash/root_shell", "a ':' splits the passwd/shadow line");
        }
        let name = |v: &str| {
            !v.is_empty()
                && !v.starts_with(['-', '.'])
                && v.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        };
        if let Some(c) = self.autologin_console.as_deref().filter(|c| !name(c)) {
            return bad("autologin_console", &format!("{c:?} is not a tty name"));
        }
        if let Some(u) = self.graphical_autologin.as_deref().filter(|u| !name(u)) {
            return bad("graphical_autologin", &format!("{u:?} is not a login name"));
        }
        Ok(())
    }
}

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Default for GuestConfig {
    fn default() -> Self {
        GuestConfig {
            machine_id: PINNED_MACHINE_ID.into(),
            cmdline: default_cmdline(),
            root_password_hash: None,
            autologin_console: None,
            graphical_autologin: None,
            root_shell: "/bin/bash".into(),
            dhcp: true,
            esp_label: "ESP".into(),
            boot_timeout: DEFAULT_BOOT_TIMEOUT,
            boot_extra: 1,
            seed_boot_entries: true,
            root: RootShape::WritableExt4,
            initrd: Initrd::None,
            root_partuuid: ROOT_PARTUUID.into(),
            esp_partuuid: None,
            entry_token: PINNED_MACHINE_ID.into(),
            generate_machine_id: false,
            luks_uuid: None,
        }
    }
}

/// The cmdline an image with no initramfs needs.
///
/// `PARTUUID`, not `LABEL`: resolving a label needs udev, and nothing is
/// running when the kernel opens the root. `systemd.firstboot=off` keeps the
/// interactive timezone prompt from blocking an unattended boot. `audit=0`
/// works around systemd-update-utmp treating the kernel's EINVAL on an empty
/// audit user-message as fatal; revisit if auditd ever ships.
pub fn default_cmdline() -> String {
    cmdline_for(RootShape::WritableExt4)
}

/// The cmdline a given root shape needs.
///
/// The three writable shapes differ only where the kernel cannot work the
/// answer out for itself. btrfs is the one that matters: the root filesystem
/// holds several subvolumes and only `rootflags=subvol=@` says which of them
/// is `/`. Without an initramfs there is no other channel for it, and a
/// kernel that mounts the top-level subvolume instead comes up looking at
/// `@` and `@home` as two directories with no `/usr` between them.
///
/// `rootfstype=` is named for the two shapes that carry a `rootflags=` or
/// need it: the mount data is filesystem-specific, so the kernel should not
/// be walking its list of registered filesystems handing it to each in turn.
pub fn cmdline_for(shape: RootShape) -> String {
    let fs = match shape {
        RootShape::WritableExt4 => String::new(),
        RootShape::WritableXfs => "rootfstype=xfs ".to_string(),
        RootShape::WritableBtrfs => {
            format!("rootfstype=btrfs rootflags=subvol={BTRFS_ROOT_SUBVOL} ")
        }
        RootShape::ReadOnlyErofs => return live_cmdline(),
        RootShape::LiveIso => return iso_cmdline(DEFAULT_ISO_LABEL),
    };
    format!(
        "root=PARTUUID={ROOT_PARTUUID} rw {fs}console=ttyS0,115200 console=tty0 \
         systemd.firstboot=off audit=0"
    )
}

/// The cmdline a read-only-root image needs.
///
/// `root=` still names the erofs by PARTUUID, but it is live-init that reads
/// it, not the kernel: an initramfs has no udev, so `/dev/disk/by-partuuid`
/// does not exist and live-init resolves the GUID by reading each disk's GPT
/// itself. `ur.persist=` names the partition that becomes the overlay's upper.
///
/// If the persistence partition cannot be found or mounted, live-init falls
/// back to a tmpfs upper and the system boots forgetful rather than not at
/// all. `ur.volatile` asks for that deliberately.
///
/// The live medium boots quiet so the firmware logo and the boot loader's
/// title hold until the desktop (lowerthird DESIGN 3.2).
pub fn live_cmdline() -> String {
    format!(
        "root=PARTUUID={ROOT_PARTUUID} ro rootfstype=erofs \
         ur.persist=PARTUUID={PERSIST_PARTUUID} {QUIET_CMDLINE} \
         console=ttyS0,115200 console=tty0 systemd.firstboot=off audit=0"
    )
}

/// Kernel and systemd options that keep the screen clear from the firmware
/// logo to the first graphical frame.
const QUIET_CMDLINE: &str =
    "quiet loglevel=3 systemd.show_status=auto rd.udev.log_level=3 vt.global_cursor_default=0";

/// The ISO volume id an ISO carries when the descriptor names none.
pub const DEFAULT_ISO_LABEL: &str = "UR_LIVE";

/// The cmdline an ISO medium labelled `label` needs.
///
/// live-init finds the medium by reading every block device's ISO9660 volume
/// id, since Linux never scans a CD for partitions. No `ur.persist=`: the
/// upper is always tmpfs. `tty0` last, because VNC is the one console every
/// ISO-only provider offers.
pub fn iso_cmdline(label: &str) -> String {
    format!(
        "root=live:LABEL={label} ro rootfstype=erofs console=ttyS0,115200 console=tty0 \
         systemd.firstboot=off audit=0"
    )
}

/// Refuse an ISO cmdline that does not name the medium's own volume id.
///
/// The last `root=` wins, as it does for the kernel and for live-init. A
/// mismatch composes cleanly and surfaces as a live-init timeout on the guest.
pub(crate) fn check_iso_cmdline(cmdline: &str, label: &str) -> Result<(), Error> {
    let root = cmdline
        .split_whitespace()
        .filter_map(|t| t.strip_prefix("root="))
        .next_back();
    let want = format!("live:LABEL={label}");
    if root == Some(want.as_str()) {
        return Ok(());
    }
    Err(Error::Layout(format!(
        "an ISO is found by its volume id {label}, and this cmdline names root={}; \
         use root={want} in: {cmdline}",
        root.unwrap_or("nothing")
    )))
}

/// Write every guest fact into the staged tree.
pub fn apply(staging: &Path, cfg: &GuestConfig) -> Result<(), Error> {
    cfg.validate()?;
    bake_boot_config(staging, cfg)?;
    match cfg.root {
        RootShape::LiveIso => {}
        RootShape::ReadOnlyErofs => write_persist_repart_drop(staging)?,
        _ if cfg.luks_uuid.is_some() => {}
        _ => write_root_repart_drop(staging)?,
    }
    if cfg.root == RootShape::WritableBtrfs && cfg.initrd == Initrd::None {
        write_btrfs_root_device_wait(staging, &cfg.root_partuuid)?;
    }
    if cfg.dhcp {
        bake_dhcp_network(staging)?;
    }
    if let Some(console) = &cfg.autologin_console {
        write_autologin_drop(staging, console)?;
    }
    if let Some(hash) = &cfg.root_password_hash {
        set_root_password(staging, hash, &cfg.root_shell)?;
    }
    if let Some(user) = &cfg.graphical_autologin {
        write_gdm_autologin(staging, user)?;
    }
    Ok(())
}

fn write(path: &Path, body: &str) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(path, body).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Whether a cmdline's `rootflags=` names the root subvolume.
///
/// A whole option, not a substring: `subvol=@home` contains `subvol=@` and
/// means something else entirely.
fn names_root_subvol(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .filter_map(|t| t.strip_prefix("rootflags="))
        .any(|v| v.split(',').any(|o| o == format!("subvol={BTRFS_ROOT_SUBVOL}")))
}

/// The filesystem a cmdline's `rootfstype=` names, if it names one.
fn names_root_fstype(cmdline: &str) -> Option<&str> {
    cmdline
        .split_whitespace()
        .find_map(|t| t.strip_prefix("rootfstype="))
}

/// Whether a cmdline hands the kernel filesystem-specific mount data.
fn carries_root_mount_data(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|t| t.starts_with("rootflags="))
}

/// Refuse a cmdline that cannot mount the root being built.
///
/// Three ways to get this wrong, and all of them compose cleanly and fail on
/// the guest's first boot, which is the worst place to find out. Called from
/// [`crate::DiskImageComposer::prepare`] before the disk is touched as well as
/// from the bake, so a descriptor that gets it wrong costs neither the
/// download nor the partition table.
pub(crate) fn check_root_cmdline(root: RootShape, cmdline: &str) -> Result<(), Error> {
    if root == RootShape::WritableBtrfs && !names_root_subvol(cmdline) {
        return Err(Error::Layout(format!(
            "a btrfs root is mounted from the {BTRFS_ROOT_SUBVOL} subvolume and this cmdline \
             does not name it, which boots to the top-level subvolume and no /usr; add \
             rootflags=subvol={BTRFS_ROOT_SUBVOL} to: {cmdline}"
        )));
    }

    // rootflags= is mount data only the filesystem it was written for
    // understands. A kernel told no rootfstype= walks /proc/filesystems
    // offering it to each filesystem in turn, and an unknown parameter there
    // is fatal rather than a reason to try the next one -- so a btrfs root
    // carrying rootflags=subvol=@ and no type dies in ext3, several
    // filesystems before btrfs is reached.
    if carries_root_mount_data(cmdline) && names_root_fstype(cmdline).is_none() {
        return Err(Error::Layout(format!(
            "this cmdline carries rootflags= but names no rootfstype=, so the kernel offers \
             the mount data to every filesystem it has and fails on the first one that does \
             not understand it, long before {}; add rootfstype={} to: {cmdline}",
            root.fs_name(),
            root.fs_name()
        )));
    }

    // A type that disagrees with the filesystem actually made is the same
    // failure arriving by a shorter route.
    match names_root_fstype(cmdline) {
        Some(named) if named != root.fs_name() => Err(Error::Layout(format!(
            "this cmdline names rootfstype={named} and the root being composed is {}: {cmdline}",
            root.fs_name()
        ))),
        _ => Ok(()),
    }
}

/// fstab, machine-id, the kernel cmdline and boot-manager's own config.
fn bake_boot_config(staging: &Path, cfg: &GuestConfig) -> Result<(), Error> {
    let etc = staging.join("etc");

    // By PARTUUID where there is one: an installed disk and the medium it came
    // from both carry a volume labelled ESP, and LABEL= picks whichever the
    // kernel saw first.
    let boot_line = match &cfg.esp_partuuid {
        Some(uuid) => format!("PARTUUID={uuid}\t/boot\tvfat\tumask=0077,shortname=winnt\t0 2\n"),
        None => format!(
            "LABEL={}\t/boot\tvfat\tumask=0077,shortname=winnt\t0 2\n",
            cfg.esp_label
        ),
    };
    let root_src = match &cfg.luks_uuid {
        Some(u) => crate::crypt::mapper_node(u).display().to_string(),
        None => format!("PARTUUID={}", cfg.root_partuuid),
    };
    let growfs = if cfg.luks_uuid.is_some() { "" } else { ",x-systemd.growfs" };
    // Checked again here, and not only in prepare(): apply() is exported, so
    // the bake is a way in of its own.
    check_root_cmdline(cfg.root, &cfg.cmdline)?;
    check_initrd(cfg.root, cfg.initrd)?;
    if cfg.luks_uuid.is_some() && cfg.initrd != Initrd::Dracut {
        return Err(Error::Layout(
            "an encrypted root is opened by systemd-cryptsetup in the initrd; set initrd = dracut"
                .into(),
        ));
    }

    let fstab = match cfg.root {
        // The root entry matches the kernel's `root=` exactly, so the fstab
        // generator's `-.mount` describes the filesystem already mounted
        // rather than a second name for it.
        //
        // `x-systemd.growfs` is the second half of growing onto the medium;
        // see `write_root_repart_drop`.
        RootShape::WritableExt4 => {
            format!("{root_src}\t/\text4\tdefaults{growfs}\t0 1\n{boot_line}")
        }
        // Pass 0, not 1: fsck.xfs is a stub that does nothing, and a non-zero
        // pass would have the fstab generator pull in systemd-fsck-root for
        // it. Same for btrfs below.
        RootShape::WritableXfs => {
            format!("{root_src}\t/\txfs\tdefaults{growfs}\t0 0\n{boot_line}")
        }
        // Two entries over one partition, distinguished only by `subvol=`.
        // `x-systemd.growfs` goes on `/` alone: both name the same filesystem,
        // one resize covers every subvolume in it, and a second growfs unit
        // would run the same ioctl again for nothing.
        RootShape::WritableBtrfs => format!(
            "{root_src}\t/\tbtrfs\t\
             defaults,subvol={BTRFS_ROOT_SUBVOL}{growfs}\t0 0\n\
             {root_src}\t/home\tbtrfs\t\
             defaults,subvol={BTRFS_HOME_SUBVOL}\t0 0\n{boot_line}"
        ),
        // No root entry at all. `/` here is an overlay that live-init
        // assembled before systemd existed, and it has no device to name: an
        // fstab line for it would describe the erofs underneath instead, and
        // the generator's `-.mount` would try to make that `/`.
        RootShape::ReadOnlyErofs => boot_line,
        // Not even /boot: on a CD the ESP exists only inside the El Torito
        // image, and an fstab line for a volume that never appears fails
        // local-fs.target into emergency mode.
        RootShape::LiveIso => String::new(),
    };
    write(&etc.join("fstab"), &fstab)?;
    // Empty, not absent: systemd reads a zero-length /etc/machine-id as "this
    // is the first boot" and commits a generated one. An absent file is a
    // different case, and one several units treat as a fatal condition.
    if cfg.generate_machine_id {
        write(&etc.join("machine-id"), "")?;
    } else {
        write(&etc.join("machine-id"), &format!("{}\n", cfg.machine_id))?;
    }
    write(&etc.join("kernel/cmdline"), &format!("{}\n", cfg.cmdline))?;
    // entry_token pins the BLS namespace independently of /etc/machine-id.
    // Without it boot-manager falls back to the machine-id at runtime, which
    // agrees with the compose-time offline run only while the baked id is the
    // one that run used; an installed system that regenerates its machine-id
    // on first boot then writes its next kernel's entry under a different
    // token and orphans the composed one on the ESP. See installer.md, "This
    // requires pinning boot-manager's entry token first".
    write(
        &etc.join("boot-manager.toml"),
        &format!(
            "boot_root = \"/boot\"\n\
             entry_token = {}\n\
             timeout = {}\n\
             extra = {}\n\
             \n\
             {}",
            toml_str(&cfg.entry_token),
            cfg.boot_timeout,
            cfg.boot_extra,
            initrd_section(cfg.root, cfg.initrd),
        ),
    )
}

/// boot-manager's `[initrd]` section for a root shape, the same in the guest
/// and in the compose-time pass.
///
/// The read-only shape uses the *host* tier with [`LIVE_TEMPLATE`], which
/// copies the initramfs this crate already built. That is what the host tier
/// is for: boot-manager carries no knowledge of any specific tool, it runs the
/// argv it is given -- and it prepends early microcode to what that produces,
/// which is why the compose pass runs this tier too rather than adding the
/// initramfs to the entries itself.
fn initrd_section(shape: RootShape, initrd: Initrd) -> String {
    match (shape, initrd) {
        (_, Initrd::Dracut) if shape.is_writable() => {
            format!("[initrd]\ntier = \"host\"\ntemplate = {DRACUT_TEMPLATE}\n")
        }
        _ if shape.is_writable() => "[initrd]\ntier = \"none\"\n".to_string(),
        _ => format!("[initrd]\ntier = \"host\"\ntemplate = {LIVE_TEMPLATE}\n"),
    }
}

/// The read-only shapes boot live-init's initramfs, which assembles the
/// overlay root; a dracut initrd in its place would not.
fn check_initrd(shape: RootShape, initrd: Initrd) -> Result<(), Error> {
    if initrd == Initrd::Dracut && !shape.is_writable() {
        return Err(Error::Layout(format!(
            "initrd = dracut is for a writable root; a {} root boots live-init's initramfs",
            shape.fs_name()
        )));
    }
    Ok(())
}

/// systemd-repart policy: extend the root partition onto the medium.
///
/// Without this a writable-root image is exactly as large as it was composed:
/// the partition table names the last sector the image ended at, so a 4 GiB
/// image on a 64 GB stick wastes 60 of them. With it, `size_mib` becomes a
/// floor rather than a target.
///
/// Two halves, and the first alone is a silent half-fix. `systemd-repart`
/// grows the partition and reports success, but will not resize a filesystem
/// that is already mounted -- and by `sysinit.target`, where its unit runs,
/// the root always is. Measured: partition 3.4G -> 11.4G, `df` unchanged at
/// 3.4G, exit 0. `x-systemd.growfs` on the root fstab entry is what pulls in
/// systemd-growfs-root.service, which is ordered after repart and extends the
/// mounted filesystem through its own online-resize ioctl. Both run on the
/// first boot, 78ms apart.
///
/// Filesystem-agnostic on both halves: the partition definition below says
/// nothing about what is in the partition, and systemd-growfs speaks ext4,
/// XFS and btrfs. Growing is the only direction any of the three is asked to
/// move, which is what makes XFS -- which grows and never shrinks -- a root
/// filesystem this policy can carry.
///
/// `Type=root` and nothing else: repart matches the definition to the one
/// existing partition of that type and grows it into the free space that
/// appeared after it, which is where the space is because root is last. The
/// ESP and seed partitions have no definition and are left alone.
fn write_root_repart_drop(staging: &Path) -> Result<(), Error> {
    write(
        &staging.join("usr/lib/repart.d/50-root.conf"),
        "# Grow the root partition onto whatever medium this image was written\n\
         # to. Written by compose-disk. The filesystem follows via\n\
         # x-systemd.growfs in /etc/fstab.\n\
         [Partition]\n\
         Type=root\n",
    )
}

/// Hold repart and growfs back until udev has seen the btrfs root.
///
/// With no initramfs the kernel mounts the root through its own `/dev/root`,
/// and btrfs reports that name as the device behind `/` until udev's `btrfs
/// ready` rescans the partition and the kernel swaps in the real node.
/// systemd-repart and systemd-growfs-root are ordered after nothing udev
/// does, so both ran 0.3 s before the rescan and failed on `/dev/root` on
/// every boot. The partition's device unit goes active only once udev has
/// processed it, `64-btrfs.rules` included.
///
/// gpt-auto-generator asks the same question before udev exists, so on this
/// shape it can never answer; it is masked rather than left to fail. fstab
/// names `/`, `/home` and `/boot`, which leaves it nothing to add.
fn write_btrfs_root_device_wait(staging: &Path, root_partuuid: &str) -> Result<(), Error> {
    let device = partuuid_device_unit(root_partuuid);
    for unit in ["systemd-repart.service", "systemd-growfs-root.service"] {
        write(
            &staging
                .join("etc/systemd/system")
                .join(format!("{unit}.d"))
                .join("50-btrfs-root-device.conf"),
            &format!("[Unit]\nWants={device}\nAfter={device}\n"),
        )?;
    }
    let dir = staging.join("etc/systemd/system-generators");
    std::fs::create_dir_all(&dir).map_err(|source| Error::Io {
        path: dir.clone(),
        source,
    })?;
    let link = dir.join("systemd-gpt-auto-generator");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink("/dev/null", &link).map_err(|source| Error::Io {
        path: link.clone(),
        source,
    })
}

/// The `.device` unit for `/dev/disk/by-partuuid/<partuuid>`, escaped as
/// `systemd-escape --path` does. Lowercased because udev names the link from
/// blkid's lowercase spelling, while the kernel and fstab accept either.
fn partuuid_device_unit(partuuid: &str) -> String {
    let mut unit = String::from("dev-disk-by\\x2dpartuuid-");
    for b in partuuid.to_ascii_lowercase().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':') {
            unit.push(b as char);
        } else {
            unit.push_str(&format!("\\x{b:02x}"));
        }
    }
    unit.push_str(".device");
    unit
}

/// systemd-repart policy: extend the persistence partition onto the medium.
///
/// This is what makes a published image smaller than the stick it is written
/// to. The image ends a megabyte after the persistence partition; on first
/// boot repart moves the backup GPT to the end of the actual device and grows
/// the last partition into everything that appeared.
///
/// Under `/usr/lib`, not `/etc`: it is image policy, not operator
/// configuration, and an operator who disagrees can mask it from `/etc`.
/// Dropping the file here is also what activates the unit at all --
/// systemd-repart.service is conditioned on one of the repart.d directories
/// being non-empty.
fn write_persist_repart_drop(staging: &Path) -> Result<(), Error> {
    write(
        &staging.join("usr/lib/repart.d/70-persist.conf"),
        &format!(
            "# Grow the live persistence partition onto whatever medium this\n\
             # image was written to. Written by compose-disk.\n\
             [Partition]\n\
             Type=linux-generic\n\
             UUID={PERSIST_PARTUUID}\n\
             Label=persist\n"
        ),
    )?;
    write_repart_unit(staging)
}

/// The unit that actually runs repart, because the shipped one cannot.
///
/// `systemd-repart.service` resolves its target from the block device backing
/// the root filesystem. An overlay root has none, so it exits 76 -- "cannot
/// find the root block device" -- which its own unit lists under
/// `SuccessExitStatus`. The partition never grows and nothing reports a
/// problem; the only symptom is a stick that stays the size of the image.
/// It still logs "Failed to discover root block device" at error level on
/// every boot, so with this unit doing its job it is masked.
///
/// live-init is the one component that knows the answer, having read the GPT
/// to find the partitions in the first place, and it leaves the disk in
/// `/run/live/disk`. Growing the filesystem is a second step rather than
/// repart's `GrowFileSystem=`: the partition is already mounted as the
/// overlay's upper by the time this runs, and systemd-growfs extends a mounted
/// ext4 through the kernel's own online-resize ioctl, which is the only way to
/// grow one that is in use.
fn write_repart_unit(staging: &Path) -> Result<(), Error> {
    const UNIT: &str = "live-repart.service";
    write(
        &staging.join("etc/systemd/system").join(UNIT),
        "[Unit]\n\
         Description=Grow the live persistence partition onto its medium\n\
         Documentation=man:systemd-repart(8)\n\
         DefaultDependencies=no\n\
         ConditionPathExists=/run/live/disk\n\
         ConditionPathIsMountPoint=/run/live/persist\n\
         After=systemd-remount-fs.service\n\
         Before=sysinit.target shutdown.target\n\
         Conflicts=shutdown.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart=/bin/sh -c 'exec systemd-repart --dry-run=no \"$(cat /run/live/disk)\"'\n\
         ExecStart=/usr/lib/systemd/systemd-growfs /run/live/persist\n\
         \n\
         [Install]\n\
         WantedBy=sysinit.target\n",
    )?;
    let dir = staging.join("etc/systemd/system/sysinit.target.wants");
    std::fs::create_dir_all(&dir).map_err(|source| Error::Io {
        path: dir.clone(),
        source,
    })?;
    let link = dir.join(UNIT);
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(format!("/etc/systemd/system/{UNIT}"), &link).map_err(|source| {
        Error::Io {
            path: link.clone(),
            source,
        }
    })?;
    let mask = staging.join("etc/systemd/system/systemd-repart.service");
    let _ = std::fs::remove_file(&mask);
    std::os::unix::fs::symlink("/dev/null", &mask).map_err(|source| Error::Io {
        path: mask.clone(),
        source,
    })
}

/// DHCP on anything that looks like ethernet, with networkd enabled.
///
/// Enabled by symlink rather than by `systemctl enable`: nothing is running to
/// enable it against, and the preset pass has already happened by the time an
/// image is assembled.
fn bake_dhcp_network(staging: &Path) -> Result<(), Error> {
    write(
        &staging.join("etc/systemd/network/20-dhcp.network"),
        "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n",
    )?;
    for (target, unit) in [
        ("multi-user.target.wants", "systemd-networkd.service"),
        ("sockets.target.wants", "systemd-networkd.socket"),
    ] {
        let dir = staging.join("etc/systemd/system").join(target);
        std::fs::create_dir_all(&dir).map_err(|source| Error::Io {
            path: dir.clone(),
            source,
        })?;
        let link = dir.join(unit);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{unit}"), &link).map_err(
            |source| Error::Io {
                path: link.clone(),
                source,
            },
        )?;
    }
    Ok(())
}

fn write_autologin_drop(staging: &Path, console: &str) -> Result<(), Error> {
    write(
        &staging
            .join("usr/lib/systemd/system")
            .join(format!("serial-getty@{console}.service.d"))
            .join("autologin.conf"),
        "[Service]\nExecStart=\n\
         ExecStart=-/sbin/agetty --autologin root --noclear %I 115200,38400,9600 $TERM\n",
    )
}

/// Point gdm at an account to log in without asking.
///
/// This REPLACES `/etc/gdm/custom.conf` rather than appending to it. gdm has no
/// drop-in directory -- it reads exactly this one file -- and the package ships
/// a `[daemon]` section already, so appending a second one would leave two, and
/// gdm keys read from the first. Replacing keeps the shipped sections that
/// matter and states the whole file, which is the only unambiguous form.
///
/// Enabling gdm is deliberately not done here. `gdm.service` carries
/// `[Install] Alias=display-manager.service` and no `WantedBy=`, and systemd's
/// own `graphical.target` has `Wants=display-manager.service`. So the alias the
/// preset pass writes at install time is the entire enablement, and there is no
/// `.wants` symlink for anything to add.
fn write_gdm_autologin(staging: &Path, user: &str) -> Result<(), Error> {
    write(
        &staging.join("etc/gdm/custom.conf"),
        &format!(
            "# GDM configuration storage\n\
             \n\
             [daemon]\n\
             AutomaticLoginEnable=True\n\
             AutomaticLogin={user}\n\
             \n\
             [security]\n\
             \n\
             [xdmcp]\n\
             \n\
             [chooser]\n\
             \n\
             [debug]\n"
        ),
    )
}

fn set_root_password(staging: &Path, hash: &str, shell: &str) -> Result<(), Error> {
    let etc = staging.join("etc");
    std::fs::create_dir_all(staging.join("root")).map_err(|source| Error::Io {
        path: staging.join("root"),
        source,
    })?;
    rewrite_line(
        &etc.join("passwd"),
        "root",
        &format!("root:x:0:0:root:/root:{shell}"),
    )?;
    let shadow = etc.join("shadow");
    if !shadow.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&shadow)
            .map_err(|e| Error::io(&shadow, e))?;
    }
    rewrite_line(
        &shadow,
        "root",
        &format!("root:{hash}:20000:0:99999:7:::"),
    )
}

/// Replace the `name:`-prefixed line in a colon-separated database, or append
/// it. sysusers may or may not have created the entry, so this has to do both.
fn rewrite_line(path: &Path, name: &str, newline: &str) -> Result<(), Error> {
    let prefix = format!("{name}:");
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        if line.starts_with(&prefix) {
            out.push(newline.to_string());
            replaced = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !replaced {
        out.push(newline.to_string());
    }
    let mut body = out.join("\n");
    body.push('\n');
    write(path, &body)
}

/// Run the staged `boot-manager` in `--offline` mode to write loader.conf and
/// the BLS entries into `<staging>/boot`.
///
/// Returns whether the menu was seeded. A packaged boot-manager that predates
/// `--offline` is reported and not fatal -- the image is still usable by
/// handing a kernel to the VM -- but any other failure is, since a silently
/// unseeded menu is a firmware "no bootable option" at the far end.
///
/// `BOOT_MANAGER_BIN` overrides which binary runs; it defaults to the staged
/// one, which is what the guest itself will run.
///
/// The run uses the guest's own `[initrd]` section and `--sysroot <staging>`,
/// which needs a boot-manager that generates offline: early microcode is read
/// from the staged tree on every tier. An older one is an error rather than
/// the warning above, since the menu it would leave carries no microcode, and
/// for dracut or a read-only root no initrd for a root that cannot boot
/// without one.
pub fn seed_boot_entries(
    staging: &Path,
    work_dir: &Path,
    cfg: &GuestConfig,
) -> Result<bool, Error> {
    cfg.validate()?;
    check_initrd(cfg.root, cfg.initrd)?;
    let needs_initrd = cfg.initrd == Initrd::Dracut || !cfg.root.is_writable();
    let initrd = initrd_section(cfg.root, cfg.initrd);
    let bin = std::env::var_os("BOOT_MANAGER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| staging.join("usr/bin/boot-manager"));

    // A config of its own: the guest's /etc/boot-manager.toml points boot_root
    // at /boot, which is correct in the guest and meaningless here, and
    // --offline refuses to fall back to the host's machine-id and cmdline.
    let cfg_path = work_dir.join("boot-manager.offline.toml");
    write(
        &cfg_path,
        &format!(
            "boot_root   = {}\n\
             entry_token = {}\n\
             cmdline     = {}\n\
             timeout     = {}\n\
             extra       = {}\n\
             \n\
             {}",
            toml_str(&staging.join("boot").to_string_lossy()),
            toml_str(&cfg.entry_token),
            toml_str(&cfg.cmdline),
            cfg.boot_timeout,
            cfg.boot_extra,
            initrd,
        ),
    )?;

    let mut cmd = Command::new(&bin);
    cmd.arg("update")
        .arg("--offline")
        .arg("--usr")
        .arg(staging.join("usr/lib/kernels"))
        .arg("--state")
        .arg(staging.join("var/lib/boot-manager"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("--sysroot")
        .arg(staging);
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) if needs_initrd => return Err(Error::io(&bin, e)),
        Err(e) => {
            eprintln!(
                "warn: cannot run {} ({e}); boot menu not seeded",
                bin.display()
            );
            return Ok(false);
        }
    };

    if out.status.success() {
        eprint!("{}", String::from_utf8_lossy(&out.stdout));
        return Ok(true);
    }

    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("unknown flag \"--sysroot\"") || (needs_initrd && stderr.contains("unknown flag")) {
        return Err(Error::Layout(format!(
            "the boot menu needs a boot-manager that builds initrds offline \
             (update --sysroot, 0.0.11 or later); {} is older: {}",
            bin.display(),
            stderr.trim()
        )));
    }
    if stderr.contains("unknown flag") {
        eprintln!(
            "warn: packaged boot-manager predates --offline; boot menu not seeded, \
             so this image still needs a kernel handed to it"
        );
        return Ok(false);
    }
    Err(Error::Tool {
        tool: "boot-manager update --offline".into(),
        code: out.status.code().unwrap_or(-1),
        stderr: stderr.into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!(
                "compose-disk-guest-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).expect("scratch");
            Scratch(dir)
        }
        fn read(&self, rel: &str) -> String {
            std::fs::read_to_string(self.0.join(rel)).unwrap_or_default()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_live_cmdline_names_both_partitions_and_the_root_filesystem_type() {
        let c = live_cmdline();
        assert!(c.contains(&format!("root=PARTUUID={ROOT_PARTUUID}")), "{c}");
        assert!(
            c.contains(&format!("ur.persist=PARTUUID={PERSIST_PARTUUID}")),
            "live-init has no other way to find the persistence partition: {c}"
        );
        assert!(c.contains("rootfstype=erofs"), "{c}");
        assert!(c.contains(" ro "), "a compressed erofs cannot be mounted rw: {c}");
        assert!(!c.contains(" rw "), "{c}");
        assert!(
            c.contains(&format!("ur.persist=PARTUUID={PERSIST_PARTUUID} {QUIET_CMDLINE} ")),
            "the live medium boots quiet: {c}"
        );
        let tokens: Vec<&str> = c.split(' ').collect();
        for t in ["console=ttyS0,115200", "console=tty0", "systemd.firstboot=off", "audit=0"] {
            assert!(tokens.contains(&t), "{t} missing: {c}");
        }
        assert!(!tokens.contains(&""), "a doubled or stray separator: {c}");
    }

    #[test]
    fn the_boot_menu_waits_two_seconds_by_default() {
        assert_eq!(GuestConfig::default().boot_timeout, 2);
    }

    fn live_cfg() -> GuestConfig {
        GuestConfig {
            cmdline: live_cmdline(),
            root: RootShape::ReadOnlyErofs,
            ..GuestConfig::default()
        }
    }

    #[test]
    fn a_read_only_root_gets_no_fstab_entry_for_slash() {
        let s = Scratch::new("livefstab");
        apply(&s.0, &live_cfg()).expect("apply");
        let fstab = s.read("etc/fstab");
        assert!(
            !fstab.contains("\t/\t"),
            "the overlay root has no device to name in fstab: {fstab}"
        );
        assert!(fstab.contains("/boot"), "the ESP entry must survive: {fstab}");
        assert!(
            s.read("etc/boot-manager.toml").contains("tier = \"host\""),
            "a read-only root cannot boot without an initrd"
        );
    }

    #[test]
    fn an_encrypted_root_is_mounted_from_its_mapping_and_never_grown() {
        let u = "8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60";
        let enc = |root| GuestConfig {
            luks_uuid: Some(u.into()),
            initrd: Initrd::Dracut,
            ..GuestConfig::for_root(root)
        };
        for root in [RootShape::WritableExt4, RootShape::WritableXfs, RootShape::WritableBtrfs] {
            let s = Scratch::new("luksfstab");
            apply(&s.0, &enc(root)).expect("apply");
            let fstab = s.read("etc/fstab");
            let slash = fstab.lines().find(|l| l.contains("\t/\t")).unwrap();
            assert!(slash.starts_with(&format!("/dev/mapper/luks-{u}\t")), "{fstab}");
            assert!(!fstab.contains("PARTUUID=55524c49") && !fstab.contains("growfs"), "{fstab}");
            assert!(fstab.contains("\t/boot\t"), "{fstab}");
            assert!(!s.0.join("usr/lib/repart.d/50-root.conf").exists());
            assert!(!s.0.join("etc/crypttab").exists());
        }
        let btrfs = Scratch::new("luksbtrfs");
        apply(&btrfs.0, &enc(RootShape::WritableBtrfs)).expect("apply");
        let home = btrfs.read("etc/fstab");
        assert!(home.contains(&format!("/dev/mapper/luks-{u}\t/home\tbtrfs")), "{home}");

        let no_initrd = Scratch::new("luksnoinitrd");
        let r = apply(&no_initrd.0, &GuestConfig { initrd: Initrd::None, ..enc(RootShape::WritableExt4) });
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("initrd = dracut")), "{r:?}");
    }

    fn iso_cfg() -> GuestConfig {
        GuestConfig::for_root(RootShape::LiveIso)
    }

    #[test]
    fn an_iso_cmdline_names_the_medium_by_label_and_no_persistence() {
        let c = iso_cmdline("UR_LIVE");
        assert!(c.starts_with("root=live:LABEL=UR_LIVE ro rootfstype=erofs "), "{c}");
        assert!(!c.contains("ur.persist"), "{c}");
        assert!(c.contains("console=ttyS0,115200 console=tty0 "), "tty0 last: {c}");
        assert_eq!(cmdline_for(RootShape::LiveIso), iso_cmdline(DEFAULT_ISO_LABEL));
        check_root_cmdline(RootShape::LiveIso, &c).expect("a live ISO cmdline mounts erofs");
    }

    #[test]
    fn an_iso_cmdline_must_name_its_own_label() {
        check_iso_cmdline(&iso_cmdline("UR_LIVE"), "UR_LIVE").expect("own label");
        let r = check_iso_cmdline(&iso_cmdline("OTHER"), "UR_LIVE");
        assert!(
            matches!(&r, Err(Error::Layout(m)) if m.contains("root=live:LABEL=UR_LIVE")),
            "{r:?}"
        );
        let partuuid = check_iso_cmdline(&live_cmdline(), "UR_LIVE");
        assert!(matches!(&partuuid, Err(Error::Layout(m)) if m.contains("PARTUUID")), "{partuuid:?}");
        let none = check_iso_cmdline("ro quiet", "UR_LIVE");
        assert!(matches!(&none, Err(Error::Layout(m)) if m.contains("root=nothing")), "{none:?}");
    }

    #[test]
    fn the_last_root_is_the_one_an_iso_cmdline_is_judged_by() {
        let c = format!("root=live:LABEL=UR_LIVE {} root=/dev/sr0", "ro");
        assert!(check_iso_cmdline(&c, "UR_LIVE").is_err());
        let c = "root=/dev/sr0 root=live:LABEL=UR_LIVE ro";
        check_iso_cmdline(c, "UR_LIVE").expect("the later root= wins");
    }

    #[test]
    fn an_iso_mounts_nothing_from_fstab_and_grows_nothing() {
        let s = Scratch::new("isofstab");
        apply(&s.0, &iso_cfg()).expect("apply");
        assert_eq!(s.read("etc/fstab"), "", "a CD has no ESP to mount on /boot");
        assert!(!s.0.join("usr/lib/repart.d").exists(), "nothing to grow on a CD");
        assert!(!s.0.join("etc/systemd/system/live-repart.service").exists());
        assert!(s.read("etc/boot-manager.toml").contains("tier = \"host\""));
        assert!(!RootShape::LiveIso.is_writable());
        assert_eq!(RootShape::LiveIso.fs_name(), "erofs");
    }

    /// Each shape grows exactly one partition, and never the other one's.
    /// Swapping these would grow a partition nothing reads while the one that
    /// fills up stays the size of the image.
    #[test]
    fn each_root_shape_ships_its_own_repart_drop() {
        let plain = Scratch::new("rootrepart");
        apply(&plain.0, &GuestConfig::default()).expect("apply");
        assert!(
            !plain.0.join("usr/lib/repart.d/70-persist.conf").exists(),
            "a writable root has no persistence partition to grow"
        );
        let live = Scratch::new("repart");
        apply(&live.0, &live_cfg()).expect("apply");
        assert!(
            !live.0.join("usr/lib/repart.d/50-root.conf").exists(),
            "the erofs root cannot grow: it is a fixed image placed in its partition"
        );
        let drop = live.read("usr/lib/repart.d/70-persist.conf");
        assert!(drop.contains(&format!("UUID={PERSIST_PARTUUID}")), "{drop}");
        // The shipped systemd-repart.service cannot find a block device under
        // an overlay root, so the growth needs a unit of its own, enabled.
        let unit = live.read("etc/systemd/system/live-repart.service");
        assert!(unit.contains("/run/live/disk"), "{unit}");
        assert!(unit.contains("systemd-growfs /run/live/persist"), "{unit}");
        assert!(
            live.0
                .join("etc/systemd/system/sysinit.target.wants/live-repart.service")
                .is_symlink(),
            "the unit is written but never pulled in"
        );
        let mask = live.0.join("etc/systemd/system/systemd-repart.service");
        assert_eq!(
            std::fs::read_link(&mask).expect("the shipped unit is masked"),
            Path::new("/dev/null")
        );
        assert!(
            !plain.0.join("etc/systemd/system/systemd-repart.service").exists(),
            "a writable root grows through the shipped unit"
        );
    }

    /// The half-fix this exists to exclude: repart grows the partition, exits
    /// 0, and leaves a filesystem that ignores the new space, because it will
    /// not resize one that is already mounted. Both halves or neither.
    #[test]
    fn a_writable_root_grows_its_partition_and_its_filesystem() {
        let s = Scratch::new("growroot");
        apply(&s.0, &GuestConfig::default()).expect("apply");

        let drop = s.read("usr/lib/repart.d/50-root.conf");
        assert!(
            drop.contains("Type=root"),
            "repart matches the existing partition by type: {drop}"
        );
        assert!(
            !drop.contains("SizeMinBytes") && !drop.contains("SizeMaxBytes"),
            "an unbounded definition is what takes the whole medium: {drop}"
        );

        let fstab = s.read("etc/fstab");
        let root = fstab
            .lines()
            .find(|l| l.contains("\t/\t"))
            .unwrap_or_default();
        assert!(
            root.contains("x-systemd.growfs"),
            "without this the partition grows and the filesystem does not: {fstab}"
        );
        // The ESP is FAT and repart never touches it; growfs there would be a
        // resize systemd cannot do.
        let boot = fstab.lines().find(|l| l.contains("/boot")).unwrap_or_default();
        assert!(!boot.contains("growfs"), "{fstab}");

        // The live unit belongs to the other shape; this one needs only the
        // drop-in, since the shipped systemd-repart.service finds a real block
        // device behind a writable root.
        assert!(
            !s.0.join("etc/systemd/system/live-repart.service").exists(),
            "the writable shape does not need a unit of its own"
        );
    }

    /// boot-manager substitutes {sysroot}: / in the guest, the staged tree at
    /// compose time. The path must be the one stage_initramfs writes.
    #[test]
    fn the_live_template_copies_the_staged_initramfs_from_the_sysroot() {
        let s = initrd_section(RootShape::ReadOnlyErofs, Initrd::None);
        assert!(s.contains("tier = \"host\""), "{s}");
        assert!(s.contains(&format!("template = {LIVE_TEMPLATE}")), "{s}");
        assert!(LIVE_TEMPLATE.contains(&format!("\"{{sysroot}}/{LIVE_INITRAMFS}\"")), "{LIVE_TEMPLATE}");
        assert!(LIVE_TEMPLATE.contains("{output}"), "boot-manager needs the placeholder");
    }

    #[test]
    fn a_writable_root_asks_for_no_initrd_at_all() {
        let s = initrd_section(RootShape::WritableExt4, Initrd::None);
        assert!(s.contains("tier = \"none\""), "{s}");
        assert!(!s.contains("template"), "{s}");
    }

    #[test]
    fn each_writable_shape_takes_the_dracut_template() {
        for shape in [RootShape::WritableExt4, RootShape::WritableXfs, RootShape::WritableBtrfs] {
            let s = initrd_section(shape, Initrd::Dracut);
            assert!(s.contains("tier = \"host\""), "{s}");
            assert!(s.contains(&format!("template = {DRACUT_TEMPLATE}")), "{s}");
        }
    }

    /// boot-manager parses a single-line array and substitutes these; a
    /// template missing {output} produces nothing, and one missing {sysroot}
    /// builds from the installer's root.
    #[test]
    fn the_dracut_template_is_one_line_and_carries_the_placeholders() {
        assert!(!DRACUT_TEMPLATE.contains('\n'), "{DRACUT_TEMPLATE}");
        assert!(DRACUT_TEMPLATE.starts_with("[\"{sysroot}/usr/bin/dracut\""), "{DRACUT_TEMPLATE}");
        for p in [
            "\"--sysroot\", \"{sysroot}\"",
            "{kver}",
            "{modules_dir}",
            "{output}",
            "--no-hostonly\"",
            "\"--no-early-microcode\"",
        ] {
            assert!(DRACUT_TEMPLATE.contains(p), "missing {p}: {DRACUT_TEMPLATE}");
        }
    }

    #[test]
    fn initrd_names_parse_and_anything_else_is_refused() {
        assert_eq!(Initrd::from_name("none").unwrap(), Initrd::None);
        assert_eq!(Initrd::from_name("dracut").unwrap(), Initrd::Dracut);
        let r = Initrd::from_name("mkinitcpio");
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("mkinitcpio")), "{r:?}");
        assert_eq!(GuestConfig::default().initrd, Initrd::None);
    }

    #[test]
    fn dracut_on_a_read_only_root_is_refused() {
        let s = Scratch::new("dracutro");
        let cfg = GuestConfig { initrd: Initrd::Dracut, ..live_cfg() };
        let r = apply(&s.0, &cfg);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("live-init")), "{r:?}");
        let r = seed_boot_entries(&s.0, &s.0, &cfg);
        assert!(matches!(&r, Err(Error::Layout(_))), "{r:?}");
    }

    /// The staged config and the offline run's must carry the same [initrd]
    /// section, and the run must be pointed at the tree it composes.
    #[test]
    fn a_dracut_install_runs_boot_manager_with_the_guest_template_and_sysroot() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged recorder");
            return;
        }
        let s = Scratch::new("dracutseed");
        let cfg = GuestConfig { initrd: Initrd::Dracut, ..GuestConfig::default() };
        apply(&s.0, &cfg).expect("apply");

        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        let args = s.0.join("args");
        let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n", args.display());
        crate::write_stand_in(&bin, &script);

        let work = s.0.join("work");
        std::fs::create_dir_all(&work).expect("work");
        assert!(seed_boot_entries(&s.0, &work, &cfg).expect("seed"));

        let argv = std::fs::read_to_string(&args).expect("args");
        let argv: Vec<&str> = argv.lines().collect();
        let at = argv.iter().position(|a| *a == "--sysroot").expect("--sysroot passed");
        assert_eq!(argv[at + 1], s.0.to_str().unwrap());

        let section = |body: &str| body[body.find("[initrd]").expect("[initrd]")..].to_string();
        let staged = s.read("etc/boot-manager.toml");
        let offline =
            std::fs::read_to_string(work.join("boot-manager.offline.toml")).expect("offline cfg");
        assert_eq!(section(&staged), section(&offline));
        assert!(section(&staged).contains(DRACUT_TEMPLATE), "{staged}");
    }

    /// Early microcode is read from the sysroot on every tier, so the run is
    /// pointed at the staged tree even when nothing is generated.
    #[test]
    fn sysroot_is_passed_on_every_tier() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged recorder");
            return;
        }
        let ro = GuestConfig { root: RootShape::ReadOnlyErofs, ..GuestConfig::default() };
        for (tag, cfg) in [("nonesysroot", GuestConfig::default()), ("rosysroot", ro)] {
            let s = Scratch::new(tag);
            let bin = s.0.join("usr/bin/boot-manager");
            std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
            let args = s.0.join("args");
            let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n", args.display());
            crate::write_stand_in(&bin, &script);
            assert!(seed_boot_entries(&s.0, &s.0, &cfg).expect("seed"));
            let argv = std::fs::read_to_string(&args).expect("args");
            let argv: Vec<&str> = argv.lines().collect();
            let at = argv.iter().position(|a| *a == "--sysroot").expect("--sysroot passed");
            assert_eq!(argv[at + 1], s.0.to_str().unwrap());
        }
    }

    /// The compose pass runs the live template itself, so boot-manager
    /// prepends microcode to the initramfs instead of the entry getting the
    /// bare initramfs added afterwards.
    #[test]
    fn a_read_only_root_runs_the_guests_template_offline() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged recorder");
            return;
        }
        let s = Scratch::new("roseed");
        let cfg = GuestConfig { root: RootShape::ReadOnlyErofs, ..GuestConfig::default() };
        apply(&s.0, &cfg).expect("apply");
        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        crate::write_stand_in(&bin, "#!/bin/sh\nexit 0\n");
        let work = s.0.join("work");
        std::fs::create_dir_all(&work).expect("work");
        assert!(seed_boot_entries(&s.0, &work, &cfg).expect("seed"));
        let section = |body: &str| body[body.find("[initrd]").expect("[initrd]")..].to_string();
        let staged = s.read("etc/boot-manager.toml");
        let offline =
            std::fs::read_to_string(work.join("boot-manager.offline.toml")).expect("offline cfg");
        assert_eq!(section(&staged), section(&offline));
        assert!(section(&offline).contains(LIVE_TEMPLATE), "{offline}");
    }

    /// Without --sysroot a boot-manager cannot read the staged microcode, and
    /// the menu it would leave boots none.
    #[test]
    fn a_boot_manager_without_sysroot_is_an_error_on_every_tier() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("oldbmnone");
        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        crate::write_stand_in(
            &bin,
            "#!/bin/sh\necho 'update: unknown flag \"--sysroot\"' >&2\nexit 1\n",
        );
        let r = seed_boot_entries(&s.0, &s.0, &GuestConfig::default());
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("0.0.11")), "{r:?}");
    }

    /// A boot-manager that cannot generate offline must fail the install, not
    /// take the "predates --offline" warning path and leave a menu with no
    /// initrd for a root that needs one.
    #[test]
    fn an_old_boot_manager_is_an_error_for_dracut() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("oldbm");
        let cfg = GuestConfig { initrd: Initrd::Dracut, ..GuestConfig::default() };
        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        crate::write_stand_in(
            &bin,
            "#!/bin/sh\necho 'update: unknown flag \"--sysroot\"' >&2\nexit 1\n",
        );
        let r = seed_boot_entries(&s.0, &s.0, &cfg);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("--sysroot")), "{r:?}");
    }

    #[test]
    fn a_boot_manager_rejecting_offline_is_an_error_for_dracut() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("nooffline");
        let cfg = GuestConfig { initrd: Initrd::Dracut, ..GuestConfig::default() };
        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        crate::write_stand_in(
            &bin,
            "#!/bin/sh\necho 'update: unknown flag \"--offline\"' >&2\nexit 1\n",
        );
        let r = seed_boot_entries(&s.0, &s.0, &cfg);
        assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("--offline")), "{r:?}");
        let r = seed_boot_entries(&s.0, &s.0, &GuestConfig::default());
        assert!(matches!(r, Ok(false)), "{r:?}");
    }

    #[test]
    fn a_missing_boot_manager_is_an_error_only_for_dracut() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("nobm");
        let cfg = GuestConfig { initrd: Initrd::Dracut, ..GuestConfig::default() };
        let r = seed_boot_entries(&s.0, &s.0, &cfg);
        assert!(
            matches!(&r, Err(Error::Io { path, .. }) if path.ends_with("usr/bin/boot-manager")),
            "{r:?}"
        );
        let r = seed_boot_entries(&s.0, &s.0, &GuestConfig::default());
        assert!(matches!(r, Ok(false)), "{r:?}");
    }

    #[test]
    fn hostile_guest_strings_are_refused() {
        let s = Scratch::new("hostile");
        let d = GuestConfig::default;
        let cases = [
            GuestConfig { cmdline: format!("{}\nextra = 1", default_cmdline()), ..d() },
            GuestConfig { entry_token: "tok\n[x]".into(), ..d() },
            GuestConfig { root_password_hash: Some("$6$x:0:0".into()), ..d() },
            GuestConfig { root_password_hash: Some("$6$x\nevil::".into()), ..d() },
            GuestConfig { root_shell: "/bin/sh:x".into(), ..d() },
            GuestConfig { graphical_autologin: Some("u\nAutomaticLogin=root".into()), ..d() },
            GuestConfig { graphical_autologin: Some("-u".into()), ..d() },
            GuestConfig { autologin_console: Some("../../x".into()), ..d() },
        ];
        for cfg in cases {
            let r = apply(&s.0, &cfg);
            assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("[guest]")), "{r:?}");
            let r = seed_boot_entries(&s.0, &s.0, &cfg);
            assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("[guest]")), "{r:?}");
        }
        assert!(!s.0.join("etc").exists());
    }

    #[test]
    fn a_quote_in_the_cmdline_is_escaped_in_the_offline_config() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("quote");
        let cfg = GuestConfig {
            cmdline: format!("{} foo=\"a b\" c=\\x", default_cmdline()),
            ..GuestConfig::default()
        };
        let _ = seed_boot_entries(&s.0, &s.0, &cfg);
        let body = s.read("boot-manager.offline.toml");
        let line = body.lines().find(|l| l.starts_with("cmdline")).expect("cmdline line");
        assert!(line.ends_with(" foo=\\\"a b\\\" c=\\\\x\""), "{line}");
    }

    #[test]
    fn a_created_shadow_is_readable_by_root_only() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new("shadow");
        let cfg = GuestConfig { root_password_hash: Some("$6$salt$hash".into()), ..Default::default() };
        apply(&s.0, &cfg).expect("apply");
        let mode = std::fs::metadata(s.0.join("etc/shadow")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(s.read("etc/shadow").starts_with("root:$6$salt$hash:"));
    }

    /// No initramfs means the root must be named by PARTUUID -- a bare kernel
    /// cannot resolve a label, and getting this wrong is an unbootable image.
    #[test]
    fn the_default_cmdline_names_the_root_by_partuuid() {
        let c = default_cmdline();
        assert!(c.contains(&format!("root=PARTUUID={ROOT_PARTUUID}")), "{c}");
        assert!(!c.contains("root=LABEL="), "{c}");
    }

    #[test]
    fn boot_config_pins_the_machine_id_and_the_cmdline() {
        let s = Scratch::new("bootcfg");
        let cfg = GuestConfig::default();
        apply(&s.0, &cfg).expect("apply");
        assert_eq!(s.read("etc/machine-id").trim(), cfg.machine_id);
        assert_eq!(s.read("etc/kernel/cmdline").trim(), cfg.cmdline);
        assert!(s.read("etc/boot-manager.toml").contains("tier = \"none\""));
        // fstab's root entry must match the kernel's root= exactly.
        let fstab = s.read("etc/fstab");
        assert!(fstab.contains(&format!("PARTUUID={ROOT_PARTUUID}\t/")), "{fstab}");
        assert!(fstab.contains(&cfg.esp_label), "{fstab}");
    }

    /// The staged config pins the same entry token the compose-time offline
    /// run used. Resolving it from /etc/machine-id instead is the defect: an
    /// installed system that regenerates its id writes the next kernel's BLS
    /// entry under a new namespace and orphans the composed one, which fails
    /// as a stale boot menu one upgrade later rather than as a build error.
    #[test]
    fn the_staged_boot_manager_config_pins_the_same_entry_token_the_offline_run_used() {
        let s = Scratch::new("entrytoken");
        let cfg = GuestConfig::default();
        apply(&s.0, &cfg).expect("apply");
        let staged = s.read("etc/boot-manager.toml");
        assert!(
            staged.contains(&format!("entry_token = \"{}\"", cfg.machine_id)),
            "{staged}"
        );

        let work = s.0.join("work");
        std::fs::create_dir_all(&work).expect("work");
        // No staged boot-manager binary: the run warns and declines, having
        // already written the config this compares against.
        seed_boot_entries(&s.0, &work, &cfg).expect("seed");
        let offline =
            std::fs::read_to_string(work.join("boot-manager.offline.toml")).expect("offline cfg");
        let token = |body: &str| -> String {
            body.lines()
                .find(|l| l.trim_start().starts_with("entry_token"))
                .and_then(|l| l.split_once('='))
                .map(|(_, v)| v.trim().trim_matches('"').to_string())
                .expect("entry_token")
        };
        assert_eq!(
            token(&staged),
            token(&offline),
            "the image and the offline run must namespace entries the same way"
        );
    }

    /// Without this the kernel mounts the top-level subvolume, which has `@`
    /// and `@home` in it and no `/usr`, and the boot ends there.
    #[test]
    fn the_btrfs_cmdline_names_the_subvolume_that_is_root() {
        let c = cmdline_for(RootShape::WritableBtrfs);
        assert!(c.contains("rootflags=subvol=@"), "{c}");
        assert!(c.contains("rootfstype=btrfs"), "{c}");
        assert!(c.contains(&format!("root=PARTUUID={ROOT_PARTUUID}")), "{c}");
        assert!(c.contains(" rw "), "the btrfs root is writable: {c}");
    }

    #[test]
    fn the_xfs_cmdline_is_the_writable_one_with_the_type_named() {
        let c = cmdline_for(RootShape::WritableXfs);
        assert!(c.contains("rootfstype=xfs"), "{c}");
        assert!(!c.contains("rootflags="), "xfs needs no mount data: {c}");
    }

    /// A cmdline can carry the subvolume and still not boot. Composed with
    /// no rootfstype=, the kernel offered subvol=@ to ext3 first and stopped
    /// there -- `ext3: unknown parameter subvol`, and a hang. The descriptor
    /// that did it came from the installer, which is why this is refused here
    /// rather than trusted to the caller.
    #[test]
    fn mount_data_with_no_filesystem_named_is_refused() {
        let s = Scratch::new("nofstype");
        let cfg = GuestConfig {
            cmdline: format!(
                "root=PARTUUID={ROOT_PARTUUID} rw rootflags=subvol={BTRFS_ROOT_SUBVOL} \
                 console=tty0"
            ),
            ..GuestConfig::for_root(RootShape::WritableBtrfs)
        };
        let r = apply(&s.0, &cfg);
        assert!(
            matches!(&r, Err(Error::Layout(m)) if m.contains("rootfstype=btrfs")),
            "{r:?}"
        );
    }

    #[test]
    fn a_cmdline_naming_a_filesystem_the_root_is_not_is_refused() {
        let s = Scratch::new("wrongfstype");
        let cfg = GuestConfig {
            cmdline: format!("root=PARTUUID={ROOT_PARTUUID} rw rootfstype=ext4 console=tty0"),
            ..GuestConfig::for_root(RootShape::WritableXfs)
        };
        let r = apply(&s.0, &cfg);
        assert!(
            matches!(&r, Err(Error::Layout(m)) if m.contains("rootfstype=ext4")),
            "{r:?}"
        );
    }

    /// Two entries over one partition, told apart only by `subvol=`, and the
    /// growfs on exactly one of them.
    #[test]
    fn a_btrfs_root_mounts_slash_from_at_and_home_from_at_home() {
        let s = Scratch::new("btrfsfstab");
        apply(&s.0, &GuestConfig::for_root(RootShape::WritableBtrfs)).expect("apply");
        let fstab = s.read("etc/fstab");

        let root = fstab.lines().find(|l| l.contains("\t/\t")).unwrap_or_default();
        assert!(root.contains("btrfs"), "{fstab}");
        assert!(root.contains("subvol=@,"), "{fstab}");
        assert!(root.contains("x-systemd.growfs"), "{fstab}");
        assert!(root.ends_with("0 0"), "btrfs has no boot-time fsck: {fstab}");

        let home = fstab.lines().find(|l| l.contains("\t/home\t")).unwrap_or_default();
        assert!(home.contains("subvol=@home"), "{fstab}");
        assert!(
            !home.contains("growfs"),
            "one filesystem, one resize: a second growfs unit repeats the same ioctl: {fstab}"
        );
        assert!(
            home.contains(&format!("PARTUUID={ROOT_PARTUUID}")),
            "both subvolumes live on the root partition: {fstab}"
        );
        // Order is load-bearing: /home cannot mount before / exists.
        let slash = fstab.find("\t/\t").expect("root entry");
        assert!(slash < fstab.find("\t/home\t").expect("home entry"), "{fstab}");
    }

    /// Without these, repart and growfs-root raced udev's btrfs rescan and
    /// failed on `/dev/root` on every boot of a btrfs install.
    #[test]
    fn a_btrfs_root_without_an_initrd_waits_for_its_device_and_masks_gpt_auto() {
        let s = Scratch::new("btrfswait");
        let cfg = GuestConfig {
            root_partuuid: "BEE54428-A818-486C-A00C-CF25AF90CCFB".into(),
            ..GuestConfig::for_root(RootShape::WritableBtrfs)
        };
        apply(&s.0, &cfg).expect("apply");
        // What systemd-escape printed for the installed disk the fix was
        // proven on.
        let device = "dev-disk-by\\x2dpartuuid-bee54428\\x2da818\\x2d486c\\x2da00c\\x2dcf25af90ccfb.device";
        for unit in ["systemd-repart.service", "systemd-growfs-root.service"] {
            let drop = s.read(&format!("etc/systemd/system/{unit}.d/50-btrfs-root-device.conf"));
            assert!(drop.contains(&format!("\nWants={device}\n")), "{unit}: {drop}");
            assert!(drop.contains(&format!("\nAfter={device}\n")), "{unit}: {drop}");
        }
        let mask = std::fs::read_link(s.0.join("etc/systemd/system-generators/systemd-gpt-auto-generator"))
            .expect("gpt-auto masked");
        assert_eq!(mask, Path::new("/dev/null"));
    }

    /// ext4 and xfs report their real device, and an initrd mounts btrfs
    /// through one, so none of them needs the wait or loses gpt-auto.
    #[test]
    fn only_a_btrfs_root_without_an_initrd_gets_the_device_wait() {
        for (shape, initrd) in [
            (RootShape::WritableExt4, Initrd::None),
            (RootShape::WritableXfs, Initrd::None),
            (RootShape::WritableBtrfs, Initrd::Dracut),
        ] {
            let s = Scratch::new("nowait");
            let cfg = GuestConfig {
                initrd,
                ..GuestConfig::for_root(shape)
            };
            apply(&s.0, &cfg).expect("apply");
            assert!(
                !s.0.join("etc/systemd/system/systemd-repart.service.d").exists(),
                "{shape:?} {initrd:?}"
            );
            assert!(
                !s.0.join("etc/systemd/system-generators").exists(),
                "{shape:?} {initrd:?}"
            );
        }
    }

    #[test]
    fn an_xfs_root_grows_its_filesystem_and_asks_for_no_fsck() {
        let s = Scratch::new("xfsfstab");
        apply(&s.0, &GuestConfig::for_root(RootShape::WritableXfs)).expect("apply");
        let fstab = s.read("etc/fstab");
        let root = fstab.lines().find(|l| l.contains("\t/\t")).unwrap_or_default();
        assert!(root.contains("\txfs\t"), "{fstab}");
        assert!(root.contains("x-systemd.growfs"), "{fstab}");
        assert!(root.ends_with("0 0"), "fsck.xfs is a stub: {fstab}");
    }

    /// The partition growth is filesystem-agnostic, so every writable shape
    /// gets the same drop-in and none of them the live one.
    #[test]
    fn every_writable_shape_grows_the_root_partition() {
        for shape in [
            RootShape::WritableExt4,
            RootShape::WritableXfs,
            RootShape::WritableBtrfs,
        ] {
            let s = Scratch::new("grow");
            apply(&s.0, &GuestConfig::for_root(shape)).expect("apply");
            assert!(
                s.read("usr/lib/repart.d/50-root.conf").contains("Type=root"),
                "{shape:?}"
            );
            assert!(
                !s.0.join("usr/lib/repart.d/70-persist.conf").exists(),
                "{shape:?}"
            );
            assert!(
                s.read("etc/boot-manager.toml").contains("tier = \"none\""),
                "no writable shape needs an initrd: {shape:?}"
            );
        }
    }

    /// A descriptor may override the cmdline outright, and an override that
    /// drops the subvolume produces an image that cannot boot. Refused at
    /// compose time rather than at the far end.
    #[test]
    fn a_btrfs_cmdline_without_the_subvolume_is_refused_by_name() {
        let s = Scratch::new("nosubvol");
        let cfg = GuestConfig {
            root: RootShape::WritableBtrfs,
            ..GuestConfig::default()
        };
        let r = apply(&s.0, &cfg);
        assert!(
            matches!(&r, Err(Error::Layout(m)) if m.contains("rootflags=subvol=@")),
            "{r:?}"
        );
    }

    /// `subvol=@home` contains `subvol=@` as a substring and is a different
    /// subvolume, so the check has to compare whole options.
    #[test]
    fn naming_only_the_home_subvolume_does_not_satisfy_the_check() {
        assert!(!names_root_subvol("root=x rootflags=subvol=@home rw"));
        assert!(names_root_subvol("root=x rootflags=subvol=@ rw"));
        assert!(names_root_subvol("rootflags=compress=zstd,subvol=@"));
        assert!(!names_root_subvol("root=x rw"));
    }

    #[test]
    fn dhcp_writes_the_network_and_enables_networkd() {
        let s = Scratch::new("dhcp");
        apply(&s.0, &GuestConfig::default()).expect("apply");
        assert!(s.read("etc/systemd/network/20-dhcp.network").contains("DHCP=yes"));
        assert!(s
            .0
            .join("etc/systemd/system/multi-user.target.wants/systemd-networkd.service")
            .is_symlink());
    }

    #[test]
    fn dhcp_off_writes_nothing() {
        let s = Scratch::new("nodhcp");
        let cfg = GuestConfig {
            dhcp: false,
            ..GuestConfig::default()
        };
        apply(&s.0, &cfg).expect("apply");
        assert!(!s.0.join("etc/systemd/network").exists());
    }

    /// A locked-root image is the point of the posture, so no hash means no
    /// shadow edit at all rather than an empty password.
    #[test]
    fn no_password_hash_leaves_shadow_alone() {
        let s = Scratch::new("nopw");
        apply(&s.0, &GuestConfig::default()).expect("apply");
        assert!(!s.0.join("etc/shadow").exists());
        assert!(s.read("usr/lib/systemd/system/serial-getty@ttyS0.service.d/autologin.conf").is_empty());
    }

    #[test]
    fn graphical_autologin_names_the_user_in_the_daemon_section() {
        let s = Scratch::new("gdm");
        let cfg = GuestConfig {
            graphical_autologin: Some("live-usb-user".into()),
            ..GuestConfig::default()
        };
        apply(&s.0, &cfg).expect("apply");
        let conf = s.read("etc/gdm/custom.conf");

        // Both keys, and both under [daemon]: gdm reads AutomaticLogin from the
        // first [daemon] it finds, and ignores the name entirely unless
        // AutomaticLoginEnable is also true.
        let daemon = conf
            .split("[daemon]")
            .nth(1)
            .expect("no [daemon] section")
            .split("\n[")
            .next()
            .unwrap()
            .to_string();
        assert!(daemon.contains("AutomaticLoginEnable=True"), "{conf}");
        assert!(daemon.contains("AutomaticLogin=live-usb-user"), "{conf}");
        assert_eq!(conf.matches("[daemon]").count(), 1, "duplicate section:\n{conf}");
    }

    #[test]
    fn no_graphical_autologin_leaves_gdm_config_untouched() {
        let s = Scratch::new("gdm-off");
        apply(&s.0, &GuestConfig::default()).expect("apply");
        assert!(
            !s.0.join("etc/gdm/custom.conf").exists(),
            "wrote a gdm config nobody asked for, shadowing the package's"
        );
    }

    #[test]
    fn a_password_hash_rewrites_root_in_both_databases() {
        let s = Scratch::new("pw");
        let cfg = GuestConfig {
            root_password_hash: Some("$6$salt$hash".into()),
            autologin_console: Some("ttyS0".into()),
            ..GuestConfig::default()
        };
        apply(&s.0, &cfg).expect("apply");
        assert!(s.read("etc/shadow").starts_with("root:$6$salt$hash:"));
        assert!(s.read("etc/passwd").contains("root:x:0:0:root:/root:/bin/bash"));
        assert!(s
            .read("usr/lib/systemd/system/serial-getty@ttyS0.service.d/autologin.conf")
            .contains("--autologin root"));
    }

    /// sysusers may or may not have written a root line already; both paths
    /// must end with exactly one.
    #[test]
    fn rewriting_replaces_an_existing_line_rather_than_duplicating_it() {
        let s = Scratch::new("rewrite");
        let shadow = s.0.join("etc/shadow");
        write(&shadow, "bin:*:20000:0:99999:7:::\nroot:!:19000:0:99999:7:::\n").expect("seed");
        rewrite_line(&shadow, "root", "root:$6$new:20000:0:99999:7:::").expect("rewrite");
        let body = std::fs::read_to_string(&shadow).expect("read");
        assert_eq!(body.matches("root:").count(), 1, "{body}");
        assert!(body.contains("root:$6$new:"), "{body}");
        // and it did not eat the other account
        assert!(body.contains("bin:*:"), "{body}");
    }

    #[test]
    fn rewriting_appends_when_the_line_is_absent() {
        let s = Scratch::new("append");
        let passwd = s.0.join("etc/passwd");
        write(&passwd, "bin:x:1:1:bin:/:/sbin/nologin\n").expect("seed");
        rewrite_line(&passwd, "root", "root:x:0:0:root:/root:/bin/sh").expect("rewrite");
        let body = std::fs::read_to_string(&passwd).expect("read");
        assert!(body.contains("root:x:0:0"), "{body}");
        assert!(body.contains("bin:x:1:1"), "{body}");
    }

    #[test]
    fn a_read_only_root_keeps_its_own_initrd_even_when_dracut_is_asked_for() {
        let s = initrd_section(RootShape::ReadOnlyErofs, Initrd::Dracut);
        assert!(s.contains(LIVE_TEMPLATE), "{s}");
        assert!(!s.contains("dracut"), "{s}");
    }

    #[test]
    fn a_boot_manager_killed_by_a_signal_reports_no_exit_code() {
        if std::env::var_os("BOOT_MANAGER_BIN").is_some() {
            eprintln!("skip: BOOT_MANAGER_BIN overrides the staged stand-in");
            return;
        }
        let s = Scratch::new("killedbm");
        let bin = s.0.join("usr/bin/boot-manager");
        std::fs::create_dir_all(bin.parent().unwrap()).expect("bin dir");
        crate::write_stand_in(&bin, "#!/bin/sh\nkill -9 $$\n");
        let r = seed_boot_entries(&s.0, &s.0, &GuestConfig::default());
        assert!(matches!(&r, Err(Error::Tool { code: -1, .. })), "{r:?}");
    }
}
