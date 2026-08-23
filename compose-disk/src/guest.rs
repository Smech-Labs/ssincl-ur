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
use crate::gpt::ROOT_PARTUUID;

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
}

impl Default for GuestConfig {
    fn default() -> Self {
        GuestConfig {
            machine_id: "0ec1a5d4b7f24c0e9a3b6d8f10245c37".into(),
            cmdline: default_cmdline(),
            root_password_hash: None,
            autologin_console: None,
            graphical_autologin: None,
            root_shell: "/bin/bash".into(),
            dhcp: true,
            esp_label: "URLINUXESP".into(),
            boot_timeout: 5,
            boot_extra: 3,
            seed_boot_entries: true,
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
    format!(
        "root=PARTUUID={ROOT_PARTUUID} rw console=ttyS0,115200 console=tty0 \
         systemd.firstboot=off audit=0"
    )
}

/// Write every guest fact into the staged tree.
pub fn apply(staging: &Path, cfg: &GuestConfig) -> Result<(), Error> {
    bake_boot_config(staging, cfg)?;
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

/// fstab, machine-id, the kernel cmdline and boot-manager's own config.
fn bake_boot_config(staging: &Path, cfg: &GuestConfig) -> Result<(), Error> {
    let etc = staging.join("etc");

    // The root entry matches the kernel's `root=` exactly, so the fstab
    // generator's `-.mount` describes the filesystem already mounted rather
    // than a second name for it.
    write(
        &etc.join("fstab"),
        &format!(
            "PARTUUID={ROOT_PARTUUID}\t/\text4\tdefaults\t0 1\n\
             LABEL={}\t/boot\tvfat\tumask=0077,shortname=winnt\t0 2\n",
            cfg.esp_label
        ),
    )?;
    write(&etc.join("machine-id"), &format!("{}\n", cfg.machine_id))?;
    write(&etc.join("kernel/cmdline"), &format!("{}\n", cfg.cmdline))?;
    write(
        &etc.join("boot-manager.toml"),
        &format!(
            "boot_root = \"/boot\"\n\
             timeout = {}\n\
             extra = {}\n\
             \n\
             [initrd]\n\
             tier = \"none\"\n",
            cfg.boot_timeout, cfg.boot_extra
        ),
    )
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
    rewrite_line(
        &etc.join("shadow"),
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
pub fn seed_boot_entries(
    staging: &Path,
    work_dir: &Path,
    cfg: &GuestConfig,
) -> Result<bool, Error> {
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
            "boot_root   = \"{}\"\n\
             entry_token = \"{}\"\n\
             cmdline     = \"{}\"\n\
             timeout     = {}\n\
             extra       = {}\n\
             \n\
             [initrd]\n\
             tier = \"none\"\n",
            staging.join("boot").display(),
            cfg.machine_id,
            cfg.cmdline,
            cfg.boot_timeout,
            cfg.boot_extra,
        ),
    )?;

    let out = match Command::new(&bin)
        .arg("update")
        .arg("--offline")
        .arg("--usr")
        .arg(staging.join("usr/lib/kernels"))
        .arg("--state")
        .arg(staging.join("var/lib/boot-manager"))
        .arg("--config")
        .arg(&cfg_path)
        .output()
    {
        Ok(o) => o,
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
}
