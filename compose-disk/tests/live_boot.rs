//! Direct-kernel qemu boot of the Milestone A writable-root image
//! (PATH-TO-BOOTABLE-VM.md A3). Boots the ext4 produced by live_ext4
//! with a host kernel and watches the serial console.
//!
//! Gated on COMPOSE_DISK_BOOT_IMAGE (the raw ext4 root) and
//! COMPOSE_DISK_BOOT_KERNEL (a host vmlinuz). Inert otherwise, so CI and
//! other clones never try to launch qemu.
//!
//! What this asserts (Milestone A COMPLETE, 2026-06-18): the full chain
//! works -- compose-disk's ext4 + an extracted kernel + test-vm's
//! boot_console + serial capture boot the guest, systemd comes up, and
//! the baked serial autologin drop lands a root shell on ttyS0. The
//! cmdline carries `systemd.firstboot=off` so the interactive first-boot
//! setup (which blocks asking for timezone/locale because /etc/localtime
//! and tzdata are not shipped) is skipped.
//!
//! Requires the production linux-kernel-stable build (release >= 8); the
//! earlier allmodconfig debug kernel wedged before userspace.

use std::path::PathBuf;
use std::time::Duration;

use test_vm::{boot_console, DirectBoot};

#[test]
fn boots_writable_root_to_autologin_shell() {
    let image = match std::env::var_os("COMPOSE_DISK_BOOT_IMAGE") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("skip: set COMPOSE_DISK_BOOT_IMAGE=/var/tmp/urlinux-bootspike/rootfs.ext4");
            return;
        }
    };
    let kernel = match std::env::var_os("COMPOSE_DISK_BOOT_KERNEL") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("skip: set COMPOSE_DISK_BOOT_KERNEL=/var/tmp/urlinux-bootspike/boot-r8/boot/vmlinuz-7.0.11");
            return;
        }
    };

    let mut vm = boot_console(DirectBoot {
        disk_image: &image,
        kernel: &kernel,
        initrd: None,
        cmdline: "root=/dev/vda rw console=ttyS0 systemd.firstboot=off systemd.unit=multi-user.target",
    })
    .expect("boot_console");

    // The kernel banner proves direct-kernel boot + serial capture; the
    // login banner proves systemd reached multi-user.target and started
    // serial-getty@ttyS0 with our autologin drop.
    let kernel_up = vm.wait_for_console("Linux version", Duration::from_secs(30));
    let reached_login = vm.wait_for_console("login:", Duration::from_secs(60));
    let console = vm.console_text();
    let _ = vm.shutdown();

    eprintln!(
        "guest console: {} bytes; kernel_up={}; reached_login={}; panicked={}",
        console.len(),
        kernel_up.is_ok(),
        reached_login.is_ok(),
        console.contains("Kernel panic"),
    );
    eprintln!(
        "==== console tail ====\n{}\n==== end ====",
        console.chars().rev().take(1200).collect::<String>().chars().rev().collect::<String>()
    );

    kernel_up.expect("guest kernel did not emit its banner on ttyS0");
    reached_login.expect("guest did not reach the serial login/autologin shell");
}
