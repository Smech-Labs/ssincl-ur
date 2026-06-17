//! Direct-kernel qemu boot of the Milestone A writable-root image
//! (PATH-TO-BOOTABLE-VM.md A3). Boots the ext4 produced by live_ext4
//! with a host kernel and watches the serial console.
//!
//! Gated on COMPOSE_DISK_BOOT_IMAGE (the raw ext4 root) and
//! COMPOSE_DISK_BOOT_KERNEL (a host vmlinuz). Inert otherwise, so CI and
//! other clones never try to launch qemu.
//!
//! What this asserts: the full A3 chain works -- compose-disk's ext4 +
//! an extracted kernel + test-vm's boot_console + serial capture get the
//! guest kernel running and talking on ttyS0. It does NOT assert reaching
//! a login prompt: the current linux-kernel-stable build is an
//! allmodconfig debug kernel (KASAN + CONFIG_KGDB_TESTS + lockdep) that
//! wedges/panics during device init before userspace. Booting to login
//! waits on a production kernel config (Milestone B2, linux-kernel-stable
//! recipe). The test reports the userspace outcome for visibility.

use std::path::PathBuf;
use std::time::Duration;

use test_vm::{boot_console, DirectBoot};

#[test]
fn direct_kernel_boot_brings_up_the_guest_kernel() {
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
            eprintln!("skip: set COMPOSE_DISK_BOOT_KERNEL=/var/tmp/urlinux-bootspike/boot/vmlinuz-7.0.11");
            return;
        }
    };

    let mut vm = boot_console(DirectBoot {
        disk_image: &image,
        kernel: &kernel,
        initrd: None,
        cmdline: "root=/dev/vda rw console=ttyS0",
    })
    .expect("boot_console");

    // The kernel banner proves the direct-kernel boot + serial capture
    // chain works end to end.
    let kernel_up = vm.wait_for_console("Linux version", Duration::from_secs(30));

    // Best-effort: did userspace come up? Logged, not asserted -- blocked
    // on the debug-kernel config (see the module comment).
    let reached_login = vm
        .wait_for_console("login", Duration::from_secs(20))
        .is_ok();
    let console = vm.console_text();
    let _ = vm.shutdown();

    let panicked = console.contains("Kernel panic");
    eprintln!(
        "guest console: {} bytes; kernel_up={}; reached_login={}; panicked={}",
        console.len(),
        kernel_up.is_ok(),
        reached_login,
        panicked
    );
    eprintln!(
        "==== console tail ====\n{}\n==== end ====",
        console.chars().rev().take(1200).collect::<String>().chars().rev().collect::<String>()
    );

    kernel_up.expect("guest kernel did not emit its banner on ttyS0");
    if !reached_login {
        eprintln!(
            "NOTE: userspace not reached -- expected on the current allmodconfig \
             debug kernel (KASAN/KGDB_TESTS). Boot-to-login awaits a production \
             linux-kernel-stable config (Milestone B2)."
        );
    }
}
