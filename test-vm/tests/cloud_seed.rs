//! End-to-end: a composed cloud image provisions itself from a config drive.
//!
//! This is the acceptance test for three things at once, which is the point --
//! each has been proven alone and never together:
//!
//! - `pkg compose` emits a qcow2 that boots **itself** (OVMF -> sd-boot -> the
//!   seeded BLS entry -> systemd), with nothing handed to qemu but the disk and
//!   the seed.
//! - `instance-setup` finds the seed by filesystem label before the network is
//!   up and turns it into systemd credentials.
//! - `openssh`'s server subpackage takes the resulting user record -- the
//!   account, its shell, its home and its authorized key -- and lets the
//!   administrator in.
//!
//! The image under test has a **locked root and no baked authorized keys**, so
//! sshd answering as the seeded user is not a convenience: it is the assertion.
//! Nothing else could have created that account.
//!
//! The keypair is generated per run and lives only in the test's temp dir. That
//! is deliberate -- a key checked in anywhere would let this pass against an
//! image that had it baked in, which is exactly the failure being excluded.
//!
//! Gated: inert unless `TEST_VM_CLOUD_IMAGE` names a composed qcow2. Build one
//! with:
//!
//! ```text
//! unshare -Ur cargo run -p pkg-cli --bin pkg -- compose \
//!     --composition=/data/images/generic-cloud/composition.toml \
//!     --output=/var/tmp/generic-cloud.qcow2
//!
//! TEST_VM_CLOUD_IMAGE=/var/tmp/generic-cloud.qcow2 \
//! TEST_VM_FIRMWARE=/usr/share/edk2/ovmf/OVMF_CODE.fd \
//! cargo test -p test-vm --test cloud_seed -- --nocapture
//! ```
//!
//! `TEST_VM_FIRMWARE` is not optional in practice: these images boot through
//! systemd-boot, and SeaBIOS cannot load it.

use std::path::{Path, PathBuf};
use std::process::Command;

use test_vm::{ImageBoot, Layout, Seed, Vm};

const HOSTNAME: &str = "urlinux-cloud";
const ADMIN: &str = "operator";

fn image() -> Option<PathBuf> {
    match std::env::var_os("TEST_VM_CLOUD_IMAGE").map(PathBuf::from) {
        Some(p) if p.exists() => Some(p),
        Some(p) => panic!("TEST_VM_CLOUD_IMAGE={} does not exist", p.display()),
        None => {
            eprintln!("skip: set TEST_VM_CLOUD_IMAGE to a composed qcow2");
            None
        }
    }
}

/// A fresh keypair, returned as (private key path, public key line).
fn keypair(dir: &Path) -> (PathBuf, String) {
    let key = dir.join("id_ed25519");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "cloud-seed-test", "-f"])
        .arg(&key)
        .output()
        .expect("spawn ssh-keygen");
    assert!(out.status.success(), "ssh-keygen: {:?}", out);
    let pubkey = std::fs::read_to_string(key.with_extension("pub"))
        .expect("read public key")
        .trim()
        .to_string();
    (key, pubkey)
}

fn user_data(pubkey: &str) -> String {
    // `sudo` has no default here: instance-setup grants escalation only when
    // the seed asks for it, so asking is part of what this exercises.
    format!(
        "#cloud-config\n\
         hostname: {HOSTNAME}\n\
         users:\n\
         \x20 - name: {ADMIN}\n\
         \x20   gecos: Cloud Operator\n\
         \x20   shell: /bin/bash\n\
         \x20   sudo: ALL=(ALL) NOPASSWD:ALL\n\
         \x20   ssh-authorized-keys:\n\
         \x20     - {pubkey}\n"
    )
}

fn meta_data(layout: Layout) -> String {
    match layout {
        // NoCloud's meta-data is YAML; OpenStack's is JSON. Getting this wrong
        // is not fatal to the boot -- which is why the test says it explicitly
        // rather than reusing one document for both.
        Layout::NoCloud => format!("instance-id: iid-cloud-seed\nlocal-hostname: {HOSTNAME}\n"),
        Layout::OpenStack => format!(
            "{{\"uuid\": \"iid-cloud-seed\", \"hostname\": \"{HOSTNAME}\"}}\n"
        ),
    }
}

fn stdout(vm: &mut Vm, cmd: &str) -> String {
    let r = vm.exec(cmd).expect("ssh exec");
    assert_eq!(
        r.exit_code,
        0,
        "`{cmd}` exited {}: {}",
        r.exit_code,
        String::from_utf8_lossy(&r.stderr)
    );
    String::from_utf8_lossy(&r.stdout).trim().to_string()
}

/// Boot `image` with a seed in `layout` and assert the guest provisioned
/// itself from it.
fn provisions_from(layout: Layout) {
    let Some(image) = image() else { return };

    let dir = tempfile::tempdir().expect("temp dir");
    let (key, pubkey) = keypair(dir.path());
    let seed_iso = dir.path().join("seed.iso");
    Seed {
        layout,
        meta_data: Some(meta_data(layout)),
        user_data: Some(user_data(&pubkey)),
        network_config: None,
    }
    .write_iso(&seed_iso)
    .expect("write seed iso");

    let firmware = std::env::var_os("TEST_VM_FIRMWARE").map(PathBuf::from);
    let mut vm = test_vm::boot_image(ImageBoot {
        disk_image: &image,
        seed_iso: Some(&seed_iso),
        firmware: firmware.as_deref(),
        ssh_user: Some(ADMIN),
        ssh_key: Some(&key),
        ssh_timeout: None,
    })
    .unwrap_or_else(|e| panic!("boot with a {} seed: {e}", layout.label()));

    // Reaching here already proves the chain: the image booted itself, found
    // the seed, created the account and installed its key, and sshd accepted
    // it. The rest is about *what* it provisioned.
    assert_eq!(stdout(&mut vm, "id -un"), ADMIN);
    // `uname -n`, not `hostname(1)`: that binary comes from net-tools and this
    // closure has no reason to carry it. Both halves are checked because
    // instance-setup deliberately does both -- the file alone would take
    // effect only on the next boot, the live setting alone would leave nothing
    // behind.
    assert_eq!(stdout(&mut vm, "uname -n"), HOSTNAME);
    assert_eq!(stdout(&mut vm, "cat /etc/hostname"), HOSTNAME);

    // The user record, not just the login: the account's shell and gecos come
    // from the seed through userdb, so a login that worked with the wrong
    // shell would mean the record was ignored and something else let us in.
    let passwd = stdout(&mut vm, &format!("getent passwd {ADMIN}"));
    assert!(passwd.contains("/bin/bash"), "{passwd}");
    assert!(passwd.contains("Cloud Operator"), "{passwd}");

    // Escalation, which the seed had to ask for. `-n` so a prompt fails rather
    // than hangs.
    assert_eq!(stdout(&mut vm, "sudo -n id -un"), "root");

    // The posture: root is locked. `L` (or `LK`) in field 2 of passwd -S.
    let root = stdout(&mut vm, "sudo -n passwd -S root");
    let state = root.split_whitespace().nth(1).unwrap_or_default().to_string();
    assert!(state.starts_with('L'), "root is not locked: {root}");

    // The units that did the work, by name, so a pass says which mechanism ran.
    assert_eq!(
        stdout(&mut vm, "systemctl is-active instance-setup-pre-network.service"),
        "active"
    );
    assert_eq!(
        stdout(&mut vm, "systemctl is-active systemd-userdb-load-credentials.service"),
        "active"
    );
    // Either spelling is a working sshd, and which one is live is the openssh
    // recipe's business, not this test's: the socket unit is what a preset
    // enables, and sshd.service then shows `inactive` while sshd@<conn> handles
    // the connection that is asking the question.
    let listener = stdout(
        &mut vm,
        "for u in sshd.socket sshd.service; do echo \"$u=$(systemctl is-active $u)\"; done",
    );
    assert!(
        listener.contains("=active"),
        "no sshd unit is active: {listener:?}"
    );
    eprintln!("[{}] sshd: {}", layout.label(), listener.replace('\n', " "));

    // The credentials themselves, which is where a half-working seed shows up:
    // instance-setup writes a user record per account into the credstore.
    // Through sudo: the credstore is 0700 root-owned, which is the point of it.
    let creds = stdout(&mut vm, "sudo -n ls /run/credstore/");
    assert!(
        creds.contains(&format!("userdb.user.{ADMIN}")),
        "no user record in the credstore: {creds}"
    );

    // Not an assertion: a failed unit that does not break provisioning is
    // still worth seeing in the log of a passing run.
    let health = stdout(&mut vm, "systemctl is-system-running || true");
    eprintln!("[{}] system state: {health}", layout.label());
    if health != "running" {
        eprintln!(
            "[{}] failed units:\n{}",
            layout.label(),
            stdout(&mut vm, "systemctl --failed --no-legend || true")
        );
    }

    // The console carried the provisioning story, which is the only channel a
    // locked-root instance has when the seed fails.
    //
    // A guest can pass every check above and still fail this one, and that is
    // worth failing over: it means the console ordering is wrong (the last
    // `console=` on the cmdline is what /dev/console resolves to), so the one
    // channel a locked-root instance has for reporting a *failed* seed carries
    // kmsg and nothing else.
    let console = vm.console_text();
    let said: Vec<&str> = console
        .lines()
        .filter(|l| l.contains("instance-setup:"))
        .collect();
    assert!(
        !said.is_empty(),
        "instance-setup said nothing on the console ({} bytes captured); \
         check that ttyS0 is the LAST console= on the kernel cmdline",
        console.len()
    );
    eprintln!("[{}] {}", layout.label(), said.join("\n"));

    vm.shutdown().expect("shutdown");
}

/// NoCloud (`cidata`) -- what local libvirt tooling emits, and the layout a
/// developer will reach for first.
#[test]
fn provisions_from_a_nocloud_seed() {
    provisions_from(Layout::NoCloud);
}

/// OpenStack (`config-2`) -- the same image and the same assertions off a
/// different layout, so a passing NoCloud run cannot hide a datasource that
/// only ever looks in one place.
#[test]
fn provisions_from_an_openstack_config_drive() {
    provisions_from(Layout::OpenStack);
}
