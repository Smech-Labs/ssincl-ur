//! End-to-end harness test against a real base image.
//!
//! Gated on `TEST_VM_BASE_IMAGE`: with the var unset (the normal
//! `cargo test` case) the test returns immediately, so CI without a
//! fixture stays green. test-vm-assets ships the fedora-x86_64
//! qcow2 this drives; see test-vm/BASE_IMAGE_FIXTURE_BRIEF.md.
//!
//!   export TEST_VM_BASE_IMAGE=/path/to/fedora-x86_64.qcow2
//!   export TEST_VM_SSH_KEY=/path/to/id_ed25519
//!   cargo test -p test-vm --test integration

use std::path::PathBuf;

use test_vm::boot;

#[test]
fn end_to_end_against_base_image() {
    let Some(image) = std::env::var_os("TEST_VM_BASE_IMAGE").map(PathBuf::from) else {
        return; // skip when not configured
    };

    let mut vm = boot(&image).expect("boot");

    let uname = vm.exec("uname -a").expect("uname");
    assert_eq!(
        uname.exit_code,
        0,
        "uname failed: {}",
        String::from_utf8_lossy(&uname.stderr)
    );
    assert!(!uname.stdout.is_empty());

    vm.snapshot("baseline").expect("snapshot");
    vm.exec("touch /tmp/dirty").expect("touch");
    vm.restore("baseline").expect("restore");

    let check = vm.exec("test -f /tmp/dirty").expect("check");
    assert_ne!(
        check.exit_code, 0,
        "restore should have wiped /tmp/dirty"
    );

    vm.shutdown().expect("shutdown");
}
