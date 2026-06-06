//! VM integration test for the FHS-install backend
//! (docs/components/compose-fhs.md acceptance criterion
//! "VM integration test passes").
//!
//! Gated on `TEST_VM_BASE_IMAGE`: with the var unset (the normal
//! `cargo test` case) the test returns immediately, so CI without a
//! fixture stays green. Same gating convention as test-vm's
//! tests/integration.rs. test-vm-assets ships the fedora-x86_64
//! qcow2 this drives; see test-vm/BASE_IMAGE_FIXTURE_BRIEF.md.
//!
//!   export TEST_VM_BASE_IMAGE=/path/to/fedora-x86_64.qcow2
//!   export TEST_VM_SSH_KEY=/path/to/id_ed25519
//!   cargo test -p compose-fhs --test vm
//!
//! ## What this proves, and what it deliberately does not
//!
//! compose-fhs is host-side library code: `FhsComposer` drives
//! `pkg_install::Engine` against host filesystem paths. There is no
//! `pkg-cli` yet (0% design), so nothing inside the guest can drive
//! an online install directly. This test therefore:
//!
//!   1. Materializes a real closure on the HOST via the reproducible
//!      `open_at` buildroot path (target_root != "/"; triggers
//!      suppressed by design -- the path the unit suite already
//!      proves byte-reproducible).
//!   2. Transfers the materialized tree + the pkg-state DB into a
//!      real Fedora guest and unpacks them at "/" and
//!      "/var/lib/pkg/".
//!   3. Runs `mock-pkg-cli`, an explicitly-labelled stand-in for the
//!      not-yet-built pkg-cli online-install glue, which dispatches
//!      the one trigger this fixture's payload matches (ldconfig).
//!   4. Asserts, against the live guest kernel: the payload files
//!      landed at their FHS paths with correct bytes; the pkg-state
//!      record is present and well-formed; and the trigger actually
//!      ran (ld.so.cache was rebuilt -- a fresh inode, independent
//!      of mtime-second granularity and of the fixture .so's
//!      ELF validity).
//!
//! The mock is NOT a reimplementation of triggers-runner. Real
//! path-rule trigger matching is triggers-runner's responsibility
//! (covered by its own suite and by pkg-install's
//! install_of_lib_path_matches_ldconfig_rule_and_records_result);
//! wiring the online path to it is pkg-cli's job. This test's
//! contribution is the end-to-end guest plumbing: a compose-fhs
//! buildroot, unpacked onto a real root, is usable by a real
//! distribution and the trigger command it implies succeeds against
//! a live system.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use compose_core::Composer;
use compose_fhs::{FhsComposer, PayloadStore, RepoIndex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_resolve::{Closure, Selected};
use sha2::{Digest, Sha256};
use test_vm::{Vm, boot};

#[derive(Default)]
struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    fn insert(&self, sha256: impl Into<String>, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha256.into(), bytes);
    }
}

impl PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let bytes = self
            .by_sha
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no payload for sha256={sha256}"),
                )
            })?;
        Ok(Box::new(Cursor::new(bytes)))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn regular(path: &str, content: &[u8], mode: u32) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

/// Two-file fixture: a fake shared object under /usr/lib (matches the
/// default ldconfig trigger rule) plus an executable under /usr/bin.
fn fixture_manifest(lib: (&str, &[u8]), bin: (&str, &[u8])) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "foo".into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![regular(lib.0, lib.1, 0o644), regular(bin.0, bin.1, 0o755)],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut manifest: Manifest, files: &[(&str, &[u8])]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    for (path, bytes) in files {
        let staged = staging.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, bytes).unwrap();
    }
    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

/// Run a guest command and fail the test if it exits non-zero.
fn run_ok(vm: &mut Vm, cmd: &str) -> String {
    let r = vm.exec(cmd).expect("ssh exec");
    assert_eq!(
        r.exit_code,
        0,
        "guest command failed ({}): `{cmd}`\nstdout: {}\nstderr: {}",
        r.exit_code,
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr),
    );
    String::from_utf8_lossy(&r.stdout).trim().to_string()
}

/// Push every entry under `host_root` into the guest at
/// `guest_root`, preserving relative layout, file modes, and
/// symlinks. The minimal mkosi fixture has no `tar`/`cpio`, so the
/// transfer is plain scp (test-vm's copy_to) plus coreutils
/// mkdir/chmod and ln, all of which the base image does ship.
fn push_tree(vm: &mut Vm, host_root: &Path, guest_root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let mut ents: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        ents.sort();
        for p in ents {
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() && !meta.file_type().is_symlink() {
                out.push(p.clone());
                walk(root, &p, out);
            } else {
                out.push(p);
            }
        }
        let _ = root;
    }

    let mut entries = Vec::new();
    walk(host_root, host_root, &mut entries);

    for path in entries {
        let rel = path.strip_prefix(host_root).unwrap();
        let dest = guest_root.join(rel);
        let dest_str = dest.to_str().expect("ascii guest path");
        let meta = std::fs::symlink_metadata(&path).unwrap();

        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path).unwrap();
            let parent = dest.parent().unwrap().to_str().unwrap();
            run_ok(vm, &format!("mkdir -p {parent}"));
            run_ok(
                vm,
                &format!(
                    "ln -sfn {} {dest_str}",
                    target.to_str().expect("ascii symlink target")
                ),
            );
        } else if meta.is_dir() {
            run_ok(vm, &format!("mkdir -p {dest_str}"));
        } else {
            let parent = dest.parent().unwrap().to_str().unwrap();
            run_ok(vm, &format!("mkdir -p {parent}"));
            vm.copy_to(&path, &dest).expect("scp file into guest");
            let mode = meta.permissions().mode() & 0o7777;
            run_ok(vm, &format!("chmod {mode:o} {dest_str}"));
        }
    }
}

#[test]
fn fhs_buildroot_materializes_and_triggers_on_a_real_guest() {
    let Some(image) = std::env::var_os("TEST_VM_BASE_IMAGE").map(PathBuf::from) else {
        return; // skip when not configured
    };

    // ---- Host: build the closure + materialize a buildroot. ----
    let lib_path = "/usr/lib/libfoo.so.1";
    let bin_path = "/usr/bin/foo-tool";
    let lib_bytes: &[u8] = b"\x7fELF\x02\x01\x01\x00urlinux-compose-fhs-vm-fixture";
    let bin_bytes: &[u8] = b"#!/bin/sh\necho foo-tool ran\n";

    let manifest = fixture_manifest((lib_path, lib_bytes), (bin_path, bin_bytes));
    let (manifest, payload) =
        build_payload(manifest, &[(lib_path, lib_bytes), (bin_path, bin_bytes)]);

    let store = MapStore::default();
    store.insert(manifest.payload.sha256.clone(), payload);
    let selected = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);

    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();

    let mut composer =
        FhsComposer::open_at(state_root.path(), buildroot.path(), &repo, &store).unwrap();
    assert!(
        !composer.is_online(),
        "precondition: buildroot path (triggers suppressed host-side by design)"
    );
    let closure = Closure {
        install: vec![selected],
        ..Closure::default()
    };
    composer.write_files(&closure).unwrap();
    composer.apply_drops(&closure).unwrap();
    composer
        .run_triggers(compose_core::TriggerMode::Online)
        .unwrap();
    composer.finalize().expect("host buildroot materialization");

    // Sanity on the host side before we ship it anywhere.
    let host_meta = state_root
        .path()
        .join("installed/foo/bin/manifest.toml");
    assert!(
        host_meta.exists(),
        "pkg-state record must exist host-side after finalize"
    );
    assert!(
        buildroot.path().join("usr/lib/libfoo.so.1").exists(),
        "buildroot must contain the materialized lib"
    );

    // mock-pkg-cli: explicit stand-in for the not-yet-built pkg-cli
    // online glue. Scoped to this fixture (a /usr/lib/*.so.* file
    // matching the default ldconfig rule); see the module header.
    let pack_dir = tempfile::tempdir().unwrap();
    let mock = pack_dir.path().join("mock-pkg-cli");
    std::fs::write(
        &mock,
        "#!/bin/sh\n\
         # Stand-in for pkg-cli online-install glue (pkg-cli is 0% design).\n\
         # NOT a triggers-runner reimplementation: this fixture's closure\n\
         # ships /usr/lib/libfoo.so.1, which matches the default ldconfig\n\
         # trigger rule, so dispatch that one trigger against the live system.\n\
         set -e\n\
         echo mock-pkg-cli-ran > /tmp/mock-pkg-cli.marker\n\
         ldconfig\n",
    )
    .unwrap();

    // ---- Boot the guest and drive the scenario. ----
    let mut vm = boot(&image).expect("boot");

    vm.copy_to(&mock, Path::new("/tmp/mock-pkg-cli"))
        .expect("scp mock");

    // ld.so.cache identity BEFORE the trigger runs. ldconfig writes a
    // fresh file and renames it into place, so a changed inode is a
    // reliable "the trigger actually executed" signal -- independent
    // of 1-second mtime granularity and of whether the fake fixture
    // .so is ELF-valid enough to be cached.
    let cache_inode_before = run_ok(&mut vm, "stat -c %i /etc/ld.so.cache");

    // Materialized tree -> guest "/"; pkg-state DB -> /var/lib/pkg.
    push_tree(&mut vm, buildroot.path(), Path::new("/"));
    push_tree(&mut vm, state_root.path(), Path::new("/var/lib/pkg"));

    run_ok(&mut vm, "chmod +x /tmp/mock-pkg-cli && /tmp/mock-pkg-cli");

    // ---- Assertions against the live guest. ----

    // 1. Payload files landed at their FHS paths with correct bytes.
    let guest_lib_sha = run_ok(
        &mut vm,
        "sha256sum /usr/lib/libfoo.so.1 | cut -d' ' -f1",
    );
    assert_eq!(
        guest_lib_sha,
        sha256_hex(lib_bytes),
        "guest /usr/lib/libfoo.so.1 bytes must match the materialized payload"
    );
    let guest_bin_sha = run_ok(&mut vm, "sha256sum /usr/bin/foo-tool | cut -d' ' -f1");
    assert_eq!(
        guest_bin_sha,
        sha256_hex(bin_bytes),
        "guest /usr/bin/foo-tool bytes must match the materialized payload"
    );
    run_ok(&mut vm, "test -x /usr/bin/foo-tool");

    // 2. pkg-state record present and well-formed (the guest's own
    //    tooling can read it; it is canonical TOML carrying the
    //    package identity).
    run_ok(
        &mut vm,
        "test -f /var/lib/pkg/installed/foo/bin/manifest.toml",
    );
    let meta = run_ok(
        &mut vm,
        "cat /var/lib/pkg/installed/foo/bin/manifest.toml",
    );
    assert!(
        meta.contains("name = \"foo\""),
        "installed manifest.toml must carry the package identity, got:\n{meta}"
    );

    // 3. The trigger actually ran on the live system: the mock left
    //    its marker AND ld.so.cache was rebuilt (new inode).
    run_ok(&mut vm, "test -f /tmp/mock-pkg-cli.marker");
    let cache_inode_after = run_ok(&mut vm, "stat -c %i /etc/ld.so.cache");
    assert_ne!(
        cache_inode_before, cache_inode_after,
        "ldconfig trigger must have rebuilt /etc/ld.so.cache (inode unchanged -> trigger did not run)"
    );

    vm.shutdown().expect("shutdown");
}
