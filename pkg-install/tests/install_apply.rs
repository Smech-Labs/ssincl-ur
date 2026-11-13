mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{MapStore, build_payload, sha256_hex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{ApplyOptions, BlockerReason, Error, Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex, Selected};
use tempfile::tempdir;

fn manifest_with_one_file(name: &str, version: &str, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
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
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn dirs_for_engine() -> (tempfile::TempDir, tempfile::TempDir, tempfile::TempDir) {
    (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap())
}

#[test]
fn install_extracts_files_to_rootfs_and_commits_state() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"#!/bin/sh\necho hello\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    // File landed at rootfs with the correct mode + content.
    let extracted_path = rootfs.path().join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted_path).unwrap(), content);
    let mode = std::fs::metadata(&extracted_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o755);

    // Metadata committed: state_root/installed/hello/bin/manifest.toml exists.
    let installed_meta = state_root
        .path()
        .join("installed/hello/bin/manifest.toml");
    assert!(installed_meta.exists(), "manifest not committed to state");

    // TxResult shape: one install, no removes/triggers/restart.
    assert_eq!(result.installed.len(), 1);
    assert_eq!(result.installed[0].name, "hello");
    assert_eq!(result.installed[0].subpkg, "bin");
    assert!(result.removed.is_empty());
    assert!(result.triggers_run.is_empty());
    assert!(result.needs_restart.is_empty());
}

#[test]
fn install_aborts_when_store_lacks_payload() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    // Build the payload but DO NOT register it with the store.
    let content = b"oops";
    let (manifest, _payload_bytes) = build_payload(
        manifest_with_one_file("ghost", "1.0.0", "/usr/bin/ghost", content),
        "/usr/bin/ghost",
        content,
    );
    let expected_sha = manifest.payload.sha256.clone();

    let store = MapStore::new();
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "ghost", "bin",
        )))])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    match err {
        Error::Store { sha256, .. } => assert_eq!(sha256, expected_sha),
        other => panic!("expected Error::Store, got {other:?}"),
    }

    // No metadata committed -- state directory still virgin.
    assert!(
        !state_root
            .path()
            .join("installed/ghost/bin/manifest.toml")
            .exists()
    );
}

#[test]
fn install_aborts_when_payload_bytes_tampered() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"sane";
    let (manifest, mut payload_bytes) = build_payload(
        manifest_with_one_file("flip", "1.0.0", "/usr/bin/flip", content),
        "/usr/bin/flip",
        content,
    );
    // Flip a byte deep in the payload (past the zstd magic).
    let mid = payload_bytes.len() / 2;
    payload_bytes[mid] ^= 0xff;

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "flip", "bin",
        )))])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    assert!(matches!(err, Error::Payload { .. }), "got {err:?}");
    // No metadata committed.
    assert!(
        !state_root
            .path()
            .join("installed/flip/bin/manifest.toml")
            .exists()
    );
}

/// Pre-install bytes onto rootfs (mimics what apply() would have
/// done if this package had been installed via apply earlier) and
/// register the manifest in state. Lets us exercise pure-remove
/// transactions without first running an install.
fn pre_install(state_root: &Path, rootfs: &Path, abs_path: &str, content: &[u8], m: Manifest) {
    let dest = rootfs.join(abs_path.trim_start_matches('/'));
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&dest, content).unwrap();
    let mut state = pkg_state::open(state_root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

#[test]
fn remove_unlinks_files_and_drops_state_metadata() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"old binary";
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/legacy",
        content,
        manifest_with_one_file("legacy", "1.0.0", "/usr/bin/legacy", content),
    );
    assert!(rootfs.path().join("usr/bin/legacy").exists());

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("legacy", "bin"))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    assert!(!rootfs.path().join("usr/bin/legacy").exists());
    assert!(
        !state_root
            .path()
            .join("installed/legacy/bin/manifest.toml")
            .exists()
    );
    assert!(result.installed.is_empty());
    assert_eq!(result.removed.len(), 1);
    assert_eq!(result.removed[0].name, "legacy");
}

#[test]
fn remove_blocks_when_gc_check_present() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let mut module_manifest =
        manifest_with_one_file("nv", "1.0.0", "/usr/lib/modules/6.0.0/nvidia.ko", b"");
    if let pkg_format::FileEntry::Regular(r) = &mut module_manifest.files[0] {
        r.path = "/usr/lib/modules/6.0.0/nvidia.ko".into();
    }
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/lib/modules/6.0.0/nvidia.ko",
        b"",
        module_manifest,
    );
    // Mark the kernel module as loaded -- pkg-gc will surface this as
    // a KernelModuleHolds blocker, and apply() must refuse.
    std::fs::write(proc_dir.path().join("modules"), "nvidia 16384 0 - Live 0xff\n").unwrap();

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("nv", "bin"))])
        .unwrap();
    assert_eq!(plan.gc_checks.len(), 1);
    let err = engine.apply(plan).unwrap_err();
    let blockers = match err {
        Error::Blocked(b) => b,
        other => panic!("expected Error::Blocked, got {other:?}"),
    };
    assert_eq!(blockers.len(), 1);

    // The refusal has to say WHICH removal and WHY. A bare count leaves an
    // operator with only one way to find out -- re-run with --force, i.e. do
    // the thing they were unsure about in order to learn whether they should.
    let msg = format!("{}", Error::Blocked(blockers));
    assert!(msg.contains("nv/bin"), "names the package: {msg}");
    assert!(msg.contains("nvidia"), "names the module holding it: {msg}");
    assert!(msg.contains("--force"), "{msg}");
    assert!(!msg.contains("KernelModuleHolds"), "Display, not Debug: {msg}");

    // Files + metadata both untouched.
    assert!(rootfs.path().join("usr/lib/modules/6.0.0/nvidia.ko").exists());
    assert!(
        state_root
            .path()
            .join("installed/nv/bin/manifest.toml")
            .exists()
    );
}

#[test]
fn upgrade_replaces_payload_bytes_and_state_metadata() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let v1_content = b"hello v1\n";
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/hello",
        v1_content,
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", v1_content),
    );

    let v2_content = b"hello v2\n";
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("hello", "2.0.0", "/usr/bin/hello", v2_content),
        "/usr/bin/hello",
        v2_content,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);

    let repo = RepoIndex::from_manifests([v2_manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2_manifest))])
        .unwrap();
    assert_eq!(plan.closure.upgrade.len(), 1);
    assert!(plan.closure.install.is_empty());
    assert!(plan.closure.remove.is_empty());
    let result = engine.apply(plan).unwrap();

    // File now reflects v2 bytes (the new payload won the rename race
    // because pkg-state commits removes before adds and pkg-payload
    // does its own atomic per-file rename).
    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/hello")).unwrap(),
        v2_content
    );

    // State manifest reflects v2.
    let installed_meta = std::fs::read_to_string(
        state_root.path().join("installed/hello/bin/manifest.toml"),
    )
    .unwrap();
    assert!(installed_meta.contains("2.0.0"), "got:\n{installed_meta}");
    assert!(!installed_meta.contains("1.0.0"));

    // Both ids map to the same single-installable PackageId, so they
    // collide in TxResult -- accurate but worth pinning.
    assert_eq!(result.installed.len(), 1);
    assert_eq!(result.removed.len(), 1);
    assert_eq!(result.installed[0], result.removed[0]);
    assert_eq!(result.installed[0].name, "hello");
}

#[test]
fn upgrade_unlinks_files_dropped_by_new_version() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let exe = b"old exe";
    let extra = b"old extra";

    // v1 ships two files.
    let mut v1 = manifest_with_one_file("herd", "1.0.0", "/usr/bin/herd", exe);
    v1.files.push(pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: "/usr/share/herd/old-only".into(),
        mode: 0o644,
        sha256: sha256_hex(extra),
        size: extra.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    }));
    pre_install(state_root.path(), rootfs.path(), "/usr/bin/herd", exe, v1.clone());
    // pre_install only laid the /usr/bin/herd file; lay the second file too.
    let extra_dest = rootfs.path().join("usr/share/herd/old-only");
    std::fs::create_dir_all(extra_dest.parent().unwrap()).unwrap();
    std::fs::write(&extra_dest, extra).unwrap();
    assert!(extra_dest.exists());

    // v2 ships only the executable.
    let new_exe = b"new exe";
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("herd", "2.0.0", "/usr/bin/herd", new_exe),
        "/usr/bin/herd",
        new_exe,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);
    let repo = RepoIndex::from_manifests([v2_manifest.clone()]);

    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2_manifest))])
        .unwrap();
    engine.apply(plan).unwrap();

    // /usr/bin/herd: now v2 bytes (path overlaps both, owner_of skip
    // protects the new bytes during the unlink walk).
    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/herd")).unwrap(),
        new_exe
    );
    // /usr/share/herd/old-only: gone (no longer in any installed
    // manifest after commit, so owner_of returns None and the unlink
    // walk removes it).
    assert!(!extra_dest.exists());
}

#[test]
fn install_of_lib_path_matches_ldconfig_rule_and_records_result() {
    // Install /usr/lib/libfoo.so.1 -- matches the default ldconfig
    // rule. The tmpdir rootfs has no /usr/sbin/ldconfig, so the rule
    // is dispatched and comes back Skipped. Real trigger execution is
    // ur-test territory.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_bytes = b"\x7fELF\x02\x01\x01\x00mock";
    let lib_path = "/usr/lib/libfoo.so.1";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("foo", "1.0.0", lib_path, lib_bytes),
        lib_path,
        lib_bytes,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("foo", "bin")))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    // Metadata committed regardless of trigger outcome.
    assert!(
        state_root
            .path()
            .join("installed/foo/bin/manifest.toml")
            .exists()
    );

    // Trigger outcomes are warnings, not transaction failures, so
    // apply() returned Ok regardless.
    let ldconfig_results: Vec<_> = result
        .triggers_run
        .iter()
        .filter(|r| r.rule_name == "ldconfig")
        .collect();
    assert_eq!(
        ldconfig_results.len(),
        1,
        "expected one ldconfig result, got: {:?}",
        result.triggers_run
    );
    assert!(
        matches!(
            &ldconfig_results[0].status,
            triggers_runner::ExecStatus::Skipped(why) if why.contains("ldconfig")
        ),
        "{:?}",
        ldconfig_results[0]
    );
}

#[test]
fn removing_a_library_dispatches_ldconfig() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_bytes = b"not an ELF, so the removal scan has nothing to read";
    let lib_path = "/usr/lib/libfoo.so.1";
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        lib_bytes,
        manifest_with_one_file("foo", "1.0.0", lib_path, lib_bytes),
    );
    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("foo", "bin"))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    assert!(!rootfs.path().join("usr/lib/libfoo.so.1").exists());
    let ldconfig: Vec<_> = result
        .triggers_run
        .iter()
        .filter(|r| r.rule_name == "ldconfig")
        .collect();
    assert_eq!(ldconfig.len(), 1, "{:?}", result.triggers_run);
}

// Parameterized rules take an argument derived from the matched paths.
// Dispatching through the no-changes shorthand made them fire zero times, so
// every real install silently skipped its vendor-preset enablement. Installing
// a unit file must produce a systemctl-preset result naming that unit.
#[test]
fn install_of_a_unit_file_fires_the_parameterized_preset_rule() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let unit_bytes = b"[Unit]\nDescription=mock\n";
    let unit_path = "/usr/lib/systemd/system/mock.service";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("mock", "1.0.0", unit_path, unit_bytes),
        unit_path,
        unit_bytes,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("mock", "bin")))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    // The result name carries the derived argument, so a fire that named no
    // unit would not match. Execution outcome is irrelevant here (the tmpdir
    // rootfs has no systemctl); dispatch is the property under test.
    let preset: Vec<_> = result
        .triggers_run
        .iter()
        .filter(|r| r.rule_name.starts_with("systemctl-preset"))
        .collect();
    assert_eq!(
        preset.len(),
        1,
        "expected one systemctl-preset fire, got: {:?}",
        result
            .triggers_run
            .iter()
            .map(|r| &r.rule_name)
            .collect::<Vec<_>>()
    );
}

#[test]
fn apply_with_skip_triggers_suppresses_post_commit_dispatch() {
    // Same install as install_of_lib_path_matches_ldconfig_rule_...:
    // /usr/lib/libfoo.so.1 would match the default ldconfig rule.
    // With ApplyOptions { skip_triggers: true }, the metadata commit
    // still lands but no triggers dispatch -- TxResult.triggers_run
    // comes back empty. This is the buildroot / offline-composition
    // contract: changed paths under a staged tree (or non-`/` target)
    // must not run the live trigger commands.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_bytes = b"\x7fELF\x02\x01\x01\x00mock";
    let lib_path = "/usr/lib/libfoo.so.1";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("foo", "1.0.0", lib_path, lib_bytes),
        lib_path,
        lib_bytes,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("foo", "bin")))])
        .unwrap();
    let result = engine
        .apply_with(
            plan,
            ApplyOptions {
                skip_triggers: true,
                ..Default::default()
            },
        )
        .unwrap();

    assert!(
        state_root
            .path()
            .join("installed/foo/bin/manifest.toml")
            .exists(),
        "metadata commit must still happen with skip_triggers"
    );
    assert!(
        result.triggers_run.is_empty(),
        "skip_triggers must produce empty triggers_run, got: {:?}",
        result.triggers_run
    );
}

#[test]
fn apply_with_sync_once_places_files_and_commits_state() {
    // SyncPolicy::Once changes when bytes become durable, never what lands:
    // the offline-compose path places the same file and commits the same
    // state as the default per-file sync.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"synced once";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("once", "1.0.0", "/usr/bin/once", content),
        "/usr/bin/once",
        content,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("once", "bin")))])
        .unwrap();
    let result = engine
        .apply_with(
            plan,
            ApplyOptions {
                sync: pkg_install::SyncPolicy::Once,
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/once")).unwrap(),
        content
    );
    assert!(
        state_root
            .path()
            .join("installed/once/bin/manifest.toml")
            .exists()
    );
    assert_eq!(result.installed.len(), 1);
}

#[test]
fn upgrade_surfaces_needs_restart_for_pinned_processes() {
    // Pre-install foo 1.0.0 with /usr/lib/libfoo.so.1; write a fake
    // /proc/123/maps that shows pid 123 mapping that library.
    // Upgrade to 2.0.0 with apply_with(force=true) and verify
    // TxResult.needs_restart names pid 123 with the stale mapping.
    //
    // History: pre-fix, scan_remove_blockers skipped the upgrade-old
    // side entirely, so the pinned-process case never surfaced as a
    // GC blocker -- apply() succeeded silently and needs_restart did
    // the only reporting. After the upgrade-old GC fix
    // (FIXME P1 #7), the pinned process IS a blocker by default and
    // strict apply() returns Err(Blocked); operators who know the
    // staleness is acceptable pass --force, blockers move into
    // overridden_blockers, and needs_restart still populates from
    // the pre-commit /proc scan.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let v1_bytes: &[u8] = &elf_read::fixtures::build_elf64(Some("libfoo.so.1"), &[]);
    let lib_path = "/usr/lib/libfoo.so.1";
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        v1_bytes,
        manifest_with_one_file("foo", "1.0.0", lib_path, v1_bytes),
    );

    // Fake /proc/123 with libfoo.so.1 mapped.
    let pid_dir = proc_dir.path().join("123");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("comm"), "longrunner\n").unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        format!(
            "7f0000000000-7f0000001000 r-xp 00000000 fd:00 1000 {}\n",
            lib_path
        ),
    )
    .unwrap();

    // Build a v2 payload to drive the upgrade.
    let v2_bytes: &[u8] = &elf_read::fixtures::build_elf64(Some("libfoo.so.1"), &["libc.so.6"]);
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("foo", "2.0.0", lib_path, v2_bytes),
        lib_path,
        v2_bytes,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);
    let target = Selected::from_manifest(&v2_manifest);
    let repo = RepoIndex::from_manifests([v2_manifest]);

    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine.plan(&[Goal::Converge(target)]).unwrap();
    // Plain apply: a process mapping the old side is a needs-restart, so no
    // force is required and nothing is bypassed. (Force recording is covered
    // by force_overrides_kernel_module_blocker_and_records_it, kernel modules
    // being the blocker kind an upgrade still cannot talk its way out of.)
    let result = engine.apply(plan).unwrap();
    assert!(
        result.overridden_blockers.is_empty(),
        "nothing to override on an upgrade, got: {:?}",
        result.overridden_blockers
    );

    assert_eq!(
        result.needs_restart.len(),
        1,
        "got: {:?}",
        result.needs_restart
    );
    let nr = &result.needs_restart[0];
    assert_eq!(nr.pid, 123);
    assert_eq!(nr.command, "longrunner");
    assert_eq!(nr.stale_mappings, vec![std::path::PathBuf::from(lib_path)]);
}

#[test]
fn upgrade_proceeds_when_old_lib_held_by_running_process() {
    // A running process mapping the OLD side of an upgrade is a
    // needs-restart, not a refusal. The path is rename-replaced rather
    // than unlinked (unlink_files_for skips paths the new manifest now
    // owns), so the process keeps the inode it mapped and simply runs
    // stale code until restarted -- which is what
    // docs/design/install.md:85 specifies: "The same scan answers
    // needs-restart after upgrade".
    //
    // This previously produced Error::Blocked. That made every upgrade
    // of an in-use package refuse (glibc/lib is mapped by every process
    // on the system; pkg could not replace itself), which trains
    // operators to pass --force habitually and so bypass the removal
    // blockers the mechanism exists for. Removal keeps the blocker --
    // see remove_blocked_by_running_process below; there the file really
    // does go away.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let v1_bytes: &[u8] = &elf_read::fixtures::build_elf64(Some("libpinned.so.1"), &[]);
    let lib_path = "/usr/lib/libpinned.so.1";
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        v1_bytes,
        manifest_with_one_file("pinned", "1.0.0", lib_path, v1_bytes),
    );
    let pid_dir = proc_dir.path().join("999");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("comm"), "holdme\n").unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        format!(
            "7f0000000000-7f0000001000 r-xp 00000000 fd:00 1000 {}\n",
            lib_path
        ),
    )
    .unwrap();

    let v2_bytes: &[u8] = &elf_read::fixtures::build_elf64(Some("libpinned.so.1"), &["libc.so.6"]);
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("pinned", "2.0.0", lib_path, v2_bytes),
        lib_path,
        v2_bytes,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);
    let target = Selected::from_manifest(&v2_manifest);
    let repo = RepoIndex::from_manifests([v2_manifest]);

    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine.plan(&[Goal::Converge(target)]).unwrap();
    // The pinned process must NOT block the plan: an upgrade replaces the
    // file, it does not take it away.
    assert!(
        plan.gc_checks.is_empty(),
        "a running process must not block an upgrade: {:?}",
        plan.gc_checks
    );
    let result = engine.apply(plan).expect("upgrade proceeds without --force");

    // The signal is not dropped, it is reclassified: the operator is told to
    // restart the process that is still on the old inode.
    let nr = result
        .needs_restart
        .iter()
        .find(|n| n.pid == 999)
        .expect("pinned process reported as needing a restart");
    assert!(
        nr.stale_mappings.contains(&std::path::PathBuf::from(lib_path)),
        "stale mapping reported: {:?}",
        nr.stale_mappings
    );

    // The upgrade actually landed.
    let state = pkg_state::open(state_root.path()).unwrap();
    let m = state.get(&pkg_state::PackageId::new("pinned", "bin")).unwrap();
    assert_eq!(m.package.version, "2.0.0");
}

#[test]
fn force_overrides_kernel_module_blocker_and_records_it() {
    // Same setup as remove_blocks_when_gc_check_present but call
    // apply_with(force=true): apply must succeed, the blocker must
    // appear on TxResult.overridden_blockers, and both file +
    // metadata are gone afterwards.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let mod_path = "/usr/lib/modules/6.0.0/nvidia.ko";
    let mut module_manifest = manifest_with_one_file("nv", "1.0.0", mod_path, b"");
    if let pkg_format::FileEntry::Regular(r) = &mut module_manifest.files[0] {
        r.path = mod_path.into();
    }
    pre_install(state_root.path(), rootfs.path(), mod_path, b"", module_manifest);
    std::fs::write(proc_dir.path().join("modules"), "nvidia 16384 0 - Live 0xff\n").unwrap();

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("nv", "bin"))])
        .unwrap();
    assert_eq!(plan.gc_checks.len(), 1);

    let result = engine
        .apply_with(plan, ApplyOptions { force: true, ..Default::default() })
        .unwrap();

    // Removal happened.
    assert!(!rootfs.path().join("usr/lib/modules/6.0.0/nvidia.ko").exists());
    assert!(
        !state_root
            .path()
            .join("installed/nv/bin/manifest.toml")
            .exists()
    );
    assert_eq!(result.removed.len(), 1);

    // Blocker recorded, not silenced.
    assert_eq!(result.overridden_blockers.len(), 1);
    let bypassed = &result.overridden_blockers[0];
    assert_eq!(bypassed.package.name, "nv");
    assert!(matches!(
        bypassed.reason,
        BlockerReason::KernelModuleHolds { .. }
    ));
}

#[test]
fn apply_with_default_opts_still_refuses_blocked_remove() {
    // Belt-and-braces: apply_with(default opts) is the same as
    // apply() and must still bounce blocked removes.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let mod_path = "/usr/lib/modules/6.0.0/sentry.ko";
    let mut m = manifest_with_one_file("sent", "1.0.0", mod_path, b"");
    if let pkg_format::FileEntry::Regular(r) = &mut m.files[0] {
        r.path = mod_path.into();
    }
    pre_install(state_root.path(), rootfs.path(), mod_path, b"", m);
    std::fs::write(proc_dir.path().join("modules"), "sentry 16384 0 - Live 0xff\n").unwrap();

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("sent", "bin"))])
        .unwrap();
    let err = engine
        .apply_with(plan, ApplyOptions::default())
        .unwrap_err();
    assert!(matches!(err, Error::Blocked(_)));
}

#[test]
fn unblocked_apply_with_force_records_no_overrides() {
    // Force is opt-in; an unblocked transaction should not
    // populate overridden_blockers even when force=true.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"plain";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("plain", "1.0.0", "/usr/bin/plain", content),
        "/usr/bin/plain",
        content,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "plain", "bin",
        )))])
        .unwrap();
    let result = engine
        .apply_with(plan, ApplyOptions { force: true, ..Default::default() })
        .unwrap();

    assert_eq!(result.installed.len(), 1);
    assert!(result.overridden_blockers.is_empty());
}

#[test]
fn remove_unlinks_directory_entries_via_rmdir() {
    // Manifest with a Directory entry; pre-install lays an empty dir
    // there, then remove. The unlink walk must hit the
    // FileEntry::Directory arm and rmdir it (best-effort: rmdir
    // tolerates not-empty by leaving the dir in place; here it IS
    // empty, so it should disappear).
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let mut m = manifest_with_one_file(
        "dirpkg",
        "1.0.0",
        "/usr/share/dirpkg/marker",
        b"keep",
    );
    m.files.push(pkg_format::FileEntry::Directory(
        pkg_format::DirectoryEntry {
            path: "/usr/share/dirpkg".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        },
    ));
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/share/dirpkg/marker",
        b"keep",
        m,
    );
    // Rootfs setup: pre_install lays the marker file inside dirpkg/;
    // the Directory entry's rootfs path needs to exist for rmdir to
    // be a meaningful operation.
    let dir_path = rootfs.path().join("usr/share/dirpkg");
    assert!(dir_path.is_dir());

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("dirpkg", "bin"))])
        .unwrap();
    engine.apply(plan).unwrap();

    // Both the file and the (now-empty) directory should be gone.
    assert!(!rootfs.path().join("usr/share/dirpkg/marker").exists());
    assert!(!dir_path.exists());
}

#[test]
fn open_against_nondirectory_state_root_surfaces_state_error() {
    // pkg-install::open delegates to pkg_state::open(state_root); a
    // state root that points at an existing regular file (not a
    // directory) makes pkg-state's ensure_dir fail. The Error::State
    // helper wraps that into pkg_install::Error::State { path, source }.
    // This is the only path that exercises the helper, since every
    // other engine entry point hits Error::state via .map_err on a
    // pkg-state operation that succeeds in test conditions.
    let workdir = tempfile::tempdir().unwrap();
    let bogus_root = workdir.path().join("not-a-dir");
    std::fs::write(&bogus_root, b"this is a file, not a directory").unwrap();

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let result = pkg_install::open(&bogus_root, &repo, &store);
    match result {
        Err(Error::State { path, .. }) => assert_eq!(path, bogus_root),
        Err(other) => panic!("expected Error::State, got {other:?}"),
        Ok(_) => panic!("expected open to fail against a non-directory state root"),
    }
}

#[test]
fn install_plus_remove_in_same_transaction_preserves_collision() {
    // Old "shipper" owns /usr/bin/tool. New "shipper-v2" (different
    // package name) also lays /usr/bin/tool. After the transaction:
    // /usr/bin/tool exists (from the new package) and the new
    // package's metadata + bytes are committed; the old package's
    // metadata is gone but its file isn't unlinked because the
    // path is now owned by the new package.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let old_content = b"old tool";
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/tool",
        old_content,
        manifest_with_one_file("shipper", "1.0.0", "/usr/bin/tool", old_content),
    );

    let new_content = b"new tool";
    let (new_manifest, payload_bytes) = build_payload(
        manifest_with_one_file("shipper-v2", "1.0.0", "/usr/bin/tool", new_content),
        "/usr/bin/tool",
        new_content,
    );
    let store = MapStore::new();
    store.insert(new_manifest.payload.sha256.clone(), payload_bytes);

    let repo = RepoIndex::from_manifests([new_manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[
            Goal::Install(PackageSpec::any(PackageId::new("shipper-v2", "bin"))),
            Goal::Remove(PackageId::new("shipper", "bin")),
        ])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    // Disk: the new bytes win.
    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/tool")).unwrap(),
        new_content
    );
    // Metadata: old gone, new committed.
    assert!(
        !state_root
            .path()
            .join("installed/shipper/bin/manifest.toml")
            .exists()
    );
    assert!(
        state_root
            .path()
            .join("installed/shipper-v2/bin/manifest.toml")
            .exists()
    );
    assert_eq!(result.installed.len(), 1);
    assert_eq!(result.removed.len(), 1);
}

#[test]
fn closure_with_one_bad_payload_leaves_rootfs_clean() {
    // Regression: pre-fix, apply_with called payload.extract_to(&rootfs)
    // for each FetchSpec sequentially. The first manifest's files
    // landed on rootfs *immediately*; a hash failure on the second
    // manifest then returned Err, leaving rootfs with the first
    // manifest's files visible despite no metadata commit ever
    // happening. That violated the CLAUDE.md invariant
    // "Payload bytes land in a staging area; the metadata commit only
    // fires once every file in the closure is hashed and accepted."
    //
    // The fix stages all extracts under <rootfs>/.pkg-install-staging
    // and only promotes onto rootfs after every payload has been
    // hashed and accepted. A hash failure mid-closure now wipes the
    // staging dir without touching rootfs.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();

    let good_content = b"good-bytes";
    let bad_content = b"bad-bytes";

    let (good_manifest, good_payload) = build_payload(
        manifest_with_one_file("good", "1.0.0", "/usr/bin/good", good_content),
        "/usr/bin/good",
        good_content,
    );
    let (mut bad_manifest, mut bad_payload) = build_payload(
        manifest_with_one_file("bad", "1.0.0", "/usr/bin/bad", bad_content),
        "/usr/bin/bad",
        bad_content,
    );
    // Tamper the bad payload after build_payload finalized the
    // manifest's outer sha. Keep manifest.payload.sha256 unchanged so
    // the store returns bytes that hash to *something else* than the
    // manifest declares -- pkg-payload catches the mismatch during
    // its outer-hash check. Flip a byte past the zstd magic.
    let mid = bad_payload.len() / 2;
    bad_payload[mid] ^= 0xff;
    // Force the resolver to pick "bad" alphabetically AFTER "good"
    // so the order is good-then-bad; this proves rootfs stays clean
    // even though good would have extracted successfully on its own.
    bad_manifest.package.name = "zbad".into();

    let store = MapStore::new();
    store.insert(good_manifest.payload.sha256.clone(), good_payload);
    store.insert(bad_manifest.payload.sha256.clone(), bad_payload);

    let repo = RepoIndex::from_manifests([good_manifest, bad_manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[
            Goal::Install(PackageSpec::any(PackageId::new("good", "bin"))),
            Goal::Install(PackageSpec::any(PackageId::new("zbad", "bin"))),
        ])
        .unwrap();
    let err = engine.apply(plan).unwrap_err();
    assert!(matches!(err, Error::Payload { .. }), "got {err:?}");

    // Good's files must NOT be visible on rootfs: extract was staged.
    let good_path = rootfs.path().join("usr/bin/good");
    assert!(
        !good_path.exists(),
        "good's file leaked to rootfs despite the closure failing: {good_path:?}"
    );
    let bad_path = rootfs.path().join("usr/bin/bad");
    assert!(!bad_path.exists(), "bad's file leaked to rootfs: {bad_path:?}");

    // Staging dir wiped by the StagingGuard on error.
    let staging = rootfs.path().join(".pkg-install-staging");
    assert!(!staging.exists(), "staging dir left behind: {staging:?}");

    // No metadata committed for either package.
    assert!(
        !state_root
            .path()
            .join("installed/good/bin/manifest.toml")
            .exists()
    );
    assert!(
        !state_root
            .path()
            .join("installed/zbad/bin/manifest.toml")
            .exists()
    );
}

#[test]
fn plan_from_closure_runs_gc_scan() {
    // Engine::plan_from_closure is the closure-side constructor
    // composition backends use when materializing onto a live rootfs.
    // It must run the same pre-flight GC scan that Engine::plan does
    // so the --force / overridden_blockers machinery stays in play
    // for system installs. Pre-fix, callers (compose-fhs's
    // FhsComposer::finalize) routed through Plan::from_closure which
    // ALWAYS leaves gc_checks empty, silently skipping the entire
    // safety net for the online path.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_path = "/usr/lib/libpin.so.1";
    // A real ELF: a library pkg-gc cannot read a soname from fails closed.
    let content_elf = elf_read::fixtures::build_elf64(Some("libpin.so.1"), &[]);
    let content: &[u8] = &content_elf;
    let installed_manifest = manifest_with_one_file("pin", "1.0.0", lib_path, content);
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        content,
        installed_manifest.clone(),
    );
    let pid_dir = proc_dir.path().join("4242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("comm"), "pinned\n").unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        format!(
            "7f0000000000-7f0000001000 r-xp 00000000 fd:00 1000 {}\n",
            lib_path
        ),
    )
    .unwrap();

    let store = MapStore::new();
    let repo = RepoIndex::new();
    let engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    // Build a closure that removes the pre-installed package.
    let closure = pkg_resolve::Closure {
        install: vec![],
        remove: vec![pkg_resolve::Selected::from_manifest(&installed_manifest)],
        upgrade: vec![],
    };

    let plan = engine.plan_from_closure(closure).unwrap();
    assert_eq!(
        plan.gc_checks.len(),
        1,
        "plan_from_closure must surface the pinned-process blocker; got {:?}",
        plan.gc_checks
    );
    assert!(matches!(
        plan.gc_checks[0].reason,
        BlockerReason::RunningProcessHolds { pid: 4242, .. }
    ));
}

/// A removal whose soname and files have been taken over by another package
/// is not a removal at all -- the thing the blocker protects changed owner.
///
/// The live shape: util-linux 2.42.2-8 dropped its lib subpkg, and
/// libblkid.so.1 plus /usr/lib/libblkid.so.1 moved to a split-out
/// util-linux-lib. pkg-gc scans the state as it is now, so removing the stale
/// util-linux/lib looked like it broke util-linux/bin (still DT_NEEDs the
/// soname) and yanked a mapped file, even though the replacement was already
/// installed and shipping both.
#[test]
fn removal_is_not_blocked_when_the_post_state_still_supplies_it() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let so = "/usr/lib/libtaken.so.1";
    let bytes_elf = elf_read::fixtures::build_elf64(Some("libtaken.so.1"), &[]);
    let bytes: &[u8] = &bytes_elf;

    // The outgoing package: owns the path and provides the soname.
    let mut old = manifest_with_one_file("oldlib", "1.0.0", so, bytes);
    old.package.subpkg = "lib".into();
    old.deps
        .provides
        .insert(pkg_format::Capability::soname("libtaken.so.1"), Default::default());
    pre_install(state_root.path(), rootfs.path(), so, bytes, old);

    // The successor, ALREADY installed, shipping the same path and soname.
    let mut successor = manifest_with_one_file("newlib", "1.0.0", so, bytes);
    successor.package.subpkg = "lib".into();
    successor
        .deps
        .provides
        .insert(pkg_format::Capability::soname("libtaken.so.1"), Default::default());
    {
        let mut state = pkg_state::open(state_root.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(successor).unwrap();
        tx.commit().unwrap();
    }

    // A process has the path mapped -- the other half of the false positive.
    let pid_dir = proc_dir.path().join("777");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("comm"), "user\n").unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        format!("7f0000000000-7f0000001000 r-xp 00000000 fd:00 1000 {so}\n"),
    )
    .unwrap();

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("oldlib", "lib"))])
        .unwrap();
    assert!(
        plan.gc_checks.is_empty(),
        "the successor still supplies the soname and the path: {:?}",
        plan.gc_checks
    );
}

/// The same split, on a package that ships the library and declares nothing.
///
/// pkg-gc raises `InstalledBinaryNeeds` off DT_SONAME read from disk, so it
/// fires whether or not any manifest says `provides.soname`. Two producers
/// leave that provide out on purpose: the autobuilder's soname autodep skips
/// /usr/lib/rustlib/ (a proc-macro dylib's ABI is the `rustlib:` capability),
/// and nothing in the format obliges a manifest to carry provides. Answering
/// the blocker only from declared capabilities made the exemption dead for
/// those packages -- the successor ships the very same /usr/lib/libtaken.so.1
/// and the removal still refused.
#[test]
fn a_split_is_forgiven_when_the_successor_ships_the_soname_but_declares_none() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let so = "/usr/lib/libtaken.so.1";
    let lib = elf_read::fixtures::build_elf64(Some("libtaken.so.1"), &[]);

    // Outgoing: ships the library, declares no soname provide.
    let mut old = manifest_with_one_file("oldlib", "1.0.0", so, &lib);
    old.package.subpkg = "lib".into();
    pre_install(state_root.path(), rootfs.path(), so, &lib, old);

    // The successor, already installed, ships the same path -- and also says
    // nothing. This is the whole point: no manifest anywhere provides the
    // soname, so `post_provides` cannot answer.
    let mut successor = manifest_with_one_file("newlib", "1.0.0", so, &lib);
    successor.package.subpkg = "lib".into();
    {
        let mut state = pkg_state::open(state_root.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(successor).unwrap();
        tx.commit().unwrap();
    }

    // A retained consumer whose DT_NEEDED names the soname: without it
    // pkg-gc has nothing to block on.
    let consumer_path = "/usr/bin/consumer";
    let consumer_bytes = elf_read::fixtures::build_elf64(None, &["libtaken.so.1"]);
    pre_install(
        state_root.path(),
        rootfs.path(),
        consumer_path,
        &consumer_bytes,
        manifest_with_one_file("consumer", "1.0.0", consumer_path, &consumer_bytes),
    );

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("oldlib", "lib"))])
        .unwrap();
    assert!(
        plan.gc_checks.is_empty(),
        "the successor ships {so}, so the soname did not go away: {:?}",
        plan.gc_checks
    );
}

/// The other half of the same predicate: nothing picks the library up, so the
/// refusal has to stand. Identical to the test above minus the successor.
#[test]
fn a_removal_that_takes_the_only_copy_of_a_needed_soname_still_blocks() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let so = "/usr/lib/libtaken.so.1";
    let lib = elf_read::fixtures::build_elf64(Some("libtaken.so.1"), &[]);

    let mut old = manifest_with_one_file("oldlib", "1.0.0", so, &lib);
    old.package.subpkg = "lib".into();
    pre_install(state_root.path(), rootfs.path(), so, &lib, old);

    let consumer_path = "/usr/bin/consumer";
    let consumer_bytes = elf_read::fixtures::build_elf64(None, &["libtaken.so.1"]);
    pre_install(
        state_root.path(),
        rootfs.path(),
        consumer_path,
        &consumer_bytes,
        manifest_with_one_file("consumer", "1.0.0", consumer_path, &consumer_bytes),
    );

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("oldlib", "lib"))])
        .unwrap();
    assert_eq!(plan.gc_checks.len(), 1, "got {:?}", plan.gc_checks);
    assert!(
        matches!(
            &plan.gc_checks[0].reason,
            BlockerReason::InstalledBinaryNeeds { soname, .. } if soname == "libtaken.so.1"
        ),
        "got {:?}",
        plan.gc_checks[0].reason
    );
}

/// Write a fake /proc/<pid> whose maps pin `mapped`.
fn spawn_fake_pid(proc_dir: &Path, pid: i32, command: &str, mapped: &str) {
    let pid_dir = proc_dir.join(pid.to_string());
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("comm"), format!("{command}\n")).unwrap();
    std::fs::write(
        pid_dir.join("maps"),
        format!("7f0000000000-7f0000001000 r-xp 00000000 fd:00 1000 {mapped}\n"),
    )
    .unwrap();
}

#[test]
fn apply_rejects_a_blocker_that_appeared_after_plan() {
    // The TOCTOU the two-phase split creates: pkg-cli puts an
    // interactive confirm prompt between plan() and apply_with(). A
    // process that starts mapping the outgoing library during that
    // pause is invisible to plan.gc_checks. apply must re-scan.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_path = "/usr/bin/pinned-tool";
    let content: &[u8] = b"mock program bytes";
    let installed = manifest_with_one_file("pin", "1.0.0", lib_path, content);
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        content,
        installed.clone(),
    );

    let store = MapStore::new();
    let repo = RepoIndex::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let closure = pkg_resolve::Closure {
        install: vec![],
        remove: vec![pkg_resolve::Selected::from_manifest(&installed)],
        upgrade: vec![],
    };
    let plan = engine.plan_from_closure(closure).unwrap();
    assert!(
        plan.gc_checks.is_empty(),
        "nothing holds it at plan time; got {:?}",
        plan.gc_checks
    );

    // ... the operator stares at the confirm prompt, and meanwhile:
    spawn_fake_pid(proc_dir.path(), 4242, "latecomer", lib_path);

    let err = engine
        .apply_with(plan, pkg_install::ApplyOptions::default())
        .unwrap_err();
    match err {
        pkg_install::Error::Blocked(blockers) => {
            assert_eq!(blockers.len(), 1, "got {blockers:?}");
            assert!(
                matches!(
                    blockers[0].reason,
                    BlockerReason::RunningProcessHolds { pid: 4242, .. }
                ),
                "got {:?}",
                blockers[0].reason
            );
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
    assert!(
        rootfs.path().join("usr/bin/pinned-tool").exists(),
        "a refused apply must not have unlinked anything"
    );
}

#[test]
fn apply_proceeds_when_a_plan_time_blocker_has_since_cleared() {
    // The other direction, and the reason apply re-scans rather than
    // intersecting with plan.gc_checks: the process exited during the
    // confirm pause, so there is nothing left to refuse.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_path = "/usr/bin/gone-tool";
    let content: &[u8] = b"mock program bytes";
    let installed = manifest_with_one_file("gone", "1.0.0", lib_path, content);
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        content,
        installed.clone(),
    );
    spawn_fake_pid(proc_dir.path(), 777, "leaver", lib_path);

    let store = MapStore::new();
    let repo = RepoIndex::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let closure = pkg_resolve::Closure {
        install: vec![],
        remove: vec![pkg_resolve::Selected::from_manifest(&installed)],
        upgrade: vec![],
    };
    let plan = engine.plan_from_closure(closure).unwrap();
    assert_eq!(plan.gc_checks.len(), 1, "pid 777 holds it at plan time");

    std::fs::remove_dir_all(proc_dir.path().join("777")).unwrap();

    let tx = engine
        .apply_with(plan, pkg_install::ApplyOptions::default())
        .expect("nothing holds it any more");
    assert!(tx.overridden_blockers.is_empty());
    assert!(!rootfs.path().join("usr/bin/gone-tool").exists());
}

#[test]
fn force_records_the_blockers_live_at_apply_time() {
    // --force overrides, and what it reports is what it actually
    // overrode -- the late arrival, not the empty plan-time set.
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let lib_path = "/usr/bin/forced-tool";
    let content: &[u8] = b"mock program bytes";
    let installed = manifest_with_one_file("forced", "1.0.0", lib_path, content);
    pre_install(
        state_root.path(),
        rootfs.path(),
        lib_path,
        content,
        installed.clone(),
    );

    let store = MapStore::new();
    let repo = RepoIndex::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let closure = pkg_resolve::Closure {
        install: vec![],
        remove: vec![pkg_resolve::Selected::from_manifest(&installed)],
        upgrade: vec![],
    };
    let plan = engine.plan_from_closure(closure).unwrap();
    assert!(plan.gc_checks.is_empty());

    spawn_fake_pid(proc_dir.path(), 9001, "stubborn", lib_path);

    let tx = engine
        .apply_with(
            plan,
            pkg_install::ApplyOptions {
                force: true,
                ..Default::default()
            },
        )
        .expect("force overrides");
    assert_eq!(tx.overridden_blockers.len(), 1, "{:?}", tx.overridden_blockers);
    assert!(matches!(
        tx.overridden_blockers[0].reason,
        BlockerReason::RunningProcessHolds { pid: 9001, .. }
    ));
}

/// The live case: linux-kernel-stable 7.1.5-4 -> 7.1.5-5 with kvm_intel
/// loaded. Both releases ship the .ko at the same path, so the upgrade
/// overwrites the file under a module that goes on executing from memory --
/// nothing is taken away from the running kernel. Blocking it made every
/// kernel rebuild refuse while the sibling boot subpackage, the very image
/// those modules belong to, was replaced in the same transaction unblocked.
#[test]
fn upgrade_replacing_a_loaded_module_in_place_is_a_reboot_not_a_blocker() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let ko = "/usr/lib/modules/7.1.5-stable/kernel/arch/x86/kvm/kvm-intel.ko";
    let v1_content = b"module rel 4";
    pre_install(
        state_root.path(),
        rootfs.path(),
        ko,
        v1_content,
        manifest_with_one_file("linux-kernel-stable", "7.1.5", ko, v1_content),
    );
    // /proc/modules spells it with an underscore; the shipped file has a dash.
    std::fs::write(proc_dir.path().join("modules"), "kvm_intel 462848 0 - Live 0xff\n").unwrap();

    let v2_content = b"module rel 5";
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("linux-kernel-stable", "7.1.6", ko, v2_content),
        ko,
        v2_content,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);
    let repo = RepoIndex::from_manifests([v2_manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2_manifest))])
        .unwrap();
    assert_eq!(plan.closure.upgrade.len(), 1);
    assert!(plan.gc_checks.is_empty(), "not a removal: {:?}", plan.gc_checks);

    let result = engine.apply(plan).unwrap();
    assert_eq!(
        std::fs::read(rootfs.path().join(ko.trim_start_matches('/'))).unwrap(),
        v2_content
    );

    // Dropping the blocker is only honest if the operator still learns the
    // running kernel is on the old build until it reboots.
    assert_eq!(result.needs_reboot.len(), 1);
    assert_eq!(result.needs_reboot[0].module, "kvm_intel");
    assert_eq!(result.needs_reboot[0].path, std::path::PathBuf::from(ko));
}

/// The other half of the same rule. A kernel *version* bump moves the whole
/// /usr/lib/modules/<ver>/ tree, so the running kernel's modules really are
/// being taken away -- no path in the post-state owns them. That still
/// blocks, and --force is still the only way past it.
#[test]
fn upgrade_that_moves_the_module_tree_still_blocks() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let old_ko = "/usr/lib/modules/7.1.5-stable/kernel/arch/x86/kvm/kvm-intel.ko";
    let new_ko = "/usr/lib/modules/7.2.0-stable/kernel/arch/x86/kvm/kvm-intel.ko";
    let v1_content = b"7.1.5 module";
    pre_install(
        state_root.path(),
        rootfs.path(),
        old_ko,
        v1_content,
        manifest_with_one_file("linux-kernel-stable", "7.1.5", old_ko, v1_content),
    );
    std::fs::write(proc_dir.path().join("modules"), "kvm_intel 462848 0 - Live 0xff\n").unwrap();

    let v2_content = b"7.2.0 module";
    let (v2_manifest, v2_payload) = build_payload(
        manifest_with_one_file("linux-kernel-stable", "7.2.0", new_ko, v2_content),
        new_ko,
        v2_content,
    );
    let store = MapStore::new();
    store.insert(v2_manifest.payload.sha256.clone(), v2_payload);
    let repo = RepoIndex::from_manifests([v2_manifest.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2_manifest))])
        .unwrap();
    assert_eq!(plan.gc_checks.len(), 1);
    assert!(matches!(
        plan.gc_checks[0].reason,
        BlockerReason::KernelModuleHolds { .. }
    ));
    let err = engine.apply(plan).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("kvm_intel"), "names the module: {msg}");
    assert!(rootfs.path().join(old_ko.trim_start_matches('/')).exists());
}

/// A staging tree left by an apply that was killed mid-extract holds files
/// no manifest accounts for. The next apply discards it rather than
/// promoting it alongside its own payload.
#[test]
fn stale_staging_from_a_crashed_apply_is_discarded() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let leftover = rootfs.path().join(".pkg-install-staging/usr/bin/stale");
    std::fs::create_dir_all(leftover.parent().unwrap()).unwrap();
    std::fs::write(&leftover, b"from a killed apply").unwrap();

    let content = b"#!/bin/sh\necho hello\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .unwrap();
    engine.apply(plan).unwrap();

    assert!(rootfs.path().join("usr/bin/hello").exists());
    assert!(!rootfs.path().join("usr/bin/stale").exists());
    assert!(!rootfs.path().join(".pkg-install-staging").exists());
}

/// Two applies against one rootfs share its staging directory, so the
/// second waits for the first rather than wiping its staged files.
#[test]
fn apply_waits_for_another_apply_on_the_same_rootfs() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"#!/bin/sh\necho hello\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest]);

    let held = std::fs::File::open(rootfs.path()).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let apply = s.spawn(|| {
            let mut engine = pkg_install::Engine::open_with(
                state_root.path(),
                &repo,
                &store,
                rootfs.path().to_path_buf(),
                proc_dir.path().to_path_buf(),
            )
            .unwrap();
            let plan = engine
                .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
                    "hello", "bin",
                )))])
                .unwrap();
            let result = engine.apply(plan);
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            result
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!done.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!rootfs.path().join(".pkg-install-staging").exists());
        drop(held);
        apply.join().unwrap().unwrap();
    });
    assert!(rootfs.path().join("usr/bin/hello").exists());
}

/// A stale staging tree that cannot be wiped refuses the apply: promote
/// would otherwise carry its leftovers onto rootfs with no manifest.
#[test]
fn stale_staging_that_cannot_be_wiped_refuses_the_apply() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let sealed = rootfs.path().join(".pkg-install-staging/usr/bin");
    std::fs::create_dir_all(&sealed).unwrap();
    std::fs::write(sealed.join("stale"), b"from a killed apply").unwrap();
    let seal =
        |mode| std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(mode)).unwrap();
    seal(0o555);
    if std::fs::write(sealed.join("probe"), b"").is_ok() {
        eprintln!("skipping: running with DAC override, a 0555 dir does not seal");
        seal(0o755);
        return;
    }

    let content = b"#!/bin/sh\necho hello\n";
    let (manifest, payload_bytes) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([manifest]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .unwrap();
    let result = engine.apply(plan);
    seal(0o755);

    assert!(matches!(result, Err(Error::Staging { .. })), "{result:?}");
    assert!(!rootfs.path().join("usr/bin/stale").exists());
    assert!(!rootfs.path().join("usr/bin/hello").exists());
}

/// A precomputed closure whose upgrade-old side is no longer what is
/// installed names the installed state, not the repo, as what disagrees.
#[test]
fn a_closure_naming_an_old_side_that_is_not_installed_is_refused() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"old binary";
    let installed = manifest_with_one_file("legacy", "1.0.0", "/usr/bin/legacy", content);
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/legacy",
        content,
        installed.clone(),
    );
    let mut rebuilt = installed.clone();
    rebuilt.payload.sha256 = "11".repeat(32);
    let new_content = b"new binary";
    let (new, payload) = build_payload(
        manifest_with_one_file("legacy", "2.0.0", "/usr/bin/legacy", new_content),
        "/usr/bin/legacy",
        new_content,
    );
    let store = MapStore::new();
    store.insert(new.payload.sha256.clone(), payload);
    let repo = RepoIndex::from_manifests([new.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let closure = pkg_resolve::Closure {
        upgrade: vec![(
            Selected::from_manifest(&rebuilt),
            Selected::from_manifest(&new),
        )],
        ..Default::default()
    };
    let plan = engine.plan_from_closure(closure).unwrap();

    let err = engine.apply(plan).unwrap_err();

    assert!(
        matches!(err, Error::NotInstalled(ref s) if s.version == "1.0.0"),
        "{err}"
    );
    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/legacy")).unwrap(),
        content
    );
}

/// Past the commit a failed unlink cannot undo anything, but the orphan it
/// leaves is reported instead of dropped.
#[test]
fn a_file_the_unlink_walk_cannot_remove_is_reported() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"old binary";
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/share/legacy/data",
        content,
        manifest_with_one_file("legacy", "1.0.0", "/usr/share/legacy/data", content),
    );
    let sealed = rootfs.path().join("usr/share/legacy");
    let seal =
        |mode| std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(mode)).unwrap();
    seal(0o555);
    if std::fs::write(sealed.join("probe"), b"").is_ok() {
        eprintln!("skipping: running with DAC override, a 0555 dir does not seal");
        seal(0o755);
        return;
    }
    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("legacy", "bin"))])
        .unwrap();

    let result = engine.apply(plan);
    seal(0o755);

    let result = result.unwrap();
    assert_eq!(result.removed.len(), 1);
    assert_eq!(
        result.unlink_failures.len(),
        1,
        "{:?}",
        result.unlink_failures
    );
    assert_eq!(result.unlink_failures[0].path, sealed.join("data"));
    assert_eq!(
        result.unlink_failures[0].source.kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[test]
fn a_file_already_gone_is_not_an_unlink_failure() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let content = b"old binary";
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/share/legacy/data",
        content,
        manifest_with_one_file("legacy", "1.0.0", "/usr/share/legacy/data", content),
    );
    std::fs::remove_file(rootfs.path().join("usr/share/legacy/data")).unwrap();
    let repo = RepoIndex::new();
    let store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("legacy", "bin"))])
        .unwrap();

    let result = engine.apply(plan).unwrap();
    assert_eq!(result.removed.len(), 1);
    assert!(
        result.unlink_failures.is_empty(),
        "{:?}",
        result.unlink_failures
    );
}

/// libfoo 1 installed at `old_so` with soname `old_soname`, a retained
/// consumer that DT_NEEDs it, and libfoo 2 shipping `new_so` with
/// `new_soname`, published. Returns the engine dirs and v2.
fn soname_upgrade(
    old_so: &str,
    old_soname: &str,
    new_so: &str,
    new_soname: &str,
) -> (
    (tempfile::TempDir, tempfile::TempDir, tempfile::TempDir),
    Manifest,
    MapStore,
) {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let v1 = elf_read::fixtures::build_elf64(Some(old_soname), &[]);
    pre_install(
        state_root.path(),
        rootfs.path(),
        old_so,
        &v1,
        manifest_with_one_file("libfoo", "1.0.0", old_so, &v1),
    );
    let consumer = elf_read::fixtures::build_elf64(None, &[old_soname]);
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/consumer",
        &consumer,
        manifest_with_one_file("consumer", "1.0.0", "/usr/bin/consumer", &consumer),
    );
    let v2 = elf_read::fixtures::build_elf64(Some(new_soname), &[]);
    let (m2, payload) = build_payload(
        manifest_with_one_file("libfoo", "2.0.0", new_so, &v2),
        new_so,
        &v2,
    );
    let store = MapStore::new();
    store.insert(m2.payload.sha256.clone(), payload);
    ((state_root, rootfs, proc_dir), m2, store)
}

/// An upgrade that bumps the soname strands a retained consumer. Being an
/// upgrade does not forgive that; --force does, on the record.
#[test]
fn an_upgrade_dropping_a_needed_soname_blocks() {
    let ((state_root, rootfs, proc_dir), v2, store) = soname_upgrade(
        "/usr/lib/libfoo.so.1",
        "libfoo.so.1",
        "/usr/lib/libfoo.so.2",
        "libfoo.so.2",
    );
    let repo = RepoIndex::from_manifests([v2.clone()]);
    let open = || {
        pkg_install::Engine::open_with(
            state_root.path(),
            &repo,
            &store,
            rootfs.path().to_path_buf(),
            proc_dir.path().to_path_buf(),
        )
        .unwrap()
    };
    let goal = [Goal::Converge(Selected::from_manifest(&v2))];

    let mut engine = open();
    let plan = engine.plan(&goal).unwrap();
    assert!(
        matches!(
            plan.gc_checks.as_slice(),
            [b] if matches!(&b.reason, BlockerReason::InstalledBinaryNeeds { soname, .. } if soname == "libfoo.so.1")
        ),
        "{:?}",
        plan.gc_checks
    );
    assert!(matches!(engine.apply(plan), Err(Error::Blocked(_))));
    assert!(rootfs.path().join("usr/lib/libfoo.so.1").exists());

    let mut engine = open();
    let plan = engine.plan(&goal).unwrap();
    let result = engine
        .apply_with(
            plan,
            ApplyOptions {
                force: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(result.overridden_blockers.len(), 1);
}

/// The ordinary upgrade: same soname at the same path, new bytes.
#[test]
fn an_upgrade_keeping_the_soname_does_not_block() {
    let ((state_root, rootfs, proc_dir), v2, store) = soname_upgrade(
        "/usr/lib/libfoo.so.1",
        "libfoo.so.1",
        "/usr/lib/libfoo.so.1",
        "libfoo.so.1",
    );
    let repo = RepoIndex::from_manifests([v2.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();
    assert!(plan.gc_checks.is_empty(), "{:?}", plan.gc_checks);
    engine.apply(plan).unwrap();
}

/// The same upgrade with an unreadable ELF among the retained packages. That
/// leaves pkg-gc's DT_NEEDED index incomplete, which on a removal is a
/// fail-closed refusal; here the soname survives the transaction, so the
/// walk that builds the index is not made and there is no gap to refuse on.
#[test]
fn an_upgrade_keeping_the_soname_does_not_walk_the_other_elfs() {
    let ((state_root, rootfs, proc_dir), v2, store) = soname_upgrade(
        "/usr/lib/libfoo.so.1",
        "libfoo.so.1",
        "/usr/lib/libfoo.so.1",
        "libfoo.so.1",
    );
    let broken = b"\x7fELF placeholder".to_vec();
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/broken",
        &broken,
        manifest_with_one_file("broken", "1.0.0", "/usr/bin/broken", &broken),
    );
    let repo = RepoIndex::from_manifests([v2.clone()]);
    let open = |repo| {
        pkg_install::Engine::open_with(
            state_root.path(),
            repo,
            &store,
            rootfs.path().to_path_buf(),
            proc_dir.path().to_path_buf(),
        )
        .unwrap()
    };
    let plan = open(&repo)
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();
    assert!(plan.gc_checks.is_empty(), "{:?}", plan.gc_checks);

    // Removing libfoo outright still makes the walk, and still fails closed
    // on the gap it finds.
    let plan = open(&repo)
        .plan(&[Goal::Remove(PackageId::new("libfoo", "bin"))])
        .unwrap();
    assert!(
        plan.gc_checks
            .iter()
            .any(|b| matches!(b.reason, BlockerReason::ScanUnavailable { .. })),
        "{:?}",
        plan.gc_checks
    );
}

/// /proc maps names the versioned file, which a point release renames. The
/// process keeps its inode: needs-restart, not a refusal.
#[test]
fn an_upgrade_renaming_a_mapped_library_does_not_block() {
    let ((state_root, rootfs, proc_dir), v2, store) = soname_upgrade(
        "/usr/lib/libfoo.so.1.0.0",
        "libfoo.so.1",
        "/usr/lib/libfoo.so.1.1.0",
        "libfoo.so.1",
    );
    spawn_fake_pid(proc_dir.path(), 4343, "desktop", "/usr/lib/libfoo.so.1.0.0");
    let repo = RepoIndex::from_manifests([v2.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();
    assert!(
        !plan
            .gc_checks
            .iter()
            .any(|b| matches!(b.reason, BlockerReason::RunningProcessHolds { .. })),
        "{:?}",
        plan.gc_checks
    );
}

/// A module whose .ko survives the upgrade is forgiven as needs_reboot, but
/// that must not hide a soname the same upgrade drops while a retained
/// binary still needs it (docs/design/install.md, "Replacement is not
/// removal"). pkg-gc used to report only its first reason, the module.
#[test]
fn a_forgiven_module_does_not_hide_a_dropped_soname() {
    let (state_root, rootfs, proc_dir) = dirs_for_engine();
    let ko = "/usr/lib/modules/7.1.5-stable/extra/drv.ko";
    let lib = "/usr/lib/libdrv.so.1";
    let lib_bytes = elf_read::fixtures::build_elf64(Some("libdrv.so.1"), &[]);
    std::fs::create_dir_all(rootfs.path().join("usr/lib")).unwrap();
    std::fs::write(rootfs.path().join(lib.trim_start_matches('/')), &lib_bytes).unwrap();
    let mut v1 = manifest_with_one_file("drv", "1.0.0", ko, b"module v1");
    v1.files.push(pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: lib.into(),
        mode: 0o755,
        sha256: common::sha256_hex(&lib_bytes),
        size: lib_bytes.len() as u64,
        ..Default::default()
    }));
    pre_install(state_root.path(), rootfs.path(), ko, b"module v1", v1);
    let consumer = elf_read::fixtures::build_elf64(None, &["libdrv.so.1"]);
    pre_install(
        state_root.path(),
        rootfs.path(),
        "/usr/bin/consumer",
        &consumer,
        manifest_with_one_file("consumer", "1.0.0", "/usr/bin/consumer", &consumer),
    );
    std::fs::write(proc_dir.path().join("modules"), "drv 16384 0 - Live 0xff\n").unwrap();

    // v2 keeps the .ko at the same path and no longer ships the library.
    let (v2, payload) = build_payload(manifest_with_one_file("drv", "2.0.0", ko, b"module v2"), ko, b"module v2");
    let store = MapStore::new();
    store.insert(v2.payload.sha256.clone(), payload);
    let repo = RepoIndex::from_manifests([v2.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine.plan(&[Goal::Converge(Selected::from_manifest(&v2))]).unwrap();
    assert!(
        plan.gc_checks.iter().any(
            |b| matches!(&b.reason, BlockerReason::InstalledBinaryNeeds { soname, .. } if soname == "libdrv.so.1")
        ),
        "{:?}",
        plan.gc_checks
    );
    assert!(
        !plan.gc_checks.iter().any(|b| matches!(b.reason, BlockerReason::KernelModuleHolds { .. })),
        "the surviving .ko is forgiven: {:?}",
        plan.gc_checks
    );
    assert!(matches!(engine.apply(plan), Err(Error::Blocked(_))));
    assert!(rootfs.path().join(lib.trim_start_matches('/')).exists(), "nothing was removed");
}
