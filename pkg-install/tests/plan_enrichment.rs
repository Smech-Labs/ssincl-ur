mod common;

use std::fs;

use common::{MapStore, manifest};
use pkg_format::{FileEntry, RegularFile};
use pkg_install::{BlockerReason, Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex};
use pkg_state::State;
use tempfile::TempDir;

/// Same env shape as the pkg-gc tests use: a state root, a fake rootfs
/// and a fake /proc -- all under their own tmpdirs so nothing leaks
/// onto the host.
struct Env {
    _state_root: TempDir,
    _rootfs: TempDir,
    _proc_dir: TempDir,
}

fn env() -> (Env, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let state_root = tempfile::tempdir().unwrap();
    let rootfs = tempfile::tempdir().unwrap();
    let proc_dir = tempfile::tempdir().unwrap();
    let s = state_root.path().to_path_buf();
    let r = rootfs.path().to_path_buf();
    let p = proc_dir.path().to_path_buf();
    (
        Env {
            _state_root: state_root,
            _rootfs: rootfs,
            _proc_dir: proc_dir,
        },
        s,
        r,
        p,
    )
}

fn write_proc_modules(proc_dir: &std::path::Path, modules: &[&str]) {
    fs::create_dir_all(proc_dir).unwrap();
    let mut text = String::new();
    for m in modules {
        text.push_str(&format!("{} 16384 0 - Live 0xffffffffc0000000\n", m));
    }
    fs::write(proc_dir.join("modules"), text).unwrap();
}

fn install_into_state(state_root: &std::path::Path, m: pkg_format::Manifest) {
    let mut state = State::open(state_root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

fn module_manifest(name: &str, modname: &str) -> pkg_format::Manifest {
    let mut m = manifest(name, "main", "1.0.0", 0);
    m.files.push(FileEntry::Regular(RegularFile {
        path: format!("/usr/lib/modules/6.0.0/kernel/drivers/{}.ko", modname),
        mode: 0o644,
        sha256: "00".repeat(32),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    }));
    m
}

#[test]
fn estimated_disk_sums_install_payload_sizes() {
    let (_env, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::from_manifests([
        manifest("a", "main", "1.0.0", 1024),
        manifest("b", "main", "2.0.0", 4096),
    ]);
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let plan = engine
        .plan(&[
            Goal::Install(PackageSpec::any(PackageId::new("a", "main"))),
            Goal::Install(PackageSpec::any(PackageId::new("b", "main"))),
        ])
        .unwrap();

    assert_eq!(plan.estimated_disk, 1024 + 4096);
}

#[test]
fn gc_checks_empty_when_install_only() {
    let (_env, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::from_manifests([manifest("a", "main", "1.0.0", 0)]);
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new("a", "main")))])
        .unwrap();

    assert!(plan.gc_checks.is_empty());
}

#[test]
fn gc_checks_empty_when_safe_remove() {
    let (_env, state_root, rootfs, proc_dir) = env();
    install_into_state(&state_root, manifest("orphan", "main", "1.0.0", 0));

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs.clone(), proc_dir.clone())
            .unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("orphan", "main"))])
        .unwrap();

    assert_eq!(plan.closure.remove.len(), 1);
    assert!(plan.gc_checks.is_empty());
}

#[test]
fn gc_checks_blocks_remove_of_loaded_kernel_module() {
    let (_env, state_root, rootfs, proc_dir) = env();
    install_into_state(&state_root, module_manifest("nv", "nvidia"));
    write_proc_modules(&proc_dir, &["nvidia"]);

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let plan = engine
        .plan(&[Goal::Remove(PackageId::new("nv", "main"))])
        .unwrap();

    assert_eq!(plan.gc_checks.len(), 1);
    let blocker = &plan.gc_checks[0];
    assert_eq!(blocker.package.name, "nv");
    match &blocker.reason {
        BlockerReason::KernelModuleHolds { module } => assert_eq!(module, "nvidia"),
        other => panic!("expected KernelModuleHolds, got {other:?}"),
    }
}

#[test]
fn gc_checks_clear_when_holder_in_same_remove_set() {
    // Two packages, both removed in one transaction. If A's only
    // blocker is "B holds it" and B is also being removed, the
    // cascade clears both.
    let (_env, state_root, rootfs, proc_dir) = env();
    install_into_state(&state_root, module_manifest("nv", "nvidia"));
    install_into_state(&state_root, manifest("nv-utils", "main", "1.0.0", 0));
    write_proc_modules(&proc_dir, &[]); // no module loaded -> nv removable

    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let plan = engine
        .plan(&[
            Goal::Remove(PackageId::new("nv", "main")),
            Goal::Remove(PackageId::new("nv-utils", "main")),
        ])
        .unwrap();

    assert_eq!(plan.closure.remove.len(), 2);
    assert!(plan.gc_checks.is_empty());
}
