//! An `/etc` file edited since it was installed survives an upgrade;
//! the incoming default lands beside it as `<path>.pkgnew`.
//!
//! pkg-format has no config-file flag, so the `/etc` prefix is the
//! whole rule -- see `divert_edited_config` in pkg-install's engine.

mod common;

use std::path::Path;

use common::{MapStore, build_payload, sha256_hex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::Goal;
use pkg_resolve::{RepoIndex, Selected};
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
            mode: 0o644,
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

/// Record v1 as installed and put `on_disk` at the path -- which is
/// how an edit is expressed: the state manifest still carries v1's
/// sha, the bytes on rootfs are whatever the operator left.
fn pre_install(state_root: &Path, rootfs: &Path, abs_path: &str, on_disk: &[u8], m: Manifest) {
    let dest = rootfs.join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::write(&dest, on_disk).unwrap();
    let mut state = pkg_state::open(state_root).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

/// Upgrade `name` to v2 shipping `v2_content` at `abs_path`, having
/// recorded v1 as shipping `v1_content` while rootfs actually holds
/// `on_disk`. Returns the rootfs dir and the transaction result.
fn upgrade_over(
    abs_path: &str,
    v1_content: &[u8],
    on_disk: &[u8],
    v2_content: &[u8],
) -> (tempfile::TempDir, pkg_install::TxResult) {
    let (state_root, rootfs, proc_dir) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    pre_install(
        state_root.path(),
        rootfs.path(),
        abs_path,
        on_disk,
        manifest_with_one_file("cfg", "1.0.0", abs_path, v1_content),
    );
    let (v2, payload) = build_payload(
        manifest_with_one_file("cfg", "2.0.0", abs_path, v2_content),
        abs_path,
        v2_content,
    );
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
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();
    let result = engine.apply(plan).unwrap();
    (rootfs, result)
}

#[test]
fn an_edited_etc_file_is_kept_and_the_new_default_lands_as_pkgnew() {
    let edited = b"listen = 8080  # mine\n";
    let (rootfs, result) = upgrade_over(
        "/etc/cfg/cfg.toml",
        b"listen = 80\n",
        edited,
        b"listen = 443\n",
    );

    // The operator's bytes are still there, untouched.
    assert_eq!(
        std::fs::read(rootfs.path().join("etc/cfg/cfg.toml")).unwrap(),
        edited
    );
    // The incoming default is parked beside it.
    assert_eq!(
        std::fs::read(rootfs.path().join("etc/cfg/cfg.toml.pkgnew")).unwrap(),
        b"listen = 443\n"
    );
    assert_eq!(result.pkg_new.len(), 1, "{:?}", result.pkg_new);
    assert!(result.pkg_new[0].path.ends_with("etc/cfg/cfg.toml"));
    assert!(result.pkg_new[0].pkgnew.ends_with("etc/cfg/cfg.toml.pkgnew"));
}

#[test]
fn an_untouched_etc_file_is_overwritten_with_no_pkgnew() {
    let shipped = b"listen = 80\n";
    let (rootfs, result) = upgrade_over(
        "/etc/cfg/cfg.toml",
        shipped,
        shipped, // never edited: rootfs still holds what v1 shipped
        b"listen = 443\n",
    );

    assert_eq!(
        std::fs::read(rootfs.path().join("etc/cfg/cfg.toml")).unwrap(),
        b"listen = 443\n"
    );
    assert!(!rootfs.path().join("etc/cfg/cfg.toml.pkgnew").exists());
    assert!(result.pkg_new.is_empty(), "{:?}", result.pkg_new);
}

#[test]
fn a_file_outside_etc_is_overwritten_even_when_edited() {
    let (rootfs, result) = upgrade_over(
        "/usr/bin/cfg",
        b"v1\n",
        b"locally patched\n",
        b"v2\n",
    );

    assert_eq!(
        std::fs::read(rootfs.path().join("usr/bin/cfg")).unwrap(),
        b"v2\n"
    );
    assert!(!rootfs.path().join("usr/bin/cfg.pkgnew").exists());
    assert!(result.pkg_new.is_empty(), "{:?}", result.pkg_new);
}

#[test]
fn an_edit_that_already_matches_the_new_default_gets_no_pkgnew() {
    let v2 = b"listen = 443\n";
    let (rootfs, result) = upgrade_over("/etc/cfg/cfg.toml", b"listen = 80\n", v2, v2);

    assert_eq!(
        std::fs::read(rootfs.path().join("etc/cfg/cfg.toml")).unwrap(),
        v2
    );
    assert!(
        !rootfs.path().join("etc/cfg/cfg.toml.pkgnew").exists(),
        "a .pkgnew identical to its neighbour is pure noise"
    );
    assert!(result.pkg_new.is_empty(), "{:?}", result.pkg_new);
}

#[test]
fn an_etc_file_no_package_claims_is_never_clobbered() {
    // Fresh install, but something is already at the path -- left by a
    // previous removal, or placed by hand. No outgoing manifest claims
    // it, so there is no shipped version it could have diverged from.
    let (state_root, rootfs, proc_dir) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let squatter = b"hand written\n";
    let dest = rootfs.path().join("etc/cfg/cfg.toml");
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::write(&dest, squatter).unwrap();

    let (v1, payload) = build_payload(
        manifest_with_one_file("cfg", "1.0.0", "/etc/cfg/cfg.toml", b"shipped\n"),
        "/etc/cfg/cfg.toml",
        b"shipped\n",
    );
    let store = MapStore::new();
    store.insert(v1.payload.sha256.clone(), payload);
    let repo = RepoIndex::from_manifests([v1.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v1))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    assert_eq!(std::fs::read(&dest).unwrap(), squatter);
    assert_eq!(
        std::fs::read(rootfs.path().join("etc/cfg/cfg.toml.pkgnew")).unwrap(),
        b"shipped\n"
    );
    assert_eq!(result.pkg_new.len(), 1, "{:?}", result.pkg_new);
}

/// A live /etc file that cannot be read is reported against the target
/// root, not the scratch staging tree.
#[test]
fn an_unreadable_etc_file_is_reported_as_a_rootfs_error() {
    let abs_path = "/etc/cfg/cfg.toml";
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    pre_install(
        state_root.path(),
        rootfs.path(),
        abs_path,
        b"listen = 80\n",
        manifest_with_one_file("cfg", "1.0.0", abs_path, b"listen = 80\n"),
    );
    let live = rootfs.path().join("etc/cfg/cfg.toml");
    let set_mode = |mode| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set_mode(0o000);
    if std::fs::read(&live).is_ok() {
        eprintln!("skipping: running with DAC override, a 0000 file stays readable");
        return;
    }
    let (v2, payload) = build_payload(
        manifest_with_one_file("cfg", "2.0.0", abs_path, b"listen = 443\n"),
        abs_path,
        b"listen = 443\n",
    );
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
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();

    let err = engine.apply(plan).unwrap_err();
    set_mode(0o644);

    assert!(
        matches!(err, pkg_install::Error::Promote { ref path, .. } if *path == live),
        "{err}"
    );
}

/// Remove `cfg` v1, which shipped `shipped` at /etc/cfg/cfg.toml, while
/// rootfs holds `on_disk` there.
fn remove_over(shipped: &[u8], on_disk: &[u8]) -> (tempfile::TempDir, pkg_install::TxResult) {
    let abs_path = "/etc/cfg/cfg.toml";
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    pre_install(
        state_root.path(),
        rootfs.path(),
        abs_path,
        on_disk,
        manifest_with_one_file("cfg", "1.0.0", abs_path, shipped),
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
        .plan(&[Goal::Remove(pkg_resolve::PackageId::new("cfg", "bin"))])
        .unwrap();
    let result = engine.apply(plan).unwrap();
    assert!(
        pkg_state::open(state_root.path())
            .unwrap()
            .list()
            .next()
            .is_none()
    );
    (rootfs, result)
}

#[test]
fn removing_a_package_leaves_its_edited_etc_file_in_place() {
    let edited = b"listen = 8080  # mine\n";
    let (rootfs, result) = remove_over(b"listen = 80\n", edited);

    let live = rootfs.path().join("etc/cfg/cfg.toml");
    assert_eq!(std::fs::read(&live).unwrap(), edited);
    assert_eq!(result.config_kept, vec![live]);
}

#[test]
fn removing_a_package_deletes_its_unedited_etc_file() {
    let shipped = b"listen = 80\n";
    let (rootfs, result) = remove_over(shipped, shipped);

    assert!(!rootfs.path().join("etc/cfg/cfg.toml").exists());
    assert!(result.config_kept.is_empty(), "{:?}", result.config_kept);
}

/// v2 moves its default to /usr/share/factory, the migration install.md
/// asks for; the admin's edit to the /etc copy must not go with it.
#[test]
fn an_upgrade_that_drops_an_edited_etc_path_leaves_it_in_place() {
    let etc = "/etc/cfg/cfg.toml";
    let factory = "/usr/share/factory/etc/cfg/cfg.toml";
    let edited = b"listen = 8080  # mine\n";
    let (state_root, rootfs, proc_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    pre_install(
        state_root.path(),
        rootfs.path(),
        etc,
        edited,
        manifest_with_one_file("cfg", "1.0.0", etc, b"listen = 80\n"),
    );
    let (v2, payload) = build_payload(
        manifest_with_one_file("cfg", "2.0.0", factory, b"listen = 443\n"),
        factory,
        b"listen = 443\n",
    );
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
    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&v2))])
        .unwrap();
    let result = engine.apply(plan).unwrap();

    let live = rootfs.path().join("etc/cfg/cfg.toml");
    assert_eq!(std::fs::read(&live).unwrap(), edited);
    assert_eq!(result.config_kept, vec![live]);
    assert!(rootfs.path().join(factory.trim_start_matches('/')).exists());
}
