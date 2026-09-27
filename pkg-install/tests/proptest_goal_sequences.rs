// Property-based tests over random Install / Remove sequences.
//
// Each generated case runs a sequence of operations through Engine,
// each with its own one-shot Engine open / plan / apply / drop
// lifecycle (mirrors the production usage). The first four properties
// check installed names and each package's one path against an in-test
// model; the last compares the whole rootfs tree and owner_of.
//
// Properties pinned:
//   * pure_installs_match_model:
//       N installs of distinct packages -> state lists exactly
//       those packages and every shipped file exists on rootfs.
//   * install_then_remove_pairs_clean_up:
//       installing then removing the same package leaves state
//       empty and the singly-owned file gone.
//   * duplicate_installs_are_idempotent:
//       installing the same package twice still leaves it in
//       state once.
//   * mixed_sequence_state_matches_model:
//       arbitrary Install/Remove sequence over a small id space;
//       final state.list() ids == model.installed.
//   * converge_sequences_hold_rootfs_to_installed_manifests:
//       arbitrary Converge (either version, so upgrades and
//       downgrades) / Remove sequence, with a shared directory, a
//       file that appears in one version only, and a library whose
//       spelling crosses an optional /usr/lib64 -> lib alias; the
//       whole rootfs equals the union of the installed trees and
//       owner_of names each file's package.

mod common;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{Node, Tree, build_tree_payload, file, lay, manifest_for, read_tree};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Goal, PackageSpec, PayloadStore};
use pkg_resolve::{PackageId, RepoIndex, Selected};
use proptest::prelude::*;
use std::io::{Cursor, Read};
use std::sync::Mutex;

// In-process MapStore. Same shape as tests/common::MapStore but
// duplicated here to keep this file self-contained -- proptest cases
// reach in often, and the helper-trait import wiring is one less
// thing to second-guess.
#[derive(Default)]
struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    fn new() -> Self {
        Self::default()
    }
    fn insert(&self, sha: String, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha, bytes);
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
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, sha256.to_string()))?;
        Ok(Box::new(Cursor::new(bytes)))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

fn name_for(id: u8) -> String {
    format!("pkg{:03}", id)
}

fn file_path_for(id: u8) -> String {
    format!("/usr/bin/pkg{:03}", id)
}

fn content_for(id: u8) -> Vec<u8> {
    format!("payload-for-pkg{:03}\n", id).into_bytes()
}

/// Build a manifest + payload bytes for package `id`, register the
/// payload in `store`, return the manifest. Idempotent at the store
/// level: re-registering the same sha overwrites with identical
/// bytes.
fn build_and_register(id: u8, store: &MapStore) -> Manifest {
    let name = name_for(id);
    let path = file_path_for(id);
    let content = content_for(id);

    let mut m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.clone(),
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
        files: vec![FileEntry::Regular(RegularFile {
            path: path.clone(),
            mode: 0o755,
            sha256: sha256_hex(&content),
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
    };

    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, &content).unwrap();

    let mut buf = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut buf).unwrap();
    m.payload.size = buf.len() as u64;
    m.payload.sha256 = sha256_hex(&buf);
    store.insert(m.payload.sha256.clone(), buf);
    m
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Install(u8),
    Remove(u8),
}

struct Env {
    _workdir: tempfile::TempDir,
    state_root: PathBuf,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let workdir = tempfile::tempdir().unwrap();
        let state_root = workdir.path().join("state");
        let rootfs = workdir.path().join("rootfs");
        let proc_dir = workdir.path().join("proc");
        for p in [&state_root, &rootfs, &proc_dir] {
            std::fs::create_dir_all(p).unwrap();
        }
        Self {
            _workdir: workdir,
            state_root,
            rootfs,
            proc_dir,
        }
    }
}

/// Run a single `op` against `env` using `store` and `repo`. The
/// model receives the operation only when apply succeeds; resolver
/// rejections (e.g. removing a not-installed package) leave the
/// model unchanged so the post-condition stays consistent.
fn step(
    op: Op,
    env: &Env,
    store: &MapStore,
    repo: &RepoIndex,
    model: &mut BTreeSet<u8>,
) {
    let mut engine = pkg_install::Engine::open_with(
        &env.state_root,
        repo,
        store,
        env.rootfs.clone(),
        env.proc_dir.clone(),
    )
    .unwrap();

    let goals = match op {
        Op::Install(id) => vec![Goal::Install(PackageSpec::any(PackageId::new(name_for(id), "bin")))],
        Op::Remove(id) => vec![Goal::Remove(PackageId::new(name_for(id), "bin"))],
    };

    let plan = match engine.plan(&goals) {
        Ok(p) => p,
        Err(_) => return,
    };
    if engine.apply(plan).is_err() {
        return;
    }

    match op {
        Op::Install(id) => {
            model.insert(id);
        }
        Op::Remove(id) => {
            model.remove(&id);
        }
    }
}

/// Common post-condition: the state's installed set matches `model`
/// by name, and every file shipped by an installed package exists on
/// rootfs. Also: every file owned by a NOT-installed package whose
/// only owner was that package is gone (singly-owned in our test
/// universe -- each id ships exactly one file unique to itself).
fn assert_invariants(env: &Env, model: &BTreeSet<u8>, ever_installed: &BTreeSet<u8>) {
    let state = pkg_state::open(&env.state_root).expect("reopen");
    let live: BTreeSet<String> = state.list().map(|(id, _)| id.name.clone()).collect();
    let expected: BTreeSet<String> = model.iter().map(|id| name_for(*id)).collect();
    assert_eq!(live, expected, "state names must match model");

    for id in model {
        let path = env.rootfs.join(file_path_for(*id).trim_start_matches('/'));
        assert!(
            path.exists(),
            "installed pkg{:03} should have its file on rootfs at {:?}",
            id,
            path
        );
    }

    // Singly-owned files of removed packages should be gone. (In
    // our generator each id ships its own unique path, so the
    // unlink walk's owner_of skip never triggers and removal
    // unlinks unconditionally.)
    for id in ever_installed.difference(model) {
        let path = env.rootfs.join(file_path_for(*id).trim_start_matches('/'));
        assert!(
            !path.exists(),
            "removed pkg{:03} should have its file gone from rootfs at {:?}",
            id,
            path
        );
    }
}

const CONVERGE_IDS: u8 = 5;

/// Package `id` at `version` (1 or 2). The library's directory flips
/// between the two spellings of an aliased /usr/lib64 across versions,
/// the other way round for odd ids.
fn tree_for(id: u8, version: u8) -> Tree {
    let tag = format!("v{version}");
    let bin = format!("/usr/bin/pkg{id:03}");
    let dir = if (id + version) % 2 == 0 {
        "lib64"
    } else {
        "lib"
    };
    let so = format!("/usr/{dir}/libpkg{id:03}.so.1");
    let mut t = Tree::from([
        (bin.clone(), file(&tag, &bin)),
        (so.clone(), file(&tag, &so)),
        ("/usr/share/common".to_string(), Node::Dir),
    ]);
    if version == 2 {
        let doc = format!("/usr/share/common/pkg{id:03}.txt");
        t.insert(doc.clone(), file(&tag, &doc));
    }
    t
}

fn alias_tree() -> Tree {
    Tree::from([
        ("/usr/lib".to_string(), Node::Dir),
        ("/usr/lib64".to_string(), Node::Link("lib".into())),
    ])
}

fn physical(path: &str, alias: bool) -> String {
    match path.strip_prefix("/usr/lib64/") {
        Some(rest) if alias => format!("/usr/lib/{rest}"),
        _ => path.to_string(),
    }
}

#[derive(Debug, Clone, Copy)]
enum Converge {
    To(u8, u8),
    Remove(u8),
}

fn run_converge_sequence(ops: &[Converge], alias: bool) {
    let env = Env::new();
    let store = MapStore::new();
    let mut repo = RepoIndex::new();
    let mut published = BTreeMap::new();
    for id in 0..CONVERGE_IDS {
        for version in [1u8, 2] {
            let tree = tree_for(id, version);
            let m = manifest_for(&name_for(id), &format!("{version}.0.0"), &tree);
            let (m, payload) = build_tree_payload(m, &tree);
            store.insert(m.payload.sha256.clone(), payload);
            repo.insert(m.clone());
            published.insert((id, version), m);
        }
    }
    if alias {
        lay(&env.rootfs, &alias_tree());
        let mut state = pkg_state::open(&env.state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest_for("filesystem", "1.0.0", &alias_tree()))
            .unwrap();
        txn.commit().unwrap();
    }

    let mut model: BTreeMap<u8, u8> = BTreeMap::new();
    for op in ops {
        let mut engine = pkg_install::Engine::open_with(
            &env.state_root,
            &repo,
            &store,
            env.rootfs.clone(),
            env.proc_dir.clone(),
        )
        .unwrap();
        let goal = match *op {
            Converge::To(id, version) => {
                Goal::Converge(Selected::from_manifest(&published[&(id, version)]))
            }
            Converge::Remove(id) => Goal::Remove(PackageId::new(name_for(id), "bin")),
        };
        let Ok(plan) = engine.plan(&[goal]) else {
            assert!(
                matches!(op, Converge::Remove(id) if !model.contains_key(id)),
                "{op:?}"
            );
            continue;
        };
        if let Err(e) = engine.apply(plan) {
            panic!("{op:?} after {model:?}: {e}");
        }
        match *op {
            Converge::To(id, version) => model.insert(id, version),
            Converge::Remove(id) => model.remove(&id),
        };
    }

    let mut expected = if alias { alias_tree() } else { Tree::new() };
    for (&id, &version) in &model {
        for (path, node) in tree_for(id, version) {
            expected.insert(physical(&path, alias), node);
        }
    }
    let on_disk: Tree = read_tree(&env.rootfs)
        .into_iter()
        .filter(|(path, node)| *node != Node::Dir || expected.contains_key(path))
        .collect();
    assert_eq!(on_disk, expected, "after {ops:?} (alias: {alias})");

    let state = pkg_state::open(&env.state_root).unwrap();
    let installed: BTreeMap<String, String> = state
        .list()
        .filter(|(id, _)| id.name != "filesystem")
        .map(|(id, m)| (id.name.clone(), m.package.version.clone()))
        .collect();
    let modelled: BTreeMap<String, String> = model
        .iter()
        .map(|(&id, &version)| (name_for(id), format!("{version}.0.0")))
        .collect();
    assert_eq!(installed, modelled);
    for (id, m) in state.list() {
        for fe in &m.files {
            let owner = state.owner_of(std::path::Path::new(fe.path()));
            match fe {
                FileEntry::Directory(_) => assert!(owner.is_some(), "{}", fe.path()),
                _ => assert_eq!(owner, Some(id), "{}", fe.path()),
            }
        }
    }
}

proptest! {
    // Smaller case count and stack to keep the suite snappy -- each
    // case performs many extract / commit cycles against a real
    // tempdir.
    #![proptest_config(ProptestConfig {
        cases: 32,
        .. ProptestConfig::default()
    })]

    #[test]
    fn pure_installs_match_model(ids in proptest::collection::vec(0u8..16, 1..16)) {
        let env = Env::new();
        let store = MapStore::new();
        let mut repo = RepoIndex::new();
        for id in &ids {
            repo.insert(build_and_register(*id, &store));
        }

        let mut model = BTreeSet::new();
        let mut ever_installed = BTreeSet::new();
        for id in &ids {
            ever_installed.insert(*id);
            step(Op::Install(*id), &env, &store, &repo, &mut model);
        }
        assert_invariants(&env, &model, &ever_installed);
    }

    #[test]
    fn install_then_remove_pairs_clean_up(ids in proptest::collection::vec(0u8..16, 1..12)) {
        let env = Env::new();
        let store = MapStore::new();
        let mut repo = RepoIndex::new();
        for id in &ids {
            repo.insert(build_and_register(*id, &store));
        }

        let mut model = BTreeSet::new();
        let mut ever_installed = BTreeSet::new();
        for id in &ids {
            ever_installed.insert(*id);
            step(Op::Install(*id), &env, &store, &repo, &mut model);
            step(Op::Remove(*id), &env, &store, &repo, &mut model);
        }
        prop_assert!(model.is_empty(), "every install was paired with a remove");
        assert_invariants(&env, &model, &ever_installed);
    }

    #[test]
    fn duplicate_installs_are_idempotent(id in 0u8..16, repeats in 1u8..6) {
        let env = Env::new();
        let store = MapStore::new();
        let mut repo = RepoIndex::new();
        repo.insert(build_and_register(id, &store));

        let mut model = BTreeSet::new();
        let mut ever_installed = BTreeSet::new();
        for _ in 0..repeats {
            ever_installed.insert(id);
            step(Op::Install(id), &env, &store, &repo, &mut model);
        }
        prop_assert_eq!(model.len(), 1);
        assert_invariants(&env, &model, &ever_installed);
    }

    #[test]
    fn mixed_sequence_state_matches_model(
        ops in proptest::collection::vec(
            prop_oneof![
                (0u8..8).prop_map(Op::Install),
                (0u8..8).prop_map(Op::Remove),
            ],
            1..24,
        ),
    ) {
        let env = Env::new();
        let store = MapStore::new();
        let mut repo = RepoIndex::new();
        // Pre-register every id we might need so installs can plan.
        for id in 0u8..8 {
            repo.insert(build_and_register(id, &store));
        }

        let mut model = BTreeSet::new();
        let mut ever_installed = BTreeSet::new();
        for op in &ops {
            if let Op::Install(id) = op {
                ever_installed.insert(*id);
            }
            step(*op, &env, &store, &repo, &mut model);
        }
        assert_invariants(&env, &model, &ever_installed);
    }

    #[test]
    fn converge_sequences_hold_rootfs_to_installed_manifests(
        ops in proptest::collection::vec(
            prop_oneof![
                3 => (0..CONVERGE_IDS, 1u8..=2).prop_map(|(id, v)| Converge::To(id, v)),
                1 => (0..CONVERGE_IDS).prop_map(Converge::Remove),
            ],
            1..20,
        ),
        alias in any::<bool>(),
    ) {
        run_converge_sequence(&ops, alias);
    }
}
