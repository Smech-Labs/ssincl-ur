//! Two packages, one path: an incoming file another package ships refuses
//! the transaction, and --force replaces it on the record.

mod common;

use common::{MapStore, Node, Tree, build_tree_payload, file, lay, manifest_for, read_tree};
use pkg_format::Manifest;
use pkg_install::{ApplyOptions, Error, Goal, PackageSpec, TxResult};
use pkg_resolve::{PackageId, RepoIndex, Selected};
use tempfile::{TempDir, tempdir};

struct Rig {
    state: TempDir,
    rootfs: TempDir,
    proc_dir: TempDir,
    store: MapStore,
    published: Vec<Manifest>,
}

impl Rig {
    fn new() -> Self {
        Self {
            state: tempdir().unwrap(),
            rootfs: tempdir().unwrap(),
            proc_dir: tempdir().unwrap(),
            store: MapStore::new(),
            published: Vec::new(),
        }
    }

    fn installed(&self, name: &str, subpkg: &str, version: &str, tree: &Tree) {
        lay(self.rootfs.path(), tree);
        let mut m = manifest_for(name, version, tree);
        m.package.subpkg = subpkg.into();
        let mut state = pkg_state::open(self.state.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(m).unwrap();
        txn.commit().unwrap();
    }

    fn publish(&mut self, name: &str, subpkg: &str, version: &str, tree: &Tree) -> Manifest {
        let mut m = manifest_for(name, version, tree);
        m.package.subpkg = subpkg.into();
        let (m, payload) = build_tree_payload(m, tree);
        self.store.insert(m.payload.sha256.clone(), payload);
        self.published.push(m.clone());
        m
    }

    fn apply(&self, goals: &[Goal], force: bool) -> Result<TxResult, Error> {
        let repo = RepoIndex::from_manifests(self.published.clone());
        let mut engine = pkg_install::Engine::open_with(
            self.state.path(),
            &repo,
            &self.store,
            self.rootfs.path().to_path_buf(),
            self.proc_dir.path().to_path_buf(),
        )
        .unwrap();
        let plan = engine.plan(goals).unwrap();
        let opts = ApplyOptions {
            force,
            skip_triggers: true,
            ..Default::default()
        };
        engine.apply_with(plan, opts)
    }

    fn names(&self) -> Vec<String> {
        pkg_state::open(self.state.path())
            .unwrap()
            .list()
            .map(|(id, _)| id.to_string())
            .collect()
    }
}

fn install(name: &str) -> Goal {
    Goal::Install(PackageSpec::any(PackageId::new(name, "bin")))
}

fn one(path: &str, tag: &str) -> Tree {
    Tree::from([(path.to_string(), file(tag, path))])
}

fn conflicts_of(result: Result<TxResult, Error>) -> Vec<pkg_install::FileConflict> {
    match result {
        Err(Error::FileConflicts(c)) => c,
        Err(other) => panic!("expected Error::FileConflicts, got {other}"),
        Ok(_) => panic!("expected Error::FileConflicts, the transaction applied"),
    }
}

#[test]
fn a_file_a_staying_package_ships_refuses() {
    let mut rig = Rig::new();
    rig.installed("sudo", "bin", "1.0.0", &one("/usr/bin/sudo", "real"));
    rig.publish("impostor", "bin", "1.0.0", &one("/usr/bin/sudo", "fake"));
    let before = read_tree(rig.rootfs.path());

    let conflicts = conflicts_of(rig.apply(&[install("impostor")], false));

    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].path, "/usr/bin/sudo");
    assert_eq!(conflicts[0].incoming.name, "impostor");
    assert_eq!(conflicts[0].owner.name, "sudo");
    assert_eq!(read_tree(rig.rootfs.path()), before);
    assert_eq!(rig.names(), vec!["sudo/bin"]);
}

#[test]
fn force_replaces_the_file_and_records_the_collision() {
    let mut rig = Rig::new();
    rig.installed("sudo", "bin", "1.0.0", &one("/usr/bin/sudo", "real"));
    rig.publish("impostor", "bin", "1.0.0", &one("/usr/bin/sudo", "fake"));

    let result = rig.apply(&[install("impostor")], true).unwrap();

    assert_eq!(result.overridden_conflicts.len(), 1);
    assert_eq!(result.overridden_conflicts[0].owner.name, "sudo");
    assert_eq!(
        read_tree(rig.rootfs.path()).get("/usr/bin/sudo"),
        Some(&file("fake", "/usr/bin/sudo"))
    );
}

#[test]
fn an_upgrade_keeping_its_own_path_is_no_collision() {
    let mut rig = Rig::new();
    rig.installed("mx", "bin", "1.0.0", &one("/usr/bin/mx", "old"));
    let new = rig.publish("mx", "bin", "2.0.0", &one("/usr/bin/mx", "new"));

    let result = rig
        .apply(&[Goal::Converge(Selected::from_manifest(&new))], false)
        .unwrap();

    assert!(result.overridden_conflicts.is_empty());
}

#[test]
fn a_file_moving_between_subpackages_is_no_collision() {
    let mut rig = Rig::new();
    rig.installed("mx", "bin", "1.0.0", &one("/usr/lib/libmx.so.1", "old"));
    rig.installed("mx", "lib", "1.0.0", &one("/usr/lib/mx/data", "old"));
    let bin = rig.publish("mx", "bin", "2.0.0", &one("/usr/bin/mx", "new"));
    let lib = rig.publish(
        "mx",
        "lib",
        "2.0.0",
        &Tree::from([
            (
                "/usr/lib/libmx.so.1".to_string(),
                file("new", "/usr/lib/libmx.so.1"),
            ),
            (
                "/usr/lib/mx/data".to_string(),
                file("new", "/usr/lib/mx/data"),
            ),
        ]),
    );

    rig.apply(
        &[
            Goal::Converge(Selected::from_manifest(&bin)),
            Goal::Converge(Selected::from_manifest(&lib)),
        ],
        false,
    )
    .unwrap();

    assert_eq!(
        read_tree(rig.rootfs.path()).get("/usr/lib/libmx.so.1"),
        Some(&file("new", "/usr/lib/libmx.so.1"))
    );
}

#[test]
fn two_incoming_packages_shipping_one_path_refuse() {
    let mut rig = Rig::new();
    rig.publish("left", "bin", "1.0.0", &one("/usr/bin/tool", "left"));
    rig.publish("right", "bin", "1.0.0", &one("/usr/bin/tool", "right"));

    let conflicts = conflicts_of(rig.apply(&[install("left"), install("right")], false));

    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].path, "/usr/bin/tool");
    assert!(!rig.rootfs.path().join("usr/bin/tool").exists());
    assert!(rig.names().is_empty());
}

#[test]
fn a_collision_through_a_directory_alias_refuses() {
    let mut rig = Rig::new();
    rig.installed(
        "filesystem",
        "bin",
        "1.0.0",
        &Tree::from([
            ("/usr/lib".to_string(), Node::Dir),
            ("/usr/lib64".to_string(), Node::Link("lib".into())),
        ]),
    );
    rig.installed(
        "old-libx",
        "bin",
        "1.0.0",
        &one("/usr/lib64/libx.so.1", "old"),
    );
    rig.publish(
        "new-libx",
        "bin",
        "1.0.0",
        &one("/usr/lib/libx.so.1", "new"),
    );

    let conflicts = conflicts_of(rig.apply(&[install("new-libx")], false));

    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].owner.name, "old-libx");
}

#[test]
fn sharing_a_directory_is_no_collision() {
    let mut rig = Rig::new();
    let shared = Tree::from([("/usr/share/common".to_string(), Node::Dir)]);
    let mut a = shared.clone();
    a.extend(one("/usr/share/common/a", "a"));
    rig.installed("a", "bin", "1.0.0", &a);
    let mut b = shared;
    b.extend(one("/usr/share/common/b", "b"));
    rig.publish("b", "bin", "1.0.0", &b);

    rig.apply(&[install("b")], false).unwrap();
}
