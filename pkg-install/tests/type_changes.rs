//! Every transformation a path can undergo across one transaction: seven
//! shapes on the outgoing side, seven on the incoming side, as an upgrade of
//! one package and as a hand-off between two, under /usr and under /etc
//! (where edited-config diversion runs). Each cell holds rootfs to exactly
//! the incoming manifest -- nothing left over, nothing lost.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::MapStore;
use pkg_format::{DirectoryEntry, FileEntry, Manifest, RegularFile, SymlinkEntry};
use pkg_install::{ApplyOptions, Error, Goal, PackageSpec, TxResult};
use pkg_resolve::{PackageId, RepoIndex, Selected};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Absent,
    Regular,
    SymlinkFile,
    SymlinkDir,
    Dangling,
    EmptyDir,
    PopulatedDir,
}

const ALL: [Shape; 7] = [
    Shape::Absent,
    Shape::Regular,
    Shape::SymlinkFile,
    Shape::SymlinkDir,
    Shape::Dangling,
    Shape::EmptyDir,
    Shape::PopulatedDir,
];

#[derive(Clone, Copy, Debug)]
enum Handoff {
    Upgrade,
    Replace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Dir,
    File(String),
    Link(String),
}

type Tree = BTreeMap<String, Node>;

fn file(tag: &str, path: &str) -> Node {
    Node::File(format!("{tag} {path}\n"))
}

fn shape_tree(shape: Shape, base: &str, tag: &str) -> Tree {
    let mut t = Tree::new();
    let mut put = |rel: &str, node: Option<Node>| {
        let path = format!("{base}/{rel}");
        let node = node.unwrap_or_else(|| file(tag, &path));
        t.insert(path, node);
    };
    match shape {
        Shape::Absent => {}
        Shape::Regular => put("p", None),
        Shape::SymlinkFile => {
            put("p", Some(Node::Link("f".into())));
            put("f", None);
        }
        Shape::SymlinkDir => {
            put("p", Some(Node::Link("t".into())));
            put("t", Some(Node::Dir));
            put("t/c1", None);
            put("t/sub", Some(Node::Dir));
            put("t/sub/c2", None);
        }
        Shape::Dangling => put("p", Some(Node::Link("nowhere".into()))),
        Shape::EmptyDir => put("p", Some(Node::Dir)),
        Shape::PopulatedDir => {
            put("p", Some(Node::Dir));
            put("p/c1", None);
            put("p/sub", Some(Node::Dir));
            put("p/sub/c2", None);
        }
    }
    t
}

fn package_tree(name: &str, shape: Shape, base: &str, tag: &str) -> Tree {
    let mut t = shape_tree(shape, base, tag);
    let anchor = format!("/usr/lib/{name}/anchor");
    t.insert(anchor.clone(), file(tag, &anchor));
    t
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest_for(name: &str, version: &str, tree: &Tree) -> Manifest {
    let mut m = common::manifest(name, "bin", version, 0);
    m.files = tree
        .iter()
        .map(|(path, node)| match node {
            Node::Dir => FileEntry::Directory(DirectoryEntry {
                path: path.clone(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            Node::File(text) => FileEntry::Regular(RegularFile {
                path: path.clone(),
                mode: 0o644,
                sha256: sha256_hex(text.as_bytes()),
                size: text.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            Node::Link(target) => FileEntry::Symlink(SymlinkEntry {
                path: path.clone(),
                target: target.clone(),
                uid: 0,
                gid: 0,
            }),
        })
        .collect();
    m
}

fn lay(root: &Path, tree: &Tree) {
    for (path, node) in tree {
        let dest = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        match node {
            Node::Dir => std::fs::create_dir_all(&dest).unwrap(),
            Node::File(text) => {
                std::fs::write(&dest, text).unwrap();
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            Node::Link(target) => std::os::unix::fs::symlink(target, &dest).unwrap(),
        }
    }
}

fn read_tree(root: &Path) -> Tree {
    fn walk(root: &Path, dir: &Path, out: &mut Tree) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let key = format!("/{}", path.strip_prefix(root).unwrap().display());
            let ft = entry.file_type().unwrap();
            if ft.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                out.insert(key, Node::Link(target.display().to_string()));
            } else if ft.is_dir() {
                out.insert(key, Node::Dir);
                walk(root, &path, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.insert(
                    key,
                    Node::File(String::from_utf8_lossy(&bytes).into_owned()),
                );
            }
        }
    }
    let mut out = Tree::new();
    walk(root, root, &mut out);
    out
}

/// Drop the unlisted directories that some listed path sits under (/usr,
/// /etc, /usr/lib/<name>): nothing owns them, so nothing removes them.
fn without_scaffold(tree: Tree, listed: &BTreeSet<&str>) -> Tree {
    tree.into_iter()
        .filter(|(path, node)| {
            let scaffold = *node == Node::Dir
                && !listed.contains(path.as_str())
                && listed.iter().any(|l| l.starts_with(&format!("{path}/")));
            !scaffold
        })
        .collect()
}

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

    fn installed(&self, name: &str, version: &str, tree: &Tree) {
        lay(self.rootfs.path(), tree);
        let mut state = pkg_state::open(self.state.path()).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(manifest_for(name, version, tree)).unwrap();
        txn.commit().unwrap();
    }

    fn publish(&mut self, name: &str, version: &str, tree: &Tree) -> Manifest {
        self.publish_with(name, version, tree, |_| {})
    }

    fn publish_with(
        &mut self,
        name: &str,
        version: &str,
        tree: &Tree,
        edit: impl FnOnce(&mut Manifest),
    ) -> Manifest {
        let staging = tempdir().unwrap();
        lay(staging.path(), tree);
        let mut manifest = manifest_for(name, version, tree);
        edit(&mut manifest);
        let mut buf = Vec::new();
        pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
        manifest.payload.size = buf.len() as u64;
        manifest.payload.sha256 = sha256_hex(&buf);
        self.store.insert(manifest.payload.sha256.clone(), buf);
        self.published.push(manifest.clone());
        manifest
    }

    fn apply(&self, goals: &[Goal]) -> Result<TxResult, Error> {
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
            skip_triggers: true,
            ..Default::default()
        };
        engine.apply_with(plan, opts)
    }

    fn versions(&self) -> Vec<(String, String)> {
        pkg_state::open(self.state.path())
            .unwrap()
            .list()
            .map(|(_, m)| (m.package.name.clone(), m.package.version.clone()))
            .collect()
    }
}

fn cell(old: Shape, new: Shape, handoff: Handoff, base: &str) {
    let what = format!("{old:?} -> {new:?} ({handoff:?} under {base})");
    let (old_name, new_name) = match handoff {
        Handoff::Upgrade => ("mx", "mx"),
        Handoff::Replace => ("mx-old", "mx-new"),
    };
    let old_tree = package_tree(old_name, old, base, "old");
    let new_tree = package_tree(new_name, new, base, "new");

    let mut rig = Rig::new();
    rig.installed(old_name, "1.0.0", &old_tree);
    let new_manifest = rig.publish(new_name, "2.0.0", &new_tree);
    let goals = match handoff {
        Handoff::Upgrade => vec![Goal::Converge(Selected::from_manifest(&new_manifest))],
        Handoff::Replace => vec![
            Goal::Install(PackageSpec::any(PackageId::new(new_name, "bin"))),
            Goal::Remove(PackageId::new(old_name, "bin")),
        ],
    };
    if let Err(e) = rig.apply(&goals) {
        panic!("{what}: {e}");
    }

    let listed: BTreeSet<&str> = old_tree
        .keys()
        .chain(new_tree.keys())
        .map(String::as_str)
        .collect();
    let on_disk = without_scaffold(read_tree(rig.rootfs.path()), &listed);
    assert_eq!(
        on_disk, new_tree,
        "{what}: rootfs is not the incoming manifest"
    );
    assert_eq!(
        rig.versions(),
        vec![(new_name.to_string(), "2.0.0".to_string())],
        "{what}"
    );
}

macro_rules! matrix {
    ($($name:ident: $old:ident -> $new:ident;)*) => {
        const CELLS: &[(Shape, Shape)] = &[$((Shape::$old, Shape::$new)),*];
        $(
            mod $name {
                use super::{Handoff, Shape, cell};
                #[test]
                fn upgrade_usr() {
                    cell(Shape::$old, Shape::$new, Handoff::Upgrade, "/usr/share/mx");
                }
                #[test]
                fn replace_usr() {
                    cell(Shape::$old, Shape::$new, Handoff::Replace, "/usr/share/mx");
                }
                #[test]
                fn upgrade_etc() {
                    cell(Shape::$old, Shape::$new, Handoff::Upgrade, "/etc/mx");
                }
                #[test]
                fn replace_etc() {
                    cell(Shape::$old, Shape::$new, Handoff::Replace, "/etc/mx");
                }
            }
        )*
    };
}

matrix! {
    absent_to_regular: Absent -> Regular;
    absent_to_symlink_file: Absent -> SymlinkFile;
    absent_to_symlink_dir: Absent -> SymlinkDir;
    absent_to_dangling: Absent -> Dangling;
    absent_to_empty_dir: Absent -> EmptyDir;
    absent_to_populated_dir: Absent -> PopulatedDir;

    regular_to_absent: Regular -> Absent;
    regular_to_regular: Regular -> Regular;
    regular_to_symlink_file: Regular -> SymlinkFile;
    regular_to_symlink_dir: Regular -> SymlinkDir;
    regular_to_dangling: Regular -> Dangling;
    regular_to_empty_dir: Regular -> EmptyDir;
    regular_to_populated_dir: Regular -> PopulatedDir;

    symlink_file_to_absent: SymlinkFile -> Absent;
    symlink_file_to_regular: SymlinkFile -> Regular;
    symlink_file_to_symlink_file: SymlinkFile -> SymlinkFile;
    symlink_file_to_symlink_dir: SymlinkFile -> SymlinkDir;
    symlink_file_to_dangling: SymlinkFile -> Dangling;
    symlink_file_to_empty_dir: SymlinkFile -> EmptyDir;
    symlink_file_to_populated_dir: SymlinkFile -> PopulatedDir;

    symlink_dir_to_absent: SymlinkDir -> Absent;
    symlink_dir_to_regular: SymlinkDir -> Regular;
    symlink_dir_to_symlink_file: SymlinkDir -> SymlinkFile;
    symlink_dir_to_symlink_dir: SymlinkDir -> SymlinkDir;
    symlink_dir_to_dangling: SymlinkDir -> Dangling;
    symlink_dir_to_empty_dir: SymlinkDir -> EmptyDir;
    symlink_dir_to_populated_dir: SymlinkDir -> PopulatedDir;

    dangling_to_absent: Dangling -> Absent;
    dangling_to_regular: Dangling -> Regular;
    dangling_to_symlink_file: Dangling -> SymlinkFile;
    dangling_to_symlink_dir: Dangling -> SymlinkDir;
    dangling_to_dangling: Dangling -> Dangling;
    dangling_to_empty_dir: Dangling -> EmptyDir;
    dangling_to_populated_dir: Dangling -> PopulatedDir;

    empty_dir_to_absent: EmptyDir -> Absent;
    empty_dir_to_regular: EmptyDir -> Regular;
    empty_dir_to_symlink_file: EmptyDir -> SymlinkFile;
    empty_dir_to_symlink_dir: EmptyDir -> SymlinkDir;
    empty_dir_to_dangling: EmptyDir -> Dangling;
    empty_dir_to_empty_dir: EmptyDir -> EmptyDir;
    empty_dir_to_populated_dir: EmptyDir -> PopulatedDir;

    populated_dir_to_absent: PopulatedDir -> Absent;
    populated_dir_to_regular: PopulatedDir -> Regular;
    populated_dir_to_symlink_file: PopulatedDir -> SymlinkFile;
    populated_dir_to_symlink_dir: PopulatedDir -> SymlinkDir;
    populated_dir_to_dangling: PopulatedDir -> Dangling;
    populated_dir_to_empty_dir: PopulatedDir -> EmptyDir;
    populated_dir_to_populated_dir: PopulatedDir -> PopulatedDir;
}

fn obstruction_of(result: Result<TxResult, Error>) -> (std::path::PathBuf, String) {
    match result {
        Err(Error::Obstructed {
            obstruction,
            reason,
            ..
        }) => (obstruction, reason),
        Err(other) => panic!("expected Error::Obstructed, got {other}"),
        Ok(_) => panic!("expected Error::Obstructed, the transaction applied"),
    }
}

fn versions(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

#[test]
fn a_file_a_staying_package_ships_inside_the_directory_refuses() {
    let base = "/usr/share/mx";
    let mut rig = Rig::new();
    rig.installed(
        "mx",
        "1.0.0",
        &package_tree("mx", Shape::PopulatedDir, base, "old"),
    );
    let extra = format!("{base}/p/extra");
    rig.installed(
        "layouts",
        "1.0.0",
        &Tree::from([(extra.clone(), file("layouts", &extra))]),
    );
    let new = rig.publish(
        "mx",
        "2.0.0",
        &package_tree("mx", Shape::SymlinkDir, base, "new"),
    );
    let before = read_tree(rig.rootfs.path());

    let (obstruction, reason) =
        obstruction_of(rig.apply(&[Goal::Converge(Selected::from_manifest(&new))]));

    assert_eq!(obstruction, rig.rootfs.path().join("usr/share/mx/p/extra"));
    assert!(reason.contains("layouts"), "{reason}");
    assert_eq!(read_tree(rig.rootfs.path()), before);
    assert_eq!(
        rig.versions(),
        versions(&[("layouts", "1.0.0"), ("mx", "1.0.0")])
    );
}

#[test]
fn a_file_no_package_owns_inside_the_directory_refuses() {
    let base = "/usr/share/mx";
    let mut rig = Rig::new();
    rig.installed(
        "mx",
        "1.0.0",
        &package_tree("mx", Shape::PopulatedDir, base, "old"),
    );
    let local = format!("{base}/p/local");
    lay(
        rig.rootfs.path(),
        &Tree::from([(local.clone(), file("admin", &local))]),
    );
    let new = rig.publish(
        "mx",
        "2.0.0",
        &package_tree("mx", Shape::SymlinkDir, base, "new"),
    );
    let before = read_tree(rig.rootfs.path());

    let result = rig.apply(&[Goal::Converge(Selected::from_manifest(&new))]);
    let message = result
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default();
    let (obstruction, _) = obstruction_of(result);

    assert_eq!(obstruction, rig.rootfs.path().join("usr/share/mx/p/local"));
    assert!(message.contains("move it aside"), "{message}");
    assert_eq!(read_tree(rig.rootfs.path()), before);
    assert_eq!(rig.versions(), versions(&[("mx", "1.0.0")]));
}

#[test]
fn a_file_no_package_owns_where_a_directory_lands_refuses() {
    let base = "/usr/share/mx";
    let mut rig = Rig::new();
    let p = format!("{base}/p");
    lay(
        rig.rootfs.path(),
        &Tree::from([(p.clone(), file("admin", &p))]),
    );
    rig.publish(
        "mx",
        "1.0.0",
        &package_tree("mx", Shape::PopulatedDir, base, "new"),
    );
    let before = read_tree(rig.rootfs.path());

    let (obstruction, _) =
        obstruction_of(rig.apply(&[Goal::Install(PackageSpec::any(PackageId::new("mx", "bin")))]));

    assert_eq!(obstruction, rig.rootfs.path().join("usr/share/mx/p"));
    assert_eq!(read_tree(rig.rootfs.path()), before);
    assert!(rig.versions().is_empty());
}

#[test]
fn a_directory_holding_an_unowned_file_where_a_symlink_lands_refuses() {
    let base = "/usr/share/mx";
    let mut rig = Rig::new();
    let c = format!("{base}/p/c");
    lay(
        rig.rootfs.path(),
        &Tree::from([(c.clone(), file("admin", &c))]),
    );
    rig.publish(
        "mx",
        "1.0.0",
        &package_tree("mx", Shape::SymlinkDir, base, "new"),
    );
    let before = read_tree(rig.rootfs.path());

    let (obstruction, _) =
        obstruction_of(rig.apply(&[Goal::Install(PackageSpec::any(PackageId::new("mx", "bin")))]));

    assert_eq!(obstruction, rig.rootfs.path().join("usr/share/mx/p/c"));
    assert_eq!(read_tree(rig.rootfs.path()), before);
    assert!(rig.versions().is_empty());
}

#[test]
fn an_unlisted_empty_directory_inside_gives_way() {
    let base = "/usr/share/mx";
    let old_tree = package_tree("mx", Shape::PopulatedDir, base, "old");
    let new_tree = package_tree("mx", Shape::SymlinkDir, base, "new");
    let mut rig = Rig::new();
    rig.installed("mx", "1.0.0", &old_tree);
    let cache = format!("{base}/p/cache");
    lay(rig.rootfs.path(), &Tree::from([(cache, Node::Dir)]));
    let new = rig.publish("mx", "2.0.0", &new_tree);

    rig.apply(&[Goal::Converge(Selected::from_manifest(&new))])
        .unwrap();

    let listed: BTreeSet<&str> = old_tree
        .keys()
        .chain(new_tree.keys())
        .map(String::as_str)
        .collect();
    assert_eq!(
        without_scaffold(read_tree(rig.rootfs.path()), &listed),
        new_tree
    );
}

fn merges_through_lib64(link_owned_by_filesystem: bool) {
    let mut rig = Rig::new();
    let links = Tree::from([
        ("/usr/lib".to_string(), Node::Dir),
        ("/usr/lib64".to_string(), Node::Link("lib".into())),
    ]);
    if link_owned_by_filesystem {
        rig.installed("filesystem", "1.0.0", &links);
    } else {
        lay(rig.rootfs.path(), &links);
    }
    let so = "/usr/lib64/libmx.so.1";
    rig.publish(
        "mx",
        "1.0.0",
        &Tree::from([(so.to_string(), file("new", so))]),
    );

    rig.apply(&[Goal::Install(PackageSpec::any(PackageId::new("mx", "bin")))])
        .unwrap();

    let on_disk = read_tree(rig.rootfs.path());
    assert_eq!(on_disk.get("/usr/lib64"), Some(&Node::Link("lib".into())));
    assert_eq!(on_disk.get("/usr/lib/libmx.so.1"), Some(&file("new", so)));
}

#[test]
fn a_directory_merges_through_a_symlink_a_staying_package_ships() {
    merges_through_lib64(true);
}

#[test]
fn a_directory_merges_through_a_symlink_no_package_owns() {
    merges_through_lib64(false);
}

/// A file that moves across a directory alias the rootfs already has
/// (`/usr/lib64 -> lib`, `/bin -> usr/bin`) is the same file on disk under
/// both spellings. The post-commit unlink of the old spelling must not take
/// the one the transaction just installed.
fn moves_across_an_alias(alias: &str, real: &str, from: &str, to: &str, handoff: Handoff) {
    let what = format!("{from} -> {to} ({handoff:?}, {alias} -> {real})");
    let mut rig = Rig::new();
    let target = Path::new(real)
        .strip_prefix(Path::new(alias).parent().unwrap())
        .unwrap()
        .display()
        .to_string();
    rig.installed(
        "filesystem",
        "1.0.0",
        &Tree::from([
            (real.to_string(), Node::Dir),
            (alias.to_string(), Node::Link(target.clone())),
        ]),
    );
    let (old_name, new_name) = match handoff {
        Handoff::Upgrade => ("mx", "mx"),
        Handoff::Replace => ("mx-old", "mx-new"),
    };
    rig.installed(
        old_name,
        "1.0.0",
        &Tree::from([(from.to_string(), file("old", from))]),
    );
    let new = rig.publish(
        new_name,
        "2.0.0",
        &Tree::from([(to.to_string(), file("new", to))]),
    );
    let goals = match handoff {
        Handoff::Upgrade => vec![Goal::Converge(Selected::from_manifest(&new))],
        Handoff::Replace => vec![
            Goal::Install(PackageSpec::any(PackageId::new(new_name, "bin"))),
            Goal::Remove(PackageId::new(old_name, "bin")),
        ],
    };
    if let Err(e) = rig.apply(&goals) {
        panic!("{what}: {e}");
    }

    let on_disk = read_tree(rig.rootfs.path());
    let name = Path::new(to).file_name().unwrap().to_str().unwrap();
    let physical = format!("{real}/{name}");
    assert_eq!(on_disk.get(alias), Some(&Node::Link(target)), "{what}");
    assert_eq!(on_disk.get(&physical), Some(&file("new", to)), "{what}");
}

#[test]
fn an_upgrade_moving_a_file_out_of_an_alias_keeps_it() {
    moves_across_an_alias(
        "/usr/lib64",
        "/usr/lib",
        "/usr/lib64/libmx.so.1",
        "/usr/lib/libmx.so.1",
        Handoff::Upgrade,
    );
}

#[test]
fn a_hand_off_moving_a_file_out_of_an_alias_keeps_it() {
    moves_across_an_alias(
        "/usr/lib64",
        "/usr/lib",
        "/usr/lib64/libmx.so.1",
        "/usr/lib/libmx.so.1",
        Handoff::Replace,
    );
}

#[test]
fn an_upgrade_moving_a_file_into_an_alias_keeps_it() {
    moves_across_an_alias(
        "/usr/lib64",
        "/usr/lib",
        "/usr/lib/libmx.so.1",
        "/usr/lib64/libmx.so.1",
        Handoff::Upgrade,
    );
}

#[test]
fn a_move_across_a_top_level_alias_keeps_it() {
    moves_across_an_alias(
        "/bin",
        "/usr/bin",
        "/bin/mx",
        "/usr/bin/mx",
        Handoff::Upgrade,
    );
}

/// A composed tree can hold an absolute directory symlink. Under an
/// alternate root it means a path inside that root, never the host's.
fn outside_link(rig: &Rig, outside: &Path) -> String {
    let link = "/etc/ssl/certs".to_string();
    rig.installed(
        "ca-links",
        "1.0.0",
        &Tree::from([(link.clone(), Node::Link(outside.display().to_string()))]),
    );
    link
}

#[test]
fn an_absolute_directory_symlink_does_not_carry_a_write_out_of_the_root() {
    let outside = tempdir().unwrap();
    let mut rig = Rig::new();
    outside_link(&rig, outside.path());
    let pem = "/etc/ssl/certs/x.pem";
    rig.publish(
        "certs-x",
        "1.0.0",
        &Tree::from([(pem.to_string(), file("new", pem))]),
    );

    let (obstruction, reason) = obstruction_of(rig.apply(&[Goal::Install(PackageSpec::any(
        PackageId::new("certs-x", "bin"),
    ))]));

    assert_eq!(obstruction, rig.rootfs.path().join("etc/ssl/certs"));
    assert!(reason.contains("ca-links"), "{reason}");
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn an_absolute_directory_symlink_does_not_carry_an_unlink_out_of_the_root() {
    let outside = tempdir().unwrap();
    let rig = Rig::new();
    outside_link(&rig, outside.path());
    let host_file = outside.path().join("x.pem");
    std::fs::write(&host_file, b"host").unwrap();
    let pem = "/etc/ssl/certs/x.pem";
    let mut state = pkg_state::open(rig.state.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest_for(
        "certs-x",
        "1.0.0",
        &Tree::from([(pem.to_string(), file("old", pem))]),
    ))
    .unwrap();
    txn.commit().unwrap();
    drop(state);

    rig.apply(&[Goal::Remove(PackageId::new("certs-x", "bin"))])
        .unwrap();

    assert_eq!(std::fs::read(&host_file).unwrap(), b"host");
}

fn mode_of(rig: &Rig, path: &str) -> u32 {
    std::fs::symlink_metadata(rig.rootfs.path().join(path.trim_start_matches('/')))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn set_dir_mode(m: &mut Manifest, path: &str, mode: u32) {
    for f in &mut m.files {
        if let FileEntry::Directory(d) = f
            && d.path == path
        {
            d.mode = mode;
        }
    }
}

#[test]
fn an_upgrade_that_tightens_its_own_directory_lands_the_new_mode() {
    let dir = "/var/lib/mx";
    let tree = Tree::from([
        (dir.to_string(), Node::Dir),
        (format!("{dir}/db"), file("x", "db")),
    ]);
    let mut rig = Rig::new();
    rig.installed("mx", "1.0.0", &tree);
    assert_eq!(mode_of(&rig, dir), 0o755);
    let new = rig.publish_with("mx", "2.0.0", &tree, |m| set_dir_mode(m, dir, 0o700));

    rig.apply(&[Goal::Converge(Selected::from_manifest(&new))])
        .unwrap();

    assert_eq!(mode_of(&rig, dir), 0o700);
}

#[test]
fn a_shared_directory_an_install_does_not_list_keeps_its_mode() {
    let mut rig = Rig::new();
    rig.installed(
        "filesystem",
        "1.0.0",
        &Tree::from([("/usr/bin".to_string(), Node::Dir)]),
    );
    std::fs::set_permissions(
        rig.rootfs.path().join("usr/bin"),
        std::fs::Permissions::from_mode(0o751),
    )
    .unwrap();
    rig.publish(
        "mx",
        "1.0.0",
        &Tree::from([("/usr/bin/mx".to_string(), file("new", "/usr/bin/mx"))]),
    );

    rig.apply(&[Goal::Install(PackageSpec::any(PackageId::new("mx", "bin")))])
        .unwrap();

    assert_eq!(mode_of(&rig, "/usr/bin"), 0o751);
}

#[test]
fn matrix_covers_every_pair() {
    for old in ALL {
        for new in ALL {
            if (old, new) == (Shape::Absent, Shape::Absent) {
                continue;
            }
            assert!(
                CELLS.contains(&(old, new)),
                "no cell for {old:?} -> {new:?}"
            );
        }
    }
}
