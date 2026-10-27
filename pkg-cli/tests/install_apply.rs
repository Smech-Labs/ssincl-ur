//! `pkg install` and `pkg autoremove` applied for real, into a scratch rootfs
//! through `install::run_at` and `autoremove::sweep_at`: the roots a
//! transaction records, and the files an orphan sweep takes away.

mod support;

use std::path::PathBuf;

use pkg_cli::cli::{InstallArgs, RemoveArgs};
use pkg_cli::cmd::Ctx;
use support::{build_payload, manifest_with_one_file, write_manifest_canonical, write_payload_canonical};

struct World {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    state: PathBuf,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let at = |p: &str| {
            let d = tmp.path().join(p);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let (repo, state, rootfs, proc_dir) = (at("repo"), at("state"), at("root"), at("proc"));
        let w = World { _tmp: tmp, repo, state, rootfs, proc_dir };
        w.publish("libfoo", "bin", "/usr/share/libfoo/marker");
        w.publish("libfoo", "dev", "/usr/include/libfoo.h");
        w.publish("libbar", "bin", "/usr/share/libbar/marker");
        w.publish("kmod-foo", "mod", "/usr/lib/modules/6.1/extra/foo.ko");
        w
    }

    fn publish(&self, name: &str, subpkg: &str, path: &str) {
        let mut m = manifest_with_one_file(name, "1.0.0", path, path.as_bytes());
        m.package.subpkg = subpkg.into();
        let (m, payload) = build_payload(m, path, path.as_bytes());
        write_manifest_canonical(&self.repo, &m);
        write_payload_canonical(&self.repo, &m.payload.sha256, &payload);
    }

    fn ctx(&self) -> Ctx {
        support::ctx(self.state.clone(), self.repo.clone(), Vec::new(), Vec::new())
    }

    fn install(&self, specs: &[&str]) {
        let args = InstallArgs {
            specs: specs.iter().map(|s| s.to_string()).collect(),
            dry_run: false,
            force: false,
            trust: Default::default(),
        };
        pkg_cli::cmd::install::run_at(&self.ctx(), args, &self.rootfs, &self.proc_dir)
            .unwrap_or_else(|e| panic!("install {specs:?}: {e}"));
    }

    fn roots(&self) -> (Vec<String>, Vec<String>) {
        let state = pkg_state::open_readonly(&self.state).unwrap();
        let r = state.roots();
        (r.sets().map(str::to_string).collect(), r.packages().map(str::to_string).collect())
    }

    fn installed(&self) -> Vec<String> {
        let state = pkg_state::open_readonly(&self.state).unwrap();
        state.list().map(|(id, _)| format!("{}/{}", id.name, id.subpkg)).collect()
    }

    fn has(&self, path: &str) -> bool {
        self.rootfs.join(path.trim_start_matches('/')).is_file()
    }
}

#[test]
fn install_records_each_named_package_as_a_root_and_lays_its_files() {
    let w = World::new();
    w.install(&["libfoo"]);
    w.install(&["libfoo/dev=1.0.0"]);
    assert_eq!(w.roots(), (vec![], vec!["libfoo".to_string(), "libfoo/dev".to_string()]));
    assert!(w.has("/usr/share/libfoo/marker") && w.has("/usr/include/libfoo.h"));
}

#[test]
fn install_of_a_set_records_the_set_not_its_members() {
    let w = World::new();
    let meta = w.repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    std::fs::write(meta.join("sets.json"), r#"{"schema":1,"sets":{"demo":{"members":["libbar"]}}}"#)
        .unwrap();
    w.install(&["+demo"]);
    assert_eq!(w.roots(), (vec!["demo".to_string()], vec![]));
    assert!(w.has("/usr/share/libbar/marker"));
}

#[test]
fn autoremove_takes_exactly_the_orphan_and_its_files() {
    let w = World::new();
    w.install(&["libfoo", "libbar"]);
    let mut roots = pkg_state::Roots::default();
    roots.add_package("libfoo");
    pkg_cli::cmd::autoremove::sweep_at(&w.ctx(), &roots, false, false, &w.rootfs, &w.proc_dir)
        .expect("sweep");
    assert_eq!(w.installed(), ["libfoo/bin"]);
    assert!(w.has("/usr/share/libfoo/marker"));
    assert!(!w.has("/usr/share/libbar/marker"), "the orphan's file is still on disk");
}


/// A loaded kernel module is a gc blocker: the scratch /proc lists `foo`,
/// which kmod-foo ships as foo.ko.
fn load_foo(w: &World) {
    std::fs::write(w.proc_dir.join("modules"), "foo 16384 0 - Live 0x0000000000000000\n").unwrap();
}

#[test]
fn remove_is_refused_by_a_gc_blocker_until_forced() {
    let w = World::new();
    w.install(&["kmod-foo"]);
    load_foo(&w);
    let remove = |force: bool| {
        let args = RemoveArgs { names: vec!["kmod-foo".into()], dry_run: false, cascade: false, force };
        pkg_cli::cmd::remove::run_at(&w.ctx(), args, &w.rootfs, &w.proc_dir)
    };
    let e = remove(false).unwrap_err().to_string();
    assert!(e.contains("removal blocked by") && e.contains("foo"), "{e}");
    assert_eq!(w.installed(), ["kmod-foo/mod"]);
    assert!(w.has("/usr/lib/modules/6.1/extra/foo.ko"));

    remove(true).expect("forced");
    assert!(w.installed().is_empty());
    assert!(!w.has("/usr/lib/modules/6.1/extra/foo.ko"));
    assert_eq!(w.roots(), (vec![], vec![]), "the emptied root goes with the package");
}

#[test]
fn autoremove_is_refused_by_a_gc_blocker_and_touches_nothing() {
    let w = World::new();
    w.install(&["libfoo", "kmod-foo"]);
    load_foo(&w);
    let mut roots = pkg_state::Roots::default();
    roots.add_package("libfoo");
    let e = pkg_cli::cmd::autoremove::sweep_at(&w.ctx(), &roots, false, false, &w.rootfs, &w.proc_dir)
        .unwrap_err()
        .to_string();
    assert!(e.contains("orphan removal blocked"), "{e}");
    assert_eq!(w.installed(), ["kmod-foo/mod", "libfoo/bin"]);
    assert!(w.has("/usr/lib/modules/6.1/extra/foo.ko"));
}

impl World {
    fn history(&self) -> pkg_state::History {
        pkg_state::open_readonly(&self.state).unwrap().history().unwrap()
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.rootfs.join(pkg_install::LOG_PATH))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn remove(&self, names: &[&str]) {
        let args = RemoveArgs {
            names: names.iter().map(|s| s.to_string()).collect(),
            dry_run: false,
            cascade: false,
            force: false,
        };
        pkg_cli::cmd::remove::run_at(&self.ctx(), args, &self.rootfs, &self.proc_dir)
            .unwrap_or_else(|e| panic!("remove {names:?}: {e}"));
    }
}

// The root and the packages land in one record, so a rollback onto it
// restores both, and the log line names the same number.
#[test]
fn install_records_its_packages_and_root_in_one_transaction() {
    let w = World::new();
    w.install(&["libfoo"]);
    let h = w.history();
    let r = h.newest().expect("a record");
    assert_eq!(r.seq, 1);
    assert_eq!(r.kind, "install");
    assert_eq!(r.roots.added, ["libfoo"]);
    assert_eq!(r.changes.len(), 1);
    assert!(r.command.as_deref().is_some_and(|c| !c.is_empty()));
    assert_eq!(w.log().len(), 1);
    assert!(w.log()[0].contains(" #1 install "), "{:?}", w.log());

    w.install(&["libfoo"]);
    assert_eq!(w.history().newest().unwrap().seq, 1, "a no-op takes no number");

    w.install(&["libbar"]);
    w.install(&["libfoo/dev=1.0.0"]);
    let h = w.history();
    assert_eq!(h.newest().unwrap().seq, 3);
    assert_eq!(h.newest().unwrap().roots.added, ["libfoo/dev"]);
    assert_eq!(w.log().len(), 3);
}

#[test]
fn remove_drops_the_emptied_root_in_the_same_record() {
    let w = World::new();
    w.install(&["libfoo", "libbar"]);
    w.remove(&["libbar"]);
    let h = w.history();
    let r = h.newest().unwrap();
    assert_eq!((r.seq, r.kind.as_str()), (2, "remove"));
    assert_eq!(r.roots.removed, ["libbar"]);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(w.roots(), (vec![], vec!["libfoo".to_string()]));
}

#[test]
fn history_export_writes_the_installed_set_after_that_transaction() {
    let w = World::new();
    w.install(&["libfoo"]);
    w.install(&["libbar"]);
    let out = w.state.join("exported.pins.toml");
    let args = pkg_cli::cli::HistoryExportArgs { seq: 1, output: Some(out.clone()) };
    pkg_cli::cmd::history::export(&w.ctx(), args).expect("export");
    let pins = pkg_cli::common::offline_pins::PinsFile::read(&out).unwrap();
    let names: Vec<_> = pins.installed.iter().map(|e| format!("{}/{}", e.name, e.subpkg)).collect();
    assert_eq!(names, ["libfoo/bin"], "the state after #1, not the live one");

    let args = pkg_cli::cli::HistoryExportArgs { seq: 7, output: Some(out) };
    let e = pkg_cli::cmd::history::export(&w.ctx(), args).unwrap_err().to_string();
    assert!(e.contains("no transaction #7") && e.contains("#1 to #2"), "{e}");
}

/// S2 of the 2026-10-06 pkg-cli review: root writing the export where
/// someone else planted a link wrote through it onto their target.
#[test]
fn history_export_replaces_a_planted_link_instead_of_writing_through_it() {
    let w = World::new();
    w.install(&["libfoo"]);
    let sentinel = w.state.join("sentinel");
    std::fs::write(&sentinel, "keep").unwrap();
    let out = w.state.join("exported.pins.toml");
    std::os::unix::fs::symlink(&sentinel, &out).unwrap();
    let args = pkg_cli::cli::HistoryExportArgs { seq: 1, output: Some(out.clone()) };
    pkg_cli::cmd::history::export(&w.ctx(), args).expect("export");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "keep");
    assert!(std::fs::symlink_metadata(&out).unwrap().is_file());
    pkg_cli::common::offline_pins::PinsFile::read(&out).unwrap();
}

#[test]
fn removing_a_dangling_root_is_a_recorded_roots_change() {
    let w = World::new();
    w.install(&["libfoo"]);
    pkg_state::open(&w.state).unwrap().update_roots(|r| r.add_package("ghost")).unwrap();
    w.remove(&["ghost"]);
    let h = w.history();
    let r = h.newest().unwrap();
    assert_eq!((r.seq, r.kind.as_str()), (3, "remove"));
    assert_eq!(r.roots.removed, ["ghost"]);
    assert!(r.changes.is_empty());
}
