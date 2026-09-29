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
        Ctx {
            state_root: self.state.clone(),
            repo_dir: self.repo.clone(),
            payload_dir: self.repo.clone(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            assume_yes: true,
            collapse: None,
            json: false,
        }
    }

    fn install(&self, specs: &[&str]) {
        let args = InstallArgs {
            specs: specs.iter().map(|s| s.to_string()).collect(),
            dry_run: false,
            force: false,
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
