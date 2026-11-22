//! The binary's curation subcommands end to end against a tempdir state
//! root. Every invocation passes --state-root: the default is the live
//! deployment DB.

use std::path::Path;
use std::process::{Command, Output};

use tempfile::tempdir;

fn uw(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_smech-upstream-watcher")).args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn registry(root: &Path) {
    let rhash = root.join("rhash");
    std::fs::create_dir_all(&rhash).unwrap();
    std::fs::write(
        rhash.join("recipe.toml"),
        "[recipe]\nname=\"rhash\"\nversion=\"1.4.6\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/v1.4.6.tar.gz\"\nsha256=\"0\"\n",
    )
    .unwrap();
    let fs = root.join("filesystem");
    std::fs::create_dir_all(&fs).unwrap();
    std::fs::write(fs.join("recipe.toml"), "[recipe]\nname=\"filesystem\"\nversion=\"1\"\nrelease=1\n").unwrap();
    std::fs::write(
        root.join("registry.toml"),
        "[registry]\nname=\"base\"\n\n[[recipe]]\npath = \"rhash\"\n\n[[recipe]]\npath = \"filesystem\"\n",
    )
    .unwrap();
}

#[test]
fn bad_invocations_exit_with_usage() {
    assert_eq!(uw(&[]).status.code(), Some(2));
    assert_eq!(uw(&["bogus"]).status.code(), Some(2));
    let tmp = tempdir().unwrap();
    let s = tmp.path().to_str().unwrap();
    assert_eq!(uw(&["list", "--state-root", s, "--stat", "watched"]).status.code(), Some(2));
}

#[test]
fn curation_round_trips_through_export_and_import() {
    let tmp = tempdir().unwrap();
    let reg = tmp.path().join("base");
    registry(&reg);
    let reg = reg.to_str().unwrap();
    let s1 = tmp.path().join("s1");
    let s1 = s1.to_str().unwrap();

    let o = uw(&["reconcile", "--recipe-root", reg, "--state-root", s1]);
    assert!(o.status.success(), "{o:?}");
    assert!(stdout(&o).contains("2 scanned, 2 newly tracked"), "{}", stdout(&o));

    let o = uw(&["list", "--state-root", s1]);
    let out = stdout(&o);
    assert!(out.contains("filesystem") && out.contains("unwatchable"), "{out}");
    assert!(out.contains("rhash") && out.contains("github rhash/RHash"), "{out}");

    let o = uw(&["assign", "--recipe", "filesystem", "--github", "o/fs", "--track", "return v.major == 1", "--state-root", s1]);
    assert!(o.status.success(), "{o:?}");
    let o = uw(&["disable", "--recipe", "rhash", "--reason", "paused", "--state-root", s1]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(uw(&["disable", "--recipe", "ghost", "--reason", "x", "--state-root", s1]).status.code(), Some(1));

    let o = uw(&["list", "--state", "disabled", "--state-root", s1]);
    assert!(stdout(&o).contains("rhash") && stdout(&o).contains("(paused)"), "{}", stdout(&o));

    let catalog = tmp.path().join("curation.toml");
    let o = uw(&["export-curation", "-o", catalog.to_str().unwrap(), "--state-root", s1]);
    assert!(o.status.success(), "{o:?}");

    let s2 = tmp.path().join("s2");
    let s2 = s2.to_str().unwrap();
    assert!(uw(&["reconcile", "--recipe-root", reg, "--state-root", s2]).status.success());
    let o = uw(&["import-curation", catalog.to_str().unwrap(), "--state-root", s2]);
    assert!(o.status.success(), "{o:?}");
    assert!(stdout(&o).contains("2 applied"), "{}", stdout(&o));
    assert_eq!(stdout(&uw(&["list", "--state-root", s1])), stdout(&uw(&["list", "--state-root", s2])));
}
