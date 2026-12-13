use std::fs;
use std::path::Path;
use std::process::Command;

use spk_put::{Dest, parse_dest, plan, put_local, rsync_commands};

fn repo() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (f, c) in [
        ("zlib/zlib-1.3.1-1.spkg", "pkg"),
        ("metadata/1.root.json", "root"),
        ("metadata/targets.json", "targets"),
        ("metadata/snapshot.json", "snap"),
        ("metadata/timestamp.json", "ts"),
    ] {
        let p = d.path().join(f);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, c).unwrap();
    }
    d
}

#[test]
fn plan_puts_files_first_and_timestamp_last() {
    let r = repo();
    let steps = plan(r.path()).unwrap();
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0], [Path::new("zlib/zlib-1.3.1-1.spkg")]);
    assert!(steps[1].iter().all(|p| p.starts_with("metadata") && !p.ends_with("timestamp.json")) && steps[1].len() == 3);
    assert_eq!(steps[2], [Path::new("metadata/timestamp.json")]);
    assert!(plan(tempfile::tempdir().unwrap().path()).is_err(), "not a repo");
    fs::remove_file(r.path().join("metadata/timestamp.json")).unwrap();
    assert!(plan(r.path()).unwrap_err().contains("timestamp"));
}

#[test]
fn local_put_copies_never_rewrites_content_and_always_updates_metadata() {
    let r = repo();
    let dest = tempfile::tempdir().unwrap();
    assert_eq!(put_local(r.path(), dest.path(), false).unwrap(), (5, 0));
    assert_eq!(fs::read_to_string(dest.path().join("metadata/timestamp.json")).unwrap(), "ts");
    // new metadata, same package file: only metadata is rewritten
    fs::write(r.path().join("metadata/timestamp.json"), "ts2").unwrap();
    fs::write(r.path().join("zlib/zlib-1.3.1-1.spkg"), "CHANGED").unwrap();
    assert_eq!(put_local(r.path(), dest.path(), false).unwrap(), (4, 1));
    assert_eq!(fs::read_to_string(dest.path().join("zlib/zlib-1.3.1-1.spkg")).unwrap(), "pkg", "content-addressed files are not rewritten");
    assert_eq!(fs::read_to_string(dest.path().join("metadata/timestamp.json")).unwrap(), "ts2");
    // dry run writes nothing
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(put_local(r.path(), empty.path(), true).unwrap().0, 5);
    assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
}

#[test]
fn destinations_and_rsync_steps() {
    assert_eq!(parse_dest("/srv/repo"), Dest::Local("/srv/repo".into()));
    assert_eq!(parse_dest("./repo"), Dest::Local("./repo".into()));
    assert_eq!(parse_dest("host:/srv/repo"), Dest::Remote("host:/srv/repo".into()));
    assert_eq!(parse_dest("user@host:repo"), Dest::Remote("user@host:repo".into()));
    let cmds = rsync_commands(Path::new("/r"), "host:/srv/repo", false);
    assert_eq!(cmds.len(), 3);
    assert!(cmds[0].contains(&"--ignore-existing".to_string()) && cmds[0].contains(&"--exclude=/metadata/".to_string()));
    assert_eq!(cmds[2].last().unwrap(), "host:/srv/repo/metadata/timestamp.json");
    assert!(rsync_commands(Path::new("/r"), "h:/x", true).iter().all(|c| c.contains(&"--dry-run".to_string())));
}

#[test]
fn stable_without_sources_is_a_usage_error_and_remote_runs_rsync_in_order() {
    let r = repo();
    let o = Command::new(env!("CARGO_BIN_EXE_spk-put")).args(["--stable", r.path().to_str().unwrap(), "/tmp/x"]).output().unwrap();
    assert_eq!(o.status.code(), Some(64));

    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let fake = bin.path().join("fake-rsync");
    fs::write(&fake, format!("#!/bin/sh\necho \"$@\" >> \"{}/log\"\n", bin.path().display())).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_spk-put")).args([r.path().to_str().unwrap(), "host:/srv/repo"]).env("SPK_RSYNC", &fake).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let log = fs::read_to_string(bin.path().join("log")).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("--exclude=/metadata/") && lines[2].contains("timestamp.json"), "{log}");
}
