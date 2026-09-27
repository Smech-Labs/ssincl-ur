//! dispatch-repo-mirror refuses a bad command line before it runs any rsync.

use std::path::Path;
use std::process::{Command, Output};

use repo_server::Repo;

mod common;

fn mirror(tmp: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dispatch-repo-mirror"))
        .arg("--state-dir")
        .arg(tmp.join("state"))
        .args(args)
        .output()
        .unwrap()
}

fn refused(tmp: &Path, args: &[&str], says: &str) {
    let out = mirror(tmp, args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{args:?} succeeded");
    assert!(stderr.contains(says), "{args:?}: {stderr}");
    assert!(!tmp.join("dst").exists(), "{args:?} wrote to the destination");
}

#[test]
fn a_bad_command_line_fails_before_anything_is_sent() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let dst = t.join("dst").display().to_string();
    let spec = format!("{}=Base", t.join("src").display());
    let config = t.join("mirror.toml").display().to_string();

    refused(t, &[], "usage");
    refused(t, &["--bogus"], "unknown flag --bogus");
    refused(t, &["--streams", "0", &dst, &spec], "at least 1");
    refused(t, &["--streams", "many", &dst, &spec], "bad --streams");
    refused(t, &["--retention", "-1", &dst, &spec], "bad --retention");
    refused(t, &["--streams"], "needs a value");
    refused(t, &["--config", &config], "read ");
    refused(t, &["--config", &config, &dst, &spec], "takes no repo arguments");
    refused(t, &[&dst], "usage");
    refused(t, &[&dst, "no-equals-sign"], "is not <repo-root>=<dest-rel>");
}

#[test]
fn a_consumer_named_before_what_it_consumes_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let signer = common::fresh_signer();
    for (dir, consumes) in [("Common", vec!["Base".to_string()]), ("Base", vec![])] {
        let root = t.join(dir);
        std::fs::create_dir(&root).unwrap();
        let mut p = common::pins(&[("zlib", "1.3")]);
        p.consumes = Some(consumes);
        Repo::open(&root)
            .unwrap()
            .publish_layer(&[], Some(&p), Some(&signer))
            .unwrap();
    }
    let dst = t.join("dst").display().to_string();
    let common = format!("{}=Common", t.join("Common").display());
    let base = format!("{}=Base", t.join("Base").display());
    refused(t, &[&dst, &common, &base], "Common consumes Base");
}
