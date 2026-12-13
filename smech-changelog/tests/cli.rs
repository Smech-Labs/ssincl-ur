use std::fs;
use std::process::Command;

const OLD: &str = "foo (1.0-2) rolling; urgency=medium\n\n  * old\n\n -- A <a@x.org>  Thu, 01 Jan 1970 00:00:00 +0000\n";

fn run(dir: &std::path::Path, args: &[&str], who: Option<&str>) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_smech-changelog"));
    c.arg("-C").arg(dir).args(args).env_remove("SPK_MAINTAINER");
    if let Some(w) = who {
        c.env("SPK_MAINTAINER", w);
    }
    c.output().unwrap()
}

fn pkg() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("spk")).unwrap();
    fs::write(d.path().join("spk/changelog"), OLD).unwrap();
    d
}

#[test]
fn new_version_and_increment() {
    let d = pkg();
    let o = run(d.path(), &["-v", "1.1", "-m", "Update.", "--date", "0"], Some("Smech <smech@smech.xyz>"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "foo 1.1-1");
    let o = run(d.path(), &["-i", "--date", "0"], Some("Smech <smech@smech.xyz>"));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "foo 1.1-2");
    let text = fs::read_to_string(d.path().join("spk/changelog")).unwrap();
    assert!(text.starts_with("foo (1.1-2) rolling; urgency=medium\n\n  * Rebuild.\n"));
    assert!(text.ends_with(OLD), "history kept");
    assert_eq!(String::from_utf8_lossy(&run(d.path(), &["--show"], None).stdout).trim(), "foo 1.1-2");
}

#[test]
fn no_default_identity_and_no_duplicates() {
    let d = pkg();
    let o = run(d.path(), &["-i"], None);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no maintainer"));
    assert_eq!(fs::read_to_string(d.path().join("spk/changelog")).unwrap(), OLD);
    let o = run(d.path(), &["-v", "1.0", "--maintainer", "S <s@x.org>"], None);
    assert!(o.status.success(), "version 1.0 release 1 differs from 1.0-2");
    let o = run(d.path(), &["-v", "1.0", "--maintainer", "S <s@x.org>"], None);
    assert!(!o.status.success(), "1.0-1 is now the newest");
}
