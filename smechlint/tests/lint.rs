use std::fs;
use std::path::Path;

use smechlint::{Severity, find_packages, lint};
use spk_dir::{WriteOptions, write};

fn pkg(extra: &str, who: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let text = format!("[recipe]\nname = \"zlib\"\nversion = \"1.3.1\"\nrelease = 1\nlicense_hint = \"Zlib\"\n{extra}");
    let doc: toml::Table = text.parse().unwrap();
    let opts = WriteOptions { maintainer: who.into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    write(&doc, d.path(), &d.path().join("spk"), &opts).unwrap();
    d
}

fn codes(dir: &Path) -> Vec<&'static str> {
    lint(dir).into_iter().map(|f| f.code).collect()
}

const GOOD: &str = "Smech <smech@smech.xyz>";
const SHA: &str = "df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c";

fn with_source(url: &str, sha: &str) -> String {
    format!("[[source]]\nname = \"zlib\"\nurl = \"{url}\"\nsha256 = \"{sha}\"\nunpack_to = \".\"\n")
}

#[test]
fn a_clean_package_has_no_errors() {
    let d = pkg(&with_source("https://zlib.net/zlib-1.3.1.tar.xz", SHA), GOOD);
    let f = lint(d.path());
    assert!(f.iter().all(|x| x.severity < Severity::Warning), "{f:?}");
    assert!(f.iter().any(|x| x.code == "I011"), "missing watch is advice");
}

#[test]
fn ai_and_placeholder_identities_are_errors() {
    for who in ["Claude <noreply@anthropic.com>", "Example <noreply@example.com>"] {
        let d = pkg("", who);
        assert!(codes(d.path()).contains(&"E002"), "{who}");
    }
}

#[test]
fn forbidden_debian_files_and_bad_sources() {
    let d = pkg(&with_source("http://salsa.debian.org/x/y.tar.gz", SHA), GOOD);
    fs::write(d.path().join("spk/postinst"), "#!/bin/sh\n").unwrap();
    let c = codes(d.path());
    for want in ["E003", "E005", "W004"] {
        assert!(c.contains(&want), "{want} in {c:?}");
    }
}

#[test]
fn bad_sha_and_patch_problems() {
    let d = pkg(&with_source("https://x.org/a.tar.xz", "NOTHEX"), GOOD);
    assert_eq!(codes(d.path()), ["E006", "I011"]);
    let d = pkg("", GOOD);
    fs::create_dir_all(d.path().join("spk/patches")).unwrap();
    fs::write(d.path().join("spk/patches/series"), "missing.patch\n").unwrap();
    fs::write(d.path().join("spk/patches/orphan.patch"), "--- a\n+++ b\n").unwrap();
    let c = codes(d.path());
    assert_eq!(c, ["E001", "E007", "W009", "I011"], "the reader refuses the dir, and the lint says why");
}

#[test]
fn finds_packages_in_a_tree() {
    let d = pkg("", GOOD);
    let root = tempfile::tempdir().unwrap();
    let dst = root.path().join("rolling/zlib");
    fs::create_dir_all(&dst).unwrap();
    fs::rename(d.path().join("spk"), dst.join("spk")).unwrap();
    assert_eq!(find_packages(root.path()), vec![dst]);
}
