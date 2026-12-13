use std::fs;
use std::process::Command;

use spk_dir::{WriteOptions, write};

fn pkg(root: &std::path::Path, name: &str, license: &str) {
    let dir = root.join("rolling").join(name);
    let doc: toml::Table = format!("[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"{license}\"\n").parse().unwrap();
    let opts = WriteOptions { maintainer: "Smech <smech@smech.xyz>".into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    write(&doc, &dir, &dir.join("spk"), &opts).unwrap();
}

fn run(root: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spk-licenses")).arg("--root").arg(root).args(args).output().unwrap()
}

#[test]
fn records_stanzas_keeps_other_rows_and_is_idempotent() {
    let root = tempfile::tempdir().unwrap();
    pkg(root.path(), "zlib", "Zlib");
    pkg(root.path(), "bash", "GPL-3+");
    fs::write(root.path().join("LICENSES.tsv"), "path\tspdx\tor_later\tgrant\tcopyright\nREADME.md\tGPL-3.0-or-later\tyes\tLICENSE\tSmech Labs\n").unwrap();

    let o = run(root.path(), &[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let tsv = fs::read_to_string(root.path().join("LICENSES.tsv")).unwrap();
    assert!(tsv.starts_with("path\tspdx\tor_later\tgrant\tcopyright\nREADME.md\t"), "{tsv}");
    assert!(tsv.contains("rolling/zlib/spk/copyright#*\tZlib\tno\tDEP-5 stanza\tUNKNOWN"), "{tsv}");
    assert!(tsv.contains("rolling/bash/spk/copyright#*\tGPL-3+\tyes\t"), "{tsv}");

    // second run: nothing changes, --check agrees
    assert!(run(root.path(), &["--check"]).status.success());
    assert_eq!(fs::read_to_string(root.path().join("LICENSES.tsv")).unwrap(), tsv);

    // a package whose license changes is replaced, not duplicated
    fs::remove_dir_all(root.path().join("rolling/zlib")).unwrap();
    pkg(root.path(), "zlib", "MIT");
    assert_eq!(run(root.path(), &["--check"]).status.code(), Some(1), "out of date");
    assert!(run(root.path(), &[]).status.success());
    let tsv = fs::read_to_string(root.path().join("LICENSES.tsv")).unwrap();
    assert_eq!(tsv.matches("rolling/zlib/spk/copyright#*").count(), 1, "{tsv}");
    assert!(tsv.contains("rolling/zlib/spk/copyright#*\tMIT\t"));
}

#[test]
fn complete_fails_on_placeholders() {
    let root = tempfile::tempdir().unwrap();
    pkg(root.path(), "zlib", "Zlib");
    let o = run(root.path(), &["--complete"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("placeholder"));
}
