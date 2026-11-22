//! `designer attestation-gaps` report contract, run against a `--root` tempdir.

use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_smech-curate");

fn run_in(root: &Path, args: &[&str]) -> Output {
    Command::new(BIN).arg("--root").arg(root).args(args).output().unwrap()
}

fn keyed_recipe(registry: &Path, name: &str, sha: &str) {
    let dir = registry.join("recipes").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("recipe.toml"),
        format!(
            "[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\n\n[[source]]\n\
             name = \"main\"\nurl = \"https://example.org/{name}.tar.gz\"\nsha256 = \"{sha}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(dir.join("upstream-key.asc"), "key\n").unwrap();
}

fn registry(root: &Path, names: &[&str]) -> std::path::PathBuf {
    let reg = root.join("registry");
    std::fs::create_dir_all(&reg).unwrap();
    let body: String = names.iter().map(|n| format!("[[recipe]]\npath = \"recipes/{n}\"\n")).collect();
    std::fs::write(reg.join("registry.toml"), body).unwrap();
    reg
}

#[test]
fn multibyte_sha256_is_shortened_without_a_panic() {
    let t = tempfile::tempdir().unwrap();
    assert!(run_in(t.path(), &["init"]).status.success());
    let reg = registry(t.path(), &["gmp"]);
    keyed_recipe(&reg, "gmp", &format!("{}\u{e9}{}", "a".repeat(11), "b".repeat(52)));
    let out = run_in(t.path(), &["attestation-gaps", "--registry", reg.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains(&format!("GAP     gmp/main {}\u{e9}\n", "a".repeat(11))), "{stdout}");
}
