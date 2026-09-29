//! Shared fixture builders for the integration tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const SHA: &str = "aa94b0819ec774ecf2d2e05b9760aa5b55e506c97e2a4933aac793204f337721";

/// A valid pkg-meta with the given files and capabilities.
pub fn pkg_meta(
    name: &str,
    version: &str,
    files: &[&str],
    provides: &[(&str, &str)],
    requires: &[(&str, &str)],
) -> String {
    let mut s = format!(
        "[package]\nname = \"{name}\"\nsubpkg = \"main\"\nversion = \"{version}\"\n\
         release = 1\narch = \"x86_64\"\n\n\
         [payload]\nsha256 = \"{SHA}\"\nsize = 100\nalgorithm = \"tar.zst\"\n\n"
    );
    s.push_str("[deps.requires]\n");
    s.push_str(&caps_table("requires", requires, false));
    s.push_str("\n[deps.provides]\n");
    s.push_str(&caps_table("provides", provides, true));
    s.push_str(
        "\n[deps.conflicts]\n\n[multi-installable]\nenabled = false\n\n\
         [drops.sysusers]\n\n[drops.tmpfiles]\n\n[drops.preset]\n\n\
         [license]\nspdx = \"MIT\"\nfiles = []\n\n",
    );
    for f in files {
        s.push_str(&format!(
            "[[files]]\npath = \"{f}\"\ntype = \"regular\"\nmode = \"0644\"\n\
             sha256 = \"{SHA}\"\nsize = 10\n\n"
        ));
    }
    s.push_str(
        "[signature]\nalgorithm = \"ed25519\"\n\
         public_key = \"d1d5bd4756e54ca8be0238abe8c929af8e7577ca8438b369a474fe9235f761d9\"\n\
         value = \"60ca1a37865f78b44a696c1b032abd5268024ef71e6bd64c66461c55ad408ecfc4e09c5d7f14a9f7f1a52ca469a1f0b60e533462d80c47426b521280adf9a508\"\n",
    );
    s
}

fn caps_table(rel: &str, caps: &[(&str, &str)], provide: bool) -> String {
    let mut by_ns: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (ns, name) in caps {
        by_ns.entry(ns).or_default().push(name);
    }
    let mut out = String::new();
    for (ns, names) in by_ns {
        out.push_str(&format!("[deps.{rel}.{ns}]\n"));
        for n in names {
            if provide {
                out.push_str(&format!("\"{n}\" = {{}}\n"));
            } else {
                out.push_str(&format!("\"{n}\" = \">=0\"\n"));
            }
        }
    }
    out
}

pub fn write_pkg(repo_root: &Path, repo: &str, name: &str, version: &str, body: &str) {
    let dir = repo_root.join(format!("{repo}/pkgs/{name}/main/{version}/1/x86_64"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("pkg-meta"), body).unwrap();
}

pub fn write_recipe(recipes_root: &Path, name: &str, toml: &str, patches: &[(&str, &str)]) {
    let dir = recipes_root.join(format!("local/recipes/{name}"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("recipe.toml"), toml).unwrap();
    for (file, body) in patches {
        let path = dir.join("patches").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
}

/// A two-package, one-recipe instance under a fresh tempdir. The second tuple
/// element is the `stage0` repo root (`<tmp>/repos/stage0`), passed straight to
/// `reconcile` as a single repo's root; the third is the recipe substrate root.
pub fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let repo_root = dir.path().join("repos");
    let recipes_root = dir.path().join("recipes");
    write_pkg(
        &repo_root,
        "stage0",
        "libfoo",
        "1.0",
        &pkg_meta(
            "libfoo",
            "1.0",
            &["/usr/lib64/libfoo.so.1", "/usr/bin/foo"],
            &[("soname", "libfoo.so.1")],
            &[("soname", "libcrypt.so.1")],
        ),
    );
    write_pkg(
        &repo_root,
        "stage0",
        "bar",
        "2.0",
        &pkg_meta(
            "bar",
            "2.0",
            &["/usr/bin/bar"],
            &[],
            &[("soname", "libcrypt.so.1"), ("soname", "libfoo.so.1")],
        ),
    );
    write_recipe(
        &recipes_root,
        "bar",
        "[recipe]\nname = \"bar\"\nversion = \"2.0\"\nrelease = 1\n\n\
         [[source]]\nurl = \"https://github.com/llvm/bar-2.0.tar.gz\"\n\n\
         [probe_args]\ncmake = [\"-DCMAKE_BUILD_TYPE=Release\"]\n",
        &[],
    );
    (dir, repo_root.join("stage0"), recipes_root)
}
