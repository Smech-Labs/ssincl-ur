use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_cargo::probe;

fn write(dir: &std::path::Path, name: &str, body: &str) {
    fs::write(dir.join(name), body).unwrap();
}

fn write_src(dir: &std::path::Path, name: &str, body: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src").join(name), body).unwrap();
}

#[test]
fn applies_to_cargo_package_with_main_rs() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_to_cargo_package_with_explicit_bin() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\n",
    );
    write(t.path(), "Cargo.lock", "version = 4\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_to_cargo_package_with_src_bin_entry() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    fs::create_dir_all(t.path().join("src/bin")).unwrap();
    fs::write(t.path().join("src/bin/tool.rs"), "fn main() {}\n").unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn rejects_library_only_package() {
    // [package] with only src/lib.rs and no bin target: `cargo install`
    // would fail "nothing to install", so the cargo probe must not apply.
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n[lib]\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    write_src(t.path(), "lib.rs", "pub fn f() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_workspace_only_cargo_toml() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_workspace_root_even_with_main_rs() {
    // A workspace-only Cargo.toml (no [package]) is not a cargo package
    // even when a stray src/main.rs would otherwise look like a binary
    // target: the [package] block is the gate, not the binary heuristic.
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_autotools_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "configure", "#!/bin/sh\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cmake_tree() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "CMakeLists.txt", "");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_toml_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("Cargo.toml")).unwrap();
    assert!(!probe().applies(t.path()));
}

// Every phase passes `--locked --frozen`, which refuses to create a
// missing lockfile and exits nonzero. Such a tree belongs to the
// rustcrate probe, which needs no lockfile.
#[test]
fn declines_a_binary_package_with_no_lockfile() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_when_the_lockfile_is_a_directory() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    fs::create_dir(t.path().join("Cargo.lock")).unwrap();
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_lockfile_with_no_manifest() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.lock", "version = 4\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_cargo() {
    assert_eq!(probe().name(), "cargo");
}

fn locked_tree(manifest: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", manifest);
    write(t.path(), "Cargo.lock", "version = 4\n");
    t
}

const PKG: &str = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n";

#[test]
fn declines_a_sole_bin_gated_on_a_non_default_feature() {
    let t = locked_tree(&format!(
        "{PKG}[features]\nextra = []\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\nrequired-features = [\"extra\"]\n"
    ));
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_when_default_features_enable_the_gated_bin_transitively() {
    let t = locked_tree(&format!(
        "{PKG}[features]\ndefault = [\"cli\"]\ncli = [\"extra\"]\nextra = []\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\nrequired-features = [\"extra\"]\n"
    ));
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_when_a_default_feature_enables_a_dep_feature() {
    let t = locked_tree(&format!(
        "{PKG}[features]\ndefault = [\"clap/derive\"]\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\nrequired-features = [\"clap\"]\n"
    ));
    assert!(probe().applies(t.path()));
}

#[test]
fn declines_when_only_a_weak_dep_feature_is_default() {
    let t = locked_tree(&format!(
        "{PKG}[features]\ndefault = [\"clap?/derive\"]\n[[bin]]\nname = \"x\"\npath = \"x.rs\"\nrequired-features = [\"clap\"]\n"
    ));
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_when_a_second_bin_is_ungated() {
    let t = locked_tree(&format!(
        "{PKG}[[bin]]\nname = \"a\"\npath = \"a.rs\"\nrequired-features = [\"extra\"]\n[[bin]]\nname = \"b\"\npath = \"b.rs\"\n"
    ));
    assert!(probe().applies(t.path()));
}

#[test]
fn declines_an_autodiscovered_main_gated_by_a_same_name_bin() {
    let t = locked_tree(&format!(
        "{PKG}[[bin]]\nname = \"x\"\nrequired-features = [\"extra\"]\n"
    ));
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_an_autodiscovered_bin_gated_by_a_same_path_bin() {
    let t = locked_tree(&format!(
        "{PKG}[[bin]]\nname = \"other\"\npath = \"src/bin/tool.rs\"\nrequired-features = [\"extra\"]\n"
    ));
    fs::create_dir_all(t.path().join("src/bin")).unwrap();
    fs::write(t.path().join("src/bin/tool.rs"), "fn main() {}\n").unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_to_a_src_bin_directory_with_main_rs() {
    let t = locked_tree(PKG);
    fs::create_dir_all(t.path().join("src/bin/tool")).unwrap();
    fs::write(t.path().join("src/bin/tool/main.rs"), "fn main() {}\n").unwrap();
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_autobins_off_and_an_explicit_bin() {
    let t = locked_tree(&format!(
        "{PKG}autobins = false\n[[bin]]\nname = \"x\"\npath = \"src/main.rs\"\n"
    ));
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(probe().applies(t.path()));
}

type Setup = dyn Fn(&tempfile::TempDir);

#[test]
fn line_scan_false_positives_are_declined() {
    let src_bin_dir = |t: &tempfile::TempDir| {
        fs::create_dir_all(t.path().join("src/bin/tool")).unwrap();
        fs::write(t.path().join("src/bin/tool/lib.rs"), "").unwrap();
    };
    let src_bin_readme = |t: &tempfile::TempDir| {
        fs::create_dir_all(t.path().join("src/bin")).unwrap();
        fs::write(t.path().join("src/bin/README"), "").unwrap();
    };
    let main_dir = |t: &tempfile::TempDir| {
        fs::create_dir_all(t.path().join("src/main.rs")).unwrap();
    };
    let main_rs = |t: &tempfile::TempDir| write_src(t.path(), "main.rs", "fn main() {}\n");
    let noop = |_: &tempfile::TempDir| {};
    let cases: [(&str, &Setup); 8] = [
        ("# [package]\nname = \"x\"\n", &main_rs),
        ("x = \"\"\"\n[package]\n\"\"\"\n", &main_rs),
        ("[package]\nname = \"x\"\n# [[bin]]\n", &noop),
        ("[package]\nname = \"x\"\n", &src_bin_dir),
        ("[package]\nname = \"x\"\n", &src_bin_readme),
        ("[package]\nname = \"x\"\n", &main_dir),
        ("[package]\nname = \"x\"\nautobins = false\n", &main_rs),
        ("[package\nname = \"x\"\n", &main_rs),
    ];
    for (manifest, setup) in cases {
        let t = locked_tree(manifest);
        setup(&t);
        assert!(!probe().applies(t.path()), "{manifest:?}");
    }
}

#[test]
fn applies_to_indented_and_crlf_manifests() {
    for manifest in ["  [package]\n  name = \"x\"\n", "[package]\r\nname = \"x\"\r\n"] {
        let t = locked_tree(manifest);
        write_src(t.path(), "main.rs", "fn main() {}\n");
        assert!(probe().applies(t.path()), "{manifest:?}");
    }
}

#[test]
fn declines_a_non_utf8_manifest() {
    let t = locked_tree("");
    fs::write(t.path().join("Cargo.toml"), b"[package]\nname = \"\xff\"\n").unwrap();
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_to_a_manifest_behind_a_bom() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "Cargo.toml", "\u{feff}[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    write(t.path(), "Cargo.lock", "version = 4\n");
    write_src(t.path(), "main.rs", "fn main() {}\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn declines_a_manifest_linked_to_a_device_or_a_fifo_without_reading_it() {
    let zero = tempfile::tempdir().unwrap();
    write(zero.path(), "Cargo.lock", "version = 4\n");
    write_src(zero.path(), "main.rs", "fn main() {}\n");
    std::os::unix::fs::symlink("/dev/zero", zero.path().join("Cargo.toml")).unwrap();
    let fifo = tempfile::tempdir().unwrap();
    write(fifo.path(), "Cargo.lock", "version = 4\n");
    write_src(fifo.path(), "main.rs", "fn main() {}\n");
    let st = std::process::Command::new("mkfifo").arg(fifo.path().join("Cargo.toml")).status().unwrap();
    assert!(st.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let trees = [zero.path().to_path_buf(), fifo.path().to_path_buf()];
    std::thread::spawn(move || {
        tx.send(trees.map(|t| probe().applies(&t))).unwrap();
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("applies blocked");
    assert_eq!(got, [false, false]);
}
