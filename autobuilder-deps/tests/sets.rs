//! load_sets() integration tests: a registry with recipes plus a sets/
//! directory on a tempdir. Covers the happy path, deterministic ordering,
//! every hard-error, cross-registry tolerance, and the member-not-built
//! warning. See docs/design/package-sets.md.

use std::fs;
use std::path::Path;

use autobuilder_deps::{Error, load, load_sets};
use tempfile::TempDir;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn write_recipe(root: &Path, name: &str) {
    let dir = root.join("recipes").join(name);
    write(
        &dir.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "{name}"
version = "1.0"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{SHA}"
unpack_to = "."
"#
        ),
    );
}

/// A registry root with recipes `gcc` and `make` and no pins. Returns the
/// TempDir (kept alive by the caller) and its path.
fn base_registry() -> TempDir {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write(
        &root.join("registry.toml"),
        r#"
[registry]
name = "test-reg"
require_pins = false

[[recipe]]
path = "rolling/gcc"

[[recipe]]
path = "rolling/make"
"#,
    );
    write_recipe(root, "gcc");
    write_recipe(root, "make");
    td
}

fn write_set(root: &Path, file: &str, body: &str) {
    write(&root.join("sets").join(file), body);
}

#[test]
fn no_sets_dir_is_empty() {
    let td = base_registry();
    let reg = load(td.path()).unwrap();
    let loaded = load_sets(&reg).unwrap();
    assert!(loaded.sets.is_empty());
    assert!(loaded.warnings.is_empty());
}

#[test]
fn valid_sets_load_in_sorted_order() {
    let td = base_registry();
    // File names deliberately out of alpha order relative to set names to
    // prove the sort is by filename and deterministic.
    write_set(
        td.path(),
        "z-build.toml",
        "[set]\nname = \"build\"\ndescription = \"toolchain\"\nmembers = [\"gcc\", \"make\"]\n",
    );
    write_set(
        td.path(),
        "a-min.toml",
        "[set]\nname = \"minimal\"\nmembers = [\"gcc\"]\n",
    );
    let reg = load(td.path()).unwrap();
    let loaded = load_sets(&reg).unwrap();

    let names: Vec<&str> = loaded.sets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["minimal", "build"]); // a-min.toml before z-build.toml
    assert_eq!(loaded.sets[1].description.as_deref(), Some("toolchain"));
    assert_eq!(loaded.sets[1].members, vec!["gcc", "make"]);
    assert!(loaded.warnings.is_empty());
}

#[test]
fn nested_set_reference_is_fine() {
    let td = base_registry();
    write_set(
        td.path(),
        "all.toml",
        "[set]\nname = \"all\"\nmembers = [\"+build\", \"gcc\"]\n",
    );
    write_set(
        td.path(),
        "build.toml",
        "[set]\nname = \"build\"\nmembers = [\"gcc\", \"make\"]\n",
    );
    let reg = load(td.path()).unwrap();
    assert!(load_sets(&reg).unwrap().warnings.is_empty());
}

#[test]
fn duplicate_set_name_across_files_errors() {
    let td = base_registry();
    write_set(td.path(), "one.toml", "[set]\nname = \"dup\"\nmembers = [\"gcc\"]\n");
    write_set(td.path(), "two.toml", "[set]\nname = \"dup\"\nmembers = [\"make\"]\n");
    let reg = load(td.path()).unwrap();
    match load_sets(&reg) {
        Err(Error::DuplicateSetName { name, first, second }) => {
            assert_eq!(name, "dup");
            assert!(first.ends_with("one.toml"), "{first}");
            assert!(second.ends_with("two.toml"), "{second}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_name_colliding_with_recipe_errors() {
    let td = base_registry();
    write_set(td.path(), "gcc.toml", "[set]\nname = \"gcc\"\nmembers = [\"make\"]\n");
    let reg = load(td.path()).unwrap();
    match load_sets(&reg) {
        Err(Error::SetNameCollision { name }) => assert_eq!(name, "gcc"),
        other => panic!("expected SetNameCollision, got {other:?}"),
    }
}

#[test]
fn reference_cycle_errors() {
    let td = base_registry();
    write_set(td.path(), "a.toml", "[set]\nname = \"a\"\nmembers = [\"+b\"]\n");
    write_set(td.path(), "b.toml", "[set]\nname = \"b\"\nmembers = [\"+a\"]\n");
    let reg = load(td.path()).unwrap();
    assert!(matches!(load_sets(&reg), Err(Error::SetCycle { .. })));
}

#[test]
fn cross_registry_nested_ref_is_tolerated() {
    // +external is defined in some other registry of the chain, not here.
    // It is a leaf at load time -- no cycle, no error, no warning (a set
    // reference is never checked against this registry's recipes).
    let td = base_registry();
    write_set(
        td.path(),
        "dev.toml",
        "[set]\nname = \"dev\"\nmembers = [\"+external\", \"gcc\"]\n",
    );
    let reg = load(td.path()).unwrap();
    let loaded = load_sets(&reg).unwrap();
    assert_eq!(loaded.sets.len(), 1);
    assert!(loaded.warnings.is_empty());
}

#[test]
fn member_not_built_here_warns_but_does_not_error() {
    let td = base_registry();
    write_set(
        td.path(),
        "dev.toml",
        "[set]\nname = \"dev\"\nmembers = [\"gcc\", \"ghost\"]\n",
    );
    let reg = load(td.path()).unwrap();
    let loaded = load_sets(&reg).unwrap();
    assert_eq!(loaded.sets.len(), 1);
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("ghost"), "{:?}", loaded.warnings);
}

#[test]
fn malformed_set_file_errors() {
    let td = base_registry();
    write_set(td.path(), "bad.toml", "[set]\nname = \"\"\nmembers = []\n"); // empty name
    let reg = load(td.path()).unwrap();
    assert!(matches!(load_sets(&reg), Err(Error::SetFile { .. })));
}

#[test]
fn sets_path_that_is_a_file_errors() {
    // <root>/sets exists but is a regular file, not a directory: read_dir
    // fails with a non-NotFound error (ENOTDIR), which must propagate rather
    // than be swallowed as "no sets" (guards the NotFound match against
    // ->true). NotFound alone is the empty-set sentinel.
    let td = base_registry();
    fs::write(td.path().join("sets"), b"not a directory").unwrap();
    let reg = load(td.path()).unwrap();
    assert!(matches!(load_sets(&reg), Err(Error::Read { .. })));
}

#[test]
fn non_toml_files_in_sets_dir_are_ignored() {
    let td = base_registry();
    write_set(td.path(), "README.md", "not a set\n");
    write_set(td.path(), "real.toml", "[set]\nname = \"real\"\nmembers = [\"gcc\"]\n");
    let reg = load(td.path()).unwrap();
    let loaded = load_sets(&reg).unwrap();
    assert_eq!(loaded.sets.len(), 1);
    assert_eq!(loaded.sets[0].name, "real");
}
