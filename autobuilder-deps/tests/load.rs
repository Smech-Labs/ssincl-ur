//! load() integration tests: fixture registries on a tempdir,
//! happy path + cross-check failures + missing-piece errors.

use std::fs;
use std::path::Path;

use autobuilder_deps::{Error, RecipeName, Stage, load};
use tempfile::TempDir;

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn write_recipe(root: &Path, name: &str, sha256: &str, overrides: &str) {
    let dir = root.join("recipes").join(name);
    write(
        &dir.join("sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{sha256}"
unpack_to = "."
"#
        ),
    );
    write(&dir.join("overrides.toml"), overrides);
}

fn write_registry(root: &Path, manifest: &str) {
    write(&root.join("registry.toml"), manifest);
}

#[test]
fn happy_path_with_deps_and_stage() {
    let td = TempDir::new().unwrap();
    let root = td.path();

    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "test-reg"
seed = "bootstrap-assets@stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"

[[recipe]]
name = "make"
path = "recipes/make"
version = "4.4.1"
sha256 = "{SHA_B}"
"#
        ),
    );
    write_recipe(
        root,
        "m4",
        SHA_A,
        r#"
[build_deps]
needed = []

[stage]
min = "stage0"
"#,
    );
    write_recipe(
        root,
        "make",
        SHA_B,
        r#"
[build_deps]
needed = ["m4"]
host_only = ["autoconf"]
"#,
    );

    let registry = load(root).unwrap();
    assert_eq!(registry.recipes.len(), 2);

    let m4 = registry.recipes.get(&RecipeName::from("m4")).unwrap();
    assert_eq!(m4.version, "1.4.21");
    assert_eq!(m4.sha256, SHA_A);
    assert!(m4.build_deps_needed.is_empty());
    assert_eq!(m4.stage_min, Stage::Stage0);
    assert_eq!(m4.stage_max, Stage::MAX_DEFAULT);

    let make = registry.recipes.get(&RecipeName::from("make")).unwrap();
    assert_eq!(make.build_deps_needed, vec![RecipeName::from("m4")]);
    assert_eq!(make.build_deps_host_only, vec![RecipeName::from("autoconf")]);
    assert_eq!(make.stage_min, Stage::MIN_DEFAULT);
    assert_eq!(make.stage_max, Stage::MAX_DEFAULT);
}

#[test]
fn registry_missing_errors() {
    let td = TempDir::new().unwrap();
    match load(td.path()) {
        Err(Error::RegistryMissing { path }) => {
            assert!(path.ends_with("registry.toml"));
        }
        other => panic!("expected RegistryMissing, got {other:?}"),
    }
}

#[test]
fn recipe_directory_missing_errors() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "ghost"
path = "recipes/ghost"
version = "1.0"
sha256 = "{SHA_A}"
"#
        ),
    );
    match load(root) {
        Err(Error::RecipeMissing { name, .. }) => assert_eq!(name, "ghost"),
        other => panic!("expected RecipeMissing, got {other:?}"),
    }
}

#[test]
fn sha256_mismatch_errors() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(root, "m4", SHA_B, "");
    match load(root) {
        Err(Error::Sha256Mismatch {
            name,
            registry,
            sources,
        }) => {
            assert_eq!(name, "m4");
            assert_eq!(registry, SHA_A);
            assert_eq!(sources, SHA_B);
        }
        other => panic!("expected Sha256Mismatch, got {other:?}"),
    }
}

#[test]
fn version_mismatch_when_overrides_declares_version() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(
        root,
        "m4",
        SHA_A,
        r#"
[package]
version = "1.4.99"
"#,
    );
    match load(root) {
        Err(Error::VersionMismatch {
            name,
            registry,
            sources,
        }) => {
            assert_eq!(name, "m4");
            assert_eq!(registry, "1.4.21");
            assert_eq!(sources, "1.4.99");
        }
        other => panic!("expected VersionMismatch, got {other:?}"),
    }
}

#[test]
fn version_unset_in_overrides_is_skipped() {
    // No [package].version in overrides -> the cross-check is a no-op.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(root, "m4", SHA_A, "");
    let r = load(root).unwrap();
    assert!(r.recipes.contains_key(&RecipeName::from("m4")));
}

#[test]
fn duplicate_recipe_name_errors() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(root, "m4", SHA_A, "");
    match load(root) {
        Err(Error::RecipeDuplicate { name }) => assert_eq!(name, "m4"),
        other => panic!("expected RecipeDuplicate, got {other:?}"),
    }
}

#[test]
fn unknown_stage_value_errors_with_recipe_name() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(
        root,
        "m4",
        SHA_A,
        r#"
[stage]
min = "prod"
"#,
    );
    match load(root) {
        Err(Error::StageUnknown { recipe, value }) => {
            assert_eq!(recipe, "m4");
            assert_eq!(value, "prod");
        }
        other => panic!("expected StageUnknown, got {other:?}"),
    }
}

#[test]
fn malformed_registry_toml_errors_as_parse() {
    let td = TempDir::new().unwrap();
    write_registry(td.path(), "this is = not = valid = toml\n");
    match load(td.path()) {
        Err(Error::Parse { path, .. }) => {
            assert!(path.ends_with("registry.toml"));
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn unknown_stage_max_value_errors_with_recipe_name() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(
        root,
        "m4",
        SHA_A,
        r#"
[stage]
max = "wishful"
"#,
    );
    match load(root) {
        Err(Error::StageUnknown { recipe, value }) => {
            assert_eq!(recipe, "m4");
            assert_eq!(value, "wishful");
        }
        other => panic!("expected StageUnknown on max, got {other:?}"),
    }
}

#[test]
fn empty_registry_loads_to_empty_recipes() {
    let td = TempDir::new().unwrap();
    write_registry(
        td.path(),
        r#"
[registry]
name = "empty"
seed = "stub"
"#,
    );
    let r = load(td.path()).unwrap();
    assert!(r.recipes.is_empty());
}

#[test]
fn loaded_registry_feeds_order() {
    use autobuilder_deps::order;

    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "tiny-bootstrap"
seed = "stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"

[[recipe]]
name = "make"
path = "recipes/make"
version = "4.4.1"
sha256 = "{SHA_B}"
"#
        ),
    );
    write_recipe(root, "m4", SHA_A, "");
    write_recipe(
        root,
        "make",
        SHA_B,
        r#"
[build_deps]
needed = ["m4"]
"#,
    );

    let r = load(root).unwrap();
    let ord = order(&r, Stage::Native).unwrap();
    let layers: Vec<Vec<String>> = ord
        .layers
        .iter()
        .map(|l| l.iter().map(|n| n.as_str().to_string()).collect())
        .collect();
    assert_eq!(layers, vec![vec!["m4".to_string()], vec!["make".to_string()]]);
}
