//! load() integration tests: fixture registries on a tempdir,
//! happy path + cross-check failures + missing-piece errors.
//!
//! Recipes carry their own identity in `recipe.toml`. The registry
//! manifest references each recipe by path and optionally pins
//! version + sha256; pins are required when `require_pins = true`.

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

/// Write a recipe directory at `recipes/<name>/`. `name` /
/// `version` go into `recipe.toml`; `sha256` goes into the primary
/// source in `sources.toml`. `recipe_extra` is appended to
/// `recipe.toml` (e.g. `[build_deps]` / `[stage]` blocks).
fn write_recipe(root: &Path, name: &str, version: &str, sha256: &str, recipe_extra: &str) {
    let dir = root.join("recipes").join(name);
    write(
        &dir.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "{name}"
version = "{version}"
release = 1
license_hint = "GPL-3.0-or-later"
{recipe_extra}"#
        ),
    );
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
    // overrides.toml is optional now; omit it.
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
require_pins = true

[[recipe]]
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"

[[recipe]]
path = "recipes/make"
version = "4.4.1"
sha256 = "{SHA_B}"
"#
        ),
    );
    write_recipe(
        root,
        "m4",
        "1.4.21",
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
        "4.4.1",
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
    assert_eq!(m4.release, 1);
    assert_eq!(m4.sha256, SHA_A);
    assert!(m4.build_deps_needed.is_empty());
    assert_eq!(m4.stage_min, Stage::Stage0);
    assert_eq!(m4.stage_max, Stage::MAX_DEFAULT);

    let make = registry.recipes.get(&RecipeName::from("make")).unwrap();
    assert_eq!(make.version, "4.4.1");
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
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/ghost"
"#,
    );
    match load(root) {
        Err(Error::RecipeMissing { name, .. }) => assert_eq!(name, "recipes/ghost"),
        other => panic!("expected RecipeMissing, got {other:?}"),
    }
}

#[test]
fn recipe_toml_missing_errors() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    // Create the directory but no recipe.toml inside.
    fs::create_dir_all(root.join("recipes/m4")).unwrap();
    write(
        &root.join("recipes/m4/sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA_A}"
unpack_to = "."
"#
        ),
    );
    match load(root) {
        Err(Error::RecipeTomlMissing { path }) => {
            assert!(path.ends_with("recipes/m4/recipe.toml"), "path = {path}");
        }
        other => panic!("expected RecipeTomlMissing, got {other:?}"),
    }
}

#[test]
fn recipe_toml_malformed_errors_as_parse() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    fs::create_dir_all(root.join("recipes/m4")).unwrap();
    write(&root.join("recipes/m4/recipe.toml"), "this = not = valid\n");
    write(
        &root.join("recipes/m4/sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA_A}"
unpack_to = "."
"#
        ),
    );
    match load(root) {
        Err(Error::Parse { path, .. }) => {
            assert!(path.ends_with("recipes/m4/recipe.toml"), "path = {path}");
        }
        other => panic!("expected Parse on recipe.toml, got {other:?}"),
    }
}

#[test]
fn recipe_without_license_hint_errors() {
    // Recipes are required to declare a license up front. A
    // recipe.toml without `[recipe].license_hint` (or with an
    // empty string) must fail to load -- unlicensed stubs cannot
    // pretend to be valid recipes.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    let dir = root.join("recipes/m4");
    write(
        &dir.join("recipe.toml"),
        r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
"#,
    );
    write(
        &dir.join("sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA_A}"
unpack_to = "."
"#
        ),
    );
    match load(root) {
        Err(Error::Parse { path, .. }) => {
            assert!(
                path.ends_with("recipes/m4/recipe.toml"),
                "path = {path}"
            );
        }
        other => panic!("expected Parse (missing field) on recipe.toml, got {other:?}"),
    }
}

#[test]
fn recipe_with_empty_license_hint_errors() {
    // Empty string is treated as missing -- forces the operator
    // to declare a real SPDX expression.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    let dir = root.join("recipes/m4");
    write(
        &dir.join("recipe.toml"),
        r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
license_hint = ""
"#,
    );
    write(
        &dir.join("sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA_A}"
unpack_to = "."
"#
        ),
    );
    match load(root) {
        Err(Error::LicenseHintMissing { name, path }) => {
            assert_eq!(name, "m4");
            assert!(
                path.ends_with("recipes/m4/recipe.toml"),
                "path = {path}"
            );
        }
        other => panic!("expected LicenseHintMissing, got {other:?}"),
    }
}

#[test]
fn sha256_pin_mismatch_errors() {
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
path = "recipes/m4"
sha256 = "{SHA_A}"
"#
        ),
    );
    // recipe carries SHA_B; registry pins SHA_A.
    write_recipe(root, "m4", "1.4.21", SHA_B, "");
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
fn version_pin_mismatch_errors() {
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
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA_A}"
"#
        ),
    );
    // recipe.toml says 1.4.99; registry pin says 1.4.21.
    write_recipe(root, "m4", "1.4.99", SHA_A, "");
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
fn no_pins_in_dev_registry_loads_fine() {
    // require_pins defaults to false; registry just lists `path`.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "dev"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    write_recipe(root, "m4", "1.4.21", SHA_A, "");
    let r = load(root).unwrap();
    let m4 = r.recipes.get(&RecipeName::from("m4")).unwrap();
    assert_eq!(m4.version, "1.4.21");
    assert_eq!(m4.sha256, SHA_A);
}

#[test]
fn require_pins_true_demands_version() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        &format!(
            r#"
[registry]
name = "x"
seed = "stub"
require_pins = true

[[recipe]]
path = "recipes/m4"
sha256 = "{SHA_A}"
"#
        ),
    );
    write_recipe(root, "m4", "1.4.21", SHA_A, "");
    match load(root) {
        Err(Error::PinRequired { name, field }) => {
            assert_eq!(name, "m4");
            assert_eq!(field, "version");
        }
        other => panic!("expected PinRequired(version), got {other:?}"),
    }
}

#[test]
fn require_pins_true_demands_sha256() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"
require_pins = true

[[recipe]]
path = "recipes/m4"
version = "1.4.21"
"#,
    );
    write_recipe(root, "m4", "1.4.21", SHA_A, "");
    match load(root) {
        Err(Error::PinRequired { name, field }) => {
            assert_eq!(name, "m4");
            assert_eq!(field, "sha256");
        }
        other => panic!("expected PinRequired(sha256), got {other:?}"),
    }
}

#[test]
fn duplicate_canonical_name_errors() {
    // Two registry entries point at different paths but their
    // recipe.toml files declare the same name. Catch and reject.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4a"

[[recipe]]
path = "recipes/m4b"
"#,
    );
    write_recipe(root, "m4a", "1.4.21", SHA_A, "");
    // Override the name in the second recipe's recipe.toml to match m4a.
    let dir = root.join("recipes/m4b");
    write(
        &dir.join("recipe.toml"),
        r#"[recipe]
name = "m4a"
version = "1.4.21"
release = 1
license_hint = "GPL-3.0-or-later"
"#,
    );
    write(
        &dir.join("sources.toml"),
        &format!(
            r#"[[source]]
name = "main"
url = "https://example.invalid/m4.tar.gz"
sha256 = "{SHA_B}"
unpack_to = "."
"#
        ),
    );
    match load(root) {
        Err(Error::RecipeDuplicate { name }) => assert_eq!(name, "m4a"),
        other => panic!("expected RecipeDuplicate, got {other:?}"),
    }
}

#[test]
fn unknown_stage_min_value_errors_with_recipe_name() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    write_recipe(
        root,
        "m4",
        "1.4.21",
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
fn unknown_stage_max_value_errors_with_recipe_name() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "x"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    write_recipe(
        root,
        "m4",
        "1.4.21",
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
        r#"
[registry]
name = "tiny-bootstrap"
seed = "stub"

[[recipe]]
path = "recipes/m4"

[[recipe]]
path = "recipes/make"
"#,
    );
    write_recipe(root, "m4", "1.4.21", SHA_A, "");
    write_recipe(
        root,
        "make",
        "4.4.1",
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

#[test]
fn abi_defaults_when_section_absent() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "t"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    write_recipe(root, "m4", "1.4.21", SHA_A, "");
    let r = load(root).unwrap();
    let m4 = r.recipes.get(&RecipeName::from("m4")).unwrap();
    assert!(!m4.abi.force_rebuild_consumers);
    assert!(m4.abi.reason.is_none());
}

#[test]
fn abi_force_rebuild_consumers_true_loads() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "t"
seed = "stub"

[[recipe]]
path = "recipes/libstdcpp"
"#,
    );
    write_recipe(
        root,
        "libstdcpp",
        "14.0.0",
        SHA_A,
        r#"
[abi]
force_rebuild_consumers = true
"#,
    );
    let r = load(root).unwrap();
    let r = r.recipes.get(&RecipeName::from("libstdcpp")).unwrap();
    assert!(r.abi.force_rebuild_consumers);
    assert!(r.abi.reason.is_none());
}

#[test]
fn abi_with_reason_is_captured() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "t"
seed = "stub"

[[recipe]]
path = "recipes/libstdcpp"
"#,
    );
    write_recipe(
        root,
        "libstdcpp",
        "14.0.0",
        SHA_A,
        r#"
[abi]
force_rebuild_consumers = true
reason = "C++ STL ABI flip; see upstream NEWS for 14.0.0"
"#,
    );
    let r = load(root).unwrap();
    let r = r.recipes.get(&RecipeName::from("libstdcpp")).unwrap();
    assert!(r.abi.force_rebuild_consumers);
    assert_eq!(
        r.abi.reason.as_deref(),
        Some("C++ STL ABI flip; see upstream NEWS for 14.0.0"),
    );
}

#[test]
fn abi_force_rebuild_consumers_false_is_legal_explicit() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "t"
seed = "stub"

[[recipe]]
path = "recipes/m4"
"#,
    );
    write_recipe(
        root,
        "m4",
        "1.4.21",
        SHA_A,
        r#"
[abi]
force_rebuild_consumers = false
"#,
    );
    let r = load(root).unwrap();
    let m4 = r.recipes.get(&RecipeName::from("m4")).unwrap();
    assert!(!m4.abi.force_rebuild_consumers);
}

#[test]
fn required_in_closure_absent_skips_assertion() {
    // Back-compat: registries without the field load fine even
    // when no recipe declares any deps.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "no-enforcement"
seed = "stub"

[[recipe]]
path = "recipes/loner"
"#,
    );
    write_recipe(root, "loner", "1.0.0", SHA_A, "");
    load(root).unwrap();
}

#[test]
fn required_in_closure_satisfied_by_direct_dep() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "enforced"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/leaf"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(
        root,
        "leaf",
        "1.0.0",
        SHA_B,
        r#"
[build_deps]
needed = ["filesystem"]
"#,
    );
    load(root).unwrap();
}

#[test]
fn required_in_closure_satisfied_transitively() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "transitive"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/glibc"

[[recipe]]
path = "recipes/leaf"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(
        root,
        "glibc",
        "2.40",
        SHA_B,
        r#"
[build_deps]
needed = ["filesystem"]
"#,
    );
    let sha_c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    write_recipe(
        root,
        "leaf",
        "1.0.0",
        sha_c,
        r#"
[build_deps]
needed = ["glibc"]
"#,
    );
    load(root).unwrap();
}

#[test]
fn required_in_closure_satisfied_via_host_only() {
    // host_only deps still count for build-time reachability.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "host-only"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/tool"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(
        root,
        "tool",
        "1.0.0",
        SHA_B,
        r#"
[build_deps]
needed = []
host_only = ["filesystem"]
"#,
    );
    load(root).unwrap();
}

#[test]
fn required_in_closure_missing_errors_with_offender_list() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "broken"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/orphan"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(root, "orphan", "1.0.0", SHA_B, "");
    match load(root) {
        Err(Error::RequiredInClosureMissing {
            required,
            offenders,
        }) => {
            assert_eq!(required, "filesystem");
            assert_eq!(offenders, "orphan");
        }
        other => panic!("expected RequiredInClosureMissing, got {other:?}"),
    }
}

#[test]
fn required_in_closure_missing_lists_all_offenders_sorted() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    let sha_c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let sha_d = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    write_registry(
        root,
        r#"
[registry]
name = "multi-offender"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/zeta"

[[recipe]]
path = "recipes/alpha"

[[recipe]]
path = "recipes/middle"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(root, "zeta", "1.0.0", SHA_B, "");
    write_recipe(root, "alpha", "1.0.0", sha_c, "");
    // middle is fine -- depends on filesystem.
    write_recipe(
        root,
        "middle",
        "1.0.0",
        sha_d,
        r#"
[build_deps]
needed = ["filesystem"]
"#,
    );
    match load(root) {
        Err(Error::RequiredInClosureMissing { offenders, .. }) => {
            assert_eq!(offenders, "alpha, zeta");
        }
        other => panic!("expected RequiredInClosureMissing, got {other:?}"),
    }
}

#[test]
fn required_in_closure_exempts_the_named_recipe_itself() {
    // filesystem itself can't (and shouldn't) depend on filesystem.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "fs-only"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    load(root).unwrap();
}

#[test]
fn required_in_closure_exempts_stage0_max_recipes() {
    // A pure-bootstrap recipe (stage_max == stage0) builds against
    // the seed sysroot exclusively; the seed provides the FHS
    // skeleton, so the recipe needn't declare it in needed.
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "bootstrap-exempt"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/filesystem"

[[recipe]]
path = "recipes/seedtool"
"#,
    );
    write_recipe(root, "filesystem", "0.1.0", SHA_A, "");
    write_recipe(
        root,
        "seedtool",
        "1.0.0",
        SHA_B,
        r#"
[stage]
max = "stage0"
"#,
    );
    load(root).unwrap();
}

#[test]
fn required_in_closure_names_nonexistent_recipe_errors() {
    let td = TempDir::new().unwrap();
    let root = td.path();
    write_registry(
        root,
        r#"
[registry]
name = "misconfigured"
seed = "stub"
required_in_closure = "filesystem"

[[recipe]]
path = "recipes/glibc"
"#,
    );
    // No filesystem recipe; require_in_closure points at a name
    // not present in the registry.
    write_recipe(
        root,
        "glibc",
        "2.40",
        SHA_A,
        r#"
[build_deps]
needed = ["filesystem"]
"#,
    );
    match load(root) {
        Err(Error::RequiredInClosureNotInRegistry { required }) => {
            assert_eq!(required, "filesystem");
        }
        other => panic!("expected RequiredInClosureNotInRegistry, got {other:?}"),
    }
}
