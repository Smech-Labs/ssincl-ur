//! `GET /local/recipe-nvr?path=<dir>` -- read `<dir>/recipe.toml`
//! and return its `[recipe] name / version / release`.
//!
//! Companion to the dispatcher's `GET /api/v1/runs/{id}`: the Run
//! record's `recipe_path` points at a directory on the dispatcher
//! host containing `recipe.toml`, but the dispatcher API itself
//! doesn't read that file. The SPA can't open files from the
//! browser, so this endpoint sits in dispatch-web as a thin
//! filesystem reader. Single dispatch-host assumption (already
//! true elsewhere -- see how `Job.log_path` is consumed).
//!
//! The endpoint is unauthenticated like every other `/local/*`
//! route. The path is provided by the caller; the read is
//! restricted to `recipe.toml` under that directory, no walk and
//! no `..` permitted.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Wire shape: the three fields the SPA needs to render
/// `name-version-release` on the build-detail page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecipeNvr {
    pub name: String,
    pub version: String,
    pub release: u32,
}

/// Read `<dir>/recipe.toml` and project `[recipe] name / version
/// / release`. Returns `Err(reason)` when the directory or file
/// is missing, when the file doesn't parse, or when the path
/// fails the safety check.
pub fn load_nvr(recipe_dir: &Path) -> Result<RecipeNvr, String> {
    if !recipe_dir.is_absolute() {
        return Err(format!(
            "recipe_dir {} is not absolute",
            recipe_dir.display()
        ));
    }
    if recipe_dir.components().any(|c| {
        matches!(c, std::path::Component::ParentDir)
    }) {
        return Err(format!(
            "recipe_dir {} contains a parent-dir component",
            recipe_dir.display()
        ));
    }
    let recipe_toml = recipe_dir.join("recipe.toml");
    let bytes = std::fs::read_to_string(&recipe_toml).map_err(|e| {
        format!("read {}: {e}", recipe_toml.display())
    })?;

    #[derive(Deserialize)]
    struct RecipeShell {
        recipe: RecipeFields,
    }
    #[derive(Deserialize)]
    struct RecipeFields {
        name: String,
        version: String,
        release: u32,
    }
    let parsed: RecipeShell = toml::from_str(&bytes).map_err(|e| {
        format!("parse {}: {e}", recipe_toml.display())
    })?;
    Ok(RecipeNvr {
        name: parsed.recipe.name,
        version: parsed.recipe.version,
        release: parsed.recipe.release,
    })
}

/// Inner helper used by `designer.rs` to enrich TargetView /
/// BlockView with v/r when a target carries a recipe_path. Same
/// parsing rules as `load_nvr`; callers don't care about the
/// name field there, only v/r.
pub fn read_recipe_vr(recipe_path: &str) -> Option<(String, u32)> {
    let p = PathBuf::from(recipe_path);
    let nvr = load_nvr(&p).ok()?;
    Some((nvr.version, nvr.release))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_recipe(dir: &Path, name: &str, version: &str, release: u32) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname    = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n",
            ),
        )
        .unwrap();
    }

    #[test]
    fn load_nvr_reads_full_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tar");
        write_recipe(&dir, "tar", "1.35", 2);
        let got = load_nvr(&dir).unwrap();
        assert_eq!(got.name, "tar");
        assert_eq!(got.version, "1.35");
        assert_eq!(got.release, 2);
    }

    #[test]
    fn load_nvr_rejects_relative_path() {
        let err = load_nvr(Path::new("relative/dir")).unwrap_err();
        assert!(err.contains("not absolute"), "{err}");
    }

    #[test]
    fn load_nvr_rejects_parent_dir_traversal() {
        let err = load_nvr(Path::new("/etc/../etc")).unwrap_err();
        assert!(err.contains("parent-dir"), "{err}");
    }

    #[test]
    fn load_nvr_propagates_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("empty-recipe-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let err = load_nvr(&dir).unwrap_err();
        assert!(err.contains("read"), "{err}");
    }

    #[test]
    fn load_nvr_propagates_malformed_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bad-recipe-dir");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), "this is not toml [ [").unwrap();
        let err = load_nvr(&dir).unwrap_err();
        assert!(err.contains("parse"), "{err}");
    }

    #[test]
    fn read_recipe_vr_returns_version_and_release() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("m4");
        write_recipe(&dir, "m4", "1.4.21", 7);
        let (v, r) = read_recipe_vr(dir.to_str().unwrap()).unwrap();
        assert_eq!(v, "1.4.21");
        assert_eq!(r, 7);
    }

    #[test]
    fn read_recipe_vr_none_when_file_missing() {
        assert!(read_recipe_vr("/does/not/exist/anywhere").is_none());
    }
}
