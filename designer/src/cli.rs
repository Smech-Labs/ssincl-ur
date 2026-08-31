//! Shared CLI-shim helpers for the three binaries.

use std::path::PathBuf;

/// The subtree the designer binaries own under the state root.
pub const DATA_SUFFIX: &str = "designer";

/// The designer's data dir for a given deployment layout.
///
/// There is no `<data-root>` argument any more: the tree is
/// `/var/lib/dispatcher/designer`, fixed by the deployment layout. The
/// hidden `--root` the test harness passes re-roots the whole tree, not
/// this one subdir, so a spawned binary stays internally consistent.
pub fn data_dir(layout: &deploy_env::Layout) -> PathBuf {
    layout.component(DATA_SUFFIX)
}

/// The installed system's designer data dir.
pub fn implied_data_dir() -> PathBuf {
    data_dir(&deploy_env::Layout::system())
}

/// Normalize a `--recipe-path` to the recipe *directory*.
///
/// A recipe is a directory holding `recipe.toml`, and that directory is what
/// the dispatcher's scratch dispatch takes. But the natural thing to type is
/// the file you were just looking at, and the two commands disagreed about
/// it: `add-seed` accepted any absolute path and let the build fail later
/// with `HTTP 400: recipe_path ... is not a directory`, while `redo` demanded
/// the directory and answered a file path with `<file>/recipe.toml: file not
/// found`. Accept either spelling here so both commands agree and the error
/// arrives before a build is dispatched.
pub fn recipe_dir(path: &std::path::Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("--recipe-path must be absolute; got {path:?}"));
    }
    if path.is_dir() {
        return if path.join("recipe.toml").is_file() {
            Ok(path.to_path_buf())
        } else {
            Err(format!("{}/recipe.toml: file not found", path.display()))
        };
    }
    if path.file_name().is_some_and(|n| n == "recipe.toml") {
        // The file itself: take its directory, which is the real recipe.
        return match path.parent() {
            Some(dir) if path.is_file() => Ok(dir.to_path_buf()),
            _ => Err(format!("{}: file not found", path.display())),
        };
    }
    Err(format!(
        "{}: not a recipe -- pass the directory holding recipe.toml, or that file",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe_tree(dir: &std::path::Path) -> PathBuf {
        let d = dir.join("figlet");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("recipe.toml"), b"[recipe]\nname = \"figlet\"\n").unwrap();
        d
    }

    /// Both spellings of the same recipe resolve to the directory.
    #[test]
    fn recipe_dir_accepts_the_dir_or_the_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let d = recipe_tree(tmp.path());
        assert_eq!(recipe_dir(&d).unwrap(), d);
        assert_eq!(recipe_dir(&d.join("recipe.toml")).unwrap(), d);
    }

    /// And the failures say which thing was wrong, before any build runs.
    #[test]
    fn recipe_dir_rejects_with_a_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let d = recipe_tree(tmp.path());

        assert!(recipe_dir(std::path::Path::new("relative/path")).unwrap_err().contains("absolute"));

        let empty = tmp.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(recipe_dir(&empty).unwrap_err().contains("recipe.toml: file not found"));

        // Named recipe.toml but not there: say so precisely rather than
        // falling back to the generic "not a recipe".
        let missing = tmp.path().join("ghost").join("recipe.toml");
        assert!(recipe_dir(&missing).unwrap_err().contains("file not found"));

        // Some other file is neither spelling.
        let other = d.join("overrides.lua");
        std::fs::write(&other, b"").unwrap();
        assert!(recipe_dir(&other).unwrap_err().contains("not a recipe"));
    }

    #[test]
    fn the_designer_owns_one_subtree_of_the_state_root() {
        assert_eq!(implied_data_dir(), PathBuf::from("/var/lib/dispatcher/designer"));
    }

    #[test]
    fn a_test_root_reroots_the_designer_tree_too() {
        let l = deploy_env::Layout::under("/stage");
        assert_eq!(data_dir(&l), PathBuf::from("/stage/var/lib/dispatcher/designer"));
    }
}
