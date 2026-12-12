//! One place that knows a recipe directory is either the legacy `recipe.toml`
//! form or the Debian-shaped `spk/` form (SPK-DIR.md). The readers in `promote`,
//! `malware_scan`, `license_scan` and `runner` still take the path of the
//! `recipe.toml` (which need not exist for an `spk/` recipe) and ask this module
//! for its text and its patch directory.

use std::path::{Path, PathBuf};

/// `dir` holds a Debian-shaped recipe: `spk/control` and no `recipe.toml`.
pub(crate) fn is_spk(dir: &Path) -> bool {
    dir.join("spk").join("control").is_file() && !dir.join("recipe.toml").exists()
}

/// `dir` holds a recipe in either form.
pub(crate) fn has_recipe(dir: &Path) -> bool {
    dir.join("recipe.toml").is_file() || is_spk(dir)
}

/// The recipe's document as `recipe.toml` text. `recipe_toml` is the path the
/// legacy form lives at; for an `spk/` recipe its parent directory's `spk/` is
/// read into the same document and printed as TOML.
pub(crate) fn read_text(recipe_toml: &Path) -> std::io::Result<String> {
    let dir = recipe_toml.parent().unwrap_or(Path::new("."));
    if !is_spk(dir) {
        return std::fs::read_to_string(recipe_toml);
    }
    let table = spk_dir::read(&dir.join("spk")).map_err(std::io::Error::other)?;
    toml::to_string(&table).map_err(std::io::Error::other)
}

/// Where `[[patch]] file` entries are read from.
pub(crate) fn patches_dir(dir: &Path) -> PathBuf {
    if is_spk(dir) {
        dir.join("spk").join("patches")
    } else {
        dir.join("patches")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spk_recipe_reads_through_the_same_path() {
        let d = tempfile::tempdir().unwrap();
        let table: toml::Table = "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n".parse().unwrap();
        let opts = spk_dir::WriteOptions {
            maintainer: "Smech <smech@smech.xyz>".into(),
            timestamp: 0,
            distribution: "rolling".into(),
            changelog_message: "Initial.".into(),
        };
        spk_dir::write(&table, d.path(), &d.path().join("spk"), &opts).unwrap();
        assert!(is_spk(d.path()) && has_recipe(d.path()));
        let text = read_text(&d.path().join("recipe.toml")).unwrap();
        assert!(text.contains("name = \"x\"") && text.contains("release = 1"), "{text}");
        assert_eq!(patches_dir(d.path()), d.path().join("spk/patches"));
    }

    #[test]
    fn legacy_recipe_is_untouched() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("recipe.toml"), "[recipe]\nname = \"y\"\n").unwrap();
        assert!(!is_spk(d.path()) && has_recipe(d.path()));
        assert_eq!(read_text(&d.path().join("recipe.toml")).unwrap(), "[recipe]\nname = \"y\"\n");
        assert_eq!(patches_dir(d.path()), d.path().join("patches"));
        assert!(!has_recipe(&d.path().join("nonexistent")));
    }
}
