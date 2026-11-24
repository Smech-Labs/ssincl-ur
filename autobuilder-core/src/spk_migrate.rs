//! Verified migration of a legacy `recipe.toml` recipe to the Debian-shaped
//! `spk/` directory (see `SPK-DIR.md`). The old and new forms must parse to
//! the same [`RecipeToml`] before anything is removed; otherwise the new
//! `spk/` is deleted again and the recipe is left exactly as it was.

use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::recipe::{RecipeToml, parse_recipe_text, parse_spk};

/// What [`migrate_recipe_to_spk`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateReport {
    /// The `spk/` directory that now holds the recipe.
    pub spk_dir: PathBuf,
    /// `recipe.toml` and the old patch files, removed after verification.
    pub removed: Vec<PathBuf>,
}

/// Convert `<recipe_root>/recipe.toml` (and `patches/`) into `<recipe_root>/spk/`.
pub fn migrate_recipe_to_spk(recipe_root: &Path, opts: &spk_dir::WriteOptions) -> Result<MigrateReport, Error> {
    let toml_path = recipe_root.join("recipe.toml");
    let spk = recipe_root.join("spk");
    if spk.exists() {
        return Err(Error::Spk { path: spk.clone(), source: spk_dir::Error::Exists { path: spk } });
    }
    let text = std::fs::read_to_string(&toml_path).map_err(|source| Error::Read { path: toml_path.clone(), source })?;
    let old = parse_recipe_text(&text, recipe_root)?;
    let doc: toml::Table = text.parse().map_err(|source| Error::Parse { path: toml_path.clone(), source })?;

    spk_dir::write(&doc, recipe_root, &spk, opts).map_err(|source| Error::Spk { path: spk.clone(), source })?;
    let new = match parse_spk(recipe_root) {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&spk);
            return Err(e);
        }
    };
    let a = normalize(old.clone(), &recipe_root.join("patches"));
    let b = normalize(new, &spk.join("patches"));
    if a != b {
        let _ = std::fs::remove_dir_all(&spk);
        return Err(Error::SpkMigrateMismatch { root: recipe_root.to_path_buf(), detail: first_difference(&a, &b) });
    }

    let mut removed = Vec::new();
    remove(&toml_path, &mut removed)?;
    let mut dirs = Vec::new();
    for p in &old.patches.patches {
        if p.file.exists() {
            remove(&p.file, &mut removed)?;
        }
        let mut d = p.file.parent();
        while let Some(dir) = d {
            if !dir.starts_with(recipe_root.join("patches")) {
                break;
            }
            dirs.push(dir.to_path_buf());
            d = dir.parent();
        }
    }
    // Deepest first; a directory that still holds other files stays.
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    dirs.dedup();
    for d in dirs {
        let _ = std::fs::remove_dir(&d);
    }
    Ok(MigrateReport { spk_dir: spk, removed })
}

fn remove(path: &Path, removed: &mut Vec<PathBuf>) -> Result<(), Error> {
    std::fs::remove_file(path).map_err(|source| Error::Io { op: "remove", path: path.to_path_buf(), source })?;
    removed.push(path.to_path_buf());
    Ok(())
}

/// Patch paths are anchored at different directories in the two formats, and
/// deb822 descriptions always end in a newline; neither changes the recipe.
fn normalize(mut r: RecipeToml, patches_dir: &Path) -> RecipeToml {
    for p in &mut r.patches.patches {
        if let Ok(rel) = p.file.strip_prefix(patches_dir) {
            p.file = rel.to_path_buf();
        }
    }
    r.recipe.summary = r.recipe.summary.trim_end().to_string();
    r
}

fn first_difference(a: &RecipeToml, b: &RecipeToml) -> String {
    let (x, y) = (format!("{a:#?}"), format!("{b:#?}"));
    for (l, r) in x.lines().zip(y.lines()) {
        if l != r {
            return format!("recipe.toml gives `{}`, spk/ gives `{}`", l.trim(), r.trim());
        }
    }
    "the parsed recipes differ in length".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipe::parse_recipe;

    const RECIPE: &str = r#"[recipe]
name = "hello"
version = "2.12.1"
release = 3
description = "The GNU hello program"
homepage = "https://www.gnu.org/software/hello/"
license_hint = "GPL-3.0-or-later"
summary = """
Prints a friendly greeting.

Used as a packaging example.
"""

[[source]]
url = "https://ftp.gnu.org/gnu/hello/hello-2.12.1.tar.gz"
sha256 = "8d99142afd92576f30b0cd7cb42a8dc6809998bc5d607d88761f512e26c7db20"

[[patch]]
file = "0001-greeting.patch"
stage = "post-build"

[[patch]]
file = "fixes/0002-docs.patch"
strip = 0

[build_deps]
needed = ["gettext"]
host_only = ["texinfo"]

[deps]
extra_requires = ["glibc"]

[build]
lto = true
post_install = ["rm -f $DESTDIR/usr/share/info/dir"]

[env]
CFLAGS = { append = "-fno-plt" }
"#;

    fn opts() -> spk_dir::WriteOptions {
        spk_dir::WriteOptions {
            maintainer: "Smech <smech@smech.xyz>".into(),
            timestamp: 0,
            distribution: "rolling".into(),
            changelog_message: "Converted from recipe.toml by spk-migrate.".into(),
        }
    }

    fn legacy_recipe(text: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("recipe.toml"), text).unwrap();
        std::fs::create_dir_all(d.path().join("patches/fixes")).unwrap();
        std::fs::write(d.path().join("patches/0001-greeting.patch"), "--- a/x\n+++ b/x\n").unwrap();
        std::fs::write(d.path().join("patches/fixes/0002-docs.patch"), "--- x\n+++ x\n").unwrap();
        d
    }

    #[test]
    fn migrates_and_parses_to_the_same_recipe() {
        let d = legacy_recipe(RECIPE);
        let before = normalize(parse_recipe(d.path()).unwrap(), &d.path().join("patches"));
        let report = migrate_recipe_to_spk(d.path(), &opts()).unwrap();
        assert_eq!(report.removed.len(), 3, "{:?}", report.removed);
        assert!(!d.path().join("recipe.toml").exists());
        assert!(!d.path().join("patches").exists(), "emptied patches/ is removed");
        // parse_recipe now goes through spk/
        let after = parse_recipe(d.path()).unwrap();
        assert_eq!(after.patches.patches[0].file, d.path().join("spk/patches/0001-greeting.patch"));
        assert_eq!(after.patches.patches[0].stage, autobuilder_patch::PatchStage::PostBuild);
        assert_eq!(normalize(after, &d.path().join("spk/patches")), before);
    }

    #[test]
    fn unrepresentable_recipe_is_left_untouched() {
        let d = legacy_recipe(&RECIPE.replace("append = \"-fno-plt\"", "append = \" -fno-plt\""));
        let err = migrate_recipe_to_spk(d.path(), &opts()).unwrap_err();
        assert!(matches!(err, Error::Spk { .. }), "{err}");
        assert!(d.path().join("recipe.toml").exists() && !d.path().join("spk").exists());
        assert!(d.path().join("patches/fixes/0002-docs.patch").exists());
    }

    #[test]
    fn both_formats_is_an_error() {
        let d = legacy_recipe(RECIPE);
        std::fs::create_dir(d.path().join("spk")).unwrap();
        assert!(matches!(parse_recipe(d.path()), Err(Error::RecipeBothFormats { .. })));
        assert!(matches!(migrate_recipe_to_spk(d.path(), &opts()), Err(Error::Spk { .. })));
    }

    #[test]
    fn invalid_spk_reports_the_spk_path() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("spk")).unwrap();
        let err = parse_recipe(d.path()).unwrap_err().to_string();
        assert!(err.contains("spk"), "{err}");
    }
}
