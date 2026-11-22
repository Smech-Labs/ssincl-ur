// SPDX-License-Identifier: GPL-3.0-or-later
//! Where recipes live inside a recipe registry, for any directory layout.
//!
//! A registry root holds `registry.toml` and one directory per recipe
//! (`recipe.toml` plus an optional `patches/`). Upstream Ur always used
//! `<root>/recipes/<name>/`; SSINCL's SmechPorts uses `<root>/rolling/<name>/`.
//! Neither is required. A recipe directory is found, in order:
//!
//! 1. from `registry.toml`: the `[[recipe]] path` whose last component is the
//!    recipe name (any path, any depth: `rolling/vim`, `kde/plasma/kwin`,
//!    `vim`), when that directory exists;
//! 2. under the registry's recipes directory: `[registry] recipes_dir` when
//!    set (`"."` means the root itself), else `rolling/` or `recipes/`,
//!    whichever exists, else [`DEFAULT_RECIPES_DIR`];
//! 3. by searching the root (up to [`MAX_SEARCH_DEPTH`] levels, `.git`
//!    skipped) for a directory with that name holding `recipe.toml`.
//!
//! When none of these exists, the `registry.toml` path (if listed) or the
//! path under the recipes directory is returned, so callers that create a
//! recipe put it in the expected place.

use std::fs;
use std::path::{Path, PathBuf};

/// Recipes directory for a registry that configures none and has neither
/// `rolling/` nor `recipes/` yet.
pub const DEFAULT_RECIPES_DIR: &str = "rolling";

/// Directory names recognized without configuration, in preference order.
pub const KNOWN_RECIPES_DIRS: [&str; 2] = ["rolling", "recipes"];

/// How deep the fallback search goes below the registry root.
pub const MAX_SEARCH_DEPTH: usize = 4;

fn manifest(root: &Path) -> Option<toml::Table> {
    fs::read_to_string(root.join("registry.toml")).ok()?.parse::<toml::Table>().ok()
}

fn configured_dir(m: &toml::Table) -> Option<String> {
    m.get("registry")?.get("recipes_dir")?.as_str().map(str::to_string)
}

fn entry_paths(m: &toml::Table) -> Vec<String> {
    m.get("recipe")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|e| e.get("path")?.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// The last component of a `registry.toml` recipe path: the recipe's name.
pub fn entry_name(path: &str) -> Option<&str> {
    path.trim_end_matches('/').rsplit('/').next().filter(|s| !s.is_empty())
}

/// The recipes directory of the registry at `root` (see the module docs).
pub fn recipes_dir(root: &Path) -> PathBuf {
    let m = manifest(root);
    if let Some(d) = m.as_ref().and_then(configured_dir) {
        return if d == "." || d.is_empty() { root.to_path_buf() } else { root.join(d) };
    }
    // Follow the structure the registry already uses: the parent directory
    // of its first `[[recipe]]` entry.
    if let Some(first) = m.as_ref().map(entry_paths).and_then(|e| e.into_iter().next()) {
        let p = Path::new(first.trim_end_matches('/'));
        return match p.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => root.join(parent),
            _ => root.to_path_buf(),
        };
    }
    for d in KNOWN_RECIPES_DIRS {
        if root.join(d).is_dir() {
            return root.join(d);
        }
    }
    root.join(DEFAULT_RECIPES_DIR)
}

fn search(dir: &Path, name: &str, depth: usize) -> Option<PathBuf> {
    if depth == 0 {
        return None;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n != ".git"))
        .collect();
    entries.sort();
    for p in &entries {
        if p.file_name().is_some_and(|n| n == name) && p.join("recipe.toml").is_file() {
            return Some(p.clone());
        }
    }
    entries.iter().find_map(|p| search(p, name, depth - 1))
}

/// The directory of recipe `name` in the registry at `root` (see the module docs).
pub fn recipe_dir(root: &Path, name: impl AsRef<Path>) -> PathBuf {
    let name = name.as_ref();
    let name_str = name.to_string_lossy();
    let listed = manifest(root).and_then(|m| {
        entry_paths(&m).into_iter().find(|p| entry_name(p) == Some(name_str.as_ref())).map(|p| root.join(p.trim_end_matches('/')))
    });
    if let Some(p) = listed.as_ref().filter(|p| p.exists()) {
        return p.clone();
    }
    let direct = recipes_dir(root).join(name);
    if direct.exists() {
        return direct;
    }
    if let Some(found) = search(root, &name_str, MAX_SEARCH_DEPTH) {
        return found;
    }
    // Nothing on disk yet: where registry.toml says it goes, else the recipes dir.
    listed.unwrap_or(direct)
}

/// Every recipe directory in the registry at `root`: the existing
/// `registry.toml` entries, plus every directory holding `recipe.toml`
/// anywhere in the registry tree (up to [`MAX_SEARCH_DEPTH`] + 1 levels,
/// `.git` skipped). Sorted, no duplicates.
pub fn all_recipe_dirs(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = manifest(root)
        .map(|m| entry_paths(&m).into_iter().map(|p| root.join(p.trim_end_matches('/'))).filter(|p| p.is_dir()).collect())
        .unwrap_or_default();
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) || p.file_name().is_some_and(|n| n == ".git") {
                continue;
            }
            if p.join("recipe.toml").is_file() {
                out.push(p);
            } else {
                walk(&p, depth - 1, out);
            }
        }
    }
    // Any directory structure: scan the whole registry tree, not just the
    // recipes directory.
    walk(root, MAX_SEARCH_DEPTH + 1, &mut out);
    out.sort();
    out.dedup();
    out
}

/// The `registry.toml` `[[recipe]] path` for a new recipe `name` in the
/// registry at `root`: relative to the root, under its recipes directory.
pub fn recipe_entry_path(root: &Path, name: &str) -> String {
    let dir = recipes_dir(root);
    match dir.strip_prefix(root) {
        Ok(rel) if rel.as_os_str().is_empty() => name.to_string(),
        Ok(rel) => format!("{}/{name}", rel.to_string_lossy()),
        Err(_) => format!("{DEFAULT_RECIPES_DIR}/{name}"),
    }
}

/// Method form, so path chains read naturally:
/// `root.recipe_dir(name).join("recipe.toml")`, `read_dir(root.recipes_dir())`.
pub trait RegistryLayout {
    fn recipes_dir(&self) -> PathBuf;
    fn recipe_dir(&self, name: impl AsRef<Path>) -> PathBuf;
}

impl<T: AsRef<Path> + ?Sized> RegistryLayout for T {
    fn recipes_dir(&self) -> PathBuf {
        recipes_dir(self.as_ref())
    }
    fn recipe_dir(&self, name: impl AsRef<Path>) -> PathBuf {
        recipe_dir(self.as_ref(), name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(root: &Path, rel: &str) {
        fs::create_dir_all(root.join(rel)).unwrap();
        fs::write(root.join(rel).join("recipe.toml"), "[recipe]\n").unwrap();
    }

    #[test]
    fn default_and_known_dirs() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(t.path().recipes_dir(), t.path().join("rolling"));
        fs::create_dir_all(t.path().join("recipes")).unwrap();
        assert_eq!(t.path().recipes_dir(), t.path().join("recipes"), "upstream Ur layout still works");
        fs::create_dir_all(t.path().join("rolling")).unwrap();
        assert_eq!(t.path().recipes_dir(), t.path().join("rolling"));
    }

    #[test]
    fn configured_dir_and_flat_layout() {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("registry.toml"), "[registry]\nname = \"x\"\nrecipes_dir = \"ports\"\n").unwrap();
        assert_eq!(t.path().recipe_dir("vim"), t.path().join("ports/vim"));
        assert_eq!(recipe_entry_path(t.path(), "vim"), "ports/vim");
        fs::write(t.path().join("registry.toml"), "[registry]\nname = \"x\"\nrecipes_dir = \".\"\n").unwrap();
        assert_eq!(t.path().recipe_dir("vim"), t.path().join("vim"));
        assert_eq!(recipe_entry_path(t.path(), "vim"), "vim");
    }

    #[test]
    fn new_entries_follow_existing_structure() {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("registry.toml"), "[registry]\nname = \"x\"\n[[recipe]]\npath = \"recipes/zlib\"\n").unwrap();
        assert_eq!(recipe_entry_path(t.path(), "zli"), "recipes/zli");
        fs::write(t.path().join("registry.toml"), "[registry]\nname = \"x\"\n[[recipe]]\npath = \"zlib\"\n").unwrap();
        assert_eq!(recipe_entry_path(t.path(), "zli"), "zli");
    }

    #[test]
    fn registry_entries_win_and_nesting_is_found() {
        let t = tempfile::tempdir().unwrap();
        mk(t.path(), "kde/plasma/kwin");
        fs::write(t.path().join("registry.toml"), "[registry]\nname = \"x\"\n[[recipe]]\npath = \"kde/plasma/kwin\"\n").unwrap();
        assert_eq!(t.path().recipe_dir("kwin"), t.path().join("kde/plasma/kwin"));
        mk(t.path(), "rolling/base/zlib");
        assert_eq!(t.path().recipe_dir("zlib"), t.path().join("rolling/base/zlib"), "found by search");
        // A recipe that does not exist yet goes where the existing entries are.
        assert_eq!(t.path().recipe_dir("absent"), t.path().join("kde/plasma/absent"));
        let all = all_recipe_dirs(t.path());
        assert!(all.contains(&t.path().join("kde/plasma/kwin")) && all.contains(&t.path().join("rolling/base/zlib")));
        assert_eq!(entry_name("rolling/vim/"), Some("vim"));
    }
}
