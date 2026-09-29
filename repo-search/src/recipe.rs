//! Feeder: a recipe directory -> documents. Source of the `recipe_name`,
//! `source_url`, `recipe_flag`, and `patch` kinds. Deliberately parses only the slices it
//! indexes (a permissive subset), not the full recipe semantics -- repo-search
//! indexes recipe text, it does not interpret recipes.
//!
//! Three sections get bespoke faceting: `[[source]]` (url -> source_url),
//! `[[patch]]` (file name + patch body -> patch), and `[probe_args]` (each arg
//! -> recipe_flag namespaced by the probe it feeds). EVERY OTHER section is
//! walked generically: each string leaf becomes a recipe_flag document
//! namespaced by its top-level section, text "<dotted.key>=<value>". So a new
//! recipe.toml section (or a new key in an existing one) is searchable with no
//! feeder change -- `[build]`, `[env]`, `[check]`, `[package]`, `[classify]`,
//! `[deps]`, `[build_deps]`, the `[recipe]` header, ... all flow through the
//! one walk. Non-string leaves (bools, ints, hashes-as-numbers) are skipped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::Error;
use crate::index::{PATCH_CAP, read_indexed};
use crate::model::{Document, Kind};

/// Sections the generic walk skips because an explicit handler gives them a
/// richer kind (source_url / patch) or namespace (per-probe).
const EXPLICIT_SECTIONS: [&str; 3] = ["source", "patch", "probe_args"];

/// The slices that need typed, bespoke handling. Everything else is reached
/// through the generic `toml::Table` walk, not this struct.
#[derive(Deserialize)]
struct Explicit {
    recipe: Header,
    #[serde(default)]
    source: Vec<Source>,
    #[serde(default)]
    probe_args: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    patch: Vec<PatchEntry>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    release: u32,
}

#[derive(Deserialize)]
struct Source {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct PatchEntry {
    file: String,
}

/// Expand a recipe directory into its index documents. Reads `recipe.toml`
/// from `recipe_dir` and the body of each referenced patch file. `source_key`
/// is the stable back-link (canonically the recipe.toml path).
pub fn documents_from_recipe(recipe_dir: &Path, source_key: &str) -> Result<Vec<Document>, Error> {
    let toml_path = recipe_dir.join("recipe.toml");
    let bytes = std::fs::read(&toml_path).map_err(Error::io(&toml_path))?;
    documents_from_bytes(recipe_dir, &toml_path, &bytes, source_key)
}

/// [`documents_from_recipe`] over recipe.toml bytes the caller already read.
pub(crate) fn documents_from_bytes(
    recipe_dir: &Path,
    toml_path: &Path,
    bytes: &[u8],
    source_key: &str,
) -> Result<Vec<Document>, Error> {
    let text = String::from_utf8_lossy(bytes);
    let recipe_err = |source| Error::Recipe {
        path: toml_path.display().to_string(),
        source,
    };
    let table: toml::Table = toml::from_str(&text).map_err(recipe_err)?;
    let explicit: Explicit = toml::Value::Table(table.clone())
        .try_into()
        .map_err(recipe_err)?;

    let h = &explicit.recipe;
    let release = h.release.to_string();
    let base = |kind: Kind, namespace: Option<String>, text: String| Document {
        kind,
        repo: String::new(),
        package: h.name.clone(),
        subpkg: String::new(),
        version: h.version.clone(),
        release: release.clone(),
        arch: String::new(),
        namespace,
        text,
        source_key: source_key.to_string(),
    };

    let mut docs = Vec::new();

    docs.push(base(Kind::RecipeName, None, h.name.clone()));

    for s in &explicit.source {
        if let Some(url) = &s.url {
            docs.push(base(Kind::SourceUrl, None, url.clone()));
        }
    }

    for (tool, args) in &explicit.probe_args {
        for arg in args {
            docs.push(base(Kind::RecipeFlag, Some(tool.clone()), arg.clone()));
        }
    }

    for p in &explicit.patch {
        docs.push(base(Kind::Patch, Some("name".to_string()), p.file.clone()));
        let Some(patch_path) = patch_path(recipe_dir, &p.file) else {
            continue;
        };
        match read_indexed(&patch_path, PATCH_CAP) {
            Ok(Some(body)) => {
                let body = String::from_utf8_lossy(&body).into_owned();
                docs.push(base(Kind::Patch, Some("body".to_string()), body));
            }
            Ok(None) => eprintln!(
                "search-index: {}: patch body not indexed, not a regular file of at most {PATCH_CAP} bytes",
                patch_path.display()
            ),
            // A referenced-but-missing patch file is a recipe defect, not a
            // search-index error: index the name, skip the absent body.
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }

    for (section, value) in &table {
        if EXPLICIT_SECTIONS.contains(&section.as_str()) {
            continue;
        }
        walk_flags(&mut docs, &base, section, "", value);
    }

    Ok(docs)
}

/// Where a `[[patch]] file` lives, as autobuilder-core resolves it: under
/// `<recipe>/patches/`. None for a name that could leave that directory.
pub(crate) fn patch_path(recipe_dir: &Path, file: &str) -> Option<PathBuf> {
    file.split('/')
        .all(repo_layout::is_safe_path_component)
        .then(|| recipe_dir.join("patches").join(file))
}

/// Emit a recipe_flag document for every string leaf under `value`, namespaced
/// by `section`. `label` is the dotted path of table keys walked so far below
/// the section (array indices are not part of the label); the leaf text is
/// "<label>=<value>" so both the key and the value are searchable. Non-string
/// scalars are not searchable text and are skipped.
fn walk_flags(
    docs: &mut Vec<Document>,
    base: &impl Fn(Kind, Option<String>, String) -> Document,
    section: &str,
    label: &str,
    value: &toml::Value,
) {
    match value {
        toml::Value::String(s) => {
            let text = if label.is_empty() {
                s.clone()
            } else {
                format!("{label}={s}")
            };
            docs.push(base(Kind::RecipeFlag, Some(section.to_string()), text));
        }
        toml::Value::Table(t) => {
            for (key, v) in t {
                let next = if label.is_empty() {
                    key.clone()
                } else {
                    format!("{label}.{key}")
                };
                walk_flags(docs, base, section, &next, v);
            }
        }
        toml::Value::Array(items) => {
            for v in items {
                walk_flags(docs, base, section, label, v);
            }
        }
        _ => {}
    }
}
