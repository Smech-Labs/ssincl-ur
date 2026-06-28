//! Feeder: a recipe directory -> documents. Source of the `source_url`,
//! `recipe_flag`, and `patch` kinds. `recipe_flag` covers `[probe_args]`,
//! `[build]`, and `[env]` (CFLAGS and friends). Deliberately parses only the
//! slices it indexes (a permissive subset), not the full recipe semantics --
//! repo-search indexes recipe text, it does not interpret recipes.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;
use crate::model::{Document, Kind};

#[derive(Deserialize)]
struct RecipeFile {
    recipe: Header,
    #[serde(default)]
    source: Vec<Source>,
    #[serde(default)]
    probe_args: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    build: BTreeMap<String, toml::Value>,
    #[serde(default)]
    env: BTreeMap<String, toml::Value>,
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
    let bytes = std::fs::read(&toml_path).map_err(|source| Error::Io {
        path: toml_path.display().to_string(),
        source,
    })?;
    let text = String::from_utf8_lossy(&bytes);
    let recipe: RecipeFile = toml::from_str(&text).map_err(|source| Error::Recipe {
        path: toml_path.display().to_string(),
        source,
    })?;

    let h = &recipe.recipe;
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

    for s in &recipe.source {
        if let Some(url) = &s.url {
            docs.push(base(Kind::SourceUrl, None, url.clone()));
        }
    }

    for (tool, args) in &recipe.probe_args {
        for arg in args {
            docs.push(base(Kind::RecipeFlag, Some(tool.clone()), arg.clone()));
        }
    }

    for (key, value) in &recipe.build {
        push_knob(&mut docs, &base, "build", key, value);
    }

    for (key, value) in &recipe.env {
        push_knob(&mut docs, &base, "env", key, value);
    }

    for p in &recipe.patch {
        docs.push(base(Kind::Patch, Some("name".to_string()), p.file.clone()));
        let patch_path = recipe_dir.join(&p.file);
        match std::fs::read(&patch_path) {
            Ok(body) => {
                let body = String::from_utf8_lossy(&body).into_owned();
                docs.push(base(Kind::Patch, Some("body".to_string()), body));
            }
            // A referenced-but-missing patch file is a recipe defect, not a
            // search-index error: index the name, skip the absent body.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(Error::Io {
                    path: patch_path.display().to_string(),
                    source,
                });
            }
        }
    }

    Ok(docs)
}

/// Index a `[build]`/`[env]` scalar or string array as recipe_flag documents
/// under the given namespace. Non-string values (bools, ints, nested tables)
/// are not searchable text and are skipped.
fn push_knob(
    docs: &mut Vec<Document>,
    base: &impl Fn(Kind, Option<String>, String) -> Document,
    namespace: &str,
    key: &str,
    value: &toml::Value,
) {
    let ns = Some(namespace.to_string());
    match value {
        toml::Value::String(s) => {
            docs.push(base(Kind::RecipeFlag, ns, format!("{key}={s}")));
        }
        toml::Value::Array(items) => {
            for item in items {
                if let toml::Value::String(s) = item {
                    docs.push(base(Kind::RecipeFlag, ns.clone(), format!("{key}={s}")));
                }
            }
        }
        _ => {}
    }
}
