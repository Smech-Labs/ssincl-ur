use std::path::{Path, PathBuf};

use autobuilder_patch::PatchSeries;

use crate::error::Error;
use crate::overrides::OverridesToml;
use crate::recipe::{RecipeToml, parse_recipe, patch_series_for_apply};
use crate::sources::SourcesToml;

/// A parsed per-upstream recipe directory.
///
/// `recipe.toml` is required (an autobuilder run without a recipe has
/// nothing to do); `patches/<file>` blobs and `overrides.lua` are
/// sidecars referenced from inside the recipe.
///
/// `overrides` is the pipeline-facing projection of `recipe.tables`
/// (`[deps]`, `[probes]`, `[probe_args]`, `[build]`, `[classify]`,
/// `[env]`, `[build_deps]`, `[stage]`). `patches` is the
/// `autobuilder-patch::PatchSeries` projection of `[[patch]]`.
///
/// `overrides.lua` is captured as the raw script source. Wrapping it
/// in a `pkg_lua::LuaSandbox` happens at run() time, not at load
/// time, because the sandbox owns lifetime-bound C state.
#[derive(Debug, Clone)]
pub struct UpstreamTree {
    pub root: PathBuf,
    pub recipe: RecipeToml,
    pub sources: SourcesToml,
    pub overrides: OverridesToml,
    pub patches: PatchSeries,
    pub lua: Option<LuaScript>,
}

/// Raw Lua source captured from `overrides.lua`. Kept separate from
/// `pkg_lua` types so the loader has no opinions on sandbox cap
/// numbers; the pipeline picks those when it instantiates a
/// `LuaSandbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaScript {
    pub name: String,
    pub source: String,
}

impl UpstreamTree {
    /// Load an upstream tree from `root`.
    ///
    /// Required: `<root>/recipe.toml`. Sidecars are loaded if present:
    /// patch blobs under `<root>/patches/` referenced from
    /// `[[patch]]`, and `<root>/overrides.lua`.
    pub fn load(root: &Path) -> Result<Self, Error> {
        let recipe_path = root.join("recipe.toml");
        if !recipe_path.exists() {
            return Err(Error::TreeMissingRequired {
                root: root.to_path_buf(),
                path: recipe_path,
            });
        }
        let recipe = parse_recipe(root)?;
        let sources = recipe.sources.clone();
        let overrides = OverridesToml::from_recipe(&recipe);
        let patches = patch_series_for_apply(&recipe.patches);

        let lua_path = root.join("overrides.lua");
        let lua = if lua_path.exists() {
            let source = std::fs::read_to_string(&lua_path).map_err(|source| Error::Read {
                path: lua_path.clone(),
                source,
            })?;
            Some(LuaScript {
                name: "overrides.lua".to_string(),
                source,
            })
        } else {
            None
        };

        Ok(UpstreamTree {
            root: root.to_path_buf(),
            recipe,
            sources,
            overrides,
            patches,
            lua,
        })
    }
}
