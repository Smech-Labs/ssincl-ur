use std::path::{Path, PathBuf};

use autobuilder_patch::{PatchSeries, parse_series};

use crate::error::Error;
use crate::overrides::{OverridesToml, parse_overrides};
use crate::sources::{SourcesToml, parse_sources};

/// A parsed per-upstream git tree.
///
/// `sources.toml` is required (an autobuilder run without sources has
/// nothing to do). `overrides.toml`, `patches/series`, and
/// `overrides.lua` are optional and default to empty / absent.
///
/// `patches/series` is consumed via `autobuilder-patch::parse_series`;
/// the resulting `PatchSeries` resolves relative patch file paths
/// against the series file's parent at parse time, so apply_stage in
/// the pipeline does no further path arithmetic.
///
/// `overrides.lua` is captured as the raw script source. Wrapping it
/// in a `pkg_lua::LuaSandbox` happens at run() time, not at load
/// time, because the sandbox owns lifetime-bound C state.
#[derive(Debug, Clone)]
pub struct UpstreamTree {
    pub root: PathBuf,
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
    /// Required: `<root>/sources.toml`.
    /// Optional: `<root>/overrides.toml`, `<root>/patches/series`,
    /// `<root>/overrides.lua`.
    pub fn load(root: &Path) -> Result<Self, Error> {
        let sources_path = root.join("sources.toml");
        if !sources_path.exists() {
            return Err(Error::TreeMissingRequired {
                root: root.to_path_buf(),
                path: sources_path,
            });
        }
        let sources = parse_sources(&sources_path)?;

        let overrides_path = root.join("overrides.toml");
        let overrides = if overrides_path.exists() {
            parse_overrides(&overrides_path)?
        } else {
            OverridesToml::default()
        };

        let series_path = root.join("patches").join("series");
        let patches = if series_path.exists() {
            parse_series(&series_path)?
        } else {
            PatchSeries { patches: Vec::new() }
        };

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
            sources,
            overrides,
            patches,
            lua,
        })
    }
}
