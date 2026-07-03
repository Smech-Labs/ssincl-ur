//! `watch` configuration: a list of (registry, repo) layers plus a few
//! globals, with every filesystem path derived from the data root. The
//! whole file is optional -- with no config, the built-in default watches
//! the `base` and `common` layers.
//!
//! ```toml
//! # <data-root>/config/bump-watcher.toml
//! closure_prefix = "abi-rebuilds"   # per-layer closure = "<prefix>-<registry>"
//! interval_secs  = 900
//! floor          = "Buildroot-1.5"  # optional repo name under <root>/repo/
//! designer_mcp   = "/abs/path/designer-mcp"  # optional; default: sibling of this exe
//!
//! [[layer]]
//! registry = "base"     # <root>/recipes/base  (+ redo registry name)
//! repo     = "Base"     # <root>/repo/Base
//! # closure = "abi-rebuilds-base"   # optional; default "<prefix>-<registry>"
//!
//! [[layer]]
//! registry = "common"
//! repo     = "Common"
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use deploy_env::Layout;
use serde::Deserialize;

use crate::watch::{Layer, Reconciler};

/// Fully-resolved `watch` inputs.
pub struct Resolved {
    pub reconciler: Reconciler,
    pub designer_command: Vec<String>,
    pub db_path: PathBuf,
    pub interval: Duration,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    closure_prefix: Option<String>,
    interval_secs: Option<u64>,
    floor: Option<String>,
    designer_mcp: Option<String>,
    #[serde(default)]
    layer: Vec<LayerConfig>,
}

#[derive(Debug, Deserialize)]
struct LayerConfig {
    registry: String,
    repo: String,
    closure: Option<String>,
}

fn default_layers() -> Vec<LayerConfig> {
    vec![
        LayerConfig { registry: "base".into(), repo: "Base".into(), closure: None },
        LayerConfig { registry: "common".into(), repo: "Common".into(), closure: None },
    ]
}

/// Resolve `watch` config. `explicit_config` overrides the default location
/// (`<root>/config/bump-watcher.toml`); a missing file uses built-in
/// defaults. `designer_mcp_bin` is the fallback designer-mcp binary (the
/// sibling of the running executable) used when the config does not name one.
pub fn resolve(
    layout: &Layout,
    explicit_config: Option<&Path>,
    designer_mcp_bin: &str,
) -> Result<Resolved, String> {
    let path = explicit_config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| layout.config_file("bump-watcher.toml"));
    let file: FileConfig = match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text)
            .map_err(|e| format!("parse {}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileConfig::default(),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };

    let prefix = file.closure_prefix.as_deref().unwrap_or("abi-rebuilds");
    let mut layer_specs = file.layer;
    if layer_specs.is_empty() {
        layer_specs = default_layers();
    }
    let layers = layer_specs
        .into_iter()
        .map(|l| Layer {
            registry_root: layout.recipes().join(&l.registry),
            repo: layout.repo().join(&l.repo),
            closure: l.closure.unwrap_or_else(|| format!("{prefix}-{}", l.registry)),
            registry_name: l.registry,
        })
        .collect();

    let floor = file.floor.map(|name| layout.repo().join(name));
    let designer_bin = file.designer_mcp.as_deref().unwrap_or(designer_mcp_bin);
    let designer_command = vec![
        designer_bin.to_string(),
        "serve".to_string(),
        layout.root().display().to_string(),
    ];

    Ok(Resolved {
        reconciler: Reconciler { layers, floor },
        designer_command,
        db_path: layout.state().join("bump-watcher").join("state.db"),
        interval: Duration::from_secs(file.interval_secs.unwrap_or(900)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_config_uses_default_base_and_common_layers() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::new(root.path());
        let r = resolve(&layout, None, "designer-mcp").unwrap();
        let names: Vec<_> = r.reconciler.layers.iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base", "common"]);
        // Paths derive from the data root; closures are "<prefix>-<registry>".
        assert_eq!(r.reconciler.layers[0].registry_root, root.path().join("recipes/base"));
        assert_eq!(r.reconciler.layers[0].repo, root.path().join("repo/Base"));
        assert_eq!(r.reconciler.layers[0].closure, "abi-rebuilds-base");
        assert_eq!(r.db_path, root.path().join("state/bump-watcher/state.db"));
        assert_eq!(r.designer_command, vec!["designer-mcp", "serve", &root.path().display().to_string()]);
        assert_eq!(r.interval, Duration::from_secs(900));
    }

    #[test]
    fn explicit_config_overrides_layers_and_globals() {
        let root = tempfile::tempdir().unwrap();
        let cfg = root.path().join("bw.toml");
        std::fs::write(
            &cfg,
            "closure_prefix = \"abi\"\ninterval_secs = 120\nfloor = \"Buildroot-1.5\"\n\
             designer_mcp = \"/opt/designer-mcp\"\n\
             [[layer]]\nregistry = \"base\"\nrepo = \"Base\"\n\
             [[layer]]\nregistry = \"common\"\nrepo = \"Common\"\nclosure = \"custom\"\n",
        )
        .unwrap();
        let layout = Layout::new(root.path());
        let r = resolve(&layout, Some(&cfg), "fallback").unwrap();
        assert_eq!(r.interval, Duration::from_secs(120));
        assert_eq!(r.reconciler.floor, Some(root.path().join("repo/Buildroot-1.5")));
        assert_eq!(r.designer_command[0], "/opt/designer-mcp");
        assert_eq!(r.reconciler.layers[0].closure, "abi-base"); // prefix applied
        assert_eq!(r.reconciler.layers[1].closure, "custom"); // explicit override
    }
}
