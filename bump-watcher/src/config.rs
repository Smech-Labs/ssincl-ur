//! `watch` configuration: a few globals plus, by default, the set of
//! layers *discovered* from the dispatcher's active registries -- so the
//! watcher reconciles whatever repos the build is currently publishing
//! into, not a list frozen in this file. Every filesystem path derives
//! from the data root. The whole file is optional.
//!
//! ```toml
//! # <data-root>/config/bump-watcher.toml
//! interval_secs   = 900
//! floor           = "Buildroot-1.5"  # optional repo name under <root>/repo/
//! designer_mcp    = "/abs/path/designer-mcp"  # optional; default: sibling of this exe
//! dispatch_config = "/abs/dispatch.toml"      # optional; default <root>/config/dispatch.toml
//! ```
//!
//! With no `[[layer]]` entries (the default), the layers come from
//! `dispatch.toml`: every release-mode registry becomes a layer whose
//! canonical recipe root is the registry's `local_path`, whose provider
//! repo is the registry's primary realizing stage repo root, and whose
//! closure is the registry's topology `closure` (default `<name>-bumps`) --
//! the same per-target route the upstream/cve watchers use. Bootstrap
//! registries (Fedora-seed floors) are skipped -- their winners are not ours
//! to ABI-reconcile.
//!
//! An explicit `[[layer]]` list overrides discovery entirely, for an
//! operator who wants to pin or restrict the watched set:
//!
//! ```toml
//! [[layer]]
//! registry = "base"     # <root>/recipes/base  (+ redo registry name)
//! repo     = "Base"     # <root>/repo/Base
//! # closure = "base-bumps"   # optional; default "<registry>-bumps"
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use deploy_env::Layout;
use serde::Deserialize;

use crate::watch::Layer;

/// Fully-resolved `watch` inputs.
pub struct Resolved {
    pub layers: LayerSource,
    pub floor: Option<PathBuf>,
    pub designer_command: Vec<String>,
    pub db_path: PathBuf,
    pub interval: Duration,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    interval_secs: Option<u64>,
    floor: Option<String>,
    designer_mcp: Option<String>,
    dispatch_config: Option<String>,
    #[serde(default)]
    layer: Vec<LayerConfig>,
}

#[derive(Debug, Deserialize)]
struct LayerConfig {
    registry: String,
    repo: String,
    closure: Option<String>,
}

/// The slice of the dispatcher's `dispatch.toml` bump-watcher reads to
/// learn the active repo set. Only the fields it needs are declared;
/// serde ignores the rest, so dispatcher-config growth does not break us.
#[derive(Debug, Default, Deserialize)]
struct DispatchConfig {
    #[serde(default)]
    registries: Vec<DispatchRegistry>,
    #[serde(default)]
    stage_repos: Vec<DispatchStageRepo>,
}

#[derive(Debug, Deserialize)]
struct DispatchRegistry {
    name: String,
    local_path: PathBuf,
    #[serde(default = "default_release_mode")]
    default_mode: String,
    /// Mirrors dispatcher `RegistryConfig::closure`: the closure this
    /// registry's bumps route into. Absent -> the default `<name>-bumps`.
    #[serde(default)]
    closure: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DispatchStageRepo {
    root: PathBuf,
    /// The registry this repo converges. The registry -> repo mapping is
    /// repo-side (mirrors dispatcher's `StageRepoConfig::realizes`); the
    /// primary realizer is the watched output repo.
    #[serde(default)]
    realizes: Option<String>,
    #[serde(default)]
    primary: bool,
    /// Mirrors dispatcher `StageRepoConfig::watch_bump` (default true when
    /// absent). `false` excludes this repo from bump-watch reconciliation.
    #[serde(default = "default_true")]
    watch_bump: bool,
}

fn default_release_mode() -> String {
    "release".to_string()
}

fn default_true() -> bool {
    true
}

/// Resolve a path that may be absolute or state-root-relative (the
/// topology carries either) against the layout's state root.
fn anchor(root: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() { p.to_path_buf() } else { root.join(p) }
}

/// Discover the watched layers from the dispatcher's active registries.
/// Every release-mode registry becomes a layer; bootstrap registries
/// (Fedora-seed floors) are skipped. A registry with no primary realizing
/// stage repo is skipped with a note rather than erroring the whole sweep.
///
/// The source is the machine-written topology, not `/etc` -- registries and
/// stage repos live there because the layout API rewrites them at runtime.
fn discover_layers(path: &Path, root: &Path) -> Result<Discovery, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "read dispatcher config {}: {e}\n  \
             (no [[layer]] configured, so the watched repos come from the \
             topology; run `dispatch init` or add explicit [[layer]] entries)",
            path.display()
        )
    })?;
    let dispatch: DispatchConfig =
        toml::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;

    let mut layers = Vec::new();
    let mut skipped = Vec::new();
    for reg in &dispatch.registries {
        if reg.default_mode != "release" {
            continue;
        }
        let Some(sr) = dispatch
            .stage_repos
            .iter()
            .find(|s| s.primary && s.realizes.as_deref() == Some(reg.name.as_str()))
        else {
            skipped.push(format!(
                "registry {:?} has no primary realizing [[stage_repos]] -- skipped",
                reg.name
            ));
            continue;
        };
        if !sr.watch_bump {
            skipped.push(format!(
                "registry {:?} primary repo {} has watch_bump = false -- skipped",
                reg.name,
                sr.root.display()
            ));
            continue;
        }
        layers.push(Layer {
            registry_root: anchor(root, &reg.local_path),
            registry_name: reg.name.clone(),
            repo: anchor(root, &sr.root),
            // Per-target closure from the topology, defaulting to <name>-bumps
            // -- the same route upstream/cve bumps for this registry take.
            closure: reg.closure.clone().unwrap_or_else(|| format!("{}-bumps", reg.name)),
        });
    }
    Ok(Discovery { layers, skipped })
}

/// The watched layers of one pass, plus why each registry left out was.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Discovery {
    pub layers: Vec<Layer>,
    pub skipped: Vec<String>,
}

/// Where the watched layers come from. Topology discovery is re-read every
/// pass, so a registry or watch flag changed in the topology editor takes
/// effect without a restart, and an empty set idles instead of exiting.
pub enum LayerSource {
    Fixed(Vec<Layer>),
    Topology { path: PathBuf, root: PathBuf },
}

impl LayerSource {
    pub fn discover(&self) -> Result<Discovery, String> {
        match self {
            LayerSource::Fixed(layers) => Ok(Discovery {
                layers: layers.clone(),
                skipped: Vec::new(),
            }),
            LayerSource::Topology { path, root } => discover_layers(path, root),
        }
    }
}

/// The designer-mcp binary shipped alongside the executable at `exe`
/// (`<exe-dir>/designer-mcp`), so a `cargo run` / deployed layout finds it
/// without configuration. Overridable via the config's `designer_mcp`.
pub fn designer_mcp_beside(exe: Option<&Path>) -> String {
    exe.and_then(|p| p.parent().map(|d| d.join("designer-mcp")))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "designer-mcp".to_string())
}

/// Resolve `watch` config from the layout's `bump-watcher.toml`; a missing
/// file uses built-in defaults. `designer_mcp_bin` is the fallback
/// designer-mcp binary used when the config does not name one.
pub fn resolve(layout: &Layout, designer_mcp_bin: &str) -> Result<Resolved, String> {
    let path = layout.config_file("bump-watcher.toml");
    let file: FileConfig = match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text)
            .map_err(|e| format!("parse {}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileConfig::default(),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };

    let layers = if file.layer.is_empty() {
        LayerSource::Topology {
            path: file
                .dispatch_config
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| layout.topology()),
            root: layout.statedir(),
        }
    } else {
        LayerSource::Fixed(file.layer
            .into_iter()
            .map(|l| Layer {
                registry_root: layout.recipes().join(&l.registry),
                repo: layout.repos().join(&l.repo),
                // Default to the per-target <name>-bumps, matching discovery
                // and the other watchers; an explicit `closure` still wins.
                closure: l.closure.unwrap_or_else(|| format!("{}-bumps", l.registry)),
                registry_name: l.registry,
            })
            .collect())
    };

    let floor = file.floor.map(|name| layout.repos().join(name));
    let designer_bin = file.designer_mcp.as_deref().unwrap_or(designer_mcp_bin);
    // designer-mcp takes no path: its tree is the deployment layout.
    let designer_command = vec![designer_bin.to_string(), "serve".to_string()];

    Ok(Resolved {
        layers,
        floor,
        designer_command,
        db_path: layout.state().join("bump-watcher").join("state.db"),
        interval: Duration::from_secs(file.interval_secs.unwrap_or(900)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers_of(r: &Resolved) -> Vec<Layer> {
        r.layers.discover().unwrap().layers
    }

    /// The topology path under a test root.
    fn topology_at(root: &Path) -> PathBuf {
        Layout::under(root).topology()
    }

    /// Write a minimal topology.toml with the given (registry-name,
    /// stage-repo-name, mode) rows; every stage repo roots at
    /// <state>/repo/<Titlecased-name-or-explicit>.
    fn write_dispatch(root: &Path, regs: &[(&str, &str, &str, &str)]) {
        let topology = topology_at(root);
        std::fs::create_dir_all(topology.parent().unwrap()).unwrap();
        let mut s = String::new();
        // State-root-relative paths on purpose: the topology carries either
        // form, and `anchor` resolving them is part of what this exercises.
        for (name, mode, _sr, _repo) in regs {
            s.push_str(&format!(
                "[[registries]]\nname = \"{name}\"\ngit_url = \"x\"\n\
                 local_path = \"recipes/{name}\"\n\
                 default_mode = \"{mode}\"\n\n"
            ));
        }
        for (name, _mode, sr, repo) in regs {
            s.push_str(&format!(
                "[[stage_repos]]\nname = \"{sr}\"\nroot = \"repo/{repo}\"\n\
                 trust_root_path = \"x\"\nrealizes = \"{name}\"\nprimary = true\n\n"
            ));
        }
        std::fs::write(&topology, s).unwrap();
    }

    #[test]
    fn no_layers_discovers_active_release_registries_from_dispatch() {
        let root = tempfile::tempdir().unwrap();
        write_dispatch(
            root.path(),
            &[
                ("base", "release", "base-stage", "Base"),
                ("common", "release", "common-stage", "Common"),
                ("bootstrap", "bootstrap", "stage0", "stage0"),
            ],
        );
        let layout = Layout::under(root.path());
        let r = resolve(&layout, "designer-mcp").unwrap();
        // Bootstrap registry skipped; release ones discovered in order.
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base", "common"]);
        assert_eq!(layers_of(&r)[0].registry_root, Layout::under(root.path()).statedir().join("recipes/base"));
        assert_eq!(layers_of(&r)[0].repo, Layout::under(root.path()).statedir().join("repo/Base"));
        assert_eq!(layers_of(&r)[0].closure, "base-bumps");
        assert_eq!(layers_of(&r)[1].repo, Layout::under(root.path()).statedir().join("repo/Common"));
        assert_eq!(r.db_path, Layout::under(root.path()).state().join("bump-watcher/state.db"));
        assert_eq!(r.designer_command, vec!["designer-mcp", "serve"]);
        assert_eq!(r.interval, Duration::from_secs(900));
    }

    #[test]
    fn no_layers_and_no_dispatch_config_errors_loud() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let r = resolve(&layout, "designer-mcp").unwrap();
        let e = r.layers.discover().unwrap_err();
        assert!(e.contains("topology.toml"), "{e}");
    }

    #[test]
    fn a_topology_with_every_registry_skipped_discovers_nothing_without_erroring() {
        let root = tempfile::tempdir().unwrap();
        write_dispatch(root.path(), &[("opensource", "release", "os", "Opensource")]);
        let topology = topology_at(root.path());
        let text = std::fs::read_to_string(&topology).unwrap();
        std::fs::write(&topology, format!("{text}watch_bump = false\n")).unwrap();
        let layout = Layout::under(root.path());
        let d = resolve(&layout, "designer-mcp").unwrap().layers.discover().unwrap();
        assert!(d.layers.is_empty());
        assert_eq!(d.skipped.len(), 1);
        assert!(d.skipped[0].contains("\"opensource\""), "{:?}", d.skipped);
        assert!(d.skipped[0].contains("watch_bump = false"), "{:?}", d.skipped);
    }

    #[test]
    fn discovery_rereads_the_topology_on_every_call() {
        let root = tempfile::tempdir().unwrap();
        write_dispatch(root.path(), &[("base", "release", "bs", "Base")]);
        let layout = Layout::under(root.path());
        let r = resolve(&layout, "designer-mcp").unwrap();
        assert_eq!(layers_of(&r).len(), 1);
        write_dispatch(
            root.path(),
            &[("base", "release", "bs", "Base"), ("opensource", "release", "os", "Opensource")],
        );
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base", "opensource"]);
    }

    #[test]
    fn discovery_skips_registry_with_unresolved_stage_repo() {
        let root = tempfile::tempdir().unwrap();
        write_dispatch(
            root.path(),
            &[
                ("base", "release", "base-stage", "Base"),
                ("orphan", "release", "missing-stage", "Orphan"),
            ],
        );
        // Drop the orphan's stage repo so it has no primary realizer.
        let cfg = topology_at(root.path());
        let text = std::fs::read_to_string(&cfg).unwrap();
        let text = text.replace(
            "[[stage_repos]]\nname = \"missing-stage\"\nroot = \"repo/Orphan\"\ntrust_root_path = \"x\"\nrealizes = \"orphan\"\nprimary = true\n\n",
            "",
        );
        std::fs::write(&cfg, text).unwrap();
        let layout = Layout::under(root.path());
        let r = resolve(&layout, "designer-mcp").unwrap();
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base"]);
    }

    #[test]
    fn discovery_skips_registry_whose_primary_repo_disables_watch_bump() {
        let root = tempfile::tempdir().unwrap();
        let topology = topology_at(root.path());
        std::fs::create_dir_all(topology.parent().unwrap()).unwrap();
        std::fs::write(
            &topology,
            "[[registries]]\nname = \"base\"\ngit_url = \"x\"\n\
             local_path = \"recipes/base\"\ndefault_mode = \"release\"\n\n\
             [[registries]]\nname = \"muted\"\ngit_url = \"x\"\n\
             local_path = \"recipes/muted\"\ndefault_mode = \"release\"\n\n\
             [[stage_repos]]\nname = \"bs\"\nroot = \"repo/Base\"\n\
             trust_root_path = \"x\"\nrealizes = \"base\"\nprimary = true\n\n\
             [[stage_repos]]\nname = \"ms\"\nroot = \"repo/Muted\"\n\
             trust_root_path = \"x\"\nrealizes = \"muted\"\nprimary = true\nwatch_bump = false\n",
        )
        .unwrap();
        let layout = Layout::under(root.path());
        let r = resolve(&layout, "designer-mcp").unwrap();
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base"], "watch_bump=false registry must be skipped");
    }

    #[test]
    fn explicit_dispatch_config_override_is_honored() {
        let root = tempfile::tempdir().unwrap();
        // Real dispatch.toml under config/ lists base; the override lists common.
        write_dispatch(root.path(), &[("base", "release", "base-stage", "Base")]);
        let alt = root.path().join("alt-dispatch.toml");
        std::fs::write(
            &alt,
            format!(
                "[[registries]]\nname = \"common\"\ngit_url = \"x\"\n\
                 local_path = \"{r}/recipes/common\"\n\
                 default_mode = \"release\"\n\n\
                 [[stage_repos]]\nname = \"cs\"\nroot = \"{r}/repo/Common\"\ntrust_root_path = \"x\"\nrealizes = \"common\"\nprimary = true\n",
                r = root.path().display()
            ),
        )
        .unwrap();
        let layout = Layout::under(root.path());
        let bw = layout.config_file("bump-watcher.toml");
        std::fs::create_dir_all(bw.parent().unwrap()).unwrap();
        std::fs::write(&bw, format!("dispatch_config = \"{}\"\n", alt.display())).unwrap();
        let r = resolve(&layout, "designer-mcp").unwrap();
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["common"]);
    }

    #[test]
    fn explicit_config_overrides_layers_and_globals() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let cfg = layout.config_file("bump-watcher.toml");
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &cfg,
            "closure_prefix = \"abi\"\ninterval_secs = 120\nfloor = \"Buildroot-1.5\"\n\
             designer_mcp = \"/opt/designer-mcp\"\n\
             [[layer]]\nregistry = \"base\"\nrepo = \"Base\"\n\
             [[layer]]\nregistry = \"common\"\nrepo = \"Common\"\nclosure = \"custom\"\n",
        )
        .unwrap();
        let r = resolve(&layout, "fallback").unwrap();
        assert_eq!(r.interval, Duration::from_secs(120));
        assert_eq!(r.floor, Some(Layout::under(root.path()).repos().join("Buildroot-1.5")));
        assert_eq!(r.designer_command[0], "/opt/designer-mcp");
        assert_eq!(layers_of(&r)[0].closure, "base-bumps"); // default <name>-bumps
        assert_eq!(layers_of(&r)[1].closure, "custom"); // explicit override
    }

    #[test]
    fn a_registry_without_default_mode_is_a_release_layer() {
        let root = tempfile::tempdir().unwrap();
        let topology = topology_at(root.path());
        std::fs::create_dir_all(topology.parent().unwrap()).unwrap();
        std::fs::write(
            &topology,
            "[[registries]]\nname = \"base\"\ngit_url = \"x\"\nlocal_path = \"recipes/base\"\n\n\
             [[stage_repos]]\nname = \"bs\"\nroot = \"repo/Base\"\n\
             trust_root_path = \"x\"\nrealizes = \"base\"\nprimary = true\n",
        )
        .unwrap();
        let r = resolve(&Layout::under(root.path()), "designer-mcp").unwrap();
        let names: Vec<_> = layers_of(&r).iter().map(|l| l.registry_name.clone()).collect();
        assert_eq!(names, vec!["base"]);
    }

    #[test]
    fn an_unreadable_config_file_is_an_error_not_the_defaults() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        std::fs::create_dir_all(layout.config_file("bump-watcher.toml")).unwrap();
        let e = resolve(&layout, "designer-mcp").err().expect("a directory is not a config file");
        assert!(e.starts_with("read ") && e.contains("bump-watcher.toml"), "{e}");
    }

    #[test]
    fn the_default_designer_mcp_is_the_executable_sibling() {
        let exe = Path::new("/usr/libexec/dispatcher/bump-watcher");
        assert_eq!(designer_mcp_beside(Some(exe)), "/usr/libexec/dispatcher/designer-mcp");
        assert_eq!(designer_mcp_beside(Some(Path::new("/"))), "designer-mcp");
        assert_eq!(designer_mcp_beside(None), "designer-mcp");
    }
}
