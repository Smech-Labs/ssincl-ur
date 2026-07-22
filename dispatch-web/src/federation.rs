//! `GET /local/federation`: the federated bases this instance consumes.
//!
//! The dispatcher mirrors remote signed release repos -- the federated
//! bases (`Buildroot-N.5` / `Base` / `Common` from a peer) -- into
//! per-upstream views under `<data-dir>/state/upstream/<name>/`, backed by
//! the content-addressed `upstream-cache/`. Each view carries a
//! `.federation-meta` (written by dispatcher `base-sync`) describing its
//! upstream URL, pinned trust root, signed version, and sync time. This
//! endpoint reads those views + the cache -- purely local, no dispatcher
//! round-trip -- and projects them for the topology SPA's "federation"
//! subtab. Distinct from `/local/upstreams` (the upstream-watcher's
//! package-source health).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Axum state: the upstream views root + cache root, both derived from the
/// data dir at startup. Either may be `None` (this instance consumes no
/// federated base).
#[derive(Clone, Default)]
pub struct LocalFederation {
    pub upstream_root: Option<Arc<PathBuf>>,
    pub upstream_cache_root: Option<Arc<PathBuf>>,
    pub dispatch_config: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FederationView {
    /// One per federated base view, name-sorted.
    pub bases: Vec<FederationBaseView>,
    pub cache: CacheStatsView,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FederationBaseView {
    pub name: String,
    /// Upstream URL (from `.federation-meta`); empty if the marker is absent.
    pub url: String,
    /// sha256 of the pinned upstream `1.root.json` trust anchor; empty if absent.
    pub trust_root_sha256: String,
    /// Upstream signed `timestamp.json` version this view is synced at; 0 if absent.
    pub timestamp_version: u64,
    /// RFC3339 time of the last successful sync; empty if absent.
    pub synced_at: String,
    /// Count of `pkg-meta` manifests in the view's `pkgs/` tree.
    pub packages: u64,
    /// True when the view carries a `.federation-meta` (a completed sync).
    pub synced: bool,
    /// How this base ties into the build topology: the registries that
    /// floor their builds on it and the stage repo each produces. Empty
    /// when nothing in `dispatch.toml` consumes it (synced but idle).
    pub consumers: Vec<Consumer>,
    /// True when this base is the daemon's `scratch_buildroot_repo` -- the
    /// floor for scratch / designer builds that name no buildroot.
    pub default_buildroot: bool,
}

/// One "floors on this base" relation, for the topology display.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Consumer {
    /// The recipe registry whose builds floor on this base.
    pub registry: String,
    /// The stage repo those builds publish into (the registry's primary
    /// realizing repo), or empty if none is declared.
    pub output_stage: String,
    /// Relation kind (currently always "floor").
    pub role: String,
}

/// Lightweight `dispatch.toml` shape -- only the fields needed to derive
/// consume/floor relations. Unknown fields are ignored.
#[derive(Debug, Default, Deserialize)]
struct DispatchTomlLite {
    #[serde(default, alias = "default_buildroot_repo")]
    scratch_buildroot_repo: String,
    #[serde(default)]
    registries: Vec<RegistryLite>,
    #[serde(default)]
    stage_repos: Vec<StageRepoLite>,
}

#[derive(Debug, Deserialize)]
struct RegistryLite {
    name: String,
    #[serde(default)]
    buildroot_repo: Option<String>,
    /// Registries whose published repos this one layers as overlays.
    #[serde(default)]
    consumes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StageRepoLite {
    name: String,
    #[serde(default)]
    realizes: Option<String>,
    #[serde(default)]
    primary: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CacheStatsView {
    /// Distinct content-addressed blobs in the upstream cache.
    pub blobs: u64,
    /// Total bytes across the cache. Views hardlink into it, so this is the
    /// true footprint -- counted once regardless of how many views share a blob.
    pub bytes: u64,
}

/// On-disk `.federation-meta` (mirror of dispatcher `base_sync`'s writer).
#[derive(Debug, Default, Deserialize)]
struct FederationMeta {
    #[serde(default)]
    url: String,
    #[serde(default)]
    trust_root_sha256: String,
    #[serde(default)]
    timestamp_version: u64,
    #[serde(default)]
    synced_at: String,
}

/// Project the federated-base views + cache stats. Pure local reads.
/// `dispatch_config` (the daemon's `dispatch.toml`, best-effort) drives the
/// consume/floor relations shown per base.
pub fn load_view(
    upstream_root: Option<&Path>,
    upstream_cache_root: Option<&Path>,
    dispatch_config: Option<&Path>,
) -> FederationView {
    let cfg = dispatch_config
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str::<DispatchTomlLite>(&t).ok())
        .unwrap_or_default();
    let mut bases = Vec::new();
    if let Some(root) = upstream_root {
        for dir in subdirs_sorted(root) {
            bases.push(load_base(&dir, &cfg));
        }
    }
    FederationView {
        bases,
        cache: load_cache_stats(upstream_cache_root),
    }
}

/// How `base_name` ties into the build topology:
///  - `floor`: a registry whose effective buildroot repo IS this base.
///  - `overlay`: a registry that (transitively) `consumes` the registry this
///    base realizes, so this base's packages layer above that build's floor.
fn derive_consumers(base_name: &str, cfg: &DispatchTomlLite) -> Vec<Consumer> {
    let mut out = Vec::new();
    // Floor relations: a registry that EXPLICITLY floors on this base. The
    // implicit "everything defaults to scratch_buildroot_repo" case is shown
    // by the `default_buildroot` flag instead, so consumable-only stub
    // registries (no buildroot_repo, no builds) don't add noise here.
    for reg in &cfg.registries {
        if reg.buildroot_repo.as_deref() == Some(base_name) {
            out.push(Consumer {
                registry: reg.name.clone(),
                output_stage: primary_stage_of(&reg.name, cfg),
                role: "floor".to_string(),
            });
        }
    }
    // Overlay relations: base_name's stage repo realizes a registry; any
    // registry that transitively consumes that registry overlays this base.
    if let Some(realized) = cfg
        .stage_repos
        .iter()
        .find(|s| s.name == base_name)
        .and_then(|s| s.realizes.clone())
    {
        for reg in &cfg.registries {
            if reg.name != realized && registry_reaches(&reg.name, &realized, &cfg.registries) {
                out.push(Consumer {
                    registry: reg.name.clone(),
                    output_stage: primary_stage_of(&reg.name, cfg),
                    role: "overlay".to_string(),
                });
            }
        }
    }
    out
}

/// The primary realizing stage repo of `registry` (its build output), or "".
fn primary_stage_of(registry: &str, cfg: &DispatchTomlLite) -> String {
    cfg.stage_repos
        .iter()
        .find(|s| s.primary && s.realizes.as_deref() == Some(registry))
        .map(|s| s.name.clone())
        .unwrap_or_default()
}

/// Does `from` reach `target` by following `consumes` edges (DFS)?
fn registry_reaches(from: &str, target: &str, registries: &[RegistryLite]) -> bool {
    let mut stack = vec![from.to_string()];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        let Some(reg) = registries.iter().find(|r| r.name == cur) else {
            continue;
        };
        for c in &reg.consumes {
            if c == target {
                return true;
            }
            stack.push(c.clone());
        }
    }
    false
}

fn load_base(dir: &Path, cfg: &DispatchTomlLite) -> FederationBaseView {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let meta = std::fs::read(dir.join(".federation-meta"))
        .ok()
        .and_then(|b| serde_json::from_slice::<FederationMeta>(&b).ok());
    let synced = meta.is_some();
    let m = meta.unwrap_or_default();
    let consumers = derive_consumers(&name, cfg);
    let default_buildroot = cfg.scratch_buildroot_repo == name;
    FederationBaseView {
        name,
        url: m.url,
        trust_root_sha256: m.trust_root_sha256,
        timestamp_version: m.timestamp_version,
        synced_at: m.synced_at,
        packages: count_pkg_metas(&dir.join("pkgs")),
        synced,
        consumers,
        default_buildroot,
    }
}

/// Count `pkg-meta` files anywhere under `pkgs/` (subpkg paths are
/// variable-depth). Dep-free recursive walk.
fn count_pkg_metas(pkgs: &Path) -> u64 {
    fn walk(dir: &Path, n: &mut u64) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => walk(&e.path(), n),
                Ok(_) if e.file_name() == "pkg-meta" => *n += 1,
                _ => {}
            }
        }
    }
    let mut n = 0;
    walk(pkgs, &mut n);
    n
}

fn load_cache_stats(cache_root: Option<&Path>) -> CacheStatsView {
    let mut blobs = 0u64;
    let mut bytes = 0u64;
    if let Some(root) = cache_root {
        // Content-addressed 2-level shard tree: <ab>/<cd>/<sha>.
        for ab in subdirs(root) {
            for cd in subdirs(&ab) {
                let Ok(rd) = std::fs::read_dir(&cd) else { continue };
                for e in rd.flatten() {
                    if let Ok(m) = e.metadata() {
                        if m.is_file() {
                            blobs += 1;
                            bytes += m.len();
                        }
                    }
                }
            }
        }
    }
    CacheStatsView { blobs, bytes }
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                out.push(e.path());
            }
        }
    }
    out
}

fn subdirs_sorted(dir: &Path) -> Vec<PathBuf> {
    let mut v = subdirs(dir);
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_views_and_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        let cache = tmp.path().join("upstream-cache");
        // One view with a meta + two pkg-metas.
        let v = up.join("Buildroot-2.5");
        std::fs::create_dir_all(v.join("pkgs/bash/bin/5.2/1/x86_64")).unwrap();
        std::fs::write(v.join("pkgs/bash/bin/5.2/1/x86_64/pkg-meta"), b"x").unwrap();
        std::fs::create_dir_all(v.join("pkgs/acl/lang/en\\x40boldquot/2/3/noarch")).unwrap();
        std::fs::write(
            v.join("pkgs/acl/lang/en\\x40boldquot/2/3/noarch/pkg-meta"),
            b"y",
        )
        .unwrap();
        std::fs::write(
            v.join(".federation-meta"),
            br#"{"url":"http://peer:8082/Buildroot-2.5/","trust_root_sha256":"ab","timestamp_version":133,"synced_at":"2026-07-12T00:00:00Z"}"#,
        )
        .unwrap();
        // One cache blob.
        std::fs::create_dir_all(cache.join("ab/cd")).unwrap();
        std::fs::write(cache.join("ab/cd/abcd0000"), b"zzzz").unwrap();

        let view = load_view(Some(&up), Some(&cache), None);
        assert_eq!(view.bases.len(), 1);
        let b = &view.bases[0];
        assert_eq!(b.name, "Buildroot-2.5");
        assert_eq!(b.url, "http://peer:8082/Buildroot-2.5/");
        assert_eq!(b.timestamp_version, 133);
        assert_eq!(b.packages, 2);
        assert!(b.synced);
        assert_eq!(view.cache.blobs, 1);
        assert_eq!(view.cache.bytes, 4);
    }

    #[test]
    fn empty_when_no_upstream_dir() {
        let view = load_view(None, None, None);
        assert!(view.bases.is_empty());
        assert_eq!(view.cache.blobs, 0);
    }
}
