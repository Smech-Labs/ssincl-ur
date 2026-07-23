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
    /// True when this base is the scratch floor -- the floor for scratch /
    /// designer builds that name no buildroot. Read from the per-repo
    /// `scratch_floor` flag, or the legacy `scratch_buildroot_repo` scalar when
    /// no repo carries the flag.
    pub default_buildroot: bool,
}

/// One "floors on this base" relation, for the topology display.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Consumer {
    /// The stage repo that floors on this base (its `buildroot_repo` names it).
    pub floored_by: String,
    /// Relation kind (always "floor" -- a federated base is floors-only).
    pub role: String,
}

/// Lightweight `dispatch.toml` shape -- only the fields needed to derive the
/// floor relations. Unknown fields (registries, etc.) are ignored.
#[derive(Debug, Default, Deserialize)]
struct DispatchTomlLite {
    #[serde(default, alias = "default_buildroot_repo")]
    scratch_buildroot_repo: String,
    #[serde(default)]
    stage_repos: Vec<StageRepoLite>,
}

#[derive(Debug, Deserialize)]
struct StageRepoLite {
    name: String,
    #[serde(default)]
    buildroot_repo: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    scratch_floor: bool,
}

/// The names of every federated (url-bearing) stage repo declared in
/// `dispatch.toml`, sorted. Best-effort: an unreadable or unparseable config
/// yields an empty list. Shared by every view that colors a repo name by
/// whether it is a synced remote base rather than a local one.
pub fn federated_repo_names(dispatch_config: Option<&Path>) -> Vec<String> {
    let cfg = dispatch_config
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str::<DispatchTomlLite>(&t).ok())
        .unwrap_or_default();
    let mut names: Vec<String> = cfg
        .stage_repos
        .into_iter()
        .filter(|s| s.url.is_some())
        .map(|s| s.name)
        .collect();
    names.sort();
    names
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

/// The repos that floor on `base_name` -- the floors-only relation. A
/// federated base is consumed purely as a floor: a stage repo whose
/// `buildroot_repo` names this base floors on it. (The old overlay relation
/// keyed off the base realizing a registry, and the floor relation off a
/// registry-level `buildroot_repo`; a floors-only federated base realizes
/// nothing and registries carry no floor, so both are gone -- floor edges are
/// repo->repo now.)
fn derive_consumers(base_name: &str, cfg: &DispatchTomlLite) -> Vec<Consumer> {
    cfg.stage_repos
        .iter()
        .filter(|s| s.buildroot_repo.as_deref() == Some(base_name))
        .map(|s| Consumer {
            floored_by: s.name.clone(),
            role: "floor".to_string(),
        })
        .collect()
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
    // Prefer the per-repo `scratch_floor` flag; fall back to the legacy scalar
    // only when no repo carries the flag (a config predating the flag).
    let default_buildroot = if cfg.stage_repos.iter().any(|s| s.scratch_floor) {
        cfg.stage_repos.iter().any(|s| s.name == name && s.scratch_floor)
    } else {
        cfg.scratch_buildroot_repo == name
    };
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

    #[test]
    fn derive_consumers_lists_repos_that_floor_on_the_base() {
        let cfg: DispatchTomlLite = toml::from_str(
            r#"
            [[stage_repos]]
            name = "Base"
            buildroot_repo = "Buildroot-2.5"
            [[stage_repos]]
            name = "Common"
            buildroot_repo = "Base"
            [[stage_repos]]
            name = "stage-dev"
            buildroot_repo = "Common"
            "#,
        )
        .unwrap();
        // Base floors on Buildroot-2.5; nothing else does.
        let c = derive_consumers("Buildroot-2.5", &cfg);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].floored_by, "Base");
        assert_eq!(c[0].role, "floor");
        // Common floors on Base.
        let c = derive_consumers("Base", &cfg);
        assert_eq!(c.iter().map(|x| x.floored_by.as_str()).collect::<Vec<_>>(), ["Common"]);
        // A base nothing floors on has no consumers.
        assert!(derive_consumers("stage-dev", &cfg).is_empty());
    }

    #[test]
    fn federated_repo_names_lists_url_bearing_repos_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("dispatch.toml");
        std::fs::write(
            &cfg,
            r#"
            [[stage_repos]]
            name = "Common"
            url = "http://peer:8082/Common/"
            [[stage_repos]]
            name = "Base"
            url = "http://peer:8082/Base/"
            [[stage_repos]]
            name = "stage-dev"
            "#,
        )
        .unwrap();
        // Only the url-bearing repos, sorted; the local stage-dev is excluded.
        assert_eq!(federated_repo_names(Some(&cfg)), vec!["Base", "Common"]);
        // No config -> empty, not a panic.
        assert!(federated_repo_names(None).is_empty());
    }
}
