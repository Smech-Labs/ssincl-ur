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

use crate::topology::{StageRepo, Topology};

/// Axum state: the upstream views root + cache root, both derived from the
/// data dir at startup. Either may be `None` (this instance consumes no
/// federated base).
#[derive(Clone, Default)]
pub struct LocalFederation {
    pub upstream_root: Option<Arc<PathBuf>>,
    pub upstream_cache_root: Option<Arc<PathBuf>>,
    pub topology: Option<Arc<PathBuf>>,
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
    /// The base's configured local mirror dir. Empty for a view on disk that
    /// `dispatch.toml` no longer declares (a leftover from a removed repo).
    pub root: String,
    /// Why this base is not usable yet, when `synced` is false; empty
    /// otherwise. A configured base with no view at all used to be omitted
    /// from this list entirely -- the single state most in need of showing,
    /// since it looks complete in the topology and fails once an hour in the
    /// log. Now it appears with the reason.
    pub blocked: String,
    /// A sync running right now, first or later. A fresh install's first
    /// sync takes minutes and holds every build until it completes.
    pub syncing: Option<SyncingView>,
}

/// On-disk `.federation-sync` (mirror of dispatcher `base_sync`'s writer),
/// present at a view's root only while a sync runs.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncingView {
    pub started_at: String,
    pub timestamp_version: u64,
    pub done: u64,
    pub total: u64,
}

/// The dispatcher rewrites the marker every few seconds while it syncs, so
/// an older one was left behind by a sync that died (mirrors base_sync).
const SYNC_MARKER_STALE: std::time::Duration = std::time::Duration::from_secs(600);

fn read_syncing(dir: &Path) -> Option<SyncingView> {
    let marker = dir.join(".federation-sync");
    let age = std::fs::metadata(&marker).ok()?.modified().ok()?.elapsed().unwrap_or_default();
    if age >= SYNC_MARKER_STALE {
        return None;
    }
    serde_json::from_slice(&std::fs::read(&marker).ok()?).ok()
}

fn first_sync_running(s: &SyncingView) -> String {
    format!("first sync in progress ({}/{} manifests)", s.done, s.total)
}

/// One "floors on this base" relation, for the topology display.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Consumer {
    /// The stage repo that floors on this base (its `buildroot_repo` names it).
    pub floored_by: String,
    /// Relation kind (always "floor" -- a federated base is floors-only).
    pub role: String,
}

/// The names of every federated (url-bearing) stage repo declared in
/// `dispatch.toml`, sorted. Best-effort: an unreadable or unparseable config
/// yields an empty list. Shared by every view that colors a repo name by
/// whether it is a synced remote base rather than a local one.
pub fn federated_repo_names(topology: Option<&Path>) -> Vec<String> {
    let cfg = crate::topology::read(topology);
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
/// `topology` (the daemon's machine-written `topology.toml`) drives the
/// consume/floor relations shown per base.
pub fn load_view(
    upstream_root: Option<&Path>,
    upstream_cache_root: Option<&Path>,
    topology: Option<&Path>,
) -> FederationView {
    let cfg = crate::topology::read(topology);
    let mut bases = Vec::new();
    if let Some(root) = upstream_root {
        for dir in subdirs_sorted(root) {
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            bases.push(load_base(&dir, name, &cfg));
        }
    }
    // A base can be fully configured and have no view at all -- most obviously
    // when its operator-pinned trust anchor was never installed, since
    // base-sync reads that before it creates anything. Enumerating the
    // upstream-view dir alone renders such a base invisible here while the
    // topology shows it as an ordinary node, which is exactly backwards: it is
    // the one base that needs attention. Fold in every configured federated
    // repo the disk walk did not already produce.
    for s in cfg.stage_repos.iter().filter(|s| s.url.is_some()) {
        let dir = Path::new(&s.root);
        let root_synced = !s.root.is_empty() && dir.join(".federation-meta").is_file();
        if let Some(b) = bases.iter_mut().find(|b| b.name == s.name) {
            // A leftover legacy view must not hide the configured mirror's sync.
            if root_synced && !b.synced {
                *b = load_base(dir, s.name.clone(), &cfg);
            }
            continue;
        }
        // A federated view is repo-shaped and lives at the repo's own
        // topology `root` -- that is where base-sync writes
        // `.federation-meta`. The `upstream_root` walk above predates that
        // layout and finds nothing on a current deployment, so a fully
        // synced base read as "configured, never synced" while 10 GB of
        // verified mirror sat on disk. Read the view where it actually is.
        if root_synced {
            bases.push(load_base(dir, s.name.clone(), &cfg));
        } else {
            bases.push(unsynced_base(s, &cfg));
        }
    }
    bases.sort_by(|a, b| a.name.cmp(&b.name));
    FederationView {
        bases,
        cache: load_cache_stats(upstream_cache_root),
    }
}

/// Project a federated base that `dispatch.toml` declares but which has no
/// view on disk, with the most specific reason we can name locally.
fn unsynced_base(s: &StageRepo, cfg: &Topology) -> FederationBaseView {
    let anchor = Path::new(&s.trust_root_path);
    let syncing = if s.root.is_empty() { None } else { read_syncing(Path::new(&s.root)) };
    let blocked = if let Some(running) = &syncing {
        first_sync_running(running)
    } else if s.trust_root_path.is_empty() {
        "no trust_root_path configured".to_string()
    } else if !anchor.exists() {
        // Ordered first on purpose: base-sync reads the anchor before it
        // touches the filesystem, so a missing anchor is the reason even when
        // the mirror dir is also absent.
        format!("trust anchor not installed at {}", s.trust_root_path)
    } else if !s.root.is_empty() && !Path::new(&s.root).is_dir() {
        format!("no mirror at {} -- never synced", s.root)
    } else {
        "configured, never synced".to_string()
    };
    FederationBaseView {
        name: s.name.clone(),
        url: s.url.clone().unwrap_or_default(),
        trust_root_sha256: String::new(),
        timestamp_version: 0,
        synced_at: String::new(),
        packages: 0,
        synced: false,
        consumers: derive_consumers(&s.name, cfg),
        default_buildroot: is_scratch_floor(cfg, &s.name),
        root: s.root.clone(),
        blocked,
        syncing,
    }
}

/// The repos that floor on `base_name` -- the floors-only relation. A
/// federated base is consumed purely as a floor: a stage repo whose
/// `buildroot_repo` names this base floors on it. (The old overlay relation
/// keyed off the base realizing a registry, and the floor relation off a
/// registry-level `buildroot_repo`; a floors-only federated base realizes
/// nothing and registries carry no floor, so both are gone -- floor edges are
/// repo->repo now.)
fn derive_consumers(base_name: &str, cfg: &Topology) -> Vec<Consumer> {
    cfg.stage_repos
        .iter()
        .filter(|s| s.buildroot_repo.as_deref() == Some(base_name))
        .map(|s| Consumer {
            floored_by: s.name.clone(),
            role: "floor".to_string(),
        })
        .collect()
}

/// Prefer the per-repo `scratch_floor` flag; fall back to the legacy scalar
/// only when no repo carries the flag (a config predating the flag).
fn is_scratch_floor(cfg: &Topology, name: &str) -> bool {
    if cfg.stage_repos.iter().any(|s| s.scratch_floor) {
        cfg.stage_repos.iter().any(|s| s.name == name && s.scratch_floor)
    } else {
        cfg.scratch_buildroot_repo == name
    }
}

fn load_base(dir: &Path, name: String, cfg: &Topology) -> FederationBaseView {
    let (meta, meta_err) = match std::fs::read(dir.join(".federation-meta")) {
        Ok(b) => match serde_json::from_slice::<FederationMeta>(&b) {
            Ok(m) => (Some(m), None),
            Err(e) => (None, Some(format!(".federation-meta unparseable: {e}"))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(e) => (None, Some(format!(".federation-meta unreadable: {e}"))),
    };
    let synced = meta.is_some();
    let m = meta.unwrap_or_default();
    let consumers = derive_consumers(&name, cfg);
    let default_buildroot = is_scratch_floor(cfg, &name);
    let configured = cfg.stage_repos.iter().find(|s| s.name == name);
    let syncing = read_syncing(dir);
    // A view dir with no `.federation-meta` is a sync that never completed
    // (the marker is written last), not a healthy base.
    let blocked = match (synced, meta_err) {
        (true, _) => String::new(),
        (false, Some(e)) => e,
        (false, None) => match &syncing {
            Some(running) => first_sync_running(running),
            None => "mirror dir exists but no completed sync (.federation-meta absent)".to_string(),
        },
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
        root: configured.map(|s| s.root.clone()).unwrap_or_default(),
        blocked,
        syncing,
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
        std::fs::write(v.join("pkgs/bash/bin/5.2/1/x86_64/pkg-data"), b"x").unwrap();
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

    /// The state that wedged convergence on 2026-07-23: a base fully declared
    /// in dispatch.toml whose operator-pinned anchor was never installed, so
    /// base-sync never got far enough to create a view. Enumerating the
    /// upstream dir alone dropped it from this list entirely.
    #[test]
    fn configured_base_with_no_view_is_listed_with_its_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(&up).unwrap();
        let cfg_path = tmp.path().join("dispatch.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
                [[stage_repos]]
                name = "Buildroot-3.4"
                root = "{}/repos/Buildroot-3.4"
                url = "http://peer:8082/Buildroot-3.4/"
                trust_root_path = "{}/trust/buildroot-3.4.root.json"
                [[stage_repos]]
                name = "Base"
                buildroot_repo = "Buildroot-3.4"
                "#,
                tmp.path().display(),
                tmp.path().display(),
            ),
        )
        .unwrap();

        let view = load_view(Some(&up), None, Some(&cfg_path));
        assert_eq!(view.bases.len(), 1, "{:?}", view.bases);
        let b = &view.bases[0];
        assert_eq!(b.name, "Buildroot-3.4");
        assert!(!b.synced);
        assert_eq!(b.packages, 0);
        assert!(b.blocked.contains("trust anchor not installed"), "blocked = {}", b.blocked);
        // Still shows what floors on it -- that is the blast radius.
        assert_eq!(b.consumers.iter().map(|c| c.floored_by.as_str()).collect::<Vec<_>>(), ["Base"]);
    }

    #[test]
    fn an_unparseable_federation_meta_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Base/pkgs")).unwrap();
        std::fs::write(up.join("Base/.federation-meta"), b"{ nope").unwrap();
        let view = load_view(Some(&up), None, None);
        let b = &view.bases[0];
        assert!(!b.synced);
        assert!(b.blocked.contains("unparseable"), "blocked = {}", b.blocked);
    }

    #[test]
    fn an_unsynced_base_honours_the_scratch_floor_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("topology.toml");
        std::fs::write(
            &cfg_path,
            r#"
            [[stage_repos]]
            name = "Common"
            url = "http://peer:8082/Common/"
            scratch_floor = true
            "#,
        )
        .unwrap();
        let view = load_view(None, None, Some(&cfg_path));
        assert_eq!(view.bases.len(), 1);
        assert!(!view.bases[0].synced);
        assert!(view.bases[0].default_buildroot);
    }

    #[test]
    fn a_stale_legacy_view_does_not_shadow_the_synced_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Base/pkgs")).unwrap();
        let mirror = tmp.path().join("repos/Sandcastle/Base");
        std::fs::create_dir_all(mirror.join("pkgs")).unwrap();
        std::fs::write(
            mirror.join(".federation-meta"),
            br#"{"url":"http://peer/Base/","timestamp_version":7}"#,
        )
        .unwrap();
        let cfg_path = tmp.path().join("topology.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[[stage_repos]]\nname = \"Base\"\nroot = \"{}\"\nurl = \"http://peer/Base/\"\n",
                mirror.display()
            ),
        )
        .unwrap();
        let view = load_view(Some(&up), None, Some(&cfg_path));
        assert_eq!(view.bases.len(), 1, "{:?}", view.bases);
        let b = &view.bases[0];
        assert_eq!(b.name, "Base");
        assert!(b.synced, "blocked = {}", b.blocked);
        assert_eq!(b.timestamp_version, 7);
        assert_eq!(b.root, mirror.display().to_string());
    }

    #[test]
    fn a_synced_legacy_view_is_kept_over_an_unsynced_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Base/pkgs")).unwrap();
        std::fs::write(
            up.join("Base/.federation-meta"),
            br#"{"url":"http://peer/Base/","timestamp_version":3}"#,
        )
        .unwrap();
        let cfg_path = tmp.path().join("topology.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[[stage_repos]]\nname = \"Base\"\nroot = \"{}\"\nurl = \"http://peer/Base/\"\n",
                tmp.path().join("repos/Base").display()
            ),
        )
        .unwrap();
        let view = load_view(Some(&up), None, Some(&cfg_path));
        assert_eq!(view.bases.len(), 1, "{:?}", view.bases);
        assert!(view.bases[0].synced, "blocked = {}", view.bases[0].blocked);
        assert_eq!(view.bases[0].timestamp_version, 3);
    }

    #[test]
    fn an_unsynced_mirror_does_not_replace_a_legacy_view_mid_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Base/pkgs")).unwrap();
        std::fs::write(
            up.join("Base/.federation-sync"),
            br#"{"started_at":"t","timestamp_version":4,"done":1,"total":2}"#,
        )
        .unwrap();
        let cfg_path = tmp.path().join("topology.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[[stage_repos]]\nname = \"Base\"\nroot = \"{}\"\nurl = \"http://peer/Base/\"\n",
                tmp.path().join("repos/Base").display()
            ),
        )
        .unwrap();
        let view = load_view(Some(&up), None, Some(&cfg_path));
        assert_eq!(view.bases[0].blocked, "first sync in progress (1/2 manifests)");
    }

    #[test]
    fn an_anchored_base_with_no_root_is_configured_never_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let anchor = tmp.path().join("b.root.json");
        std::fs::write(&anchor, b"{}").unwrap();
        let cfg_path = tmp.path().join("topology.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[[stage_repos]]\nname = \"B\"\nurl = \"http://peer/B/\"\ntrust_root_path = \"{}\"\n",
                anchor.display()
            ),
        )
        .unwrap();
        let view = load_view(None, None, Some(&cfg_path));
        assert_eq!(view.bases[0].blocked, "configured, never synced");
    }

    #[test]
    fn the_scratch_floor_flag_wins_over_the_legacy_scalar() {
        let flagged: Topology = toml::from_str(
            r#"
            scratch_buildroot_repo = "Base"
            [[stage_repos]]
            name = "Base"
            [[stage_repos]]
            name = "Common"
            scratch_floor = true
            "#,
        )
        .unwrap();
        assert!(is_scratch_floor(&flagged, "Common"));
        assert!(!is_scratch_floor(&flagged, "Base"));
        let legacy: Topology = toml::from_str(
            r#"
            scratch_buildroot_repo = "Base"
            [[stage_repos]]
            name = "Base"
            [[stage_repos]]
            name = "Common"
            "#,
        )
        .unwrap();
        assert!(is_scratch_floor(&legacy, "Base"));
        assert!(!is_scratch_floor(&legacy, "Common"));
    }

    #[test]
    fn an_unreadable_federation_meta_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Base/.federation-meta")).unwrap();
        let view = load_view(Some(&up), None, None);
        let b = &view.bases[0];
        assert!(!b.synced);
        assert!(b.blocked.contains("unreadable"), "blocked = {}", b.blocked);
    }

    /// With the anchor present the reason has to move on, or it would just be
    /// a constant string dressed up as a diagnosis.
    #[test]
    fn configured_base_with_anchor_but_no_mirror_names_the_missing_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(&up).unwrap();
        let anchor = tmp.path().join("trust/b34.root.json");
        std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
        std::fs::write(&anchor, b"{}").unwrap();
        let cfg_path = tmp.path().join("dispatch.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
                [[stage_repos]]
                name = "Buildroot-3.4"
                root = "{}/repos/Buildroot-3.4"
                url = "http://peer:8082/Buildroot-3.4/"
                trust_root_path = "{}"
                "#,
                tmp.path().display(),
                anchor.display(),
            ),
        )
        .unwrap();

        let view = load_view(Some(&up), None, Some(&cfg_path));
        let b = &view.bases[0];
        assert!(b.blocked.contains("never synced"), "blocked = {}", b.blocked);
        assert!(b.blocked.contains("repos/Buildroot-3.4"), "blocked = {}", b.blocked);
    }

    /// A view dir whose sync never completed (the marker is written last) is
    /// not health either.
    #[test]
    fn view_without_a_completed_sync_is_blocked_not_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Half/pkgs")).unwrap();

        let view = load_view(Some(&up), None, None);
        assert_eq!(view.bases.len(), 1);
        assert!(!view.bases[0].synced);
        assert!(view.bases[0].blocked.contains(".federation-meta"), "{}", view.bases[0].blocked);
    }

    #[test]
    fn a_view_mid_first_sync_says_how_far_it_is() {
        let tmp = tempfile::tempdir().unwrap();
        let up = tmp.path().join("upstream");
        std::fs::create_dir_all(up.join("Half/pkgs")).unwrap();
        std::fs::write(
            up.join("Half/.federation-sync"),
            br#"{"started_at":"t","timestamp_version":4,"done":12,"total":340}"#,
        )
        .unwrap();

        let view = load_view(Some(&up), None, None);
        let b = &view.bases[0];
        assert!(!b.synced);
        assert_eq!(b.blocked, "first sync in progress (12/340 manifests)");
        assert_eq!(
            b.syncing,
            Some(SyncingView { started_at: "t".into(), timestamp_version: 4, done: 12, total: 340 })
        );
    }

    #[test]
    fn empty_when_no_upstream_dir() {
        let view = load_view(None, None, None);
        assert!(view.bases.is_empty());
        assert_eq!(view.cache.blobs, 0);
    }

    #[test]
    fn derive_consumers_lists_repos_that_floor_on_the_base() {
        let cfg: Topology = toml::from_str(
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
