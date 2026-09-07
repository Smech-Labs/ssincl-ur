//! Trivial-startup mode: `dispatch-web serve <data-dir>` derives
//! everything else from a dispatcher data tree.
//!
//! Layout the dev tree (and the production shape) commits to:
//!
//! ```text
//! <data-dir>/state/api.sock            -- dispatcher UDS
//! <data-dir>/keys/viewer.token         -- pre-minted Viewer-role token (preferred)
//! <data-dir>/keys/auth.seed            -- auth seed, written by `dispatch init`
//! <data-dir>/keys/auth-dev.seed.hex    -- dev auth seed
//! ```
//!
//! Token resolution priority:
//!   1. `<data-dir>/keys/viewer.token`     -- read as-is, no mint.
//!   2. `<data-dir>/keys/auth.seed` or
//!      `<data-dir>/keys/auth-dev.seed.hex` -- mint a fresh Viewer
//!      token in-process, exp 1h.
//!   3. None                               -- start without a token;
//!      stderr warning.

use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::Error;

/// Resolved view of what `dispatch-web serve <data-dir>` should
/// run with. Carries the token inline (not via a file path) so the
/// in-process mint case doesn't need a tempfile.
#[derive(Debug)]
pub struct ResolvedDataDir {
    pub config: Config,
    pub viewer_token: Option<crate::mint::ViewerToken>,
    /// Human-readable note for the startup banner -- mode + path
    /// (or in-process mint).
    pub token_source: TokenSource,
    /// On-disk catalog root, if `<data-dir>/catalog/catalog.toml`
    /// exists. The `GET /local/catalog` endpoint validates and
    /// renders this path.
    pub catalog_root: Option<PathBuf>,
    /// Owner public key for catalog signature verification, if
    /// present at `<data-dir>/keys/owner.pub.hex` or the dev
    /// fallback `<data-dir>/keys/owner-dev.pub.hex`.
    pub owner_key_path: Option<PathBuf>,
    /// Designer journal under the conventional location
    /// `<data-dir>/designer/journal.sqlite`. The
    /// `--designer-dir` flag overrides this in main.rs.
    pub designer_journal_path: Option<PathBuf>,
    /// Blessed native bases at `<data-dir>/config/blessed-bases.list`.
    /// Always set in data-dir mode: the file appears at the first bless,
    /// and an absent one reads as "nothing blessed yet".
    pub blessed_bases_path: PathBuf,
    /// designer-api Unix socket under the conventional location
    /// `<data-dir>/state/designer-api.sock`. Always set (the route
    /// is mounted unconditionally); a 502 surfaces if designer-api
    /// is not running, matching the dispatcher proxy.
    pub designer_api_socket: PathBuf,
    /// license-api Unix socket under the conventional location
    /// `<data-dir>/state/license-api.sock`. Always set (the route is
    /// mounted unconditionally); a 502 surfaces if license-api is not
    /// running, same as designer-api.
    pub license_api_socket: PathBuf,
    /// cve-api Unix socket under the conventional location
    /// `<data-dir>/state/cve-api.sock`. Always set (the route is mounted
    /// unconditionally); a 502 surfaces if cve-api is not running, same as
    /// license-api.
    pub cve_api_socket: PathBuf,
    /// malware-api socket at `<root>/state/malware-api.sock` -- the
    /// fourth ingest criterion's review surface.
    pub malware_api_socket: PathBuf,
    /// Stage repo TUF metadata dir for the legacy single-repo trust /
    /// packages pins: `Base` (the published distribution) if populated,
    /// else the first name-sorted repo under `<data-dir>/repos/` carrying
    /// TUF metadata. The `--stage-repo` flag overrides this in main.rs
    /// (it points at the stage repo root, and `metadata/` is appended).
    pub stage_repo_metadata_dir: Option<PathBuf>,
    /// Scratch-publish root under the conventional location
    /// `<data-dir>/repos/scratch/`. Designer / scratch dispatches
    /// drop per-attempt pkg-meta files into
    /// `<scratch_root>/<job-id>/pkgs/...`. `None` if the directory
    /// does not exist (no scratch attempts have been published
    /// against this data tree). The `--scratch-root` flag in
    /// main.rs overrides this.
    pub scratch_root: Option<PathBuf>,
    /// Per-closure store parent: `<data-dir>/designer/closures/`. A
    /// designer closure member's build publishes into
    /// `<closures_root>/<closure>/store/pkgs/...` (keyed by N-V-R, not
    /// job-id), so the per-job `scratch_root` never sees it. The
    /// `/contents` endpoint scans here as a fallback when a scratch
    /// job's per-job dir has no pkg-meta. `None` if the directory is
    /// absent (no closures created against this data tree).
    pub closures_root: Option<PathBuf>,
    /// Parent of every per-repo directory:
    /// `<data-dir>/repos/`. Each immediate child carrying a
    /// `metadata/targets.json` is a stage / release repo and shows
    /// up in `/local/repos`. `None` if `<data-dir>/repos/` is
    /// absent. Independent of the single-repo
    /// `stage_repo_metadata_dir` pin (which `--stage-repo` can
    /// override); the multi-repo enumeration runs off `repo_root`.
    pub repo_root: Option<PathBuf>,
    /// repo-search FTS5 index under the conventional location
    /// `<data-dir>/state/search.sqlite`, written by the dispatcher. `None`
    /// if the file is absent (the dispatcher has not built the index against
    /// this data tree yet); the `/local/search` endpoint then returns 404.
    pub search_db_path: Option<PathBuf>,
    /// Dispatcher orchestrator DB at the conventional location
    /// `<data-dir>/state/orchestrator.db`. `None` if the file is absent (no
    /// dispatcher has run against this data tree yet); the `/local/tests`
    /// endpoint then returns 404.
    pub orchestrator_db_path: Option<PathBuf>,
    /// Federated-upstream views the daemon maintains under
    /// `<data-dir>/state/upstream/` (one repo-shaped dir per remote base).
    /// Drives the `GET /local/federation` topology subtab. `None` if the
    /// directory is absent (this instance consumes no federated base).
    pub upstream_root: Option<PathBuf>,
    /// The content-addressed upstream blob cache at
    /// `<data-dir>/state/upstream-cache/`, which the views hardlink into.
    /// `None` if absent.
    pub upstream_cache_root: Option<PathBuf>,
    /// The daemon's `<data-dir>/config/dispatch.toml`. Read (best-effort,
    /// lightly) by `/local/federation` to derive which registry floors on
    /// each federated base and which stage repo it produces -- the
    /// consume/floor relations the topology shows. `None` if absent.
    pub topology_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    File(PathBuf),
    Minted { seed_path: PathBuf },
    None,
}

/// In-process viewer-token lifetime when dispatch-web mints its
/// own from `auth.seed` / `auth-dev.seed.hex`. 24h covers an
/// operator's working day so a fresh `dispatch-web serve` doesn't
/// silently start returning 401s a few hours in. A real refresh
/// loop (mint-on-demand per request, or background rotation) is
/// the cleaner long-term fix but adds plumbing for a problem
/// that doesn't really exist at this scale (single-operator dev
/// workstation; the seed itself is dev-only).
const VIEWER_TOKEN_EXP_SECS: i64 = 24 * 3600;

pub fn resolve_data_dir(layout: &deploy_env::Layout) -> Result<ResolvedDataDir, Error> {
    // Every deployment path the web layer touches comes from the shared
    // deploy-env Layout, so the sockets it proxies to track the same
    // single source of truth the api binaries default from.
    let data_dir = layout.statedir();
    if !data_dir.is_dir() {
        return Err(Error::ConfigInvalid(format!(
            "state dir {} is not a directory -- run `dispatch init`",
            data_dir.display()
        )));
    }

    let socket_path = layout.socket("api");
    let keys_dir = layout.keys();
    let token_file = keys_dir.join("viewer.token");
    // `auth.seed` first: that is the name `dispatch init` writes and the
    // one dispatch_token::keyfile resolves the signing key from. Looking
    // only for auth.seed.hex meant this fell through to auth-dev.seed.hex
    // -- a DIFFERENT keypair on a tree provisioned both ways -- and minted
    // a viewer token the verifier rejected as a forgery.
    let prod_seed = keys_dir.join("auth.seed");
    let legacy_seed = keys_dir.join("auth.seed.hex");
    let dev_seed = keys_dir.join("auth-dev.seed.hex");

    let (viewer_token, token_source) = if token_file.is_file() {
        let raw = std::fs::read_to_string(&token_file).map_err(|e| {
            Error::Server(format!(
                "read viewer token {}: {e}",
                token_file.display()
            ))
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(Error::Server(format!(
                "viewer token file {} is empty",
                token_file.display()
            )));
        }
        (Some(crate::mint::ViewerToken::fixed(trimmed)), TokenSource::File(token_file))
    } else if let Some(seed_path) = first_existing(&[prod_seed, legacy_seed, dev_seed]) {
        let seed_hex = std::fs::read_to_string(&seed_path).map_err(|e| {
            Error::Server(format!("read auth seed {}: {e}", seed_path.display()))
        })?;
        let token =
            crate::mint::ViewerToken::minted(seed_hex.trim().to_string(), VIEWER_TOKEN_EXP_SECS)?;
        (Some(token), TokenSource::Minted { seed_path })
    } else {
        (None, TokenSource::None)
    };

    let config = Config {
        socket_path,
        viewer_token_path: None,
        ..Config::default()
    };

    let catalog_root_candidate = layout.catalog();
    let catalog_root = if catalog_root_candidate.join("catalog.toml").is_file() {
        Some(catalog_root_candidate)
    } else {
        None
    };
    let prod_owner_key = keys_dir.join("owner.pub.hex");
    let dev_owner_key = keys_dir.join("owner-dev.pub.hex");
    let owner_key_path = first_existing(&[prod_owner_key, dev_owner_key]);

    let designer_journal = layout.component("designer").join("journal.sqlite");
    let designer_journal_path = if designer_journal.is_file() {
        Some(designer_journal)
    } else {
        None
    };
    let designer_api_socket = layout.client_socket("designer-api");
    let license_api_socket = layout.client_socket("license-api");
    let cve_api_socket = layout.client_socket("cve-api");
    let malware_api_socket = layout.client_socket("malware-api");

    let stage_repo_metadata_dir = default_stage_metadata_dir(&layout.repos());

    let scratch_candidate = layout.repos().join("scratch");
    let scratch_root = if scratch_candidate.is_dir() {
        Some(scratch_candidate)
    } else {
        None
    };

    let repo_root_candidate = layout.repos();
    let repo_root = if repo_root_candidate.is_dir() {
        Some(repo_root_candidate)
    } else {
        None
    };

    let closures_candidate = layout.component("designer").join("closures");
    let closures_root = if closures_candidate.is_dir() {
        Some(closures_candidate)
    } else {
        None
    };

    let search_db = layout.state().join("search.sqlite");
    let search_db_path = if search_db.is_file() {
        Some(search_db)
    } else {
        None
    };

    let orchestrator_db = layout.state().join("orchestrator.db");
    let orchestrator_db_path = if orchestrator_db.is_file() {
        Some(orchestrator_db)
    } else {
        None
    };

    let upstream_candidate = layout.state().join("upstream");
    let upstream_root = if upstream_candidate.is_dir() {
        Some(upstream_candidate)
    } else {
        None
    };
    // layout.upstream_cache() is /var/cache/dispatcher/upstream. The blob
    // cache used to sit under state/ as "upstream-cache"; it is regenerable
    // (re-fetchable from the federated upstream) so it lives on the cache
    // volume now. Note this is NOT layout.state()/upstream above, which is
    // separate durable upstream state and stays put.
    let upstream_cache_candidate = layout.upstream_cache();
    let upstream_cache_root = if upstream_cache_candidate.is_dir() {
        Some(upstream_cache_candidate)
    } else {
        None
    };
    // Unlike the other config reads this one is path-only: the file is
    // absent until the first generation is blessed, and blessed.rs treats
    // that as "nothing blessed yet" rather than an error.
    let blessed_bases_path = layout.config_file("blessed-bases.list");
    // The topology, not dispatch.toml: registries and stage repos moved to
    // the machine-written file when /etc became operator-owned, and the
    // federation view is built entirely from [[stage_repos]].
    let topology_candidate = layout.topology();
    let topology_path = if topology_candidate.is_file() {
        Some(topology_candidate)
    } else {
        None
    };

    Ok(ResolvedDataDir {
        config,
        viewer_token,
        token_source,
        catalog_root,
        owner_key_path,
        designer_journal_path,
        designer_api_socket,
        license_api_socket,
        cve_api_socket,
        malware_api_socket,
        stage_repo_metadata_dir,
        scratch_root,
        closures_root,
        repo_root,
        search_db_path,
        orchestrator_db_path,
        upstream_root,
        upstream_cache_root,
        topology_path,
        blessed_bases_path,
    })
}

fn first_existing(paths: &[PathBuf]) -> Option<PathBuf> {
    paths.iter().find(|p| p.is_file()).cloned()
}

/// Default stage-repo `metadata/` dir for the legacy single-repo
/// `/local/trust` and `/local/packages` pins. Prefers `Base` (the
/// published distribution); otherwise the first repo (name-sorted)
/// carrying published TUF metadata under `<repo_root>`. The
/// `--stage-repo` flag overrides this. `None` when no repo has a
/// `metadata/targets.json` yet.
/// Base if it has published TUF metadata, else the first name-sorted repo
/// under `repo_root` that has. Re-run per request rather than pinned at
/// startup: a node provisioned before its first publish has no populated
/// repo at all, and pinning `None` there left the trust view 404 until
/// someone restarted the server.
pub fn default_stage_metadata_dir(repo_root: &Path) -> Option<PathBuf> {
    let populated = |dir: &Path| -> Option<PathBuf> {
        let meta = dir.join("metadata");
        meta.join("targets.json").is_file().then_some(meta)
    };
    // Both depths, because a repo sits at `<root>/<name>` when it belongs to
    // no stream and at `<root>/<stream>/<name>` when it does. Searching only
    // the first level found the stream directory, saw no metadata in it, and
    // reported that the node had published nothing at all.
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in sorted_subdirs(repo_root) {
        candidates.extend(sorted_subdirs(&dir));
        candidates.push(dir);
    }
    // `Base` first wherever it sits -- it is the foundation repo on every
    // topology that has one -- then name order, then path for determinism
    // when two streams both carry a repo of the same name.
    candidates.sort_by_key(|p| {
        let name = p.file_name().unwrap_or_default().to_owned();
        (name != "Base", name, p.clone())
    });
    candidates.iter().find_map(|d| populated(d))
}

fn sorted_subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933\n";

    /// A re-rooted deployment tree with the dirs a live one would have.
    fn make_tree() -> (tempfile::TempDir, deploy_env::Layout) {
        let d = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(d.path());
        fs::create_dir_all(layout.state()).unwrap();
        fs::create_dir_all(layout.keys()).unwrap();
        (d, layout)
    }

    #[test]
    fn derives_socket_path_from_the_layout() {
        let (_d, layout) = make_tree();
        let r = resolve_data_dir(&layout).unwrap();
        // Sockets live in /run, not under the state dir.
        assert_eq!(r.config.socket_path, layout.socket("api"));
        assert!(!r.config.socket_path.starts_with(layout.statedir()));
    }

    #[test]
    fn uses_pre_minted_token_file_when_present() {
        let (_d, layout) = make_tree();
        let token_path = layout.key_file("viewer.token");
        fs::write(&token_path, "v4.public.fake-token-bytes\n").unwrap();
        let r = resolve_data_dir(&layout).unwrap();
        assert_eq!(r.viewer_token.as_ref().map(|t| t.bearer()).as_deref(), Some("v4.public.fake-token-bytes"));
        assert_eq!(r.token_source, TokenSource::File(token_path));
    }

    #[test]
    fn mints_when_dev_seed_present_and_no_token_file() {
        let (_d, layout) = make_tree();
        let seed_path = layout.key_file("auth-dev.seed.hex");
        fs::write(&seed_path, TEST_SEED_HEX).unwrap();
        let r = resolve_data_dir(&layout).unwrap();
        let bearer = r.viewer_token.as_ref().map(|t| t.bearer());
        let token = bearer.as_deref().expect("token");
        assert!(token.starts_with("v4.public."), "got {token}");
        assert_eq!(r.token_source, TokenSource::Minted { seed_path });
    }

    #[test]
    fn prefers_token_file_over_seed() {
        let (_d, layout) = make_tree();
        fs::write(layout.key_file("auth-dev.seed.hex"), TEST_SEED_HEX).unwrap();
        fs::write(layout.key_file("viewer.token"), "v4.public.preminted\n").unwrap();
        let r = resolve_data_dir(&layout).unwrap();
        assert_eq!(r.viewer_token.as_ref().map(|t| t.bearer()).as_deref(), Some("v4.public.preminted"));
        assert!(matches!(r.token_source, TokenSource::File(_)));
    }

    #[test]
    fn prefers_prod_seed_over_dev_seed() {
        let (_d, layout) = make_tree();
        fs::write(layout.key_file("auth.seed.hex"), TEST_SEED_HEX).unwrap();
        fs::write(layout.key_file("auth-dev.seed.hex"), TEST_SEED_HEX).unwrap();
        let r = resolve_data_dir(&layout).unwrap();
        match r.token_source {
            TokenSource::Minted { seed_path } => {
                assert!(seed_path.ends_with("auth.seed.hex"));
            }
            other => panic!("expected Minted, got {other:?}"),
        }
    }

    #[test]
    fn no_token_when_neither_file_nor_seed() {
        let (_d, layout) = make_tree();
        let r = resolve_data_dir(&layout).unwrap();
        assert!(r.viewer_token.is_none());
        assert_eq!(r.token_source, TokenSource::None);
    }

    #[test]
    fn rejects_a_tree_with_no_state_dir() {
        let err = resolve_data_dir(&deploy_env::Layout::under("/nonexistent/dispatch-data-dir")).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
    }

    #[test]
    fn rejects_empty_token_file() {
        let (_d, layout) = make_tree();
        fs::write(layout.key_file("viewer.token"), "   \n").unwrap();
        let err = resolve_data_dir(&layout).unwrap_err();
        assert!(matches!(err, Error::Server(_)), "got {err:?}");
    }

    #[test]
    fn viewer_token_lifetime_is_twenty_four_hours() {
        assert_eq!(VIEWER_TOKEN_EXP_SECS, 24 * 3600);
        assert_eq!(VIEWER_TOKEN_EXP_SECS, 86_400);
    }

    fn write_targets(repo_root: &Path, name: &str) {
        let meta = repo_root.join(name).join("metadata");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("targets.json"), "{}").unwrap();
    }

    #[test]
    fn default_stage_metadata_prefers_base() {
        let d = tempfile::tempdir().unwrap();
        write_targets(d.path(), "Buildroot-1.5");
        write_targets(d.path(), "Base");
        let got = default_stage_metadata_dir(d.path()).unwrap();
        assert_eq!(got, d.path().join("Base").join("metadata"));
    }

    #[test]
    fn default_stage_metadata_falls_back_to_first_populated() {
        let d = tempfile::tempdir().unwrap();
        // No Base; an empty (unpublished) repo skeleton must be skipped.
        fs::create_dir_all(d.path().join("Common").join("metadata")).unwrap();
        write_targets(d.path(), "Buildroot-1.5");
        write_targets(d.path(), "Buildroot-1.1");
        let got = default_stage_metadata_dir(d.path()).unwrap();
        assert_eq!(got, d.path().join("Buildroot-1.1").join("metadata"));
    }

    // A streamed repo lives one level deeper. Searching only the first level
    // saw `Sandcastle` (a directory with no metadata of its own) and reported
    // the node as having published nothing.
    #[test]
    fn default_stage_metadata_finds_a_repo_inside_a_stream() {
        let d = tempfile::tempdir().unwrap();
        write_targets(d.path(), "Sandcastle/Base");
        let got = default_stage_metadata_dir(d.path()).unwrap();
        assert_eq!(got, d.path().join("Sandcastle/Base").join("metadata"));
    }

    // A stream-less buildroot at depth 1 and a streamed repo at depth 2 coexist,
    // which is the shape right after a migration. Base still wins.
    #[test]
    fn default_stage_metadata_prefers_base_across_depths() {
        let d = tempfile::tempdir().unwrap();
        write_targets(d.path(), "Buildroot-3.2");
        write_targets(d.path(), "Sandcastle/Common");
        write_targets(d.path(), "Sandcastle/Base");
        let got = default_stage_metadata_dir(d.path()).unwrap();
        assert_eq!(got, d.path().join("Sandcastle/Base").join("metadata"));
    }

    // The scratch tree sits beside the repos and its per-job roots carry no
    // TUF metadata, so it must never be mistaken for a published repo.
    #[test]
    fn default_stage_metadata_ignores_the_scratch_tree() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("scratch").join("J1").join("metadata")).unwrap();
        write_targets(d.path(), "Sandcastle/Base");
        let got = default_stage_metadata_dir(d.path()).unwrap();
        assert_eq!(got, d.path().join("Sandcastle/Base").join("metadata"));
    }

    #[test]
    fn default_stage_metadata_none_when_nothing_published() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("Common").join("metadata")).unwrap();
        assert_eq!(default_stage_metadata_dir(d.path()), None);
    }
}
