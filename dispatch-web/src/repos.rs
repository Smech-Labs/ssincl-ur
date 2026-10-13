//! Local-repos read endpoint.
//!
//! `GET /local/repos` -- enumerates every stage / release repo
//! present on the dispatcher host (one immediate child directory
//! under `<data-dir>/repos/` per repo, each carrying a TUF
//! `metadata/targets.json`) and projects a summary list. Scratch
//! publishes live under `Layout::scratch_repos()`, are not TUF-signed,
//! and have their own `/local/scratch` endpoint.
//!
//! This is the entry point the SPA's `#/repos` view fans out from.
//! Pre-multi-repo, `/local/packages` and `/local/trust` were each
//! pinned to a single hardcoded metadata dir; with multiple stage
//! repos in play the operator needs a top-level "what repos do we
//! have" listing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server. `repo_root` points at
/// the parent of every per-repo directory (in trivial-startup mode
/// that is `<data-dir>/repos/`). `None` when dispatch-web was
/// launched without a data tree.
#[derive(Clone, Default)]
pub struct LocalRepos {
    pub repo_root: Option<Arc<PathBuf>>,
    /// The daemon's `topology.toml`, for telling a repo it still
    /// declares from one whose tree merely outlived the layout entry.
    /// `None` leaves every repo unlabelled.
    pub topology_path: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ReposView {
    pub repo_root: String,
    pub repos: Vec<RepoSummaryView>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct RepoSummaryView {
    pub name: String,
    pub metadata_dir: String,
    pub tuf_version: u64,
    pub tuf_expires: String,
    pub packages: u64,
    pub subpackages: u64,
    pub versions: u64,
    /// True for a repo skeleton that exists (has a `metadata/` or
    /// `pkgs/` subtree) but has not published TUF metadata yet -- listed
    /// with zero counts so operators see declared-but-unbuilt repos
    /// (e.g. a freshly wired `Common`, or the imported `Seed`).
    #[serde(default)]
    pub pending: bool,
    /// On disk but not declared in the daemon's `topology.toml`: a
    /// generation's intermediates leave the layout when the wave
    /// converges and keep their trees until someone reaps them
    /// (`docs/design/buildroot-wave-automation.md` -- the `rm` half of
    /// "retire generation M" is still manual). Listing them as ordinary
    /// repos reads as "the daemon still builds these", which is exactly
    /// wrong. Always false when there is no topology to compare against.
    #[serde(default)]
    pub retired: bool,
    /// The newest `<N>.root.json`, and the timestamp role, which carries
    /// the short TTL that actually lapses; `tuf_*` describe targets.json.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_expires: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoDetailView {
    pub summary: RepoSummaryView,
    pub stage_root: String,
    pub recent_runs: Vec<RunSummaryView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RunsView {
    pub repo_root: String,
    pub runs: Vec<RunSummaryView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RunSummaryView {
    pub run_id: String,
    pub repo: String,
    pub manifest_present: bool,
    pub manifest_sig_present: bool,
    /// Epoch milliseconds of the most recent of manifest.toml /
    /// manifest.sig / the run directory itself. 0 when the directory
    /// is empty or stat fails -- callers should treat this as
    /// "unknown timestamp" rather than 1970.
    pub mtime_ms: u64,
    /// Recipe names from the manifest's [[jobs]], capped at
    /// RECIPE_HINT_MAX entries. Empty when the manifest is absent or
    /// unparseable; recipes_total carries the uncapped count.
    pub recipes: Vec<String>,
    pub recipes_total: u64,
    pub recipes_ok: u64,
    pub recipes_fail: u64,
}

/// Cap on the recipe-name hint per run. The SPA shows up to three
/// names plus a "+N" tail computed from recipes_total; shipping every
/// name for a full-rebuild run (~100 jobs) would bloat the timeline
/// payload for no rendered benefit.
const RECIPE_HINT_MAX: usize = 6;

#[derive(Debug, Default, Deserialize)]
struct RunManifest {
    #[serde(default)]
    run: RunManifestRun,
    #[serde(default)]
    jobs: Vec<RunManifestJob>,
}

#[derive(Debug, Default, Deserialize)]
struct RunManifestRun {
    #[serde(default)]
    summary: RunManifestSummary,
}

#[derive(Debug, Default, Deserialize)]
struct RunManifestSummary {
    #[serde(default)]
    recipes_total: u64,
    #[serde(default)]
    recipes_ok: u64,
    #[serde(default)]
    recipes_fail: u64,
}

#[derive(Debug, Deserialize)]
struct RunManifestJob {
    #[serde(default)]
    recipe: String,
}

#[derive(Debug, Deserialize)]
struct TargetsFile {
    signed: TargetsSigned,
}

#[derive(Debug, Deserialize)]
struct TargetsSigned {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    targets: BTreeMap<String, serde_json::Value>,
}

/// The cold full-history index (`metadata/archive.json`): the complete target
/// map, tallied for the package/subpackage/version counts. A plain
/// `{"targets": {...}}` blob, not a signed role.
#[derive(Debug, Deserialize)]
struct ArchiveFile {
    #[serde(default)]
    targets: BTreeMap<String, serde_json::Value>,
}

pub fn load_view(
    repo_root: &Path,
    declared: Option<&crate::topology::Declared>,
) -> Result<ReposView, String> {
    if !repo_root.exists() {
        return Ok(ReposView {
            repo_root: repo_root.display().to_string(),
            repos: Vec::new(),
            skipped: Vec::new(),
        });
    }
    if !repo_root.is_dir() {
        return Err(format!("repo root {} is not a directory", repo_root.display()));
    }
    let mut repos = Vec::new();
    let mut skipped = Vec::new();
    for (name, path) in repo_dirs(repo_root)? {
        let metadata_dir = path.join("metadata");
        let targets_path = metadata_dir.join("targets.json");
        // A federated mirror has no signed metadata of its own and must not
        // borrow upstream's: base-sync deliberately skips the debug/doc/lang
        // classes, so those signatures cover targets this mirror does not
        // have. Count what it actually holds instead -- otherwise a mirror of
        // 1165 packages reads as "pending, 0 packages".
        let retired = is_retired(declared, repo_root, &name);
        if !targets_path.is_file() && path.join(FEDERATION_META).is_file() {
            let mut s = summarise_mirror(&name, &path);
            s.retired = retired;
            repos.push(s);
            continue;
        }
        if !targets_path.is_file() {
            // A repo skeleton (wired/created but nothing published yet)
            // still carries a metadata/ or pkgs/ subtree -- surface it as
            // pending/0-pkgs. A bare directory with neither is not a repo.
            if metadata_dir.is_dir() || path.join("pkgs").is_dir() {
                repos.push(RepoSummaryView {
                    name,
                    metadata_dir: metadata_dir.display().to_string(),
                    tuf_version: 0,
                    tuf_expires: String::new(),
                    packages: 0,
                    subpackages: 0,
                    versions: 0,
                    pending: true,
                    retired,
                    ..Default::default()
                });
            } else {
                skipped.push(name);
            }
            continue;
        }
        match summarise_repo(&name, &metadata_dir, &targets_path) {
            Ok(mut s) => {
                s.retired = retired;
                repos.push(s);
            }
            Err(_) => skipped.push(name),
        }
    }
    repos.sort_by(|a, b| a.name.cmp(&b.name));
    skipped.sort();
    Ok(ReposView {
        repo_root: repo_root.display().to_string(),
        repos,
        skipped,
    })
}

/// Load a per-repo detail view. Returns `Err("not found:...")`
/// when `name` is not a valid repo directory under `repo_root`;
/// callers map that to HTTP 404.
pub fn load_detail(
    repo_root: &Path,
    name: &str,
    declared: Option<&crate::topology::Declared>,
) -> Result<RepoDetailView, String> {
    if !is_valid_repo_name(name) {
        return Err(format!("not found: invalid repo name '{name}'"));
    }
    let stage_root = repo_root.join(name);
    if !stage_root.is_dir() {
        return Err(format!("not found: no repo '{name}' under {}", repo_root.display()));
    }
    let metadata_dir = stage_root.join("metadata");
    let targets_path = metadata_dir.join("targets.json");
    let unpublished = !targets_path.is_file();
    // A skeleton `dispatch init` laid down, nothing published yet: an empty
    // repo, as the listing shows it. A federated mirror is a different case.
    if unpublished
        && (stage_root.join(FEDERATION_META).is_file()
            || !(metadata_dir.is_dir() || stage_root.join("pkgs").is_dir()))
    {
        return Err(format!(
            "not found: '{name}' has no metadata/targets.json (is the stage repo populated?)"
        ));
    }
    let mut summary = if unpublished {
        RepoSummaryView {
            name: name.to_string(),
            metadata_dir: metadata_dir.display().to_string(),
            tuf_version: 0,
            tuf_expires: String::new(),
            packages: 0,
            subpackages: 0,
            versions: 0,
            pending: true,
            ..Default::default()
        }
    } else {
        summarise_repo(name, &metadata_dir, &targets_path)?
    };
    summary.retired = is_retired(declared, repo_root, name);
    let recent_runs = load_recent_runs(name, &stage_root);
    Ok(RepoDetailView {
        summary,
        stage_root: stage_root.display().to_string(),
        recent_runs,
    })
}

/// A repo the disk walk found that the daemon does not declare.
/// `None` declared means no topology to compare against -- report
/// nothing rather than labelling the whole host.
fn is_retired(
    declared: Option<&crate::topology::Declared>,
    repo_root: &Path,
    name: &str,
) -> bool {
    declared.is_some_and(|d| !d.contains(repo_root, name))
}

/// Every repo directory under `repo_root`, as `(display name, path)`.
///
/// A repo sits at `<root>/<name>` when it belongs to no stream and at
/// `<root>/<stream>/<name>` when it does, so both depths are walked. The
/// display name of a streamed repo is qualified (`Sandcastle/Base`) so two
/// streams each carrying a `Base` stay distinguishable -- which is the whole
/// reason the directory nests.
///
/// A directory is a repo if it carries `metadata/` or `pkgs/`: a federated
/// mirror has no signed metadata of its own, and a wired-but-unbuilt repo has
/// no metadata yet, and both must still be listed. Anything else is descended
/// into once and contributes the repos found inside, so a stream directory
/// yields its repos. A directory that yields none is returned as itself, so a
/// stray directory in the repo root still reaches the caller and is reported
/// in `skipped` rather than vanishing -- silence there would hide exactly the
/// misplacement an operator needs to see.
///
/// `scratch/` is a sibling of the repos with no TUF metadata; it is served by
/// `/local/scratch` and skipped at both depths.
pub(crate) fn repo_dirs(repo_root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    fn is_repo(p: &Path) -> bool {
        p.join("metadata").is_dir() || p.join("pkgs").is_dir()
    }
    fn subdirs(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dirent under {}: {e}", dir.display()))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name == "scratch" {
                continue;
            }
            out.push((name.to_string(), path));
        }
        Ok(out)
    }
    let mut out = Vec::new();
    for (name, path) in subdirs(repo_root)? {
        if is_repo(&path) {
            out.push((name, path));
            continue;
        }
        let nested: Vec<(String, PathBuf)> = subdirs(&path)?
            .into_iter()
            .filter(|(_, c)| is_repo(c))
            .map(|(child, c)| (format!("{name}/{child}"), c))
            .collect();
        if nested.is_empty() {
            out.push((name, path));
        } else {
            out.extend(nested);
        }
    }
    out.sort();
    Ok(out)
}

/// Cross-repo runs timeline. Walks every repo under
/// `repo_root` (skipping scratch/), collects `runs/<run-id>/` from
/// each, flattens, sorts newest first. Repos without a runs/
/// subdirectory contribute nothing -- they're not an error.
pub fn load_runs_view(repo_root: &Path) -> Result<RunsView, String> {
    if !repo_root.exists() {
        return Ok(RunsView {
            repo_root: repo_root.display().to_string(),
            runs: Vec::new(),
        });
    }
    if !repo_root.is_dir() {
        return Err(format!("repo root {} is not a directory", repo_root.display()));
    }
    let mut runs: Vec<RunSummaryView> = Vec::new();
    for (name, path) in repo_dirs(repo_root)? {
        runs.extend(load_recent_runs(&name, &path));
    }
    runs.sort_by(|a, b| b.mtime_ms.cmp(&a.mtime_ms).then(b.run_id.cmp(&a.run_id)));
    Ok(RunsView {
        repo_root: repo_root.display().to_string(),
        runs,
    })
}

/// Repo names map to a path under `<data-dir>/repos/`: one component for a
/// repo in no stream, two for one in a stream (`Sandcastle/Base`).
///
/// Every component goes through the shared traversal predicate, so `..`, an
/// absolute path, and hidden or system-ish names are rejected exactly as
/// before -- a two-segment name is two safe components, never an escape
/// hatch. At most two: the layout has one grouping level, and accepting more
/// would let a caller walk arbitrarily deep under the repos root.
pub(crate) fn is_valid_repo_name(name: &str) -> bool {
    let mut parts = name.split('/');
    let ok = parts
        .next()
        .is_some_and(repo_layout::is_safe_path_component);
    match parts.next() {
        None => ok,
        Some(second) => {
            ok && repo_layout::is_safe_path_component(second) && parts.next().is_none()
        }
    }
}

fn load_recent_runs(repo: &str, stage_root: &Path) -> Vec<RunSummaryView> {
    let runs_dir = stage_root.join("runs");
    let Ok(entries) = std::fs::read_dir(&runs_dir) else {
        return Vec::new();
    };
    let mut out: Vec<RunSummaryView> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(run_id) = path.file_name().and_then(|s| s.to_str()).map(|s| s.to_string()) else {
            continue;
        };
        let manifest_path = path.join("manifest.toml");
        let sig_path = path.join("manifest.sig");
        let manifest_present = manifest_path.is_file();
        let manifest_sig_present = sig_path.is_file();
        let mtime_ms = newest_mtime_ms(&[&path, &manifest_path, &sig_path]);
        let (recipes, recipes_total, recipes_ok, recipes_fail) =
            read_manifest_summary(&manifest_path);
        out.push(RunSummaryView {
            run_id,
            repo: repo.to_string(),
            manifest_present,
            manifest_sig_present,
            mtime_ms,
            recipes,
            recipes_total,
            recipes_ok,
            recipes_fail,
        });
    }
    // Newest first. mtime_ms is the canonical anchor; ties broken by
    // run_id descending so ULIDs (monotonic by mint time) stay in a
    // stable order even when filesystem mtimes round-trip identically.
    out.sort_by(|a, b| b.mtime_ms.cmp(&a.mtime_ms).then(b.run_id.cmp(&a.run_id)));
    out
}

/// Best-effort recipe hint from a run's manifest.toml: (capped recipe
/// names, total, ok, fail). All-empty/zero when the manifest is
/// missing or malformed -- the run row still renders, just without
/// the hint.
fn read_manifest_summary(manifest_path: &Path) -> (Vec<String>, u64, u64, u64) {
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return (Vec::new(), 0, 0, 0);
    };
    let Ok(m) = toml::from_str::<RunManifest>(&raw) else {
        return (Vec::new(), 0, 0, 0);
    };
    let mut recipes: Vec<String> = m
        .jobs
        .into_iter()
        .map(|j| j.recipe)
        .filter(|r| !r.is_empty())
        .collect();
    // Older manifests may lack [run.summary]; fall back to the job
    // count so the SPA's "+N" tail never goes negative.
    let total = m.run.summary.recipes_total.max(recipes.len() as u64);
    recipes.truncate(RECIPE_HINT_MAX);
    (recipes, total, m.run.summary.recipes_ok, m.run.summary.recipes_fail)
}

fn newest_mtime_ms(paths: &[&Path]) -> u64 {
    let mut best: u64 = 0;
    for p in paths {
        if let Ok(meta) = std::fs::metadata(p) {
            if let Ok(modified) = meta.modified() {
                if let Ok(d) = modified.duration_since(std::time::UNIX_EPOCH) {
                    best = best.max(d.as_millis() as u64);
                }
            }
        }
    }
    best
}

fn summarise_repo(
    name: &str,
    metadata_dir: &Path,
    targets_path: &Path,
) -> Result<RepoSummaryView, String> {
    let raw = std::fs::read(targets_path)
        .map_err(|e| format!("read {}: {e}", targets_path.display()))?;
    let parsed: TargetsFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", targets_path.display()))?;
    // Count over the full history (archive.json) so version totals reflect
    // every published N-V-R, not just the current pinned set in targets.json.
    // Fall back to targets.json for a pre-split repo or an unreadable archive.
    let mut targets = parsed.signed.targets;
    if let Ok(bytes) = std::fs::read(metadata_dir.join("archive.json")) {
        if let Ok(archive) = serde_json::from_slice::<ArchiveFile>(&bytes) {
            targets = archive.targets;
        }
    }
    let (packages, subpackages, versions) = tally(&targets);
    let timestamp = std::fs::read(metadata_dir.join("timestamp.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<TargetsFile>(&b).ok());
    Ok(RepoSummaryView {
        name: name.to_string(),
        metadata_dir: metadata_dir.display().to_string(),
        tuf_version: parsed.signed.version,
        tuf_expires: parsed.signed.expires,
        packages,
        subpackages,
        versions,
        pending: false,
        // Set by the caller: only it holds the topology.
        retired: false,
        root_version: crate::trust::latest_root_version(metadata_dir),
        timestamp_version: timestamp.as_ref().map(|t| t.signed.version),
        timestamp_expires: timestamp.map(|t| t.signed.expires),
    })
}

/// Marker base-sync writes into a federated view once a sync completes.
const FEDERATION_META: &str = ".federation-meta";

#[derive(serde::Deserialize)]
struct MirrorMeta {
    #[serde(default)]
    timestamp_version: u64,
    #[serde(default)]
    synced_at: String,
}

/// Summarise a federated mirror from the pkg-meta files on disk.
///
/// Their repo-relative paths are exactly the keys a `targets.json` would
/// carry, so the same [`tally`] applies. `tuf_version` reports the upstream
/// timestamp version this mirror is at, which is the only version number a
/// mirror can honestly claim, and `tuf_expires` carries the last sync time.
fn summarise_mirror(name: &str, root: &Path) -> RepoSummaryView {
    let mut keys: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut stack = vec![root.join("pkgs")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(rel) = p.strip_prefix(root) {
                keys.insert(rel.to_string_lossy().into_owned(), serde_json::Value::Null);
            }
        }
    }
    let (packages, subpackages, versions) = tally(&keys);
    let meta = std::fs::read(root.join(FEDERATION_META))
        .ok()
        .and_then(|b| serde_json::from_slice::<MirrorMeta>(&b).ok());
    RepoSummaryView {
        name: name.to_string(),
        metadata_dir: root.join("metadata").display().to_string(),
        tuf_version: meta.as_ref().map(|m| m.timestamp_version).unwrap_or(0),
        tuf_expires: meta.map(|m| m.synced_at).unwrap_or_default(),
        packages,
        subpackages,
        versions,
        ..Default::default()
    }
}

fn tally(targets: &BTreeMap<String, serde_json::Value>) -> (u64, u64, u64) {
    use std::collections::BTreeSet;
    let mut names = BTreeSet::new();
    let mut name_sub = BTreeSet::new();
    let mut versions: u64 = 0;
    for path in targets.keys() {
        if let Some(t) = repo_layout::parse_pkgs_target_key(path) {
            name_sub.insert(format!("{}\u{1f}{}", t.name, t.subpkg));
            names.insert(t.name);
            versions += 1;
        }
    }
    (names.len() as u64, name_sub.len() as u64, versions)
}

#[cfg(test)]
mod tests {

    // A streamed repo is addressed as <stream>/<name>. Rejecting it made the
    // chain view report Sandcastle/Base as absent with zero packages while it
    // sat on disk with 133.
    #[test]
    fn a_stream_qualified_name_is_valid() {
        assert!(is_valid_repo_name("Sandcastle/Base"));
        assert!(is_valid_repo_name("Base"));
    }

    // Two safe components are still two safe components: the traversal
    // predicate runs on each, and depth is capped at the one grouping level
    // the layout actually has.
    #[test]
    fn a_qualified_name_is_no_escape_hatch() {
        assert!(!is_valid_repo_name("../etc"));
        assert!(!is_valid_repo_name("Sandcastle/.."));
        assert!(!is_valid_repo_name("../Sandcastle/Base"));
        assert!(!is_valid_repo_name("/etc/passwd"));
        assert!(!is_valid_repo_name("Sandcastle/Base/deeper"));
        assert!(!is_valid_repo_name("Sandcastle/.hidden"));
        assert!(!is_valid_repo_name(""));
    }

    // A bare directory is not a repo and must not be descended into as if it
    // were a stream -- the mirror case proved the cost of getting this wrong:
    // descending unconditionally reported "Common/pkgs" as a repo.
    #[test]
    fn repo_dirs_returns_a_bare_directory_so_it_can_be_reported_skipped() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("junk")).unwrap();
        with_targets(d.path(), "Sandcastle/Base");
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["Sandcastle/Base".to_string(), "junk".to_string()]);
    }

    // A federated mirror carries pkgs/ but no metadata/ of its own, and a
    // wired-but-unbuilt repo carries pkgs/ and nothing else. Both are repos.
    #[test]
    fn repo_dirs_counts_a_pkgs_only_repo_at_either_depth() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("Mirror/pkgs")).unwrap();
        std::fs::create_dir_all(d.path().join("Sandcastle/Common/pkgs")).unwrap();
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            vec!["Mirror".to_string(), "Sandcastle/Common".to_string()]
        );
    }

    fn with_targets(root: &std::path::Path, rel: &str) {
        let meta = root.join(rel).join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("targets.json"), "{}").unwrap();
    }

    // A streamed repo lives one level deeper. Walking only the first level
    // saw the stream directory, found no metadata in it, and dropped both
    // repos from /local/repos entirely -- the two most important repos on the
    // node, invisible.
    #[test]
    fn repo_dirs_finds_repos_at_both_depths() {
        let d = tempfile::tempdir().unwrap();
        with_targets(d.path(), "Buildroot-4.5");
        with_targets(d.path(), "Sandcastle/Base");
        with_targets(d.path(), "Sandcastle/Common");
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            vec![
                "Buildroot-4.5".to_string(),
                "Sandcastle/Base".to_string(),
                "Sandcastle/Common".to_string(),
            ]
        );
    }

    // The stream directory itself is not a repo -- it carries no metadata and
    // must never appear as an entry, only be descended into.
    #[test]
    fn repo_dirs_never_reports_the_stream_directory_itself() {
        let d = tempfile::tempdir().unwrap();
        with_targets(d.path(), "Sandcastle/Base");
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert!(!names.contains(&"Sandcastle".to_string()), "{names:?}");
    }

    // Two streams each carry a Base. The listing must keep them apart, which
    // is the whole reason the qualified name is used rather than the leaf.
    #[test]
    fn repo_dirs_keeps_same_named_repos_in_two_streams_apart() {
        let d = tempfile::tempdir().unwrap();
        with_targets(d.path(), "Sandcastle/Base");
        with_targets(d.path(), "Khufu/Base");
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["Khufu/Base".to_string(), "Sandcastle/Base".to_string()]);
    }

    // scratch has no TUF metadata and is served elsewhere; it must be skipped
    // at the top level and never descended into as if it were a stream.
    #[test]
    fn repo_dirs_skips_the_scratch_tree() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("scratch/J1/metadata")).unwrap();
        with_targets(d.path(), "Sandcastle/Base");
        let names: Vec<String> =
            repo_dirs(d.path()).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["Sandcastle/Base".to_string()]);
    }
    use super::*;
    use std::fs;

    fn write_repo(root: &Path, name: &str, body: &str) {
        let meta = root.join(name).join("metadata");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("targets.json"), body).unwrap();
    }

    const TARGETS_HELLO: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 3,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "aa"}},
          "pkgs/hello/doc/1.0.0/1/noarch/pkg-meta":  {"length": 1, "hashes": {"sha256": "bb"}}
        }
      },
      "signatures": []
    }"#;

    const TARGETS_M4: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 11,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":     {"length": 1, "hashes": {"sha256": "cc"}},
          "pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta":  {"length": 1, "hashes": {"sha256": "dd"}},
          "pkgs/m4/lang/cs/1.4.19/1/x86_64/pkg-meta":  {"length": 1, "hashes": {"sha256": "ee"}}
        }
      },
      "signatures": []
    }"#;

    #[test]
    fn valid_repo_name_delegates_to_shared_predicate() {
        // Full contract matrix lives in repo-layout; pin the
        // delegation with representative accepts + rejects.
        assert!(is_valid_repo_name("repo-1"));
        assert!(is_valid_repo_name("foo.bar")); // dot allowed mid-name
        assert!(!is_valid_repo_name(""));
        // `a/b` was rejected while a repo name was exactly one directory
        // component. A repo in a stream is addressed as two, each still held
        // to the same predicate -- see `a_qualified_name_is_no_escape_hatch`.
        assert!(is_valid_repo_name("a/b"));
        assert!(!is_valid_repo_name("a\\b"));
        assert!(!is_valid_repo_name(".."));
        assert!(!is_valid_repo_name(".hidden"));
    }

    #[test]
    fn a_missing_repo_root_lists_nothing() {
        let v = load_view(Path::new("/nonexistent/repo-root"), None).unwrap();
        assert!(v.repos.is_empty() && v.skipped.is_empty());
    }

    #[test]
    fn enumerates_repos_with_metadata() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        write_repo(d.path(), "stage-gnome", TARGETS_M4);
        let v = load_view(d.path(), None).unwrap();
        let names: Vec<&str> = v.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["stage-dev", "stage-gnome"]);
        let dev = &v.repos[0];
        assert_eq!(dev.tuf_version, 3);
        assert_eq!(dev.packages, 1);
        assert_eq!(dev.subpackages, 2);
        assert_eq!(dev.versions, 2);
        let gnm = &v.repos[1];
        assert_eq!(gnm.tuf_version, 11);
        assert_eq!(gnm.packages, 1);
        // m4 contributes three subpackages: main, lang/bg, lang/cs.
        assert_eq!(gnm.subpackages, 3);
        assert_eq!(gnm.versions, 3);
    }

    #[test]
    fn summary_carries_the_root_and_timestamp_beside_targets() {
        let tmp = tempfile::tempdir().unwrap();
        write_repo(tmp.path(), "Base", TARGETS_HELLO);
        let meta = tmp.path().join("Base/metadata");
        let v = load_view(tmp.path(), None).unwrap();
        assert_eq!(v.repos[0].root_version, None);
        assert_eq!(v.repos[0].timestamp_expires, None);
        for n in [2, 10] {
            fs::write(meta.join(format!("{n}.root.json")), "{}").unwrap();
        }
        fs::write(
            meta.join("timestamp.json"),
            r#"{"signed":{"version":40,"expires":"2026-10-17T00:00:00Z"},"signatures":[]}"#,
        )
        .unwrap();
        let r = &load_view(tmp.path(), None).unwrap().repos[0];
        assert_eq!((r.tuf_version, r.tuf_expires.as_str()), (3, "2099-01-01T00:00:00Z"));
        assert_eq!(r.root_version, Some(10));
        assert_eq!(r.timestamp_version, Some(40));
        assert_eq!(r.timestamp_expires.as_deref(), Some("2026-10-17T00:00:00Z"));
    }

    #[test]
    fn summary_counts_full_history_from_archive_json() {
        let d = tempfile::tempdir().unwrap();
        // Current set (targets.json): one version, tuf version 5.
        write_repo(
            d.path(),
            "Base",
            r#"{"signed":{"version":5,"expires":"2099-01-01T00:00:00Z","targets":{
                "pkgs/m4/bin/1.4.20/1/x86_64/pkg-meta":{}}}}"#,
        );
        // Full history (archive.json): three versions.
        let meta = d.path().join("Base").join("metadata");
        fs::write(
            meta.join("archive.json"),
            r#"{"schema":1,"targets":{
                "pkgs/m4/bin/1.4.18/1/x86_64/pkg-meta":{},
                "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":{},
                "pkgs/m4/bin/1.4.20/1/x86_64/pkg-meta":{}}}"#,
        )
        .unwrap();

        let v = load_view(d.path(), None).unwrap();
        let base = &v.repos[0];
        assert_eq!(base.versions, 3, "versions count over archive history");
        assert_eq!(base.packages, 1);
        assert_eq!(base.tuf_version, 5, "tuf_version still from signed targets.json");
    }

    /// A federated mirror carries no signed metadata of its own -- base-sync
    /// filters the debug/doc/lang classes, so upstream's targets.json covers
    /// targets it deliberately lacks. It must still report what it holds.
    /// Regression: a fully synced Common with 1165 packages read as
    /// "pending, 0 packages" because the scan only understood targets.json.
    #[test]
    fn a_federated_mirror_is_counted_from_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Common");
        for k in [
            "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta",
            "pkgs/m4/man/1.4.19/1/x86_64/pkg-meta",
            "pkgs/bc/bin/1.08.2/1/x86_64/pkg-meta",
        ] {
            let p = root.join(k);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"x").unwrap();
        }
        fs::write(
            root.join(".federation-meta"),
            br#"{"url":"http://peer/Common/","trust_root_sha256":"ab","timestamp_version":6599,"synced_at":"2026-08-30T23:26:49Z"}"#,
        )
        .unwrap();

        let v = load_view(tmp.path(), None).unwrap();
        assert_eq!(v.skipped, Vec::<String>::new(), "a mirror is not skipped");
        let c = v.repos.iter().find(|r| r.name == "Common").expect("Common listed");
        assert!(!c.pending, "a synced mirror is not pending");
        assert_eq!(c.packages, 2, "m4 + bc");
        assert_eq!(c.subpackages, 3);
        assert_eq!(c.versions, 3);
        assert_eq!(c.tuf_version, 6599, "the upstream version it mirrors");
        assert_eq!(c.tuf_expires, "2026-08-30T23:26:49Z");
    }

    #[test]
    fn lists_skipped_when_no_targets_json() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("stage0")).unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_view(d.path(), None).unwrap();
        assert_eq!(v.repos.len(), 1);
        assert_eq!(v.repos[0].name, "stage-dev");
        assert_eq!(v.skipped, vec!["stage0".to_string()]);
    }

    // A wave's intermediates leave topology.toml when the generation
    // converges and keep their trees until someone reaps them. Listed as
    // ordinary repos they read as "the daemon still builds these".
    #[test]
    fn a_repo_the_topology_dropped_is_listed_retired() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-5.5", TARGETS_HELLO);
        write_repo(d.path(), "Buildroot-5.1", TARGETS_M4);
        let declared = declared_for(&d, &[("Buildroot-5.5", "Buildroot-5.5")]);
        let v = load_view(d.path(), Some(&declared)).unwrap();
        let by = |n: &str| v.repos.iter().find(|r| r.name == n).unwrap().retired;
        assert!(by("Buildroot-5.1"), "dropped from the layout");
        assert!(!by("Buildroot-5.5"), "still declared");
    }

    // The streams migration renamed the entry and left the directory:
    // matching names alone would call the node's base repo retired.
    #[test]
    fn a_streamed_repo_is_not_retired_despite_the_name_skew() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Sandcastle/Base", TARGETS_HELLO);
        let declared = declared_for(&d, &[("Sandcastle-Base", "Sandcastle/Base")]);
        let v = load_view(d.path(), Some(&declared)).unwrap();
        assert_eq!(v.repos.len(), 1);
        assert!(!v.repos[0].retired, "Sandcastle-Base is declared");
    }

    // No topology to compare against must not label the whole host.
    #[test]
    fn nothing_is_retired_without_a_topology() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-5.1", TARGETS_M4);
        let v = load_view(d.path(), None).unwrap();
        assert!(!v.repos[0].retired);
    }

    #[test]
    fn the_detail_view_carries_the_same_flag() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-5.1", TARGETS_M4);
        let declared = declared_for(&d, &[("Buildroot-5.5", "Buildroot-5.5")]);
        let v = load_detail(d.path(), "Buildroot-5.1", Some(&declared)).unwrap();
        assert!(v.summary.retired);
        assert!(!load_detail(d.path(), "Buildroot-5.1", None).unwrap().summary.retired);
    }

    /// A topology declaring each `(name, directory)` the way the daemon
    /// writes it: the entry's name, and the tree it points at under the
    /// temp repo root. The two differ for a streamed repo.
    fn declared_for(
        d: &tempfile::TempDir,
        entries: &[(&str, &str)],
    ) -> crate::topology::Declared {
        let body: String = entries
            .iter()
            .map(|(name, dir)| {
                format!(
                    "[[stage_repos]]\nname = \"{name}\"\nroot = \"{}\"\n",
                    d.path().join(dir).display()
                )
            })
            .collect();
        let p = d.path().join("topology.toml");
        fs::write(&p, body).unwrap();
        crate::topology::Declared::read(Some(&p)).unwrap()
    }

    #[test]
    fn lists_repo_skeleton_as_pending_with_zero_counts() {
        let d = tempfile::tempdir().unwrap();
        // A wired-but-unbuilt repo: has a pkgs/ subtree, no published
        // targets.json yet. Must appear as pending, not skipped.
        fs::create_dir_all(d.path().join("Common").join("pkgs")).unwrap();
        // A bare directory (neither pkgs/ nor metadata/) is not a repo.
        fs::create_dir_all(d.path().join("junk")).unwrap();
        write_repo(d.path(), "Base", TARGETS_HELLO);

        let v = load_view(d.path(), None).unwrap();
        let names: Vec<&str> = v.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["Base", "Common"]);

        let common = v.repos.iter().find(|r| r.name == "Common").unwrap();
        assert!(common.pending);
        assert_eq!(common.packages, 0);
        assert_eq!(common.tuf_version, 0);
        assert!(common.tuf_expires.is_empty());

        let base = v.repos.iter().find(|r| r.name == "Base").unwrap();
        assert!(!base.pending);

        assert_eq!(v.skipped, vec!["junk".to_string()]);
    }

    #[test]
    fn skips_scratch_directory() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("scratch")).unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_view(d.path(), None).unwrap();
        assert_eq!(v.repos.len(), 1);
        assert!(v.skipped.is_empty(), "scratch is skipped silently");
    }

    #[test]
    fn lists_skipped_on_malformed_targets_json() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-bad", "not json");
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_view(d.path(), None).unwrap();
        let names: Vec<&str> = v.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["stage-dev"]);
        assert_eq!(v.skipped, vec!["stage-bad".to_string()]);
    }

    #[test]
    fn ignores_files_at_top_level() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("README.md"), "hi").unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_view(d.path(), None).unwrap();
        assert_eq!(v.repos.len(), 1);
        assert!(v.skipped.is_empty());
    }

    #[test]
    fn load_detail_returns_summary_for_known_repo() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_M4);
        let v = load_detail(d.path(), "stage-dev", None).unwrap();
        assert_eq!(v.summary.name, "stage-dev");
        assert_eq!(v.summary.tuf_version, 11);
        assert_eq!(v.summary.packages, 1);
        assert_eq!(v.summary.subpackages, 3);
        assert!(v.recent_runs.is_empty(), "no runs/ dir created");
    }

    #[test]
    fn load_detail_rejects_unknown_repo() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_M4);
        let err = load_detail(d.path(), "stage-ghost", None).unwrap_err();
        assert!(err.starts_with("not found:"), "got: {err}");
    }

    #[test]
    fn load_detail_rejects_traversal_names() {
        let d = tempfile::tempdir().unwrap();
        for bad in ["../etc", "stage/dev", ".", "..", ".hidden", ""] {
            let err = load_detail(d.path(), bad, None).unwrap_err();
            assert!(err.starts_with("not found:"), "name={bad}, got: {err}");
        }
    }

    #[test]
    fn load_detail_shows_an_unpublished_repo_as_empty() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("Dev").join("metadata")).unwrap();
        fs::create_dir_all(d.path().join("Dev").join("pkgs")).unwrap();
        let v = load_detail(d.path(), "Dev", None).unwrap();
        assert!(v.summary.pending);
        assert_eq!(v.summary.packages, 0);
    }

    #[test]
    fn load_detail_shows_a_skeleton_with_either_dir_as_empty() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("Dev").join("metadata")).unwrap();
        fs::create_dir_all(d.path().join("Edge").join("pkgs")).unwrap();
        assert!(load_detail(d.path(), "Dev", None).unwrap().summary.pending);
        assert!(load_detail(d.path(), "Edge", None).unwrap().summary.pending);
    }

    #[test]
    fn load_detail_rejects_an_unpublished_federated_mirror() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("Base").join("metadata")).unwrap();
        fs::write(d.path().join("Base").join(FEDERATION_META), "{}").unwrap();
        let err = load_detail(d.path(), "Base", None).unwrap_err();
        assert!(err.starts_with("not found:"), "got: {err}");
    }

    #[test]
    fn load_detail_rejects_a_directory_that_is_not_a_repo() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("stray")).unwrap();
        let err = load_detail(d.path(), "stray", None).unwrap_err();
        assert!(err.starts_with("not found:"), "got: {err}");
        assert!(err.contains("metadata/targets.json"), "got: {err}");
    }

    #[test]
    fn load_detail_lists_recent_runs_newest_first() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let runs = d.path().join("stage-dev").join("runs");
        for run in ["01HZ000000000000000000000A", "01HZ000000000000000000000B"] {
            let p = runs.join(run);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("manifest.toml"), "[run]\nid = \"x\"\n").unwrap();
        }
        // give run B a definitively newer mtime
        std::thread::sleep(std::time::Duration::from_millis(20));
        let later = runs.join("01HZ000000000000000000000C");
        fs::create_dir_all(&later).unwrap();
        fs::write(later.join("manifest.toml"), "x").unwrap();
        fs::write(later.join("manifest.sig"), "x").unwrap();

        let v = load_detail(d.path(), "stage-dev", None).unwrap();
        assert_eq!(v.recent_runs.len(), 3);
        // newest first by mtime, then by run_id descending on ties.
        assert_eq!(v.recent_runs[0].run_id, "01HZ000000000000000000000C");
        assert!(v.recent_runs[0].manifest_present);
        assert!(v.recent_runs[0].manifest_sig_present);
        for r in &v.recent_runs {
            assert_eq!(r.repo, "stage-dev");
        }
    }

    const MANIFEST_TWO_JOBS: &str = r#"
[run]
id = "01HZ000000000000000000000A"
mode = "release"

[run.summary]
recipes_total = 2
recipes_ok = 1
recipes_fail = 1

[[jobs]]
id = "01HZ00000000000000000000J1"
recipe = "filesystem"
state = "succeeded"

[[jobs]]
id = "01HZ00000000000000000000J2"
recipe = "zlib"
state = "failed"
"#;

    #[test]
    fn run_summary_carries_recipe_hint_from_manifest() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let run = d.path().join("stage-dev").join("runs").join("01HZ000000000000000000000A");
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join("manifest.toml"), MANIFEST_TWO_JOBS).unwrap();
        let v = load_detail(d.path(), "stage-dev", None).unwrap();
        let r = &v.recent_runs[0];
        assert_eq!(r.recipes, vec!["filesystem".to_string(), "zlib".to_string()]);
        assert_eq!(r.recipes_total, 2);
        assert_eq!(r.recipes_ok, 1);
        assert_eq!(r.recipes_fail, 1);
    }

    #[test]
    fn run_summary_caps_recipe_hint_but_keeps_total() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let run = d.path().join("stage-dev").join("runs").join("01HZ000000000000000000000B");
        fs::create_dir_all(&run).unwrap();
        let mut body = String::from("[run]\nid = \"x\"\n");
        for i in 0..10 {
            body.push_str(&format!("[[jobs]]\nrecipe = \"pkg-{i}\"\n"));
        }
        fs::write(run.join("manifest.toml"), body).unwrap();
        let v = load_detail(d.path(), "stage-dev", None).unwrap();
        let r = &v.recent_runs[0];
        assert_eq!(r.recipes.len(), RECIPE_HINT_MAX);
        assert_eq!(r.recipes[0], "pkg-0");
        // no [run.summary] -- total falls back to the job count.
        assert_eq!(r.recipes_total, 10);
    }

    #[test]
    fn run_summary_tolerates_missing_or_malformed_manifest() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let runs = d.path().join("stage-dev").join("runs");
        fs::create_dir_all(runs.join("01HZ000000000000000000000C")).unwrap();
        let bad = runs.join("01HZ000000000000000000000D");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("manifest.toml"), "not toml [").unwrap();
        let v = load_detail(d.path(), "stage-dev", None).unwrap();
        assert_eq!(v.recent_runs.len(), 2);
        for r in &v.recent_runs {
            assert!(r.recipes.is_empty());
            assert_eq!(r.recipes_total, 0);
            assert_eq!(r.recipes_ok, 0);
            assert_eq!(r.recipes_fail, 0);
        }
    }

    #[test]
    fn load_runs_view_returns_empty_when_no_repos_have_runs() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_runs_view(d.path()).unwrap();
        assert_eq!(v.repo_root, d.path().display().to_string());
        assert!(v.runs.is_empty());
    }

    #[test]
    fn load_runs_view_flattens_across_repos_newest_first() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        write_repo(d.path(), "stage-baseos", TARGETS_M4);
        // stage-dev gets one older run; stage-baseos gets a newer one.
        let dev_run = d.path().join("stage-dev").join("runs").join("01HZ00000000000000000A");
        fs::create_dir_all(&dev_run).unwrap();
        fs::write(dev_run.join("manifest.toml"), "x").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let base_run = d.path().join("stage-baseos").join("runs").join("01HZ00000000000000000B");
        fs::create_dir_all(&base_run).unwrap();
        fs::write(base_run.join("manifest.toml"), "x").unwrap();

        let v = load_runs_view(d.path()).unwrap();
        assert_eq!(v.runs.len(), 2);
        assert_eq!(v.runs[0].repo, "stage-baseos");
        assert_eq!(v.runs[0].run_id, "01HZ00000000000000000B");
        assert_eq!(v.runs[1].repo, "stage-dev");
    }

    #[test]
    fn load_runs_view_skips_scratch_subtree() {
        let d = tempfile::tempdir().unwrap();
        // scratch/ has a structurally similar subdir, but should be
        // ignored: scratch lives behind /local/scratch, not /local/runs.
        let scratch_run = d.path().join("scratch").join("01HZ00000000000000000X");
        fs::create_dir_all(&scratch_run).unwrap();
        fs::write(scratch_run.join("manifest.toml"), "x").unwrap();
        write_repo(d.path(), "stage-dev", TARGETS_HELLO);
        let v = load_runs_view(d.path()).unwrap();
        assert!(v.runs.is_empty(), "scratch must not appear in runs timeline");
    }

    #[test]
    fn load_runs_view_of_a_missing_repo_root_is_empty() {
        assert!(load_runs_view(Path::new("/nonexistent/repo-root")).unwrap().runs.is_empty());
    }

    #[test]
    fn tally_counts_multi_segment_subpackages() {
        let mut t = BTreeMap::new();
        for p in [
            "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta",
            "pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta",
            "pkgs/m4/lang/bg/1.4.19/2/x86_64/pkg-meta",
            "pkgs/m4/lang/cs/1.4.19/1/x86_64/pkg-meta",
            "compose/manifest.json",
        ] {
            t.insert(p.to_string(), serde_json::Value::Null);
        }
        let (p, s, v) = tally(&t);
        assert_eq!(p, 1);
        // main + lang/bg + lang/cs = 3 distinct (name, sub) tuples.
        assert_eq!(s, 3);
        // four pkg-meta entries (compose/... is skipped).
        assert_eq!(v, 4);
    }

    #[test]
    fn newest_mtime_ms_takes_the_largest_modified_time() {
        use std::time::{Duration, UNIX_EPOCH};
        let d = tempfile::tempdir().unwrap();
        let older = d.path().join("older");
        let newer = d.path().join("newer");
        fs::write(&older, "a").unwrap();
        fs::write(&newer, "b").unwrap();
        let set = |p: &Path, ms: u64| {
            std::fs::File::open(p)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_millis(ms))
                .unwrap();
        };
        set(&older, 1000);
        set(&newer, 2000);

        // Independent of slice order, the max wins.
        assert_eq!(newest_mtime_ms(&[older.as_path(), newer.as_path()]), 2000);
        assert_eq!(newest_mtime_ms(&[newer.as_path(), older.as_path()]), 2000);
        // No paths, or an unreadable path, yields 0.
        assert_eq!(newest_mtime_ms(&[]), 0);
        assert_eq!(newest_mtime_ms(&[Path::new("/no/such/file/here")]), 0);
    }
}
