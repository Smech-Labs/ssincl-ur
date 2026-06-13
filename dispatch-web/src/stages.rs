//! Local-stages read endpoint.
//!
//! `GET /local/stages` -- not proxied; dispatch-web derives the
//! bootstrap stage chain (stage0 -> stage1 -> stage2 -> ...) from the
//! on-disk data tree and projects it for the SPA. This is the
//! top-level "is the distro self-hosting" view; it sits above the
//! per-stage `#/convergence` drill-down (recipe-level DAG progress
//! within one build).
//!
//! Two axes, deliberately kept apart (see
//! `docs/design/bootstrap-rebuild.md`): reproducibility / progress
//! lives *inside* a stage (convergence); self-hosting is proved
//! *between* stages (here). The headline is the fixed-point banner.
//!
//! Data sources, all local reads (no dispatcher round-trip):
//!   - stage repo names: the catalog's declared `stage_repos` (when a
//!     validated catalog is present) unioned with on-disk
//!     `bootstrap-stage<N>` directories under `<repo_root>`.
//!   - per-stage presence / package count / latest run: reuses
//!     `crate::repos::load_detail`.
//!   - fixed-point status: the newest attestation TOML under the
//!     witness stage's `attestations/` dir, per bootstrap-rebuild.md.
//!
//! The buildroot edges (stageN's buildroot is stage(N-1)'s repo) are
//! orchestration convention, not catalog data -- the doc is explicit
//! that recipes and the catalog never encode a stage number.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

const STAGE_PREFIX: &str = "bootstrap-stage";

/// Read-side handle threaded into the server. All three are derived
/// from the data tree at startup; any may be `None` (explicit-config
/// mode, or a dev tree missing that piece).
#[derive(Clone, Default)]
pub struct LocalStages {
    pub catalog_root: Option<Arc<PathBuf>>,
    pub owner_key_path: Option<Arc<PathBuf>>,
    pub repo_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageChainView {
    /// Ordered stage0 -> stage1 -> ... by stage number.
    pub stages: Vec<StageLink>,
    /// `None` when no attestation has been written yet (the common
    /// case until a full bootstrap round has passed). The SPA renders
    /// a greyed "no attestation yet" banner.
    pub fixed_point: Option<FixedPointView>,
    pub source: StageSource,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageLink {
    /// Short label, e.g. "stage0", "stage1".
    pub stage: String,
    pub stage_num: u32,
    pub repo_name: String,
    /// Human label for the buildroot. stage0 has no repo buildroot
    /// (it is built from the upstream Fedora seed); higher stages name
    /// the predecessor repo.
    pub buildroot_label: String,
    /// `Some(predecessor repo name)` for stage >= 1; `None` for
    /// stage0. The edge the SPA draws.
    pub buildroot_repo: Option<String>,
    /// True when `<repo_root>/<repo_name>/metadata/targets.json`
    /// exists -- i.e. the stage has actually been built and published.
    pub present: bool,
    /// Newest run id under `<repo_root>/<repo_name>/runs/`, if any.
    pub latest_run_id: Option<String>,
    /// Distinct package count from the stage's TUF targets. 0 when the
    /// stage is declared-but-not-built or `repo_root` is absent.
    pub packages: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FixedPointView {
    /// "pass" when every recipe matched (recipes_fail == 0 and
    /// recipes_pass == recipes_total); "fail" otherwise.
    pub status: String,
    pub round_id: String,
    pub finished_at: String,
    pub registry: String,
    pub registry_sha: String,
    pub recipes_total: u32,
    pub recipes_pass: u32,
    pub recipes_fail: u32,
    /// Repo whose attestations/ dir the witness was read from.
    pub witness_repo: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageSource {
    pub catalog_root: String,
    pub repo_root: String,
}

/// On-disk shape of a bootstrap attestation (see
/// bootstrap-rebuild.md). Only the `[attestation]` table is read;
/// `[verifier]` and `[[targets]]` are ignored here -- the per-target
/// detail belongs on a future divergence drill-down, not the banner.
#[derive(Debug, Deserialize)]
struct AttestationFile {
    attestation: AttestationTable,
}

#[derive(Debug, Deserialize)]
struct AttestationTable {
    #[serde(default)]
    round_id: String,
    #[serde(default)]
    finished_at: String,
    #[serde(default)]
    registry: String,
    #[serde(default)]
    registry_sha: String,
    #[serde(default)]
    recipes_total: u32,
    #[serde(default)]
    recipes_pass: u32,
    #[serde(default)]
    recipes_fail: u32,
}

/// Project the stage chain. `catalog_root` + `owner_key_path` are used
/// only to read declared stage names (best-effort; validation failure
/// falls back to the on-disk scan). `repo_root` drives presence, run,
/// package-count, and attestation reads. At least one of the two roots
/// must be `Some` -- the handler enforces that before calling.
pub fn load_view(
    catalog_root: Option<&Path>,
    owner_key_path: Option<&Path>,
    repo_root: Option<&Path>,
) -> StageChainView {
    let mut names: BTreeSet<String> = BTreeSet::new();
    if let (Some(cat), Some(key)) = (catalog_root, owner_key_path) {
        // Best-effort: a catalog that fails to validate just means we
        // fall back to whatever is on disk. Stages are not the place
        // to surface catalog validation errors -- that is /local/catalog.
        if let Ok(view) = crate::catalog::load_view(cat, key) {
            for s in &view.stage_repos {
                if parse_stage_num(&s.name).is_some() {
                    names.insert(s.name.clone());
                }
            }
        }
    }
    if let Some(root) = repo_root {
        for name in scan_stage_dirs(root) {
            names.insert(name);
        }
    }

    let mut links: Vec<StageLink> = names
        .into_iter()
        .filter_map(|name| {
            let n = parse_stage_num(&name)?;
            Some(build_link(name, n, repo_root))
        })
        .collect();
    links.sort_by_key(|l| l.stage_num);

    let fixed_point = repo_root.and_then(|root| load_fixed_point(root, &links));

    StageChainView {
        stages: links,
        fixed_point,
        source: StageSource {
            catalog_root: catalog_root
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(none)".to_string()),
            repo_root: repo_root
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(none)".to_string()),
        },
    }
}

fn build_link(name: String, n: u32, repo_root: Option<&Path>) -> StageLink {
    let (buildroot_label, buildroot_repo) = if n == 0 {
        ("upstream Fedora RPMs (seed)".to_string(), None)
    } else {
        let pred = format!("{STAGE_PREFIX}{}", n - 1);
        (pred.clone(), Some(pred))
    };
    let (present, packages, latest_run_id) = match repo_root {
        Some(root) => match crate::repos::load_detail(root, &name) {
            Ok(detail) => (
                true,
                detail.summary.packages,
                detail.recent_runs.first().map(|r| r.run_id.clone()),
            ),
            Err(_) => (false, 0, None),
        },
        None => (false, 0, None),
    };
    StageLink {
        stage: format!("stage{n}"),
        stage_num: n,
        repo_name: name,
        buildroot_label,
        buildroot_repo,
        present,
        latest_run_id,
        packages,
    }
}

/// The witness is the highest-numbered present stage (per the doc the
/// attestation lives under `bootstrap-stage2`, but reading from the
/// top of whatever chain exists keeps this correct if the subset grows
/// a stage3 witness). Read the newest `attestations/*.toml`.
fn load_fixed_point(repo_root: &Path, links: &[StageLink]) -> Option<FixedPointView> {
    let witness = links.iter().filter(|l| l.present).max_by_key(|l| l.stage_num)?;
    let dir = repo_root.join(&witness.repo_name).join("attestations");
    let path = newest_toml(&dir)?;
    let bytes = std::fs::read_to_string(&path).ok()?;
    let parsed: AttestationFile = toml::from_str(&bytes).ok()?;
    let a = parsed.attestation;
    let status = if a.recipes_fail == 0 && a.recipes_pass == a.recipes_total && a.recipes_total > 0
    {
        "pass"
    } else {
        "fail"
    };
    Some(FixedPointView {
        status: status.to_string(),
        round_id: a.round_id,
        finished_at: a.finished_at,
        registry: a.registry,
        registry_sha: a.registry_sha,
        recipes_total: a.recipes_total,
        recipes_pass: a.recipes_pass,
        recipes_fail: a.recipes_fail,
        witness_repo: witness.repo_name.clone(),
    })
}

/// Newest `*.toml` under `dir` by mtime, ties broken by filename
/// descending (round ids are ULIDs -- monotonic by mint time). `None`
/// when the dir is absent or holds no `.toml`.
fn newest_toml(dir: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let mtime = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        candidates.push((mtime, path));
    }
    pick_newest(candidates)
}

/// Pick the `(mtime, path)` with the greatest mtime, ties broken by the
/// greater path. Order-independent for any set of distinct paths.
fn pick_newest(candidates: Vec<(u64, PathBuf)>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .reduce(|best, cur| {
            if cur.0 > best.0 || (cur.0 == best.0 && cur.1 > best.1) {
                cur
            } else {
                best
            }
        })
        .map(|(_, p)| p)
}

/// Immediate `bootstrap-stage<N>` child directories of `repo_root`.
/// The `bootstrap-stage3-*` diagnostic variants do not parse as a bare
/// integer and are intentionally excluded.
fn scan_stage_dirs(repo_root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(repo_root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
        .filter(|name| parse_stage_num(name).is_some())
        .collect()
}

/// Parse the trailing integer of a `bootstrap-stage<N>` repo name.
/// Returns `None` for non-stage repos and for the `stage3-*`
/// diagnostic suffixes (whose tail is not a bare integer).
fn parse_stage_num(name: &str) -> Option<u32> {
    name.strip_prefix(STAGE_PREFIX)?.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_repo(root: &Path, name: &str, packages: usize) {
        let meta = root.join(name).join("metadata");
        fs::create_dir_all(&meta).unwrap();
        let entries: Vec<String> = (0..packages)
            .map(|i| {
                format!(
                    "\"pkgs/pkg{i}/bin/1.0.0/1/x86_64/pkg-meta\": {{\"length\": 1, \"hashes\": {{\"sha256\": \"aa\"}}}}"
                )
            })
            .collect();
        let body = format!(
            "{{\"signed\": {{\"_type\": \"targets\", \"version\": 1, \"expires\": \"2099-01-01T00:00:00Z\", \"targets\": {{{}}}}}, \"signatures\": []}}",
            entries.join(", ")
        );
        fs::write(meta.join("targets.json"), body).unwrap();
    }

    fn write_run(root: &Path, repo: &str, run_id: &str) {
        let run = root.join(repo).join("runs").join(run_id);
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join("manifest.toml"), "x").unwrap();
    }

    #[test]
    fn parses_stage_numbers_and_rejects_diagnostics() {
        assert_eq!(parse_stage_num("bootstrap-stage0"), Some(0));
        assert_eq!(parse_stage_num("bootstrap-stage2"), Some(2));
        assert_eq!(parse_stage_num("bootstrap-stage12"), Some(12));
        assert_eq!(parse_stage_num("bootstrap-stage3-01J6"), None);
        assert_eq!(parse_stage_num("stage-dev"), None);
        assert_eq!(parse_stage_num("release-dev"), None);
    }

    #[test]
    fn scans_on_disk_chain_in_order_with_buildroot_edges() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage0", 3);
        write_repo(d.path(), "bootstrap-stage1", 5);
        write_repo(d.path(), "bootstrap-stage2", 5);
        // a non-stage repo and a diagnostic must not appear
        write_repo(d.path(), "stage-dev", 9);
        fs::create_dir_all(d.path().join("bootstrap-stage3-diag")).unwrap();

        let v = load_view(None, None, Some(d.path()));
        let stages: Vec<&str> = v.stages.iter().map(|s| s.stage.as_str()).collect();
        assert_eq!(stages, vec!["stage0", "stage1", "stage2"]);

        assert_eq!(v.stages[0].buildroot_repo, None);
        assert_eq!(v.stages[0].buildroot_label, "upstream Fedora RPMs (seed)");
        assert_eq!(v.stages[1].buildroot_repo.as_deref(), Some("bootstrap-stage0"));
        assert_eq!(v.stages[2].buildroot_repo.as_deref(), Some("bootstrap-stage1"));

        assert!(v.stages[0].present);
        assert_eq!(v.stages[1].packages, 5);
        assert!(v.fixed_point.is_none());
    }

    #[test]
    fn reports_latest_run_per_stage() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage1", 1);
        write_run(d.path(), "bootstrap-stage1", "01J6AAA");
        write_run(d.path(), "bootstrap-stage1", "01J6ZZZ");
        let v = load_view(None, None, Some(d.path()));
        assert_eq!(v.stages[0].latest_run_id.as_deref(), Some("01J6ZZZ"));
    }

    #[test]
    fn reads_passing_fixed_point_from_witness_attestation() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage1", 2);
        write_repo(d.path(), "bootstrap-stage2", 2);
        let att = d.path().join("bootstrap-stage2").join("attestations");
        fs::create_dir_all(&att).unwrap();
        fs::write(
            att.join("01J6XYZ.toml"),
            "[attestation]\n\
             kind = \"bootstrap-fixed-point\"\n\
             round_id = \"01J6XYZ\"\n\
             finished_at = \"2026-05-15T14:23:11Z\"\n\
             registry = \"bootstrap\"\n\
             registry_sha = \"a1b2c3d\"\n\
             recipes_total = 198\n\
             recipes_pass = 198\n\
             recipes_fail = 0\n",
        )
        .unwrap();

        let v = load_view(None, None, Some(d.path()));
        let fp = v.fixed_point.expect("fixed point");
        assert_eq!(fp.status, "pass");
        assert_eq!(fp.round_id, "01J6XYZ");
        assert_eq!(fp.recipes_total, 198);
        assert_eq!(fp.witness_repo, "bootstrap-stage2");
    }

    #[test]
    fn marks_fixed_point_failed_on_any_divergence() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage2", 2);
        let att = d.path().join("bootstrap-stage2").join("attestations");
        fs::create_dir_all(&att).unwrap();
        fs::write(
            att.join("01J6XYZ.toml"),
            "[attestation]\nround_id = \"r\"\nrecipes_total = 198\nrecipes_pass = 197\nrecipes_fail = 1\n",
        )
        .unwrap();
        let v = load_view(None, None, Some(d.path()));
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    fn pn(items: &[(u64, &str)]) -> Option<String> {
        let v: Vec<(u64, PathBuf)> = items.iter().map(|(m, p)| (*m, PathBuf::from(p))).collect();
        pick_newest(v).map(|p| p.to_string_lossy().into_owned())
    }

    #[test]
    fn pick_newest_takes_greatest_mtime_regardless_of_order() {
        assert_eq!(pn(&[(1000, "b.toml"), (2000, "a.toml")]).as_deref(), Some("a.toml"));
        assert_eq!(pn(&[(2000, "a.toml"), (1000, "b.toml")]).as_deref(), Some("a.toml"));
    }

    #[test]
    fn pick_newest_breaks_mtime_ties_by_greater_path() {
        assert_eq!(pn(&[(1000, "a.toml"), (1000, "b.toml")]).as_deref(), Some("b.toml"));
        assert_eq!(pn(&[(1000, "b.toml"), (1000, "a.toml")]).as_deref(), Some("b.toml"));
    }

    #[test]
    fn pick_newest_is_none_on_empty() {
        assert_eq!(pn(&[]), None);
    }

    fn write_attestation(root: &Path, total: u64, pass: u64, fail: u64) {
        let att = root.join("bootstrap-stage2").join("attestations");
        fs::create_dir_all(&att).unwrap();
        fs::write(
            att.join("01J6XYZ.toml"),
            format!(
                "[attestation]\nround_id = \"r\"\nrecipes_total = {total}\nrecipes_pass = {pass}\nrecipes_fail = {fail}\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn fixed_point_fails_when_not_every_recipe_passed_even_with_zero_failures() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage2", 2);
        // No outright failures, but pass < total (still building): not a pass.
        write_attestation(d.path(), 198, 100, 0);
        let v = load_view(None, None, Some(d.path()));
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    #[test]
    fn fixed_point_fails_on_an_empty_round() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "bootstrap-stage2", 2);
        // total == 0: a zero-recipe round is never a pass.
        write_attestation(d.path(), 0, 0, 0);
        let v = load_view(None, None, Some(d.path()));
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    #[test]
    fn empty_when_no_stage_repos_present() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "stage-dev", 4);
        let v = load_view(None, None, Some(d.path()));
        assert!(v.stages.is_empty());
        assert!(v.fixed_point.is_none());
        assert_eq!(v.source.catalog_root, "(none)");
    }
}
