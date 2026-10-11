//! Local-stages read endpoint.
//!
//! `GET /local/stages` -- not proxied; dispatch-web derives the
//! native-base chain (`Seed -> Buildroot-N.1..N.5 -> Base -> Common`)
//! from the on-disk data tree and projects it for the SPA. This is the
//! top-level "is the distro self-hosting" view; it sits above the
//! per-stage `#/convergence` drill-down (recipe-level DAG progress
//! within one build).
//!
//! Two axes, deliberately kept apart (see
//! `docs/design/bootstrap-rebuild.md`): reproducibility / progress
//! lives *inside* a stage (convergence); self-hosting is proved by the
//! buildroot wave reaching a byte-identical fixed point (the
//! *triple-double* `N.(R-2) == N.(R-1) == N.R`). The headline is the
//! fixed-point banner.
//!
//! Data sources, all local reads (no dispatcher round-trip):
//!   - stage repo names: the catalog's declared `stage_repos` (when a
//!     validated catalog is present) unioned with on-disk chain repos
//!     (`Seed`, `Buildroot-<generation>.<round>`, `Base`, `Common`) under
//!     `<repo_root>`.
//!   - per-stage presence / package count / latest run: reuses
//!     `crate::repos::load_detail`.
//!   - fixed-point status: the newest attestation TOML under the
//!     converged native base's `attestations/` dir, per
//!     bootstrap-rebuild.md. Its `[verifier]` names the two repos that
//!     were compared -- the registry alone does not say which bytes
//!     were proved equal.
//!   - which repos are blessed: `crate::blessed` over
//!     `<data-dir>/config/blessed-bases.list`.
//!
//! The buildroot edges are orchestration convention, not catalog data:
//! `Buildroot-N.1` floors on `Seed`, each later round on its
//! predecessor, `Base` on the blessed tip, `Common` on `Base`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server. All three are derived
/// from the data tree at startup; any may be `None` (explicit-config
/// mode, or a dev tree missing that piece).
#[derive(Clone, Default)]
pub struct LocalStages {
    pub catalog_root: Option<Arc<PathBuf>>,
    pub owner_key_path: Option<Arc<PathBuf>>,
    pub repo_root: Option<Arc<PathBuf>>,
    /// `<data-dir>/config/blessed-bases.list`. Which repo a generation
    /// blessed is a recorded fact, not a name pattern -- see
    /// [`crate::blessed`].
    pub blessed_path: Option<Arc<PathBuf>>,
    /// The daemon's `topology.toml`. The chain is walked off the disk,
    /// so it also finds repos the daemon no longer declares; this is
    /// what tells the two apart. See [`StageLink::retired`].
    pub topology_path: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageChainView {
    /// Ordered `Seed -> Buildroot-N.1..N.5 -> Base -> Common`.
    pub stages: Vec<StageLink>,
    /// `None` when no attestation has been written yet (the common
    /// case until a full buildroot wave has converged). The SPA renders
    /// a greyed "no attestation yet" banner.
    pub fixed_point: Option<FixedPointView>,
    pub source: StageSource,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageLink {
    /// Human role label, e.g. "seed", "buildroot 1.1",
    /// "buildroot 1.5 (native base)", "base", "common".
    pub stage: String,
    /// Coarse role: `seed` | `buildroot` | `base` | `common`.
    pub kind: String,
    pub repo_name: String,
    /// Human label for the buildroot this repo builds against. `Seed`
    /// has no repo buildroot (it is built from the upstream Fedora
    /// seed); the rest name the repo they floor on.
    pub buildroot_label: String,
    /// `Some(buildroot repo name)` for every non-seed repo; `None` for
    /// `Seed`. The edge the SPA draws.
    pub buildroot_repo: Option<String>,
    /// True when `<repo_root>/<repo_name>/metadata/targets.json`
    /// exists -- i.e. the stage has actually been built and published.
    pub present: bool,
    /// Newest run id under `<repo_root>/<repo_name>/runs/`, if any.
    pub latest_run_id: Option<String>,
    /// Distinct package count from the stage's TUF targets. 0 when the
    /// stage is declared-but-not-built or `repo_root` is absent.
    pub packages: u64,
    /// Recorded in `blessed-bases.list`: a generation's converged tip,
    /// kept as a permanent floor. Not derivable from the round number --
    /// gens 1 and 2 converged at `.5`, gen 3 at `.4`.
    pub blessed: bool,
    /// On disk but no longer in the daemon's `topology.toml` -- a
    /// converged wave's intermediates, still occupying the chain view
    /// until their trees are reaped. Same flag as
    /// [`crate::repos::RepoSummaryView::retired`]; always false when
    /// there is no topology to compare against.
    pub retired: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FixedPointView {
    /// "pass" when every recipe matched (recipes_fail == 0 and
    /// recipes_pass == recipes_total) between two named, distinct repos;
    /// "unverified" when it matched but the record names no such pair (a
    /// pre-verifier record); "fail" otherwise. The record is unsigned:
    /// this is what it says, not a checked proof.
    pub status: String,
    pub round_id: String,
    pub finished_at: String,
    pub registry: String,
    pub registry_sha: String,
    pub recipes_total: u32,
    pub recipes_pass: u32,
    pub recipes_fail: u32,
    /// Repo whose attestations/ dir the witness was read from (the
    /// converged native base).
    pub witness_repo: String,
    /// The two repos the attestation proved byte-identical, from its
    /// `[verifier]` table. The registry says which recipes were built;
    /// only these say which repos were proved equal.
    pub stage1_repo: String,
    pub stage2_repo: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageSource {
    pub catalog_root: String,
    pub repo_root: String,
}

/// On-disk shape of a bootstrap attestation (see
/// bootstrap-rebuild.md). The `[attestation]` and `[verifier]` tables
/// are read; `[[targets]]` is ignored here -- the per-target detail
/// belongs on a future divergence drill-down, not the banner.
#[derive(Debug, Deserialize)]
struct AttestationFile {
    attestation: AttestationTable,
    #[serde(default)]
    verifier: VerifierTable,
}

#[derive(Debug, Deserialize, Default)]
struct VerifierTable {
    #[serde(default)]
    stage1_repo: String,
    #[serde(default)]
    stage2_repo: String,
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

/// A chain repo's role, parsed from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Seed,
    Buildroot { generation: u32, round: u32 },
    Base,
    Common,
}

/// Classify a repo name into its chain role, or `None` for a repo that
/// is not part of the native-base chain (e.g. `scratch`, or a
/// pre-rename `stage-dev`).
fn classify(name: &str) -> Option<Role> {
    // A repo in a stream is reported as `<stream>/<name>`; the role is a
    // property of the repo, not of the stream it belongs to, so classify the
    // last segment. Without this every streamed repo classified as None and
    // dropped out of the chain view entirely -- Sandcastle/Base simply was
    // not there, which reads as "the base repo does not exist".
    let name = name.rsplit('/').next().unwrap_or(name);
    match name {
        "Seed" => Some(Role::Seed),
        "Base" => Some(Role::Base),
        "Common" => Some(Role::Common),
        _ => {
            let (g, r) = name.strip_prefix("Buildroot-")?.split_once('.')?;
            Some(Role::Buildroot {
                generation: g.parse().ok()?,
                round: r.parse().ok()?,
            })
        }
    }
}

/// Total order over the chain: `Seed` first, then the buildroot wave by
/// `(generation, round)`, then `Base`, then `Common`.
fn order_key(role: Role) -> (u8, u32, u32) {
    match role {
        Role::Seed => (0, 0, 0),
        Role::Buildroot { generation, round } => (1, generation, round),
        Role::Base => (2, 0, 0),
        Role::Common => (3, 0, 0),
    }
}

fn kind_str(role: Role) -> &'static str {
    match role {
        Role::Seed => "seed",
        Role::Buildroot { .. } => "buildroot",
        Role::Base => "base",
        Role::Common => "common",
    }
}

/// The converged native base: the newest repo `blessed-bases.list` names
/// that is actually in the set. A wave blesses the round its
/// triple-double holds at, which is NOT a fixed round number, so this
/// cannot be re-derived from the name -- the recorded fact is the only
/// truth. Falls back to the highest buildroot round present, so a wave
/// that is mid-flight (or a tree blessed before the list existed) still
/// draws a sensible edge. `None` when the set has no buildroot repos.
fn converged_native_base(roles: &[(String, Role)], blessed: &[String]) -> Option<String> {
    let buildroots = || {
        roles.iter().filter_map(|(n, r)| match r {
            Role::Buildroot { generation, round } => Some((*generation, *round, n)),
            _ => None,
        })
    };
    blessed
        .iter()
        .rev()
        .find_map(|b| roles.iter().find(|(n, _)| same_repo(b, n)).map(|(n, _)| n.clone()))
        .or_else(|| {
            buildroots()
                .max_by_key(|(generation, round, _)| (*generation, *round))
                .map(|(_, _, n)| n.clone())
        })
}

/// Project the native-base chain. `catalog_root` + `owner_key_path` are
/// used only to read declared stage names (best-effort; validation
/// failure falls back to the on-disk scan). `repo_root` drives
/// presence, run, package-count, and attestation reads. At least one of
/// the two roots must be `Some` -- the handler enforces that before
/// calling.
pub fn load_view(
    catalog_root: Option<&Path>,
    owner_key_path: Option<&Path>,
    repo_root: Option<&Path>,
    blessed: &[String],
    declared: Option<&crate::topology::Declared>,
) -> StageChainView {
    let mut names: BTreeSet<String> = BTreeSet::new();
    if let (Some(cat), Some(key)) = (catalog_root, owner_key_path) {
        // Best-effort: a catalog that fails to validate just means we
        // fall back to whatever is on disk. Stages are not the place
        // to surface catalog validation errors -- that is /local/catalog.
        if let Ok(view) = crate::catalog::load_view(cat, key) {
            for s in &view.stage_repos {
                if classify(&s.name).is_some() {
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

    let mut roles: Vec<(String, Role)> = names
        .into_iter()
        .filter_map(|name| classify(&name).map(|r| (name, r)))
        .collect();
    roles.sort_by_key(|(_, r)| order_key(*r));

    let native_base = converged_native_base(&roles, blessed);
    let names: Vec<String> = roles.iter().map(|(n, _)| n.clone()).collect();
    let links: Vec<StageLink> = roles
        .iter()
        .map(|(name, role)| {
            build_link(
                name,
                *role,
                &names,
                native_base.as_deref(),
                repo_root,
                blessed,
                declared,
            )
        })
        .collect();

    // Witness = the converged native base if it is actually built
    // (that is where the fixed-point attestation lands).
    let fixed_point = match (repo_root, native_base.as_deref()) {
        (Some(root), Some(witness)) if links.iter().any(|l| l.repo_name == witness && l.present) => {
            load_fixed_point(root, witness)
        }
        _ => None,
    };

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

fn build_link(
    name: &str,
    role: Role,
    names: &[String],
    native_base: Option<&str>,
    repo_root: Option<&Path>,
    blessed: &[String],
    declared: Option<&crate::topology::Declared>,
) -> StageLink {
    let (buildroot_label, buildroot_repo) = match role {
        Role::Seed => ("upstream Fedora RPMs (seed)".to_string(), None),
        Role::Buildroot { generation, round } => {
            if round <= 1 {
                if generation <= 1 {
                    let pred = sibling(names, name, "Seed");
                    (pred.clone(), Some(pred))
                } else {
                    // Round 1 floors on the PREVIOUS generation's blessed
                    // tip, whatever round that was. `.5` is only the
                    // fallback for a tree with no recorded bless.
                    let bare = blessed_tip_of(blessed, generation - 1)
                        .unwrap_or_else(|| format!("Buildroot-{}.5", generation - 1));
                    let pred = sibling(names, name, &bare);
                    (pred.clone(), Some(pred))
                }
            } else {
                let pred = sibling(names, name, &format!("Buildroot-{generation}.{}", round - 1));
                (pred.clone(), Some(pred))
            }
        }
        Role::Base => match native_base {
            Some(nb) => (nb.to_string(), Some(nb.to_string())),
            None => ("(native base)".to_string(), None),
        },
        Role::Common => {
            let pred = sibling(names, name, "Base");
            (pred.clone(), Some(pred))
        }
    };

    let is_native_base = native_base == Some(name);
    let stage = match role {
        Role::Seed => "seed".to_string(),
        Role::Buildroot { generation, round } if is_native_base => {
            format!("buildroot {generation}.{round} (native base)")
        }
        Role::Buildroot { generation, round } => format!("buildroot {generation}.{round}"),
        Role::Base => "base".to_string(),
        Role::Common => "common".to_string(),
    };

    let (present, packages, latest_run_id) = match repo_root {
        Some(root) => match crate::repos::load_detail(root, name, declared) {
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
        stage,
        kind: kind_str(role).to_string(),
        repo_name: name.to_string(),
        buildroot_label,
        buildroot_repo,
        present,
        latest_run_id,
        packages,
        blessed: blessed.iter().any(|b| same_repo(b, name)),
        retired: repo_root
            .zip(declared)
            .is_some_and(|(root, d)| !d.contains(root, name)),
    }
}

/// The blessed tip recorded for one generation, if any, as a bare name.
fn blessed_tip_of(blessed: &[String], generation: u32) -> Option<String> {
    let prefix = format!("Buildroot-{generation}.");
    blessed
        .iter()
        .rev()
        .map(|b| last_segment(b))
        .find(|b| b.starts_with(&prefix))
        .map(str::to_string)
}

fn last_segment(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// A blessed record names `repo` when equal, or when the record is bare
/// and `repo` is the same name inside a stream.
fn same_repo(record: &str, repo: &str) -> bool {
    record == repo || (!record.contains('/') && last_segment(repo) == record)
}

/// The repo called `bare` in `own`'s stream when one exists, else any
/// repo of that name, else the name qualified like `own`.
fn sibling(names: &[String], own: &str, bare: &str) -> String {
    let same_stream = match own.rsplit_once('/') {
        Some((stream, _)) => format!("{stream}/{bare}"),
        None => bare.to_string(),
    };
    if names.contains(&same_stream) {
        return same_stream;
    }
    names
        .iter()
        .find(|n| last_segment(n) == bare)
        .cloned()
        .unwrap_or(same_stream)
}

/// Read the newest `attestations/*.toml` under `<repo_root>/<witness>`.
fn load_fixed_point(repo_root: &Path, witness: &str) -> Option<FixedPointView> {
    let dir = repo_root.join(witness).join("attestations");
    let path = newest_toml(&dir)?;
    let bytes = std::fs::read_to_string(&path).ok()?;
    let parsed: AttestationFile = toml::from_str(&bytes).ok()?;
    let (a, v) = (parsed.attestation, parsed.verifier);
    let matched = a.recipes_fail == 0 && a.recipes_pass == a.recipes_total && a.recipes_total > 0;
    let paired = !v.stage1_repo.is_empty() && !v.stage2_repo.is_empty() && v.stage1_repo != v.stage2_repo;
    let status = match (matched, paired) {
        (true, true) => "pass",
        (true, false) => "unverified",
        (false, _) => "fail",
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
        witness_repo: witness.to_string(),
        stage1_repo: v.stage1_repo,
        stage2_repo: v.stage2_repo,
    })
}

/// Newest `*.toml` under `dir` by filename (round ids are ULIDs, so a
/// copy or restore that rewrites mtimes cannot reorder them), mtime only
/// breaking ties. `None` when the dir is absent or holds no `.toml`.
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

fn pick_newest(candidates: Vec<(u64, PathBuf)>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)))
        .map(|(_, p)| p)
}

/// Directories under `repo_root` that classify as chain repos, at both
/// depths: a repo in no stream sits at `<root>/<name>`, one in a stream at
/// `<root>/<stream>/<name>` and is reported qualified. `scratch/` and any
/// non-chain directory are excluded.
fn scan_stage_dirs(repo_root: &Path) -> Vec<String> {
    fn dirs(at: &Path) -> Vec<(String, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(at) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .map(|s| (s.to_string(), e.path()))
                    .filter(|(n, _)| n != "scratch")
            })
            .collect()
    }
    let mut out = Vec::new();
    for (name, path) in dirs(repo_root) {
        if classify(&name).is_some() {
            out.push(name);
            continue;
        }
        // Not a chain repo itself: possibly a stream directory. Descend once.
        for (child, _) in dirs(&path) {
            let qualified = format!("{name}/{child}");
            if classify(&qualified).is_some() {
                out.push(qualified);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {

    // A streamed repo classifies by its role, not by the stream it is in.
    // Without this Sandcastle/Base classified as None and vanished from the
    // chain view -- which reads as "the base repo does not exist".
    #[test]
    fn classify_reads_the_role_from_a_stream_qualified_name() {
        assert_eq!(classify("Sandcastle/Base"), classify("Base"));
        assert_eq!(classify("Sandcastle/Common"), classify("Common"));
        assert_eq!(classify("Khufu/Base"), classify("Base"));
        // A stream directory is not itself a role.
        assert_eq!(classify("Sandcastle"), None);
    }

    #[test]
    fn scan_stage_dirs_finds_repos_at_both_depths() {
        let d = tempfile::tempdir().unwrap();
        for rel in ["Seed", "Buildroot-4.5", "Sandcastle/Base", "Sandcastle/Common"] {
            fs::create_dir_all(d.path().join(rel)).unwrap();
        }
        // scratch is excluded at the top level, and never descended into.
        fs::create_dir_all(d.path().join("scratch/J1")).unwrap();
        let mut got = scan_stage_dirs(d.path());
        got.sort();
        assert_eq!(
            got,
            vec![
                "Buildroot-4.5".to_string(),
                "Sandcastle/Base".to_string(),
                "Sandcastle/Common".to_string(),
                "Seed".to_string(),
            ]
        );
    }

    // A directory that is neither a chain repo nor a stream holding one
    // contributes nothing rather than being reported as a repo.
    #[test]
    fn scan_stage_dirs_ignores_unrelated_directories() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("dist")).unwrap();
        fs::create_dir_all(d.path().join("Sandcastle/Base")).unwrap();
        assert_eq!(scan_stage_dirs(d.path()), vec!["Sandcastle/Base".to_string()]);
    }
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

    fn write_attestation(root: &Path, witness: &str, total: u64, pass: u64, fail: u64) {
        let att = root.join(witness).join("attestations");
        fs::create_dir_all(&att).unwrap();
        fs::write(
            att.join("01J6XYZ.toml"),
            format!(
                "[attestation]\nround_id = \"r\"\nrecipes_total = {total}\nrecipes_pass = {pass}\nrecipes_fail = {fail}\n"
            ),
        )
        .unwrap();
    }

    fn write_attestation_with_verifier(root: &Path, witness: &str, stage1: &str, stage2: &str) {
        let att = root.join(witness).join("attestations");
        fs::create_dir_all(&att).unwrap();
        fs::write(
            att.join("01J6XYZ.toml"),
            format!(
                "[attestation]\nround_id = \"r\"\nrecipes_total = 4\nrecipes_pass = 4\nrecipes_fail = 0\n\n\
                 [verifier]\nstage1_repo = \"{stage1}\"\nstage2_repo = \"{stage2}\"\n"
            ),
        )
        .unwrap();
    }

    // The chain is walked off the disk, so a converged wave's
    // intermediates stay in it until their trees are reaped. They are
    // still real rows -- packages, runs, a floor edge others point at --
    // so they are labelled rather than dropped.
    #[test]
    fn the_chain_labels_repos_the_topology_dropped() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-5.4", "Buildroot-5.5"] {
            write_repo(d.path(), r, 2);
        }
        let p = d.path().join("topology.toml");
        std::fs::write(
            &p,
            format!(
                "[[stage_repos]]\nname = \"Buildroot-5.5\"\nroot = \"{}\"\n",
                d.path().join("Buildroot-5.5").display()
            ),
        )
        .unwrap();
        let declared = crate::topology::Declared::read(Some(&p)).unwrap();
        let v = load_view(None, None, Some(d.path()), &[], Some(&declared));
        let by = |n: &str| v.stages.iter().find(|s| s.repo_name == n).unwrap();
        assert!(by("Buildroot-5.4").retired, "dropped from the layout");
        assert!(by("Buildroot-5.4").present, "and still on disk");
        assert!(!by("Buildroot-5.5").retired, "still declared");
    }

    #[test]
    fn the_chain_labels_nothing_without_a_topology() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-5.4", 2);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert!(v.stages.iter().all(|s| !s.retired));
    }

    #[test]
    fn blessed_tip_comes_from_the_record_not_the_round_number() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-3.2", "Buildroot-3.3", "Buildroot-3.4", "Base"] {
            write_repo(d.path(), r, 2);
        }
        // Generation 3 converged at .4. Nothing named .5 exists, and the
        // tip must not be guessed from the highest round either -- the
        // record is what makes it blessed.
        let v = load_view(None, None, Some(d.path()), &["Buildroot-3.3".to_string()], None);
        let base = v.stages.iter().find(|s| s.repo_name == "Base").unwrap();
        assert_eq!(base.buildroot_repo.as_deref(), Some("Buildroot-3.3"));
        let flagged: Vec<&str> = v
            .stages
            .iter()
            .filter(|s| s.blessed)
            .map(|s| s.repo_name.as_str())
            .collect();
        assert_eq!(flagged, vec!["Buildroot-3.3"]);
    }

    #[test]
    fn round_one_floors_on_the_previous_generations_recorded_tip() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-2.4", "Buildroot-3.1"] {
            write_repo(d.path(), r, 1);
        }
        let v = load_view(None, None, Some(d.path()), &["Buildroot-2.4".to_string()], None);
        let r1 = v.stages.iter().find(|s| s.repo_name == "Buildroot-3.1").unwrap();
        assert_eq!(r1.buildroot_repo.as_deref(), Some("Buildroot-2.4"));
    }

    #[test]
    fn with_no_record_the_native_base_falls_back_to_the_highest_round() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-3.2", "Buildroot-3.4", "Base"] {
            write_repo(d.path(), r, 1);
        }
        let v = load_view(None, None, Some(d.path()), &[], None);
        let base = v.stages.iter().find(|s| s.repo_name == "Base").unwrap();
        assert_eq!(base.buildroot_repo.as_deref(), Some("Buildroot-3.4"));
        assert!(v.stages.iter().all(|s| !s.blessed));
    }

    #[test]
    fn fixed_point_carries_the_repos_that_were_compared() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-3.3", "Buildroot-3.4"] {
            write_repo(d.path(), r, 1);
        }
        write_attestation_with_verifier(d.path(), "Buildroot-3.4", "Buildroot-3.3", "Buildroot-3.4");
        let v = load_view(None, None, Some(d.path()), &["Buildroot-3.4".to_string()], None);
        let fp = v.fixed_point.expect("attestation present");
        assert_eq!(fp.stage1_repo, "Buildroot-3.3");
        assert_eq!(fp.stage2_repo, "Buildroot-3.4");
        assert_eq!(fp.witness_repo, "Buildroot-3.4");
    }

    #[test]
    fn a_pre_verifier_attestation_loads_as_unverified() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.5", 1);
        write_attestation(d.path(), "Buildroot-1.5", 4, 4, 0);
        let v = load_view(None, None, Some(d.path()), &[], None);
        let fp = v.fixed_point.expect("attestation present");
        assert_eq!(fp.status, "unverified", "a match between no named repos proves nothing");
        assert!(fp.stage1_repo.is_empty());
    }

    #[test]
    fn a_record_proving_a_repo_equal_to_itself_is_unverified() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.5", 1);
        write_attestation_with_verifier(d.path(), "Buildroot-1.5", "Buildroot-1.5", "Buildroot-1.5");
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert_eq!(v.fixed_point.expect("attestation").status, "unverified");
    }

    #[test]
    fn streamed_repos_draw_qualified_edges() {
        let d = tempfile::tempdir().unwrap();
        for r in [
            "Sandcastle/Buildroot-1.1",
            "Sandcastle/Buildroot-1.5",
            "Sandcastle/Buildroot-2.1",
            "Sandcastle/Buildroot-2.2",
            "Sandcastle/Seed",
            "Sandcastle/Base",
            "Sandcastle/Common",
        ] {
            write_repo(d.path(), r, 1);
        }
        let blessed = ["Buildroot-1.5".to_string()];
        let v = load_view(None, None, Some(d.path()), &blessed, None);
        let edge = |n: &str| {
            v.stages.iter().find(|s| s.repo_name == n).unwrap().buildroot_repo.clone().unwrap()
        };
        assert_eq!(edge("Sandcastle/Buildroot-1.1"), "Sandcastle/Seed");
        assert_eq!(edge("Sandcastle/Buildroot-2.1"), "Sandcastle/Buildroot-1.5");
        assert_eq!(edge("Sandcastle/Buildroot-2.2"), "Sandcastle/Buildroot-2.1");
        assert_eq!(edge("Sandcastle/Common"), "Sandcastle/Base");
        let flagged: Vec<&str> =
            v.stages.iter().filter(|s| s.blessed).map(|s| s.repo_name.as_str()).collect();
        assert_eq!(flagged, vec!["Sandcastle/Buildroot-1.5"]);
    }

    #[test]
    fn blessed_tip_of_finds_a_qualified_record() {
        let blessed = ["Sandcastle/Buildroot-4.3".to_string()];
        assert_eq!(blessed_tip_of(&blessed, 4).as_deref(), Some("Buildroot-4.3"));
        assert_eq!(blessed_tip_of(&blessed, 3), None);
    }

    #[test]
    fn classifies_chain_roles_and_rejects_non_chain() {
        assert_eq!(classify("Seed"), Some(Role::Seed));
        assert_eq!(classify("Base"), Some(Role::Base));
        assert_eq!(classify("Common"), Some(Role::Common));
        assert_eq!(classify("Buildroot-1.1"), Some(Role::Buildroot { generation: 1, round: 1 }));
        assert_eq!(classify("Buildroot-2.5"), Some(Role::Buildroot { generation: 2, round: 5 }));
        assert_eq!(classify("scratch"), None);
        assert_eq!(classify("stage-dev"), None);
        assert_eq!(classify("Buildroot-1"), None);
        assert_eq!(classify("Buildroot-x.y"), None);
    }

    #[test]
    fn orders_chain_and_draws_buildroot_edges() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Seed", "Buildroot-1.1", "Buildroot-1.2", "Buildroot-1.5", "Base", "Common"] {
            write_repo(d.path(), r, 3);
        }
        // scratch and a pre-rename repo must not appear.
        write_repo(d.path(), "scratch", 9);
        write_repo(d.path(), "stage-dev", 9);

        let v = load_view(None, None, Some(d.path()), &[], None);
        let names: Vec<&str> = v.stages.iter().map(|s| s.repo_name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Seed", "Buildroot-1.1", "Buildroot-1.2", "Buildroot-1.5", "Base", "Common"]
        );

        // Seed floors on the upstream seed (no repo edge).
        assert_eq!(v.stages[0].buildroot_repo, None);
        assert_eq!(v.stages[0].buildroot_label, "upstream Fedora RPMs (seed)");
        // Buildroot-1.1 floors on Seed; 1.2 on 1.1.
        assert_eq!(v.stages[1].buildroot_repo.as_deref(), Some("Seed"));
        assert_eq!(v.stages[2].buildroot_repo.as_deref(), Some("Buildroot-1.1"));
        // Base floors on the converged native base (highest .5 present).
        assert_eq!(v.stages[4].kind, "base");
        assert_eq!(v.stages[4].buildroot_repo.as_deref(), Some("Buildroot-1.5"));
        // Common floors on Base.
        assert_eq!(v.stages[5].kind, "common");
        assert_eq!(v.stages[5].buildroot_repo.as_deref(), Some("Base"));
    }

    #[test]
    fn regen_round_one_floors_on_prior_generation_dotfive() {
        let d = tempfile::tempdir().unwrap();
        for r in ["Buildroot-1.5", "Buildroot-2.1", "Buildroot-2.2"] {
            write_repo(d.path(), r, 3);
        }
        let v = load_view(None, None, Some(d.path()), &[], None);
        let two_one = v.stages.iter().find(|s| s.repo_name == "Buildroot-2.1").unwrap();
        // Only the very first wave floors on Seed; a re-bless generation's round 1
        // floors on the prior generation's converged .5.
        assert_eq!(two_one.buildroot_repo.as_deref(), Some("Buildroot-1.5"));
        assert_eq!(two_one.buildroot_label, "Buildroot-1.5");
        let two_two = v.stages.iter().find(|s| s.repo_name == "Buildroot-2.2").unwrap();
        assert_eq!(two_two.buildroot_repo.as_deref(), Some("Buildroot-2.1"));
    }

    #[test]
    fn labels_the_converged_round_as_native_base() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.4", 1);
        write_repo(d.path(), "Buildroot-1.5", 1);
        let v = load_view(None, None, Some(d.path()), &[], None);
        let five = v.stages.iter().find(|s| s.repo_name == "Buildroot-1.5").unwrap();
        assert_eq!(five.stage, "buildroot 1.5 (native base)");
        let four = v.stages.iter().find(|s| s.repo_name == "Buildroot-1.4").unwrap();
        assert_eq!(four.stage, "buildroot 1.4");
    }

    #[test]
    fn reports_packages_presence_and_latest_run() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.1", 5);
        write_run(d.path(), "Buildroot-1.1", "01J6AAA");
        write_run(d.path(), "Buildroot-1.1", "01J6ZZZ");
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert!(v.stages[0].present);
        assert_eq!(v.stages[0].packages, 5);
        assert_eq!(v.stages[0].latest_run_id.as_deref(), Some("01J6ZZZ"));
    }

    #[test]
    fn reads_passing_fixed_point_from_converged_witness() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.4", 2);
        write_repo(d.path(), "Buildroot-1.5", 2);
        write_repo(d.path(), "Base", 2);
        write_attestation(d.path(), "Buildroot-1.5", 1832, 1832, 0);
        let rec = d.path().join("Buildroot-1.5/attestations/01J6XYZ.toml");
        let mut text = fs::read_to_string(&rec).unwrap();
        text.push_str("\n[verifier]\nstage1_repo = \"Buildroot-1.4\"\nstage2_repo = \"Buildroot-1.5\"\n");
        fs::write(&rec, text).unwrap();

        let v = load_view(None, None, Some(d.path()), &[], None);
        let fp = v.fixed_point.expect("fixed point");
        assert_eq!(fp.status, "pass");
        assert_eq!(fp.recipes_total, 1832);
        assert_eq!(fp.witness_repo, "Buildroot-1.5");
    }

    #[test]
    fn marks_fixed_point_failed_on_divergence() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.5", 2);
        write_attestation(d.path(), "Buildroot-1.5", 198, 197, 1);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    #[test]
    fn fixed_point_fails_when_not_every_recipe_passed() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.5", 2);
        // No outright failures, but pass < total (still building): not a pass.
        write_attestation(d.path(), "Buildroot-1.5", 198, 100, 0);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    #[test]
    fn fixed_point_fails_on_empty_round() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.5", 2);
        write_attestation(d.path(), "Buildroot-1.5", 0, 0, 0);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert_eq!(v.fixed_point.unwrap().status, "fail");
    }

    #[test]
    fn an_unbuilt_witness_reports_no_fixed_point_even_with_an_attestation() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "Buildroot-1.4", 2);
        write_attestation(d.path(), "Buildroot-1.5", 198, 198, 0);
        let v = load_view(None, None, Some(d.path()), &[], None);
        let witness = v.stages.iter().find(|l| l.repo_name == "Buildroot-1.5").unwrap();
        assert!(!witness.present);
        assert!(v.fixed_point.is_none());
    }

    #[test]
    fn sibling_prefers_its_own_stream_then_any_repo_of_that_name() {
        let names: Vec<String> = ["a/Base", "x/Common", "s/Base"].iter().map(|n| n.to_string()).collect();
        assert_eq!(sibling(&names, "s/Common", "Base"), "s/Base");
        assert_eq!(sibling(&names, "s/Base", "Common"), "x/Common");
        assert_eq!(sibling(&names, "s/Base", "Seed"), "s/Seed");
        assert_eq!(sibling(&names, "Base", "Seed"), "Seed");
    }

    #[test]
    fn no_fixed_point_when_converged_round_absent() {
        let d = tempfile::tempdir().unwrap();
        // Only early rounds built; no .5 witness yet.
        write_repo(d.path(), "Buildroot-1.1", 2);
        write_repo(d.path(), "Buildroot-1.2", 2);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert!(v.fixed_point.is_none());
    }

    fn pn(items: &[(u64, &str)]) -> Option<String> {
        let v: Vec<(u64, PathBuf)> = items.iter().map(|(m, p)| (*m, PathBuf::from(p))).collect();
        pick_newest(v).map(|p| p.to_string_lossy().into_owned())
    }

    #[test]
    fn pick_newest_takes_the_greatest_round_id_whatever_the_mtimes() {
        let older = "01J6AAAAAAAAAAAAAAAAAAAAAA.toml";
        let newer = "01J6BBBBBBBBBBBBBBBBBBBBBB.toml";
        assert_eq!(pn(&[(2000, older), (1000, newer)]).as_deref(), Some(newer));
        assert_eq!(pn(&[(1000, newer), (2000, older)]).as_deref(), Some(newer));
    }

    #[test]
    fn pick_newest_breaks_name_ties_by_mtime() {
        assert_eq!(pn(&[(1000, "a.toml"), (2000, "a.toml")]), Some("a.toml".into()));
    }

    #[test]
    fn pick_newest_is_none_on_empty() {
        assert_eq!(pn(&[]), None);
    }

    #[test]
    fn empty_when_no_chain_repos_present() {
        let d = tempfile::tempdir().unwrap();
        write_repo(d.path(), "scratch", 4);
        let v = load_view(None, None, Some(d.path()), &[], None);
        assert!(v.stages.is_empty());
        assert!(v.fixed_point.is_none());
        assert_eq!(v.source.catalog_root, "(none)");
    }
}
