//! Review-time diff between an attempt (or the proposal that wraps
//! its winning attempt) and the *target repo's current version of the
//! same package it updates*.
//!
//! Designer owns the canonical recipe trees and reads published
//! `pkg-meta` from each registry's stage repo, both located through the
//! dispatcher topology, so it can answer, for any attempt:
//!
//! - **provenance** -- which closure, what authored it (`seed` /
//!   `manual`), the full root-to-leaf mutation chain;
//! - **destination** -- the registry + stage repo it would land in;
//! - **classification** -- `new` (no canonical recipe yet) vs `update`;
//! - **recipe diff** -- per recipe-component file: added / removed /
//!   modified (unified diff) / unchanged. Always available, so every
//!   step is inspectable *before* a proposal is ever filed;
//! - **pkg-meta + contents diff** -- per built subpackage, the
//!   `pkg-meta` unified diff and the file-contents delta against the
//!   currently-canonical NVR (best-effort; only when the attempt built).
//!
//! The same core feeds both the designer-api `GET .../diff` endpoints
//! and the designer-mcp `*_inspect` tools, so the web and MCP surfaces
//! stay in lockstep.

use registry_layout::RegistryLayout;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use similar::TextDiff;

use crate::id::{AttemptId, ProposalId};
use crate::journal::Journal;

/// Why a diff could not be built: the addressed row is absent, or the
/// journal failed. Serializes as its message, the shape callers always saw.
#[derive(Debug, PartialEq, Eq)]
pub enum DiffError {
    NotFound(String),
    Failed(String),
}

impl std::fmt::Display for DiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiffError::NotFound(m) | DiffError::Failed(m) => f.write_str(m),
        }
    }
}

impl Serialize for DiffError {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

fn sqlite(e: crate::error::Error) -> DiffError {
    DiffError::Failed(format!("sqlite: {e}"))
}

/// Filesystem + naming roots the diff needs. All optional: a
/// scratch-only / unconfigured instance still returns provenance +
/// the recipe diff against whatever canonical tree it has, degrading
/// the binary diff gracefully.
pub struct DiffRoots<'a> {
    pub canonical_root: Option<&'a Path>,
    /// Stage repo holding the *currently-published* (baseline) builds,
    /// keyed by NVR -- the registry's primary repo in the topology.
    pub stage_root: Option<&'a Path>,
    /// Dispatcher per-job scratch publish root (`<...>/repo/scratch`).
    /// The *new* (not-yet-promoted) build lives at
    /// `<scratch_root>/<attempt.job_id>/pkgs/...`; only after promotion
    /// does the landing dispatch copy it into `stage_root`.
    pub scratch_root: Option<&'a Path>,
    /// `/var/lib/dispatcher/designer/closures/`. A closure member's build publishes
    /// into `<closures_dir>/<closure_name>/store/` keyed by N-V-R, so
    /// the review-diff "new" side reads it there (ahead of the per-job
    /// scratch dir and the baseline stage repo). `None` falls back to
    /// the pre-closure-store behaviour.
    pub closures_dir: Option<&'a Path>,
    pub registry_name: Option<&'a str>,
    pub stage_repo_name: Option<&'a str>,
}

#[derive(Debug, Serialize)]
pub struct AttemptDiff {
    pub attempt_id: AttemptId,
    pub target_id: String,
    pub target_name: String,
    /// `"new"` when no canonical recipe exists yet, else `"update"`.
    pub kind: &'static str,
    pub provenance: Provenance,
    pub destination: Destination,
    /// Root-first chain of every attempt from the target's first try
    /// to this one, each with its full (untruncated) mutation JSON.
    pub mutation_chain: Vec<ChainStep>,
    pub recipe: RecipeDiff,
    /// Package-level semantic contents diff: subpackage set delta plus
    /// per-file added/removed/changed across every subpackage, where
    /// "changed" means a difference in type / mode / owner / subpackage
    /// / symlink-target only (never size or sha256). `None` when the
    /// build produced no outputs. The headline of the review; the
    /// per-subpackage [`SubpkgDiff`] rows below carry the pkg-meta
    /// unified diff for anyone who wants the raw TOML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<PackageContentsDiff>,
    pub subpackages: Vec<SubpkgDiff>,
    /// Present only via [`build_proposal_diff`]: the proposal row that
    /// wraps this (winning) attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal: Option<ProposalInfo>,
}

#[derive(Debug, Serialize)]
pub struct Provenance {
    pub closure_id: String,
    pub closure_name: String,
    pub author: Author,
    /// 1-based position of this attempt among the target's attempts,
    /// chronological, and the total count ("3rd of 5").
    pub attempt_ordinal: usize,
    pub attempts_total: usize,
    pub verdict: Option<String>,
    pub job_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Author {
    /// `"seed"` | `"manual"`.
    pub kind: &'static str,
    /// The winning attempt's full mutation JSON.
    pub mutation: String,
}

#[derive(Debug, Serialize)]
pub struct Destination {
    pub registry: Option<String>,
    pub recipe_dest: Option<String>,
    pub stage_repo: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChainStep {
    pub attempt_id: AttemptId,
    pub parent_id: Option<AttemptId>,
    pub verdict: Option<String>,
    pub job_id: Option<String>,
    pub mutation: String,
}

#[derive(Debug, Serialize)]
pub struct RecipeDiff {
    pub candidate_dir: String,
    pub canonical_dir: Option<String>,
    pub files: Vec<RecipeFileDiff>,
}

#[derive(Debug, Serialize)]
pub struct RecipeFileDiff {
    /// Path relative to the recipe dir, forward-slashed.
    pub name: String,
    /// `"added"` | `"removed"` | `"modified"` | `"unchanged"`.
    pub status: &'static str,
    /// Unified diff for `modified` text files. `None` otherwise (and
    /// for non-UTF8 files, where `note` explains).
    pub unidiff: Option<String>,
    /// Full new content for `added` text files (the "full resulting
    /// recipe" half of a NEW review).
    pub new_text: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SubpkgDiff {
    pub subpkg: String,
    pub arch: String,
    pub new_nvr: Option<String>,
    pub baseline_nvr: Option<String>,
    /// Unified diff of the on-disk `pkg-meta` TOML (baseline -> new).
    /// `None` for a NEW package or when one side is missing.
    pub unidiff: Option<String>,
    /// Full new `pkg-meta` text -- the "full resulting pkg-meta".
    pub new_pkgmeta_text: Option<String>,
    /// Added / removed / changed file entries vs the canonical NVR.
    /// `None` for NEW or when one side is missing.
    pub contents_delta: Option<ContentsDelta>,
    /// Full file listing of the new build (one rendered line per entry).
    pub new_contents: Option<Vec<String>>,
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentsDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

/// Package-level contents diff across every subpackage of one build.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackageContentsDiff {
    pub new_nvr: String,
    /// Baseline NVR the build is compared against (the currently-
    /// published build of the canonical recipe). `None` for a NEW
    /// package -- then every row is an addition.
    pub baseline_nvr: Option<String>,
    /// Subpackage names present in the new build but not the baseline.
    pub subpkgs_added: Vec<String>,
    /// Subpackage names present in the baseline but gone now.
    pub subpkgs_removed: Vec<String>,
    /// Signed file lines, path-sorted. Unchanged files are omitted;
    /// size/sha256 differences alone produce nothing. An added file is
    /// one `+` line, a removed file one `-` line, and a changed file a
    /// `-` (baseline) then `+` (new) pair so the attribute delta reads
    /// as adjacent ls-style lines.
    pub rows: Vec<ContentsRow>,
    /// Dependency-relation delta (requires / provides / conflicts) folded
    /// across every subpackage. A soname requirement gained or dropped is
    /// a tier-1 review signal -- e.g. a rebuild relinking against
    /// `libcrypt.so.2` where the baseline needed `libcrypt.so.1` shows as
    /// a `-`/`+` pair. Empty when no relation changed.
    pub deps: Vec<DepRow>,
    /// Subpackages whose pkg-meta was too large to parse on either side, so
    /// neither `rows` nor `deps` covers them.
    pub not_compared: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ContentsRow {
    /// `"+"` (present in the new build) or `"-"` (present in baseline).
    pub sign: &'static str,
    pub subpkg: String,
    /// `"regular"` | `"symlink"` | `"directory"`.
    pub kind: &'static str,
    /// Octal permission bits; `None` for symlinks (no stored mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    pub uid: u32,
    pub gid: u32,
    /// Byte size; `None` for symlinks and directories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub path: String,
    /// Symlink target; `None` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// One row of the package-level dependency delta. Mirrors the file-row
/// model: a relation/capability present only in the new build is a `+`
/// line, only in the baseline a `-` line, and a requires/conflicts whose
/// version constraint moved is a `-` (baseline) then `+` (new) pair.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DepRow {
    /// `"+"` (present in the new build) or `"-"` (present in baseline).
    pub sign: &'static str,
    pub subpkg: String,
    /// `"requires"` | `"provides"` | `"conflicts"`.
    pub relation: &'static str,
    /// The namespaced capability, `namespace:name` (e.g.
    /// `soname:libcrypt.so.2`, `package:bin`).
    pub capability: String,
    /// Version constraint for `requires` / `conflicts` (empty string when
    /// unconstrained); `None` for `provides`, which has no constraint side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ProposalInfo {
    pub id: ProposalId,
    pub rationale: String,
    pub state: String,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

/// An attempt with the rows and paths every view of its build reads.
struct Located {
    attempt: crate::rows::Attempt,
    target: crate::rows::Target,
    closure_name: String,
    reaped_at: Option<String>,
    canonical_dir: Option<PathBuf>,
    kind: &'static str,
}

fn locate(journal: &Journal, roots: &DiffRoots<'_>, attempt_id: &AttemptId) -> Result<Located, DiffError> {
    let attempt = journal
        .get_attempt(attempt_id)
        .map_err(sqlite)?
        .ok_or_else(|| DiffError::NotFound(format!("attempt {} not found", attempt_id.as_str())))?;
    let target = journal
        .get_target(&attempt.target_id)
        .map_err(sqlite)?
        .ok_or_else(|| DiffError::Failed(format!("attempt {} has no target row", attempt_id.as_str())))?;
    let closure = journal
        .get_closure(&target.closure_id)
        .map_err(sqlite)?;
    let closure_name = closure.as_ref().map(|c| c.name.clone()).unwrap_or_default();
    let reaped_at = closure.and_then(|c| c.reaped_at);
    let canonical_dir = roots
        .canonical_root
        .map(|r| r.recipe_dir(&target.name));
    let kind = match canonical_dir.as_deref() {
        Some(d) if d.is_dir() => "update",
        _ => "new",
    };
    Ok(Located { attempt, target, closure_name, reaped_at, canonical_dir, kind })
}

/// The attempt's build and its baseline, as [`resolve_sides`] finds them.
fn located_sides(roots: &DiffRoots<'_>, l: &Located) -> Option<BuildSides> {
    // The closure member's build publishes into
    // <closures_dir>/<closure_name>/store keyed by N-V-R; prefer it
    // for the "new" side over the per-job scratch dir.
    let closure_store = roots
        .closures_dir
        .filter(|_| !l.closure_name.is_empty())
        .map(|d| d.join(&l.closure_name).join("store"));
    resolve_sides(
        roots.stage_root,
        roots.scratch_root,
        closure_store.as_deref(),
        l.attempt.job_id.as_deref(),
        &l.target.name,
        Path::new(&l.attempt.recipe_path),
        l.canonical_dir.as_deref().filter(|_| l.kind == "update"),
    )
}

/// Build the diff for a single attempt.
pub fn build_attempt_diff(
    journal: &Journal,
    roots: &DiffRoots<'_>,
    attempt_id: &AttemptId,
) -> Result<AttemptDiff, DiffError> {
    let l = locate(journal, roots, attempt_id)?;
    let sides = located_sides(roots, &l);
    let Located { attempt, target, closure_name, canonical_dir, kind, .. } = l;

    // Provenance: ordinal within the target's chronological attempts.
    let all = journal
        .list_attempts_for_target(&target.id)
        .map_err(sqlite)?;
    let ordinal = all
        .iter()
        .position(|a| a.id == attempt.id)
        .map(|i| i + 1)
        .unwrap_or(0);
    let author_kind = if attempt.parent_id.is_none() {
        "seed"
    } else {
        "manual"
    };
    let provenance = Provenance {
        closure_id: target.closure_id.to_string(),
        closure_name: closure_name.clone(),
        author: Author {
            kind: author_kind,
            mutation: attempt.mutation.clone(),
        },
        attempt_ordinal: ordinal,
        attempts_total: all.len(),
        verdict: attempt.verdict.map(|v| v.as_str().to_string()),
        job_id: attempt.job_id.clone(),
    };

    // Classification + destination.
    let destination = Destination {
        registry: roots.registry_name.map(|s| s.to_string()),
        recipe_dest: canonical_dir.as_ref().map(|d| d.display().to_string()),
        stage_repo: roots.stage_repo_name.map(|s| s.to_string()),
    };

    let mutation_chain = build_chain(journal, &attempt)?;

    let candidate_dir = PathBuf::from(&attempt.recipe_path);
    let recipe = build_recipe_diff(&candidate_dir, canonical_dir.as_deref());

    let contents = sides.as_ref().map(build_package_contents_diff);
    let subpackages = sides
        .as_ref()
        .map(|s| build_subpkg_diffs(s, kind == "update"))
        .unwrap_or_default();

    Ok(AttemptDiff {
        attempt_id: attempt.id.clone(),
        target_id: target.id.to_string(),
        target_name: target.name,
        kind,
        provenance,
        destination,
        mutation_chain,
        recipe,
        contents,
        subpackages,
        proposal: None,
    })
}

/// What [`build_attempt_payload`] lists file by file. With neither set it
/// answers the per-subpackage summary only.
#[derive(Default)]
pub struct PayloadFilter<'a> {
    /// List this subpackage's files and provides.
    pub subpkg: Option<&'a str>,
    /// List the files, in every subpackage, whose path matches.
    pub path: Option<&'a regex::Regex>,
}

/// File lines [`build_attempt_payload`] returns at most.
pub const PAYLOAD_FILES_MAX: usize = 500;

/// What an attempt's build installs, sized for reading in a conversation:
/// per subpackage its file count, bytes and requires; the subpackages
/// gained and lost against the canonical build; anything under `/etc`;
/// file and dependency change counts. Files are listed only through
/// `filter`. The same build [`build_attempt_diff`] reads, without the
/// recipe diff, mutation chain and full listings that make it large.
pub fn build_attempt_payload(
    journal: &Journal,
    roots: &DiffRoots<'_>,
    attempt_id: &AttemptId,
    filter: &PayloadFilter<'_>,
) -> Result<serde_json::Value, DiffError> {
    use serde_json::json;
    let l = locate(journal, roots, attempt_id)?;
    let mut out = json!({
        "attempt_id": l.attempt.id,
        "target_name": l.target.name,
        "verdict": l.attempt.verdict.map(|v| v.as_str()),
        "kind": l.kind,
    });
    let Some(sides) = located_sides(roots, &l) else {
        let nvr = read_recipe_nvr(Path::new(&l.attempt.recipe_path));
        if let Some((v, r)) = &nvr {
            out["new_nvr"] = json!(format!("{}-{v}-{r}", l.target.name));
        }
        out["note"] = json!(no_build_note(journal, roots, &l, nvr.is_some())?);
        return Ok(out);
    };
    let diff = build_package_contents_diff(&sides);

    let mut subpackages = Vec::new();
    let mut etc = Vec::new();
    let mut files = Vec::new();
    let mut files_total = 0usize;
    for m in &sides.new_metas {
        let Some(man) = &m.manifest else {
            subpackages.push(json!({ "subpkg": m.subpkg, "arch": m.arch, "note": "pkg-meta too large to read" }));
            continue;
        };
        let requires: Vec<String> = man
            .deps
            .requires
            .iter()
            .map(|(c, v)| if v.is_empty() { c.to_string() } else { format!("{c} {v}") })
            .collect();
        let bytes: u64 = man.files.iter().filter_map(entry_size).sum();
        let mut row = json!({
            "subpkg": m.subpkg, "arch": m.arch, "files": man.files.len(), "bytes": bytes,
            "requires": requires, "provides": man.deps.provides.len(),
        });
        let whole = filter.subpkg == Some(m.subpkg.as_str());
        if whole {
            row["provides"] = json!(man.deps.provides.keys().map(|c| c.to_string()).collect::<Vec<_>>());
        }
        subpackages.push(row);
        let width = m.subpkg.len().max(4);
        for e in &man.files {
            if e.path() == "/etc" || e.path().starts_with("/etc/") {
                etc.push(format!("{} {}", m.subpkg, e.path()));
            }
            if whole || filter.path.is_some_and(|r| r.is_match(e.path())) {
                files_total += 1;
                if files.len() < PAYLOAD_FILES_MAX {
                    files.push(pkg_format::contents::render_entry(&m.subpkg, e, width));
                }
            }
        }
    }

    // A changed file is a -/+ pair on one path; count it once.
    let signs = diff.rows.iter().fold(BTreeMap::<&str, (bool, bool)>::new(), |mut acc, r| {
        let e = acc.entry(r.path.as_str()).or_default();
        if r.sign == "-" { e.0 = true } else { e.1 = true }
        acc
    });
    let count = |want: (bool, bool)| signs.values().filter(|s| **s == want).count();
    let deps: Vec<String> = diff
        .deps
        .iter()
        .map(|d| {
            let c = d.constraint.as_deref().filter(|c| !c.is_empty()).map(|c| format!(" {c}")).unwrap_or_default();
            format!("{}{} {} {}{c}", d.sign, d.subpkg, d.relation, d.capability)
        })
        .collect();

    out["new_nvr"] = json!(diff.new_nvr);
    out["baseline_nvr"] = json!(diff.baseline_nvr);
    out["subpkgs_added"] = json!(diff.subpkgs_added);
    out["subpkgs_removed"] = json!(diff.subpkgs_removed);
    out["subpackages"] = json!(subpackages);
    out["etc"] = json!(etc);
    out["file_changes"] = json!({
        "added": count((false, true)), "removed": count((true, false)), "changed": count((true, true)),
    });
    out["dep_changes"] = json!(deps);
    if filter.subpkg.is_some() || filter.path.is_some() {
        out["files"] = json!(files);
        out["files_total"] = json!(files_total);
        out["truncated"] = json!(files_total > files.len());
    }
    Ok(out)
}

/// Why an attempt has no build to read, from the rows that decide it.
fn no_build_note(journal: &Journal, roots: &DiffRoots<'_>, l: &Located, nvr_known: bool) -> Result<String, DiffError> {
    use crate::model::{AttemptVerdict, ProposalState, TargetState};
    if !nvr_known {
        return Ok(format!(
            "the candidate recipe at {} is gone or unreadable, so the build's N-V-R is unknown",
            l.attempt.recipe_path
        ));
    }
    match l.attempt.verdict {
        None => return Ok("this attempt has not finished building".into()),
        Some(AttemptVerdict::FailRepro) => {
            return Ok("this attempt failed fail_repro and a failed build publishes nothing; \
                       attempt_repro has the files that diverged"
                .into())
        }
        Some(v) if v != AttemptVerdict::Pass => {
            return Ok(format!(
                "this attempt failed {} and a failed build publishes nothing; attempt_log_tail has why",
                v.as_str()
            ))
        }
        _ => {}
    }
    let gone = "the closure store no longer holds it and no stage repo has published it";
    if let Some(at) = &l.reaped_at {
        return Ok(format!("closure {} was reaped at {at}: {gone}", l.closure_name));
    }
    let proposal = journal.latest_proposal_for_attempt(&l.attempt.id).map_err(sqlite)?;
    if let Some(p) = proposal.filter(|p| matches!(p.state, ProposalState::Withdrawn | ProposalState::Rejected)) {
        return Ok(format!("its proposal was {}: {gone}", p.state.as_str()));
    }
    Ok(match l.target.state {
        TargetState::Abandoned => format!("its target was abandoned: {gone}"),
        TargetState::Accepted | TargetState::Promoted => format!(
            "its target is {}, but {} has not published this N-V-R yet; publication rebuilds it, \
             so ask again once it publishes",
            l.target.state.as_str(),
            roots.stage_repo_name.unwrap_or("the stage repo"),
        ),
        _ => "no build of this N-V-R is in the closure store, its job's scratch dir or the stage repo".into(),
    })
}

/// Build the diff for a proposal: resolve its winning attempt and
/// decorate the attempt diff with the proposal row.
pub fn build_proposal_diff(
    journal: &Journal,
    roots: &DiffRoots<'_>,
    proposal_id: &ProposalId,
) -> Result<AttemptDiff, DiffError> {
    let p = journal
        .get_proposal(proposal_id)
        .map_err(sqlite)?
        .ok_or_else(|| DiffError::NotFound(format!("proposal {} not found", proposal_id.as_str())))?;
    let mut diff = build_attempt_diff(journal, roots, &p.winning_attempt_id)?;
    diff.proposal = Some(ProposalInfo {
        id: p.id,
        rationale: p.rationale,
        state: p.state.as_str().to_string(),
        created_at: p.created_at,
        decided_at: p.decided_at,
        decided_by: p.decided_by,
        decision_note: p.decision_note,
    });
    Ok(diff)
}

/// Walk `parent_id` from `attempt` back to the root, returning the
/// chain root-first. Bounded to guard against a malformed cycle.
fn build_chain(journal: &Journal, attempt: &crate::rows::Attempt) -> Result<Vec<ChainStep>, DiffError> {
    let mut steps: Vec<ChainStep> = Vec::new();
    let mut cur = Some(attempt.clone());
    let mut guard = 0;
    while let Some(a) = cur {
        let parent = a.parent_id.clone();
        steps.push(ChainStep {
            attempt_id: a.id.clone(),
            parent_id: a.parent_id.clone(),
            verdict: a.verdict.map(|v| v.as_str().to_string()),
            job_id: a.job_id.clone(),
            mutation: a.mutation.clone(),
        });
        guard += 1;
        if guard > 256 {
            break;
        }
        cur = match parent {
            Some(pid) => journal.get_attempt(&pid).map_err(sqlite)?,
            None => None,
        };
    }
    steps.reverse();
    Ok(steps)
}

fn build_recipe_diff(candidate_dir: &Path, canonical_dir: Option<&Path>) -> RecipeDiff {
    let cand = list_files_rel(candidate_dir);
    let canon = canonical_dir.map(list_files_rel).unwrap_or_default();

    let mut names: Vec<&String> = cand.keys().chain(canon.keys()).collect();
    names.sort();
    names.dedup();

    let mut files = Vec::new();
    for name in names {
        let new_p = cand.get(name);
        let old_p = canon.get(name);
        let file = match (old_p, new_p) {
            (None, Some(np)) => match read_text(np) {
                // An added file is a unidiff from empty -> all `+` lines,
                // so the SPA colours the whole file like any other diff.
                Some(t) => RecipeFileDiff {
                    name: name.clone(),
                    status: "added",
                    unidiff: Some(unified("", &t, name)),
                    new_text: Some(t),
                    note: None,
                },
                None => RecipeFileDiff {
                    name: name.clone(),
                    status: "added",
                    unidiff: None,
                    new_text: None,
                    note: Some("binary file".into()),
                },
            },
            (Some(op), None) => match read_text(op) {
                // Removed file: unidiff to empty -> all `-` lines.
                Some(o) => RecipeFileDiff {
                    name: name.clone(),
                    status: "removed",
                    unidiff: Some(unified(&o, "", name)),
                    new_text: None,
                    note: None,
                },
                None => RecipeFileDiff {
                    name: name.clone(),
                    status: "removed",
                    unidiff: None,
                    new_text: None,
                    note: Some("binary file".into()),
                },
            },
            (Some(op), Some(np)) => {
                let (old_t, new_t) = (read_text(op), read_text(np));
                match (old_t, new_t) {
                    (Some(o), Some(n)) if o == n => RecipeFileDiff {
                        name: name.clone(),
                        status: "unchanged",
                        unidiff: None,
                        new_text: None,
                        note: None,
                    },
                    (Some(o), Some(n)) => RecipeFileDiff {
                        name: name.clone(),
                        status: "modified",
                        unidiff: Some(unified(&o, &n, name)),
                        new_text: None,
                        note: None,
                    },
                    _ if same_bytes(op, np) => RecipeFileDiff {
                        name: name.clone(),
                        status: "unchanged",
                        unidiff: None,
                        new_text: None,
                        note: None,
                    },
                    _ => RecipeFileDiff {
                        name: name.clone(),
                        status: "modified",
                        unidiff: None,
                        new_text: None,
                        note: Some("binary file".into()),
                    },
                }
            }
            (None, None) => unreachable!(),
        };
        files.push(file);
    }

    RecipeDiff {
        candidate_dir: candidate_dir.display().to_string(),
        canonical_dir: canonical_dir.map(|d| d.display().to_string()),
        files,
    }
}

/// Both builds a diff compares, each pkg-meta parsed once for every
/// builder that reads it.
struct BuildSides {
    name: String,
    new_v: String,
    new_r: u32,
    new_metas: Vec<PkgMeta>,
    baseline: Option<(String, u32)>,
    base_metas: Vec<PkgMeta>,
}

/// The new build and its baseline, or `None` when the candidate's N-V-R
/// is unreadable or no build of it has published anywhere yet.
/// `canonical_dir` is the baseline recipe, given only for an update.
fn resolve_sides(
    stage_root: Option<&Path>,
    scratch_root: Option<&Path>,
    closure_store: Option<&Path>,
    job_id: Option<&str>,
    name: &str,
    candidate_dir: &Path,
    canonical_dir: Option<&Path>,
) -> Option<BuildSides> {
    let (new_v, new_r) = read_recipe_nvr(candidate_dir)?;
    // New build: prefer the per-closure store (where a closure member's
    // build now lands by NVR), then the per-job scratch dir, then the
    // stage repo by NVR (already-promoted builds).
    let new_metas =
        collect_new_metas(closure_store, scratch_root, job_id, stage_root, name, &new_v, new_r);
    if new_metas.is_empty() {
        return None;
    }
    // Baseline: the currently-published build in the stage repo, at the
    // canonical recipe's NVR.
    let baseline = canonical_dir.and_then(read_recipe_nvr);
    let base_metas = match (&baseline, stage_root) {
        (Some((bv, br)), Some(sr)) => collect_pkg_metas(sr, name, bv, *br),
        _ => Vec::new(),
    };
    Some(BuildSides { name: name.to_string(), new_v, new_r, new_metas, baseline, base_metas })
}

fn build_subpkg_diffs(sides: &BuildSides, is_update: bool) -> Vec<SubpkgDiff> {
    let BuildSides { name, new_v, new_r, new_metas, baseline, base_metas } = sides;
    let (new_r, new_metas, base_metas) = (*new_r, new_metas.as_slice(), base_metas.as_slice());
    let new_nvr = format!("{name}-{new_v}-{new_r}");
    let baseline_nvr = baseline.as_ref().map(|(v, r)| format!("{name}-{v}-{r}"));
    let same_nvr = baseline
        .as_ref()
        .map(|(v, r)| v == new_v && *r == new_r)
        .unwrap_or(false);

    let key = |m: &PkgMeta| (m.subpkg.clone(), m.arch.clone());
    let mut keys: Vec<(String, String)> = new_metas
        .iter()
        .chain(base_metas.iter())
        .map(key)
        .collect();
    keys.sort();
    keys.dedup();

    let mut out = Vec::new();
    for (subpkg, arch) in keys {
        let nm = new_metas.iter().find(|m| m.subpkg == subpkg && m.arch == arch);
        let bm = base_metas.iter().find(|m| m.subpkg == subpkg && m.arch == arch);
        let oversized =
            nm.is_some_and(|m| m.manifest.is_none()) || bm.is_some_and(|m| m.manifest.is_none());
        let (unidiff, contents_delta, note) = if oversized {
            let mb = nm.or(bm).map_or(0, |m| m.bytes) / (1024 * 1024);
            (None, None, Some(format!("pkg-meta too large to diff ({mb}+ MB)")))
        } else {
            match (bm, nm) {
                (Some(b), Some(n)) if is_update => {
                    let ud = if same_nvr {
                        None
                    } else {
                        Some(unified(&b.text, &n.text, "pkg-meta"))
                    };
                    let note = if same_nvr {
                        Some("same NVR -- binary diff best-effort (bump release to compare)".into())
                    } else {
                        None
                    };
                    let cd = match (&b.manifest, &n.manifest) {
                        (Some(bm_), Some(nm_)) => Some(contents_delta(bm_, nm_, &subpkg)),
                        _ => None,
                    };
                    (ud, cd, note)
                }
                _ => (None, None, None),
            }
        };
        let (new_pkgmeta_text, new_contents) = match nm.and_then(|n| n.manifest.as_ref().map(|m| (n, m))) {
            Some((n, man)) => (Some(n.text.clone()), Some(render_contents(man))),
            None => (None, None),
        };
        out.push(SubpkgDiff {
            subpkg,
            arch,
            new_nvr: nm.map(|_| new_nvr.clone()),
            baseline_nvr: bm.and(baseline_nvr.clone()),
            unidiff,
            new_pkgmeta_text,
            contents_delta,
            new_contents,
            note,
        });
    }
    out
}

struct PkgMeta {
    subpkg: String,
    arch: String,
    text: String,
    // None when the pkg-meta was too large to parse (the kernel's
    // source subpkg manifest is ~20 MB / ~5 s of TOML, re-parsed up to
    // 4x per request). Identity then comes from the on-disk path and
    // the subpkg is surfaced with an oversized note instead of a diff.
    manifest: Option<pkg_format::Manifest>,
    bytes: u64,
}

// A pkg-meta larger than this is not parsed for the review diff. The
// kernel's source/dev/mod subpkgs run 20 MB / 7 MB / 2 MB; parsing
// them (across the new/base * contents/subpkg builders) is the whole
// of the ~20 s request. Real packages are far under this -- ~1 MiB is
// already several thousand file entries, past eyeball-review size.
const MAX_PKG_META_BYTES: u64 = 1024 * 1024;

/// Identity for an oversized pkg-meta from its on-disk path,
/// `<root>/<subpkg>/<version>/<release>/<arch>/pkg-meta`. Returns
/// `(subpkg, arch)` only when the path's version/release match the
/// requested NVR (the same gate the parsed path applies).
fn oversized_identity(root: &Path, p: &Path, version: &str, release: u32) -> Option<(String, String)> {
    let rel = p.strip_prefix(root).ok()?;
    let parts: Vec<&str> = rel.components().filter_map(|c| c.as_os_str().to_str()).collect();
    if parts.len() != 5 || parts[4] != "pkg-meta" {
        return None;
    }
    if parts[1] != version || parts[2].parse::<u32>().ok()? != release {
        return None;
    }
    Some((parts[0].to_string(), parts[3].to_string()))
}

/// Resolve the *new* build's pkg-meta. A not-yet-promoted build lives
/// at `<scratch_root>/<job_id>/pkgs/<name>/...`; a build whose NVR is
/// already promoted is in `stage_root` by NVR. Prefer the per-job
/// scratch dir, fall back to the stage repo.
fn collect_new_metas(
    closure_store: Option<&Path>,
    scratch_root: Option<&Path>,
    job_id: Option<&str>,
    stage_root: Option<&Path>,
    name: &str,
    version: &str,
    release: u32,
) -> Vec<PkgMeta> {
    // The closure store holds the build keyed by NVR (no job_id), the
    // canonical home for a closure member's output.
    if let Some(store) = closure_store {
        let metas = collect_pkg_metas(store, name, version, release);
        if !metas.is_empty() {
            return metas;
        }
    }
    if let (Some(sr), Some(jid)) = (scratch_root, job_id) {
        let job_dir = sr.join(jid);
        if job_dir.is_dir() {
            let metas = collect_pkg_metas(&job_dir, name, version, release);
            if !metas.is_empty() {
                return metas;
            }
        }
    }
    match stage_root {
        Some(sr) => collect_pkg_metas(sr, name, version, release),
        None => Vec::new(),
    }
}

/// Recursively collect every parseable `pkg-meta` under
/// `<root>/pkgs/<name>/` whose NVR matches, keyed by subpkg/arch.
fn collect_pkg_metas(stage_root: &Path, name: &str, version: &str, release: u32) -> Vec<PkgMeta> {
    let root = stage_root.join("pkgs").join(name);
    let paths: Vec<PathBuf> = repo_layout::pkg_meta_paths(&root).filter_map(Result::ok).collect();
    let mut out = Vec::new();
    for p in paths {
        let Ok(md) = std::fs::metadata(&p) else {
            continue;
        };
        let bytes = md.len();
        if bytes > MAX_PKG_META_BYTES {
            if let Some((subpkg, arch)) = oversized_identity(&root, &p, version, release) {
                out.push(PkgMeta { subpkg, arch, text: String::new(), manifest: None, bytes });
            }
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(manifest) = pkg_format::parse(text.as_bytes()) else {
            continue;
        };
        if manifest.package.version != version || manifest.package.release != release {
            continue;
        }
        out.push(PkgMeta {
            subpkg: manifest.package.subpkg.clone(),
            arch: manifest.package.arch.clone(),
            text,
            manifest: Some(manifest),
            bytes,
        });
    }
    out
}


/// Build the package-level semantic contents diff (the [`AttemptDiff`]
/// headline). Same source resolution as [`build_subpkg_diffs`] -- the
/// new side from the closure store / scratch dir / stage repo, the
/// baseline from the stage repo at the canonical NVR -- but folded
/// across every subpackage into one path-keyed view, classifying a
/// shared path as changed only on a type / mode / owner / subpackage /
/// symlink-target difference (size and sha256 are deliberately ignored;
/// a rebuild churns those on nearly every file).
fn build_package_contents_diff(sides: &BuildSides) -> PackageContentsDiff {
    let BuildSides { name, new_v, new_r, new_metas, baseline, base_metas } = sides;
    let new_files = index_files(new_metas);
    let base_files = index_files(base_metas);

    let new_subs: BTreeSet<&str> = new_metas.iter().map(|m| m.subpkg.as_str()).collect();
    let base_subs: BTreeSet<&str> = base_metas.iter().map(|m| m.subpkg.as_str()).collect();
    let subpkgs_added = new_subs.difference(&base_subs).map(|s| s.to_string()).collect();
    let subpkgs_removed = base_subs.difference(&new_subs).map(|s| s.to_string()).collect();

    let mut paths: Vec<&str> = new_files.keys().chain(base_files.keys()).copied().collect();
    paths.sort_unstable();
    paths.dedup();

    let mut rows = Vec::new();
    for path in paths {
        match (base_files.get(path), new_files.get(path)) {
            (None, Some((sub, e))) => rows.push(file_row("+", path, sub, e)),
            (Some((sub, e)), None) => rows.push(file_row("-", path, sub, e)),
            (Some((osub, oe)), Some((nsub, ne))) => {
                if entries_differ(osub, oe, nsub, ne) {
                    rows.push(file_row("-", path, osub, oe));
                    rows.push(file_row("+", path, nsub, ne));
                }
            }
            (None, None) => {}
        }
    }

    let deps = build_dep_rows(new_metas, base_metas);
    let not_compared: BTreeSet<String> = new_metas
        .iter()
        .chain(base_metas.iter())
        .filter(|m| m.manifest.is_none())
        .map(|m| m.subpkg.clone())
        .collect();

    PackageContentsDiff {
        new_nvr: format!("{name}-{new_v}-{new_r}"),
        baseline_nvr: baseline.as_ref().map(|(v, r)| format!("{name}-{v}-{r}")),
        subpkgs_added,
        subpkgs_removed,
        rows,
        deps,
        not_compared: not_compared.into_iter().collect(),
    }
}

/// Fold the dependency relations of every subpackage into a `+`/`-` row
/// list. Relations group in `requires`, `provides`, `conflicts` order;
/// within each, rows sort by `(subpkg, sign, capability)` so one
/// subpackage's changes cluster with the drop directly above the gain --
/// a soname bump (`-bin libcrypt.so.1` then `+bin libcrypt.so.2`) reads
/// as an adjacent pair even though the version lives in the capability
/// name. `provides` carries no constraint, so it only ever adds or removes.
fn build_dep_rows(new_metas: &[PkgMeta], base_metas: &[PkgMeta]) -> Vec<DepRow> {
    let mut rows = Vec::new();
    for (relation, has_constraint) in [("requires", true), ("provides", false), ("conflicts", true)] {
        let newmap = index_deps(new_metas, relation);
        let basemap = index_deps(base_metas, relation);
        let mut keys: Vec<&(String, String)> = newmap.keys().chain(basemap.keys()).collect();
        keys.sort_unstable();
        keys.dedup();
        let start = rows.len();
        for key in keys {
            match (basemap.get(key), newmap.get(key)) {
                (None, Some(c)) => rows.push(dep_row("+", key, relation, c, has_constraint)),
                (Some(c), None) => rows.push(dep_row("-", key, relation, c, has_constraint)),
                (Some(oc), Some(nc)) => {
                    if has_constraint && oc != nc {
                        rows.push(dep_row("-", key, relation, oc, has_constraint));
                        rows.push(dep_row("+", key, relation, nc, has_constraint));
                    }
                }
                (None, None) => {}
            }
        }
        // Re-cluster this relation's rows by subpackage, drop ("-") before
        // gain ("+"), then capability. `keys` was capability-major, which
        // scatters a per-subpackage soname bump.
        let drop_first = |s: &str| if s == "-" { 0u8 } else { 1u8 };
        rows[start..].sort_by(|a, b| {
            a.subpkg
                .cmp(&b.subpkg)
                .then_with(|| drop_first(a.sign).cmp(&drop_first(b.sign)))
                .then_with(|| a.capability.cmp(&b.capability))
        });
    }
    rows
}

/// Map `(capability, subpkg) -> constraint` for one relation across every
/// subpackage manifest. `provides` has no constraint, so its value is the
/// empty string.
fn index_deps(metas: &[PkgMeta], relation: &str) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for m in metas {
        let Some(man) = &m.manifest else { continue };
        let d = &man.deps;
        let entries: Vec<(String, String)> = match relation {
            "requires" => d.requires.iter().map(|(c, v)| (c.to_string(), v.clone())).collect(),
            "provides" => d.provides.keys().map(|c| (c.to_string(), String::new())).collect(),
            "conflicts" => d.conflicts.iter().map(|(c, v)| (c.to_string(), v.clone())).collect(),
            _ => Vec::new(),
        };
        for (cap, constraint) in entries {
            out.insert((cap, m.subpkg.clone()), constraint);
        }
    }
    out
}

fn dep_row(
    sign: &'static str,
    key: &(String, String),
    relation: &'static str,
    constraint: &str,
    has_constraint: bool,
) -> DepRow {
    DepRow {
        sign,
        subpkg: key.1.clone(),
        relation,
        capability: key.0.clone(),
        constraint: has_constraint.then(|| constraint.to_string()),
    }
}

/// Fold every subpackage manifest into one `path -> (subpkg, entry)`
/// map. A path lives in exactly one subpackage per build, so a later
/// duplicate (should not occur) simply overwrites.
fn index_files(metas: &[PkgMeta]) -> BTreeMap<&str, (&str, &pkg_format::FileEntry)> {
    let mut out = BTreeMap::new();
    for m in metas {
        let Some(man) = &m.manifest else { continue };
        for e in &man.files {
            out.insert(e.path(), (m.subpkg.as_str(), e));
        }
    }
    out
}

fn file_row(sign: &'static str, path: &str, subpkg: &str, e: &pkg_format::FileEntry) -> ContentsRow {
    let (uid, gid) = entry_owner(e);
    ContentsRow {
        sign,
        subpkg: subpkg.to_string(),
        kind: entry_kind(e),
        mode: entry_mode(e),
        uid,
        gid,
        size: entry_size(e),
        path: path.to_string(),
        target: entry_target(e).map(str::to_string),
    }
}

/// True when two entries at the same path differ in any *semantic*
/// attribute -- type, mode, owner, owning subpackage, or symlink target.
/// Size and sha256 are deliberately excluded: a rebuild churns those on
/// nearly every file and they are not a contents change worth flagging.
fn entries_differ(
    osub: &str,
    oe: &pkg_format::FileEntry,
    nsub: &str,
    ne: &pkg_format::FileEntry,
) -> bool {
    entry_kind(oe) != entry_kind(ne)
        || entry_mode(oe) != entry_mode(ne)
        || entry_owner(oe) != entry_owner(ne)
        || osub != nsub
        || entry_target(oe) != entry_target(ne)
}

fn entry_kind(e: &pkg_format::FileEntry) -> &'static str {
    match e {
        pkg_format::FileEntry::Regular(_) => "regular",
        pkg_format::FileEntry::Symlink(_) => "symlink",
        pkg_format::FileEntry::Directory(_) => "directory",
    }
}

fn entry_owner(e: &pkg_format::FileEntry) -> (u32, u32) {
    match e {
        pkg_format::FileEntry::Regular(r) => (r.uid, r.gid),
        pkg_format::FileEntry::Symlink(s) => (s.uid, s.gid),
        pkg_format::FileEntry::Directory(d) => (d.uid, d.gid),
    }
}

fn entry_mode(e: &pkg_format::FileEntry) -> Option<u32> {
    match e {
        pkg_format::FileEntry::Regular(r) => Some(r.mode),
        pkg_format::FileEntry::Directory(d) => Some(d.mode),
        pkg_format::FileEntry::Symlink(_) => None,
    }
}

fn entry_size(e: &pkg_format::FileEntry) -> Option<u64> {
    match e {
        pkg_format::FileEntry::Regular(r) => Some(r.size),
        _ => None,
    }
}

fn entry_target(e: &pkg_format::FileEntry) -> Option<&str> {
    match e {
        pkg_format::FileEntry::Symlink(s) => Some(&s.target),
        _ => None,
    }
}

fn contents_delta(old: &pkg_format::Manifest, new: &pkg_format::Manifest, subpkg: &str) -> ContentsDelta {
    let width = subpkg.len().max(4);
    let oldmap: BTreeMap<&str, &pkg_format::FileEntry> =
        old.files.iter().map(|e| (e.path(), e)).collect();
    let newmap: BTreeMap<&str, &pkg_format::FileEntry> =
        new.files.iter().map(|e| (e.path(), e)).collect();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (path, e) in &newmap {
        match oldmap.get(path) {
            None => added.push(pkg_format::contents::render_entry(subpkg, e, width)),
            Some(o) if o != e => {
                changed.push(pkg_format::contents::render_entry(subpkg, e, width))
            }
            Some(_) => {}
        }
    }
    for (path, e) in &oldmap {
        if !newmap.contains_key(path) {
            removed.push(pkg_format::contents::render_entry(subpkg, e, width));
        }
    }
    ContentsDelta {
        added,
        removed,
        changed,
    }
}

fn render_contents(m: &pkg_format::Manifest) -> Vec<String> {
    let width = m.package.subpkg.len().max(4);
    m.files
        .iter()
        .map(|e| pkg_format::contents::render_entry(&m.package.subpkg, e, width))
        .collect()
}

/// Parse `[recipe].version` (string) + `[recipe].release` (int) from
/// `<dir>/recipe.toml`. `None` when absent or unparseable.
fn read_recipe_nvr(dir: &Path) -> Option<(String, u32)> {
    let text = std::fs::read_to_string(dir.join("recipe.toml")).ok()?;
    let doc: toml::Value = toml::from_str(&text).ok()?;
    let recipe = doc.get("recipe")?;
    let version = recipe.get("version")?.as_str()?.to_string();
    let release = u32::try_from(recipe.get("release")?.as_integer()?).ok()?;
    Some((version, release))
}

/// Recursively list files (not dirs) under `dir`, keyed by their
/// forward-slashed path relative to `dir`.
fn list_files_rel(dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    walk_files(dir, dir, &mut out);
    out
}

fn walk_files(base: &Path, dir: &Path, out: &mut BTreeMap<String, PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            walk_files(base, &p, out);
        } else if ft.is_file() {
            if let Ok(rel) = p.strip_prefix(base) {
                let key = rel.components().filter_map(|c| c.as_os_str().to_str()).collect::<Vec<_>>().join("/");
                out.insert(key, p.clone());
            }
        }
    }
}

fn read_text(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    matches!((std::fs::read(a), std::fs::read(b)), (Ok(x), Ok(y)) if x == y)
}

// Myers diff is O(N*D); a pkg-meta whose text embeds a huge file
// manifest (the kernel's is ~400k lines) spins a core for minutes.
// build_proposal_diff holds the journal mutex across this, so one
// oversized subpkg stalls the whole API. Cap the inputs and bound
// the algorithm with a deadline.
const MAX_DIFF_LINES: usize = 20_000;

fn unified(old: &str, new: &str, label: &str) -> String {
    let old_lines = old.lines().count();
    let new_lines = new.lines().count();
    if old_lines > MAX_DIFF_LINES || new_lines > MAX_DIFF_LINES {
        return format!(
            "--- a/{label}\n+++ b/{label}\n@@ pkg-meta too large for inline diff: {old_lines} -> {new_lines} lines @@\n"
        );
    }
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_millis(500))
        .diff_lines(old, new);
    format!(
        "{}",
        diff.unified_diff()
            .header(&format!("a/{label}"), &format!("b/{label}"))
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::AttemptVerdict;
    use crate::rows::{NewAttempt, NewClosure, NewProposal, NewTarget};

    pub(crate) fn write_recipe(dir: &Path, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), body).unwrap();
    }

    fn roots_for<'a>(canonical: Option<&'a Path>, stage: Option<&'a Path>) -> DiffRoots<'a> {
        DiffRoots {
            canonical_root: canonical,
            stage_root: stage,
            scratch_root: None,
            closures_dir: None,
            registry_name: Some("dev"),
            stage_repo_name: Some("stage-dev"),
        }
    }

    pub(crate) fn seed(j: &Journal, name: &str, recipe_path: &Path) -> AttemptId {
        let c = j
            .insert_closure(&NewClosure {
                name: "stage1".into(),
                spec_path: "/tmp/s.toml".into(),
            })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: name.into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(recipe_path.to_str().unwrap().into()),
            })
            .unwrap();
        j.insert_attempt(&NewAttempt {
            target_id: t,
            parent_id: None,
            recipe_path: recipe_path.to_str().unwrap().into(),
            mutation: "{}".into(),
            budget_class: None,
        })
        .unwrap()
    }

    #[test]
    fn read_recipe_nvr_refuses_a_release_outside_u32() {
        let tmp = tempfile::tempdir().unwrap();
        for (release, want) in [("1", Some(1)), ("-1", None), ("4294967296", None)] {
            let dir = tmp.path().join(release);
            write_recipe(&dir, &format!("[recipe]\nversion=\"1.0\"\nrelease={release}\n"));
            assert_eq!(read_recipe_nvr(&dir).map(|(_, r)| r), want, "release {release}");
        }
    }

    #[test]
    fn classifies_new_when_no_canonical_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.0\"\nrelease=1\n");
        let canon = tmp.path().join("canon");
        std::fs::create_dir_all(canon.join("recipes")).unwrap();

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);

        let roots = roots_for(Some(&canon), None);
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();
        assert_eq!(d.kind, "new");
        assert_eq!(d.target_name, "m4");
        assert_eq!(d.provenance.author.kind, "seed");
        assert_eq!(d.provenance.attempt_ordinal, 1);
        // recipe.toml shows up as an added file with full text.
        let f = d.recipe.files.iter().find(|f| f.name == "recipe.toml").unwrap();
        assert_eq!(f.status, "added");
        assert!(f.new_text.as_ref().unwrap().contains("name=\"m4\""));
    }

    #[test]
    fn classifies_update_and_diffs_modified_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.5\"\nrelease=1\n");
        let canon = tmp.path().join("canon");
        let canon_recipe = canon.join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1.4\"\nrelease=1\n");

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);

        let roots = roots_for(Some(&canon), None);
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();
        assert_eq!(d.kind, "update");
        assert_eq!(
            d.destination.recipe_dest.as_deref().unwrap(),
            canon_recipe.display().to_string()
        );
        let f = d.recipe.files.iter().find(|f| f.name == "recipe.toml").unwrap();
        assert_eq!(f.status, "modified");
        let ud = f.unidiff.as_ref().unwrap();
        assert!(ud.contains("-version=\"1.4\""), "{ud}");
        assert!(ud.contains("+version=\"1.5\""), "{ud}");
    }

    #[test]
    fn detects_added_and_removed_recipe_files() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1\"\nrelease=1\n");
        std::fs::create_dir_all(cand.join("patches")).unwrap();
        std::fs::write(cand.join("patches/new.patch"), "--- a\n+++ b\n").unwrap();
        let canon = tmp.path().join("canon");
        let canon_recipe = canon.join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1\"\nrelease=1\n");
        std::fs::write(canon_recipe.join("overrides.toml"), "[probes]\n").unwrap();

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);
        let roots = roots_for(Some(&canon), None);
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();

        let added = d.recipe.files.iter().find(|f| f.name == "patches/new.patch").unwrap();
        assert_eq!(added.status, "added");
        let removed = d.recipe.files.iter().find(|f| f.name == "overrides.toml").unwrap();
        assert_eq!(removed.status, "removed");
        let unchanged = d.recipe.files.iter().find(|f| f.name == "recipe.toml").unwrap();
        assert_eq!(unchanged.status, "unchanged");
    }

    #[test]
    fn mutation_chain_is_root_first_with_full_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1\"\nrelease=1\n");
        let j = Journal::open_in_memory().unwrap();

        let c = j
            .insert_closure(&NewClosure { name: "s".into(), spec_path: "/x".into() })
            .unwrap();
        let t = j
            .insert_target(&NewTarget {
                closure_id: c,
                name: "m4".into(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(cand.to_str().unwrap().into()),
            })
            .unwrap();
        let root = j
            .insert_attempt(&NewAttempt {
                target_id: t.clone(),
                parent_id: None,
                recipe_path: cand.to_str().unwrap().into(),
                mutation: "{}".into(),
                budget_class: None,
            })
            .unwrap();
        let child = j
            .insert_attempt(&NewAttempt {
                target_id: t,
                parent_id: Some(root.clone()),
                recipe_path: cand.to_str().unwrap().into(),
                mutation: "{\"add_build_deps\":[\"gzip\"]}".into(),
                budget_class: None,
            })
            .unwrap();

        let roots = roots_for(None, None);
        let d = build_attempt_diff(&j, &roots, &child).unwrap();
        assert_eq!(d.mutation_chain.len(), 2);
        assert_eq!(d.mutation_chain[0].attempt_id, root);
        assert_eq!(d.mutation_chain[1].attempt_id, child);
        assert!(d.mutation_chain[1].mutation.contains("gzip"));
        assert_eq!(d.provenance.author.kind, "manual");
    }

    #[test]
    fn proposal_wrapper_carries_proposal_info() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1\"\nrelease=1\n");
        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);
        j.attempt_finish(&aid, AttemptVerdict::Pass, None, None).unwrap();
        let target_id = j.get_attempt(&aid).unwrap().unwrap().target_id;
        let pid = j
            .propose_promotion(&NewProposal {
                target_id,
                winning_attempt_id: aid.clone(),
                rationale: "clean pass".into(),
            })
            .unwrap();

        let roots = roots_for(None, None);
        let d = build_proposal_diff(&j, &roots, &pid).unwrap();
        let p = d.proposal.unwrap();
        assert_eq!(p.id, pid);
        assert_eq!(p.rationale, "clean pass");
        assert_eq!(p.state, "pending");
        assert_eq!(d.attempt_id, aid);
    }

    fn meta_at(stage: &Path, name: &str, sub: &str, ver: &str, rel: u32, extra_file: Option<&str>) {
        let dir = stage
            .join("pkgs")
            .join(name)
            .join(sub)
            .join(ver)
            .join(rel.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        let z = "0".repeat(64);
        let sig = "0".repeat(128);
        let mut files = String::from(
            "[[files]]\ntype = \"directory\"\nmode = \"0755\"\npath = \"/usr/bin\"\n\n\
             [[files]]\ntype = \"regular\"\nmode = \"0755\"\npath = \"/usr/bin/m4\"\n\
             sha256 = \"",
        );
        files.push_str(&z);
        files.push_str("\"\nsize = 100\n");
        if let Some(p) = extra_file {
            files.push_str(&format!(
                "\n[[files]]\ntype = \"regular\"\nmode = \"0644\"\npath = \"{p}\"\nsha256 = \"{z}\"\nsize = 7\n"
            ));
        }
        let body = format!(
            "[package]\nname = \"{name}\"\nsubpkg = \"{sub}\"\nversion = \"{ver}\"\nrelease = {rel}\narch = \"x86_64\"\n\n\
             [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{z}\"\nsize = 10\n\n\
             [deps.requires]\n[deps.provides]\n[deps.conflicts]\n\n\
             [multi-installable]\nenabled = false\n\n\
             [drops.sysusers]\n[drops.tmpfiles]\n[drops.preset]\n\n\
             [license]\nspdx = \"MIT\"\nfiles = []\n\n\
             {files}\n\
             [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{z}\"\nvalue = \"{sig}\"\n"
        );
        std::fs::write(dir.join("pkg-meta"), body).unwrap();
    }

    #[test]
    fn pkgmeta_and_contents_delta_against_baseline() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.5\"\nrelease=1\n");
        let canon = tmp.path().join("canon");
        let canon_recipe = canon.join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1.4\"\nrelease=1\n");
        let stage = tmp.path().join("stage");
        // baseline 1.4-1 (no extra file), new 1.5-1 (adds /usr/bin/m4x).
        meta_at(&stage, "m4", "bin", "1.4", 1, None);
        meta_at(&stage, "m4", "bin", "1.5", 1, Some("/usr/bin/m4x"));

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);
        let roots = roots_for(Some(&canon), Some(&stage));
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();

        assert_eq!(d.kind, "update");
        assert_eq!(d.subpackages.len(), 1);
        let s = &d.subpackages[0];
        assert_eq!(s.subpkg, "bin");
        assert_eq!(s.new_nvr.as_deref(), Some("m4-1.5-1"));
        assert_eq!(s.baseline_nvr.as_deref(), Some("m4-1.4-1"));
        let ud = s.unidiff.as_ref().unwrap();
        assert!(ud.contains("1.4") && ud.contains("1.5"), "{ud}");
        let cd = s.contents_delta.as_ref().unwrap();
        assert!(cd.added.iter().any(|l| l.contains("/usr/bin/m4x")), "{cd:?}");
        assert!(cd.removed.is_empty(), "{cd:?}");
        assert!(s.new_contents.as_ref().unwrap().iter().any(|l| l.contains("/usr/bin/m4")));
    }

    #[test]
    fn new_build_resolved_from_per_job_scratch_root() {
        // The real topology: the not-yet-promoted build is in
        // <scratch_root>/<job_id>/pkgs/..., the baseline in the stage
        // repo by NVR. They differ in release -> real pkg-meta diff.
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=5\n");
        let canon = tmp.path().join("canon");
        let canon_recipe = canon.join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=4\n");
        let stage = tmp.path().join("stage");
        let scratch = tmp.path().join("scratch");
        // baseline -4 in stage; new -5 only in scratch/<job> (adds a file).
        meta_at(&stage, "m4", "bin", "1.4.19", 4, None);
        meta_at(&scratch.join("job-xyz"), "m4", "bin", "1.4.19", 5, Some("/usr/bin/m4x"));

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);
        j.attempt_set_dispatch(&aid, "run-1", Some("job-xyz")).unwrap();

        let roots = DiffRoots {
            canonical_root: Some(&canon),
            stage_root: Some(&stage),
            scratch_root: Some(&scratch),
            closures_dir: None,
            registry_name: Some("dev"),
            stage_repo_name: Some("stage-dev"),
        };
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();
        assert_eq!(d.kind, "update");
        assert_eq!(d.subpackages.len(), 1);
        let s = &d.subpackages[0];
        assert_eq!(s.new_nvr.as_deref(), Some("m4-1.4.19-5"));
        assert_eq!(s.baseline_nvr.as_deref(), Some("m4-1.4.19-4"));
        // Different NVR -> real pkg-meta unidiff, no same-NVR note.
        let ud = s.unidiff.as_ref().unwrap();
        assert!(ud.contains("release = 4") && ud.contains("release = 5"), "{ud}");
        assert!(s.note.is_none(), "unexpected note: {:?}", s.note);
        let cd = s.contents_delta.as_ref().unwrap();
        assert!(cd.added.iter().any(|l| l.contains("/usr/bin/m4x")), "{cd:?}");
    }

    #[test]
    fn new_build_resolved_from_closure_store_over_scratch() {
        // A closure member publishes into <closures>/<closure>/store by
        // NVR. The diff "new" side must read it there, ahead of both
        // the per-job scratch dir and the baseline stage repo.
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=5\n");
        let canon = tmp.path().join("canon");
        let canon_recipe = canon.join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=4\n");
        let stage = tmp.path().join("stage");
        let closures = tmp.path().join("closures");
        // baseline -4 in stage; new -5 only in the closure store ("stage1"
        // is the closure name seed() uses).
        meta_at(&stage, "m4", "bin", "1.4.19", 4, None);
        meta_at(
            &closures.join("stage1").join("store"),
            "m4",
            "bin",
            "1.4.19",
            5,
            Some("/usr/bin/m4x"),
        );

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &cand);
        // No job_id dispatched and no per-job scratch dir: proof the
        // store is what resolved the new side.
        let roots = DiffRoots {
            canonical_root: Some(&canon),
            stage_root: Some(&stage),
            scratch_root: None,
            closures_dir: Some(&closures),
            registry_name: Some("dev"),
            stage_repo_name: Some("stage-dev"),
        };
        let d = build_attempt_diff(&j, &roots, &aid).unwrap();
        assert_eq!(d.kind, "update");
        assert_eq!(d.subpackages.len(), 1);
        let s = &d.subpackages[0];
        assert_eq!(s.new_nvr.as_deref(), Some("m4-1.4.19-5"));
        assert_eq!(s.baseline_nvr.as_deref(), Some("m4-1.4.19-4"));
        let cd = s.contents_delta.as_ref().unwrap();
        assert!(cd.added.iter().any(|l| l.contains("/usr/bin/m4x")), "{cd:?}");
    }

    #[test]
    fn recipe_diff_unidiffs_added_removed_and_modified_skips_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        let canon = tmp.path().join("canon");
        let w = |dir: &Path, rel: &str, body: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        // recipe.toml modified; new.patch added; old.patch removed;
        // keep.asc byte-identical on both sides.
        w(&cand, "recipe.toml", "[recipe]\nname=\"x\"\nrelease=5\n");
        w(&canon, "recipe.toml", "[recipe]\nname=\"x\"\nrelease=4\n");
        w(&cand, "patches/new.patch", "+added line\n");
        w(&canon, "patches/old.patch", "-gone line\n");
        w(&cand, "patches/keep.asc", "SAME\n");
        w(&canon, "patches/keep.asc", "SAME\n");

        let d = build_recipe_diff(&cand, Some(&canon));
        let f = |name: &str| d.files.iter().find(|f| f.name == name).unwrap();

        let np = f("patches/new.patch");
        assert_eq!(np.status, "added");
        let u = np.unidiff.as_ref().expect("added carries unidiff");
        assert!(u.contains("+added line"), "{u}");

        let op = f("patches/old.patch");
        assert_eq!(op.status, "removed");
        let u = op.unidiff.as_ref().expect("removed carries unidiff");
        assert!(u.contains("-gone line"), "{u}");

        let rt = f("recipe.toml");
        assert_eq!(rt.status, "modified");
        assert!(rt.unidiff.is_some());

        // Unchanged file is still listed (status unchanged) -- the SPA
        // filters it; the data layer just reports it.
        assert_eq!(f("patches/keep.asc").status, "unchanged");
    }

    #[test]
    fn recipe_diff_compares_binary_files_by_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let (cand, canon) = (tmp.path().join("cand"), tmp.path().join("canon"));
        for dir in [&cand, &canon] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("same.bin"), [0xff, 0xfe, 0x00]).unwrap();
        }
        std::fs::write(cand.join("diff.bin"), [0xff, 0x01]).unwrap();
        std::fs::write(canon.join("diff.bin"), [0xff, 0x02]).unwrap();
        std::fs::write(cand.join("new.bin"), [0xff]).unwrap();
        std::fs::write(canon.join("old.bin"), [0xfe]).unwrap();

        let d = build_recipe_diff(&cand, Some(&canon));
        let f = |name: &str| d.files.iter().find(|f| f.name == name).unwrap();
        assert_eq!(f("same.bin").status, "unchanged");
        assert!(f("same.bin").note.is_none());
        assert_eq!(f("diff.bin").status, "modified");
        assert_eq!(f("diff.bin").note.as_deref(), Some("binary file"));
        for (name, status) in [("new.bin", "added"), ("old.bin", "removed")] {
            assert_eq!(f(name).status, status);
            assert_eq!(f(name).note.as_deref(), Some("binary file"));
            assert!(f(name).unidiff.is_none() && f(name).new_text.is_none());
        }
    }

    #[test]
    fn missing_proposal_errors() {
        let j = Journal::open_in_memory().unwrap();
        let err = build_proposal_diff(&j, &roots_for(None, None), &ProposalId::from("01NOPE"))
            .unwrap_err();
        assert_eq!(err, DiffError::NotFound("proposal 01NOPE not found".into()));
    }

    #[test]
    fn unparseable_or_empty_recipes_still_diff_without_package_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let canonical = tmp.path().join("canon");
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        for (label, cand_body, canon_body) in [
            ("malformed", Some("[recipe\n"), Some("not = [toml\n")),
            ("release-less", Some("[recipe]\nversion=\"1\"\n"), Some("[recipe]\n")),
            ("empty", None, None),
        ] {
            let name = format!("pkg-{label}");
            let cand = tmp.path().join("cand").join(&name);
            std::fs::create_dir_all(&cand).unwrap();
            let canon_dir = canonical.join("recipes").join(&name);
            std::fs::create_dir_all(&canon_dir).unwrap();
            if let (Some(c), Some(o)) = (cand_body, canon_body) {
                write_recipe(&cand, c);
                write_recipe(&canon_dir, o);
            }
            let j = Journal::open_in_memory().unwrap();
            let aid = seed(&j, &name, &cand);
            let d = build_attempt_diff(&j, &roots_for(Some(&canonical), Some(&stage)), &aid)
                .unwrap();
            assert_eq!(d.kind, "update", "{label}");
            assert!(d.contents.is_none(), "{label}");
            assert!(d.subpackages.is_empty(), "{label}");
            let statuses: Vec<&str> = d.recipe.files.iter().map(|f| f.status).collect();
            let want: &[&str] = if cand_body.is_some() { &["modified"] } else { &[] };
            assert_eq!(statuses, want, "{label}");
        }
    }

    #[test]
    fn missing_attempt_errors() {
        let j = Journal::open_in_memory().unwrap();
        let roots = roots_for(None, None);
        let err = build_attempt_diff(&j, &roots, &AttemptId::from("01NOPE")).unwrap_err();
        assert!(matches!(err, DiffError::NotFound(_)), "{err}");
        assert_eq!(serde_json::to_value(&err).unwrap(), "attempt 01NOPE not found");
    }

    #[test]
    fn an_attempt_whose_target_row_is_gone_is_a_failure_not_a_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "zlib", tmp.path());
        j.conn()
            .execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM targets;")
            .unwrap();
        let err = build_attempt_diff(&j, &roots_for(None, None), &aid).unwrap_err();
        assert!(matches!(err, DiffError::Failed(ref m) if m.contains("no target row")), "{err}");
    }

    fn reg(path: &str, mode: u32, uid: u32, gid: u32) -> pkg_format::FileEntry {
        pkg_format::FileEntry::Regular(pkg_format::RegularFile {
            path: path.into(),
            mode,
            sha256: "0".repeat(64),
            size: 1,
            uid,
            gid,
            build_id: None,
        })
    }
    fn sym(path: &str, target: &str) -> pkg_format::FileEntry {
        pkg_format::FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: path.into(),
            target: target.into(),
            uid: 0,
            gid: 0,
        })
    }

    #[test]
    fn entries_differ_ignores_size_and_sha_detects_semantics() {
        // Same path, only sha256/size differ -> not a change.
        let a = reg("/f", 0o755, 0, 0);
        let b = pkg_format::FileEntry::Regular(pkg_format::RegularFile {
            sha256: "f".repeat(64),
            size: 999,
            ..match &a {
                pkg_format::FileEntry::Regular(r) => r.clone(),
                _ => unreachable!(),
            }
        });
        assert!(!entries_differ("bin", &a, "bin", &b));

        // Mode, owner, subpkg, type/target each count.
        assert!(entries_differ("bin", &reg("/f", 0o755, 0, 0), "bin", &reg("/f", 0o4755, 0, 0)));
        assert!(entries_differ("bin", &reg("/f", 0o755, 0, 0), "bin", &reg("/f", 0o755, 1, 0)));
        assert!(entries_differ("bin", &reg("/f", 0o755, 0, 0), "sbin", &reg("/f", 0o755, 0, 0)));
        assert!(entries_differ("lib", &reg("/l", 0o644, 0, 0), "lib", &sym("/l", "x.so.2")));
    }

    pub(crate) fn meta_files(stage: &Path, name: &str, sub: &str, ver: &str, rel: u32, files_toml: &str) {
        let dir = stage
            .join("pkgs")
            .join(name)
            .join(sub)
            .join(ver)
            .join(rel.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        let z = "0".repeat(64);
        let sig = "0".repeat(128);
        let body = format!(
            "[package]\nname = \"{name}\"\nsubpkg = \"{sub}\"\nversion = \"{ver}\"\nrelease = {rel}\narch = \"x86_64\"\n\n\
             [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{z}\"\nsize = 10\n\n\
             [deps.requires]\n[deps.provides]\n[deps.conflicts]\n\n\
             [multi-installable]\nenabled = false\n\n\
             [drops.sysusers]\n[drops.tmpfiles]\n[drops.preset]\n\n\
             [license]\nspdx = \"MIT\"\nfiles = []\n\n\
             {files_toml}\n\
             [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{z}\"\nvalue = \"{sig}\"\n"
        );
        std::fs::write(dir.join("pkg-meta"), body).unwrap();
    }

    #[test]
    fn a_payload_summarises_the_build_and_names_what_it_lost() {
        let z = "0".repeat(64);
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"hs\"\nversion=\"1.7.3\"\nrelease=1\n");
        let canon = tmp.path().join("canon");
        write_recipe(&canon.join("recipes").join("hs"), "[recipe]\nname=\"hs\"\nversion=\"1.7.2\"\nrelease=4\n");
        let stage = tmp.path().join("stage");
        let file = |p: &str, size: u32| {
            format!("[[files]]\ntype=\"regular\"\nmode=\"0644\"\npath=\"{p}\"\nsha256=\"{z}\"\nsize={size}\n\n")
        };
        // The canonical build had bin and lib; the new one only data, and
        // it ships a file under /etc.
        meta_files(&stage, "hs", "bin", "1.7.2", 4, &file("/usr/bin/hs", 5));
        meta_files(&stage, "hs", "lib", "1.7.2", 4, &file("/usr/lib/libhs.so.1", 5));
        meta_files(
            &stage,
            "hs",
            "data",
            "1.7.3",
            1,
            &format!("{}{}", file("/usr/share/hs/en.dic", 7), file("/etc/hs.conf", 3)),
        );

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "hs", &cand);
        let roots = roots_for(Some(&canon), Some(&stage));
        let v = build_attempt_payload(&j, &roots, &aid, &PayloadFilter::default()).unwrap();
        assert_eq!(v["new_nvr"], "hs-1.7.3-1");
        assert_eq!(v["baseline_nvr"], "hs-1.7.2-4");
        assert_eq!(v["subpkgs_removed"], serde_json::json!(["bin", "lib"]));
        assert_eq!(v["subpackages"][0]["files"], 2);
        assert_eq!(v["subpackages"][0]["bytes"], 10);
        assert_eq!(v["etc"], serde_json::json!(["data /etc/hs.conf"]));
        assert_eq!(v["file_changes"]["added"], 2);
        assert_eq!(v["file_changes"]["removed"], 2);
        assert!(v.get("files").is_none(), "{v}");

        let re = regex::Regex::new(r"\.dic$").unwrap();
        let f = PayloadFilter { path: Some(&re), ..Default::default() };
        let v = build_attempt_payload(&j, &roots, &aid, &f).unwrap();
        assert_eq!(v["files_total"], 1);
        assert!(v["files"][0].as_str().unwrap().ends_with("/usr/share/hs/en.dic"), "{v}");
        let v = build_attempt_payload(&j, &roots, &aid, &PayloadFilter { subpkg: Some("data"), ..Default::default() })
            .unwrap();
        assert_eq!(v["files_total"], 2);
        assert!(v["subpackages"][0]["provides"].is_array(), "{v}");
    }

    #[test]
    fn a_payload_with_no_build_says_why() {
        use crate::model::ProposalState;
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1\"\nrelease=2\n");
        let note = |setup: &dyn Fn(&Journal, &AttemptId)| {
            let j = Journal::open_in_memory().unwrap();
            let aid = seed(&j, "m4", &cand);
            setup(&j, &aid);
            let v = build_attempt_payload(&j, &roots_for(None, None), &aid, &PayloadFilter::default()).unwrap();
            v["note"].as_str().unwrap().to_string()
        };
        let finish = |j: &Journal, a: &AttemptId, v| j.attempt_finish(a, v, None, None).unwrap();
        let propose = |j: &Journal, a: &AttemptId| {
            let t = j.get_attempt(a).unwrap().unwrap().target_id;
            j.propose_promotion(&NewProposal { target_id: t, winning_attempt_id: a.clone(), rationale: "r".into() })
                .unwrap()
        };

        assert!(note(&|_, _| {}).contains("not finished"));
        assert!(note(&|j, a| finish(j, a, AttemptVerdict::FailRepro)).contains("attempt_repro"));
        assert!(note(&|j, a| finish(j, a, AttemptVerdict::FailCompile)).contains("failed fail_compile"));
        let withdrawn = note(&|j, a| {
            finish(j, a, AttemptVerdict::Pass);
            let p = propose(j, a);
            j.decide_proposal(&p, ProposalState::Withdrawn, "agent", None).unwrap();
        });
        assert!(withdrawn.starts_with("its proposal was withdrawn"), "{withdrawn}");
        let promoted = note(&|j, a| {
            finish(j, a, AttemptVerdict::Pass);
            j.conn().execute("UPDATE targets SET state = 'promoted'", []).unwrap();
        });
        assert!(promoted.contains("is promoted") && promoted.contains("once it publishes"), "{promoted}");
        let reaped = note(&|j, a| {
            finish(j, a, AttemptVerdict::Pass);
            j.mark_closure_reaped("stage1").unwrap();
        });
        assert!(reaped.starts_with("closure stage1 was reaped"), "{reaped}");

        let j = Journal::open_in_memory().unwrap();
        let aid = seed(&j, "m4", &tmp.path().join("gone"));
        let v = build_attempt_payload(&j, &roots_for(None, None), &aid, &PayloadFilter::default()).unwrap();
        assert!(v["note"].as_str().unwrap().contains("N-V-R is unknown"), "{v}");
        assert!(v.get("new_nvr").is_none(), "{v}");
    }

    #[test]
    fn package_contents_diff_folds_subpackages_and_classifies() {
        let z = "0".repeat(64);
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=5\n");
        let canon_recipe = tmp.path().join("canon").join("recipes").join("m4");
        write_recipe(&canon_recipe, "[recipe]\nname=\"m4\"\nversion=\"1.4.19\"\nrelease=4\n");
        let stage = tmp.path().join("stage");
        let store = tmp.path().join("closures").join("c").join("store");

        // Baseline (m4-1.4.19-4, bin): m4, old, and m4.h all in bin.
        meta_files(
            &stage,
            "m4",
            "bin",
            "1.4.19",
            4,
            &format!(
                "[[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/bin/m4\"\nsha256=\"{z}\"\nsize=100\n\n\
                 [[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/bin/old\"\nsha256=\"{z}\"\nsize=1\n\n\
                 [[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/include/m4.h\"\nsha256=\"{z}\"\nsize=1\n"
            ),
        );
        // New (m4-1.4.19-5): m4 turns setuid + size churn, `old` gone,
        // `new` added, and m4.h moves to a brand-new `dev` subpackage
        // at 0644.
        meta_files(
            &store,
            "m4",
            "bin",
            "1.4.19",
            5,
            &format!(
                "[[files]]\ntype=\"regular\"\nmode=\"4755\"\npath=\"/usr/bin/m4\"\nsha256=\"{}\"\nsize=200\n\n\
                 [[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/bin/new\"\nsha256=\"{z}\"\nsize=1\n",
                "f".repeat(64)
            ),
        );
        meta_files(
            &store,
            "m4",
            "dev",
            "1.4.19",
            5,
            &format!(
                "[[files]]\ntype=\"regular\"\nmode=\"0644\"\npath=\"/usr/include/m4.h\"\nsha256=\"{z}\"\nsize=1\n"
            ),
        );

        let sides =
            resolve_sides(Some(&stage), None, Some(&store), None, "m4", &cand, Some(&canon_recipe))
                .unwrap();
        let d = build_package_contents_diff(&sides);

        assert_eq!(d.new_nvr, "m4-1.4.19-5");
        assert_eq!(d.baseline_nvr.as_deref(), Some("m4-1.4.19-4"));
        assert_eq!(d.subpkgs_added, vec!["dev".to_string()]);
        assert!(d.subpkgs_removed.is_empty());

        let rows_at = |p: &str| -> Vec<&ContentsRow> {
            d.rows.iter().filter(|r| r.path == p).collect()
        };
        // m4: setuid change (size/sha churn ignored) -> a -/+ pair.
        let m4 = rows_at("/usr/bin/m4");
        assert_eq!(m4.len(), 2);
        assert_eq!(m4[0].sign, "-");
        assert_eq!(m4[0].mode, Some(0o755));
        assert_eq!(m4[1].sign, "+");
        assert_eq!(m4[1].mode, Some(0o4755));
        assert_eq!((m4[0].size, m4[1].size), (Some(100), Some(200)));
        // new / removed: single line each.
        let new = rows_at("/usr/bin/new");
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].sign, "+");
        let old = rows_at("/usr/bin/old");
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].sign, "-");
        // header moved subpackage (bin -> dev) + mode -> a -/+ pair.
        let hdr = rows_at("/usr/include/m4.h");
        assert_eq!(hdr.len(), 2);
        assert_eq!((hdr[0].sign, hdr[0].subpkg.as_str()), ("-", "bin"));
        assert_eq!((hdr[1].sign, hdr[1].subpkg.as_str()), ("+", "dev"));
        // 2 (m4) + 1 (new) + 1 (old) + 2 (m4.h) = 6 lines; unchanged none.
        assert_eq!(d.rows.len(), 6);
    }

    fn meta_deps(stage: &Path, name: &str, sub: &str, ver: &str, rel: u32, deps_toml: &str) {
        let dir = stage
            .join("pkgs")
            .join(name)
            .join(sub)
            .join(ver)
            .join(rel.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        let z = "0".repeat(64);
        let sig = "0".repeat(128);
        let body = format!(
            "[package]\nname = \"{name}\"\nsubpkg = \"{sub}\"\nversion = \"{ver}\"\nrelease = {rel}\narch = \"x86_64\"\n\n\
             [payload]\nalgorithm = \"tar.zst\"\nsha256 = \"{z}\"\nsize = 10\n\n\
             {deps_toml}\n\
             [multi-installable]\nenabled = false\n\n\
             [drops.sysusers]\n[drops.tmpfiles]\n[drops.preset]\n\n\
             [license]\nspdx = \"MIT\"\nfiles = []\n\n\
             [[files]]\ntype=\"regular\"\nmode=\"0755\"\npath=\"/usr/bin/{name}\"\nsha256=\"{z}\"\nsize=100\n\n\
             [signature]\nalgorithm = \"ed25519\"\npublic_key = \"{z}\"\nvalue = \"{sig}\"\n"
        );
        std::fs::write(dir.join("pkg-meta"), body).unwrap();
    }

    #[test]
    fn package_contents_diff_surfaces_soname_requires_delta() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"util\"\nversion=\"2.40\"\nrelease=2\n");
        let canon_recipe = tmp.path().join("canon").join("recipes").join("util");
        write_recipe(&canon_recipe, "[recipe]\nname=\"util\"\nversion=\"2.40\"\nrelease=1\n");
        let stage = tmp.path().join("stage");

        // Baseline: bin and lib both link libcrypt.so.1.
        let base = "[deps.requires.soname]\n\"libc.so.6\" = \"\"\n\"libcrypt.so.1\" = \"\"\n\n\
             [deps.provides]\n[deps.conflicts]";
        let new = "[deps.requires.soname]\n\"libc.so.6\" = \"\"\n\"libcrypt.so.2\" = \"\"\n\n\
             [deps.provides]\n[deps.conflicts]";
        meta_deps(&stage, "util", "bin", "2.40", 1, base);
        meta_deps(&stage, "util", "lib", "2.40", 1, base);
        // Rebuild relinks both against libcrypt.so.2; libc unchanged.
        meta_deps(&stage, "util", "bin", "2.40", 2, new);
        meta_deps(&stage, "util", "lib", "2.40", 2, new);

        let sides =
            resolve_sides(Some(&stage), None, None, None, "util", &cand, Some(&canon_recipe))
                .unwrap();
        let d = build_package_contents_diff(&sides);

        // libc.so.6 unchanged -> no row. Each subpackage's bump clusters
        // as a -/+ pair (drop above gain), bin before lib.
        let req: Vec<(&str, &str, &str)> = d
            .deps
            .iter()
            .filter(|r| r.relation == "requires")
            .map(|r| (r.sign, r.subpkg.as_str(), r.capability.as_str()))
            .collect();
        assert_eq!(
            req,
            vec![
                ("-", "bin", "soname:libcrypt.so.1"),
                ("+", "bin", "soname:libcrypt.so.2"),
                ("-", "lib", "soname:libcrypt.so.1"),
                ("+", "lib", "soname:libcrypt.so.2"),
            ],
            "{:?}",
            d.deps
        );
    }

    #[test]
    fn unified_caps_oversized_input_without_running_myers() {
        let small = "a\nb\nc\n";
        let huge = "x\n".repeat(MAX_DIFF_LINES + 1);
        let out = unified(small, &huge, "pkg-meta");
        assert!(out.contains("too large for inline diff"), "{out}");
        assert!(out.contains(&format!("{} lines", MAX_DIFF_LINES + 1)), "{out}");
    }

    #[test]
    fn unified_diffs_normal_input() {
        let out = unified("a\nb\n", "a\nc\n", "pkg-meta");
        assert!(out.contains("-b"), "{out}");
        assert!(out.contains("+c"), "{out}");
    }

    fn write_oversized_meta(stage: &Path, name: &str, sub: &str, ver: &str, rel: u32) {
        let dir = stage
            .join("pkgs")
            .join(name)
            .join(sub)
            .join(ver)
            .join(rel.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        // Deliberately junk (would fail TOML parse) and over the cap: the
        // size guard must skip the parse entirely.
        std::fs::write(dir.join("pkg-meta"), "x".repeat(MAX_PKG_META_BYTES as usize + 16)).unwrap();
    }

    #[test]
    fn collect_pkg_metas_caps_oversized_without_parsing() {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path();
        write_oversized_meta(stage, "kern", "source", "7.0", 3);

        let metas = collect_pkg_metas(stage, "kern", "7.0", 3);
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].subpkg, "source");
        assert_eq!(metas[0].arch, "x86_64");
        assert!(metas[0].manifest.is_none(), "oversized must not be parsed");
        assert!(metas[0].bytes > MAX_PKG_META_BYTES);

        // Path NVR mismatch filters out, same gate the parsed path applies.
        assert!(collect_pkg_metas(stage, "kern", "7.0", 9).is_empty());
    }

    #[test]
    fn package_contents_diff_names_the_subpackages_it_could_not_compare() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"kern\"\nversion=\"7.0\"\nrelease=2\n");
        let canon = tmp.path().join("canon").join("recipes").join("kern");
        write_recipe(&canon, "[recipe]\nname=\"kern\"\nversion=\"7.0\"\nrelease=1\n");
        let stage = tmp.path().join("stage");
        meta_deps(&stage, "kern", "bin", "7.0", 1, "[deps.requires]\n[deps.provides]\n[deps.conflicts]");
        meta_deps(&stage, "kern", "source", "7.0", 1, "[deps.requires]\n[deps.provides]\n[deps.conflicts]");
        meta_deps(
            &stage,
            "kern",
            "bin",
            "7.0",
            2,
            "[deps.requires.soname]\n\"libc.so.6\" = \"\"\n\n[deps.provides]\n[deps.conflicts]",
        );
        write_oversized_meta(&stage, "kern", "source", "7.0", 2);

        let sides =
            resolve_sides(Some(&stage), None, None, None, "kern", &cand, Some(&canon)).unwrap();
        let d = build_package_contents_diff(&sides);
        assert_eq!(d.not_compared, vec!["source".to_string()]);
        assert!(d.deps.iter().any(|r| r.subpkg == "bin" && r.capability == "soname:libc.so.6"), "{:?}", d.deps);
        let wire = serde_json::to_value(&d).unwrap();
        assert_eq!(wire["not_compared"], serde_json::json!(["source"]));
    }

    #[test]
    fn subpkg_diff_notes_oversized_instead_of_diffing() {
        let tmp = tempfile::tempdir().unwrap();
        let cand = tmp.path().join("cand");
        write_recipe(&cand, "[recipe]\nname=\"kern\"\nversion=\"7.0\"\nrelease=2\n");
        let canon = tmp.path().join("canon").join("recipes").join("kern");
        write_recipe(&canon, "[recipe]\nname=\"kern\"\nversion=\"7.0\"\nrelease=1\n");
        let stage = tmp.path().join("stage");
        write_oversized_meta(&stage, "kern", "source", "7.0", 1);
        write_oversized_meta(&stage, "kern", "source", "7.0", 2);

        let sides =
            resolve_sides(Some(&stage), None, None, None, "kern", &cand, Some(&canon)).unwrap();
        let diffs = build_subpkg_diffs(&sides, true);
        let src = diffs.iter().find(|d| d.subpkg == "source").expect("source subpkg present");
        assert!(src.note.as_deref().unwrap_or("").contains("too large"), "{:?}", src.note);
        assert!(src.unidiff.is_none());
        assert!(src.contents_delta.is_none());
        assert!(src.new_contents.is_none());
    }
}
