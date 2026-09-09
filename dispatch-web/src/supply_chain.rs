//! Local rust supply-chain read endpoint.
//!
//! `GET /local/supply-chain` -- not proxied. Three gates over the
//! `rustlib:` graph, each one a check that is run by hand today:
//! **coherence**, **wave heads** and **recipe drift**.
//!
//! **Coherence.**
//! A `rustlib:` require is an exact hash match. There is no compatible
//! fallback the way a lingering `.so.N` gives one, so a require naming a
//! hash nothing provides is a package that can no longer be rebuilt, and
//! at promotion it is a refused flush. The dangling count is therefore
//! the flush predictor, and zero is the only good answer.
//!
//! **The graph comes from `metadata/resolve-index`, never from the
//! manifest tree.** The index is one zstd artifact carrying every current
//! manifest minus the `[[files]]` bulk (2.7 MiB over Common's ~19k
//! manifests), and `pkg_format::index::decode` is its only reader.
//! Walking `pkgs/**/pkg-meta` would be thousands of opens per request for
//! the same answer. It is also the correctness argument: the index is the
//! projection `pkg-resolve` itself consumes, so coherence here cannot
//! disagree with what resolution does at install time. A repo with no
//! index reports unavailable rather than falling back to a walk.
//!
//! Only the current set is in the index, which is exactly the question
//! being asked: superseded builds are not consumers any more.
//!
//! **Wave heads.**
//! A lock closure lands all-or-none, so the question that matters is
//! which member the set is still waiting for. The closure's own
//! per-state target counts do not answer it: one closure can hold
//! several plans plus unplanned hand-filed targets, and a single
//! `blocked` count says nothing about which plan is held. The plan
//! arithmetic here mirrors designer's `incomplete_plans` exactly --
//! notably that an `Abandoned` member leaves the denominator, because a
//! member the operator withdrew is a decision rather than an omission
//! and must not hold the plan forever.
//!
//! **Recipe drift.**
//! A schema-5 provenance record pins the recipe a build actually ran by
//! `recipe_bundle_sha256`, and `recipe_bundle::address` recomputes that
//! same address from a recipe tree on disk. Drift is therefore one hash
//! comparison per package between the registry's current tree and the
//! tree the published build was cut from -- no history, no diff, no
//! subprocess.
//!
//! Comparing addresses rather than parsed recipes is the point. A TOML
//! diff cannot see a dropped comment and a `recipe.toml` diff cannot see
//! a dropped `patches/` entry, and both of those have silently degraded
//! a recipe on this instance. The bundle address covers the whole tree,
//! bytes included, which is exactly what a rebuild would reconstruct.
//!
//! A record older than schema 5 carries no `recipe_bundle_sha256` at
//! all, so drift is not answerable for it. That is reported as its own
//! total rather than folded into either "clean" or "unreadable": a
//! package built before the attestation upgrade is not known-good, and
//! it is not broken either.
//!
//! The registry to compare against is read from the record's own
//! `buildroot.registry` rather than guessed from the repo name, so the
//! mapping is self-describing. The record's `registry_sha` would pin the
//! registry commit too, but `autobuilder-core` writes it empty today, so
//! there is nothing to join a package to a revision with -- which is why
//! "what was silently dropped between two revisions" is deliberately not
//! a gate here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkg_format::{Manifest, Namespace};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// One stage repo's metadata dir + the logical name to tag rows with.
/// Mirrors `packages::RepoSpec` -- same input, different projection.
pub struct RepoSpec<'a> {
    pub name: &'a str,
    pub metadata_dir: &'a Path,
    /// The repo root -- `metadata_dir`'s parent. Drift needs `pkgs/`,
    /// `provenance/` and the recipe-bundle store, none of which are
    /// under `metadata/`.
    pub root: &'a Path,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SupplyChainView {
    pub repos: Vec<RepoCoherenceView>,
    /// Per live closure, per plan. Absent (empty) when no journal is
    /// wired; `waves_reason` says why.
    pub waves: Vec<WaveView>,
    pub waves_reason: Option<String>,
    /// Per repo, keyed by the same `repo` name as `repos`. Kept beside
    /// coherence rather than nested in it because the two answer from
    /// different sources -- coherence from the index alone, drift from
    /// the registry and the provenance store.
    pub drift: Vec<DriftView>,
}

/// One lock closure's plans. A closure can hold several plans plus
/// unplanned targets, which is exactly why the closure's own per-state
/// target counts do not answer "what is this set waiting for".
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct WaveView {
    pub closure: String,
    pub state: String,
    /// Targets in the closure carrying no `plan_id` -- hand-filed
    /// members riding along with the planned set. They are not part of
    /// any plan's all-or-none gate, so they are counted, not listed.
    pub unplanned: u64,
    pub plans: Vec<PlanView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PlanView {
    pub plan_id: String,
    /// Members excluding abandoned ones -- the denominator the flush
    /// actually holds against.
    pub members: u64,
    /// Accepted or promoted.
    pub decided: u64,
    /// Withdrawn by an operator. Excluded from `members` because a
    /// dropped member is a decision, not an omission, and does not hold
    /// the plan.
    pub abandoned: u64,
    pub complete: bool,
    /// Every member still holding the plan, by name. This is the answer
    /// to "why has this not flushed"; the full list is kept rather than
    /// the first few, because the tail is where a forgotten target hides.
    pub waiting_on: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoCoherenceView {
    pub repo: String,
    /// False when the repo ships no readable `resolve-index`. The rest of
    /// the row is then zeroed and `reason` says why; a caller must not
    /// read "0 dangling" here as "coherent".
    pub available: bool,
    pub reason: Option<String>,
    pub totals: CoherenceTotals,
    /// Every require naming a hash no current manifest provides.
    pub dangling: Vec<DanglingView>,
    /// Consumer count per provided crate: how many current manifests
    /// would be stranded by re-cutting it. The blast radius of a bump,
    /// which is the number that decides whether a version-up is safe to
    /// let ride or has to be pinned back.
    pub crates: Vec<CrateView>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct CoherenceTotals {
    pub manifests: u64,
    /// Distinct `rustlib:` crate names provided.
    pub crates_provided: u64,
    /// Manifests carrying at least one `rustlib:` require.
    pub consumers: u64,
    /// Individual require edges, not packages.
    pub edges: u64,
    pub dangling: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DanglingView {
    /// `<name>/<subpkg>` -- the unit that carries deps.
    pub package: String,
    pub version: String,
    pub release: u32,
    pub crate_name: String,
    /// The hash the consumer was compiled against.
    pub wants: String,
    /// What the repo does provide for that crate, if anything. Empty
    /// means the crate is gone entirely rather than rehashed, which is a
    /// different repair: file the crate, not a rebuild of the consumer.
    pub provided: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CrateView {
    pub crate_name: String,
    /// One entry per distinct provided hash. More than one means two
    /// coexisting builds of the same crate name are current, which is
    /// how a `--extern` can bind the wrong one.
    pub providers: Vec<ProviderView>,
    pub consumers: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProviderView {
    pub package: String,
    pub version: String,
    pub release: u32,
    pub abi: String,
}

/// One repo's registry-vs-published recipe comparison.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DriftView {
    pub repo: String,
    pub available: bool,
    pub reason: Option<String>,
    pub totals: DriftTotals,
    /// Only the packages that are not clean. A clean sweep is an empty
    /// list, so the SPA renders nothing rather than 1200 green rows.
    pub rows: Vec<DriftRow>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct DriftTotals {
    /// Distinct package names in the repo's current set.
    pub compared: u64,
    pub clean: u64,
    pub modified: u64,
    pub unbuilt: u64,
    pub orphaned: u64,
    /// Built before schema 5, so the record pins no recipe bundle and
    /// drift is unanswerable until the package is rebuilt. Counted, not
    /// listed: it is a property of the build era rather than of any one
    /// recipe, and the repair is a rebuild wave, not a per-package edit.
    pub unpinned: u64,
    pub unreadable: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DriftRow {
    pub package: String,
    /// `modified`  -- registry tree and built tree hash differently.
    /// `unbuilt`   -- a registry recipe with nothing published.
    /// `orphaned`  -- a published package with no registry recipe.
    /// `unreadable`-- the provenance chain broke; `detail` says where.
    pub class: String,
    pub registry: Option<String>,
    pub built_version: Option<String>,
    pub built_release: Option<u32>,
    pub registry_version: Option<String>,
    pub registry_release: Option<u32>,
    /// Bundle addresses either side of a `modified` row.
    pub built_bundle: Option<String>,
    pub registry_bundle: Option<String>,
    pub detail: Option<String>,
}

/// Load + project every repo, plus the wave heads when a journal is
/// wired. A repo that cannot be read is reported as unavailable rather
/// than failing the request: one broken index must not hide the others,
/// and an unreadable journal must not hide the repos.
pub fn load_view(
    repos: &[RepoSpec<'_>],
    journal: Option<&Path>,
    recipes_root: Option<&Path>,
) -> SupplyChainView {
    let (waves, waves_reason) = match journal {
        None => (Vec::new(), Some("no designer journal configured".to_string())),
        Some(p) => match load_waves(p) {
            Ok(w) => (w, None),
            Err(e) => (Vec::new(), Some(e)),
        },
    };
    let mut coherence_views = Vec::with_capacity(repos.len());
    let mut drift_views = Vec::with_capacity(repos.len());
    for spec in repos {
        let (c, d) = load_repo(spec, recipes_root);
        coherence_views.push(c);
        drift_views.push(d);
    }
    SupplyChainView {
        repos: coherence_views,
        waves,
        waves_reason,
        drift: drift_views,
    }
}

/// Wave heads out of the designer journal.
///
/// Only closures the runner still considers -- `active` or `paused` --
/// are heads. An abandoned or reaped closure has no head: its plans are
/// history, and listing them buries the one or two live waves under
/// however many have been run before (ten closures on this instance
/// today, of which two are live). Same reason the block queue has to be
/// joined to target state before it means anything.
fn load_waves(journal_path: &Path) -> Result<Vec<WaveView>, String> {
    if !journal_path.is_file() {
        return Err(format!("journal {} does not exist", journal_path.display()));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;
    // plan_id arrived in migration 0022. An older journal has no plans
    // to report rather than a failed request.
    let has_plan_id: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('targets') WHERE name = 'plan_id'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("pragma targets: {e}"))?;
    if has_plan_id == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT c.name, c.state, t.plan_id, t.name, t.state
             FROM targets t JOIN closures c ON c.id = t.closure_id
             WHERE c.reaped_at IS NULL AND c.state IN ('active', 'paused')
             ORDER BY c.name ASC, t.plan_id ASC, t.name ASC",
        )
        .map_err(|e| format!("prepare waves: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| format!("query waves: {e}"))?;

    let mut closures: BTreeMap<String, (String, u64, BTreeMap<String, PlanAcc>)> = BTreeMap::new();
    for row in rows {
        let (closure, cstate, plan_id, tname, tstate) =
            row.map_err(|e| format!("row waves: {e}"))?;
        let entry = closures
            .entry(closure)
            .or_insert_with(|| (cstate, 0, BTreeMap::new()));
        let Some(plan_id) = plan_id else {
            entry.1 += 1;
            continue;
        };
        let acc = entry.2.entry(plan_id).or_default();
        // Mirrors designer's `incomplete_plans`: abandoned members leave
        // the denominator entirely, accepted and promoted are decided,
        // and anything else -- building, blocked, proposed, pending --
        // holds the plan.
        match tstate.as_str() {
            "abandoned" => acc.abandoned += 1,
            "accepted" | "promoted" => {
                acc.members += 1;
                acc.decided += 1;
            }
            _ => {
                acc.members += 1;
                acc.waiting_on.push(tname);
            }
        }
    }

    Ok(closures
        .into_iter()
        .map(|(closure, (state, unplanned, plans))| WaveView {
            closure,
            state,
            unplanned,
            plans: plans
                .into_iter()
                .map(|(plan_id, acc)| PlanView {
                    plan_id,
                    members: acc.members,
                    decided: acc.decided,
                    abandoned: acc.abandoned,
                    complete: acc.waiting_on.is_empty(),
                    waiting_on: acc.waiting_on,
                })
                .collect(),
        })
        .filter(|w| !w.plans.is_empty())
        .collect())
}

#[derive(Default)]
struct PlanAcc {
    members: u64,
    decided: u64,
    abandoned: u64,
    waiting_on: Vec<String>,
}

fn load_repo(
    spec: &RepoSpec<'_>,
    recipes_root: Option<&Path>,
) -> (RepoCoherenceView, DriftView) {
    let path = spec.metadata_dir.join("resolve-index");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            let why = format!("{}: {e}", path.display());
            return (
                unavailable(spec.name, why.clone()),
                drift_unavailable(spec.name, why),
            );
        }
    };
    let Some(manifests) = pkg_format::index::decode(&bytes) else {
        // decode() is total: a malformed byte makes the whole blob
        // nothing rather than a partial set, so there is no half-answer
        // to report here.
        let why = format!("{}: not a readable resolution index", path.display());
        return (
            unavailable(spec.name, why.clone()),
            drift_unavailable(spec.name, why),
        );
    };
    let drift_view = match recipes_root {
        None => drift_unavailable(
            spec.name,
            "dispatch-web has no layout, so the recipe registry root is unknown".to_string(),
        ),
        Some(root) => drift(spec.name, spec.root, root, &manifests),
    };
    (coherence(spec.name, &manifests), drift_view)
}

fn unavailable(repo: &str, reason: String) -> RepoCoherenceView {
    RepoCoherenceView {
        repo: repo.to_string(),
        available: false,
        reason: Some(reason),
        totals: CoherenceTotals::default(),
        dangling: Vec::new(),
        crates: Vec::new(),
    }
}

/// The projection itself, split out so tests drive it from hand-built
/// manifests without an index artifact.
pub(crate) fn coherence(repo: &str, manifests: &[Manifest]) -> RepoCoherenceView {
    let rustlib = Namespace::rustlib();

    // crate -> abi -> providers. A crate with two current hashes is legal
    // (two coexisting semver lines) and is worth surfacing, so this keeps
    // every provider rather than the last writer.
    let mut provided: BTreeMap<&str, BTreeMap<&str, Vec<ProviderView>>> = BTreeMap::new();
    for m in manifests {
        for (cap, attrs) in &m.deps.provides {
            if cap.namespace != rustlib {
                continue;
            }
            let Some(abi) = attrs.abi.as_deref() else {
                // A rustlib provide with no abi cannot answer an exact
                // hash require. Skipping it keeps such a provider from
                // silently satisfying everything.
                continue;
            };
            provided
                .entry(cap.name.as_str())
                .or_default()
                .entry(abi)
                .or_default()
                .push(provider_of(m, abi));
        }
    }

    let mut consumers_per_crate: BTreeMap<&str, u64> = BTreeMap::new();
    let mut dangling = Vec::new();
    let mut consumers = 0u64;
    let mut edges = 0u64;
    for m in manifests {
        let mut is_consumer = false;
        for (cap, wants) in &m.deps.requires {
            if cap.namespace != rustlib {
                continue;
            }
            is_consumer = true;
            edges += 1;
            *consumers_per_crate.entry(cap.name.as_str()).or_default() += 1;
            let have = provided.get(cap.name.as_str());
            if have.is_some_and(|by_abi| by_abi.contains_key(wants.as_str())) {
                continue;
            }
            dangling.push(DanglingView {
                package: package_of(m),
                version: m.package.version.clone(),
                release: m.package.release,
                crate_name: cap.name.clone(),
                wants: wants.clone(),
                provided: have
                    .map(|by_abi| by_abi.keys().map(|a| a.to_string()).collect())
                    .unwrap_or_default(),
            });
        }
        if is_consumer {
            consumers += 1;
        }
    }

    let crates: Vec<CrateView> = provided
        .into_iter()
        .map(|(name, by_abi)| CrateView {
            crate_name: name.to_string(),
            providers: by_abi.into_values().flatten().collect(),
            consumers: consumers_per_crate.get(name).copied().unwrap_or(0),
        })
        .collect();

    RepoCoherenceView {
        repo: repo.to_string(),
        available: true,
        reason: None,
        totals: CoherenceTotals {
            manifests: manifests.len() as u64,
            crates_provided: crates.len() as u64,
            consumers,
            edges,
            dangling: dangling.len() as u64,
        },
        dangling,
        crates,
    }
}

fn drift_unavailable(repo: &str, reason: String) -> DriftView {
    DriftView {
        repo: repo.to_string(),
        available: false,
        reason: Some(reason),
        totals: DriftTotals::default(),
        rows: Vec::new(),
    }
}

/// Compare every current package's recipe against the registry's.
///
/// Driven from the decoded index rather than a walk of `pkgs/`, so the
/// version and release compared are exactly the current ones and no
/// version comparator is needed here to pick them -- an ordering of my
/// own could disagree with the one resolution uses, and a drift gate
/// that compares the wrong build is worse than none.
///
/// Subpackages of one name share a recipe, so the sweep is per name.
pub(crate) fn drift(
    repo: &str,
    repo_root: &Path,
    recipes_root: &Path,
    manifests: &[Manifest],
) -> DriftView {
    let mut current: BTreeMap<&str, &Manifest> = BTreeMap::new();
    for m in manifests {
        current.entry(m.package.name.as_str()).or_insert(m);
    }

    let mut totals = DriftTotals::default();
    let mut rows = Vec::new();
    let mut registries: BTreeSet<String> = BTreeSet::new();

    for (name, m) in &current {
        totals.compared += 1;
        match compare_one(repo_root, recipes_root, name, m) {
            Ok(Compared::Clean(registry)) => {
                registries.insert(registry);
                totals.clean += 1;
            }
            Ok(Compared::Unpinned(registry)) => {
                registries.insert(registry);
                totals.unpinned += 1;
            }
            Ok(Compared::Drifted(registry, row)) => {
                registries.insert(registry);
                let row = *row;
                match row.class.as_str() {
                    "modified" => totals.modified += 1,
                    _ => totals.orphaned += 1,
                }
                rows.push(row);
            }
            Err(detail) => {
                totals.unreadable += 1;
                rows.push(DriftRow {
                    package: (*name).to_string(),
                    class: "unreadable".to_string(),
                    registry: None,
                    built_version: Some(m.package.version.clone()),
                    built_release: Some(m.package.release),
                    registry_version: None,
                    registry_release: None,
                    built_bundle: None,
                    registry_bundle: None,
                    detail: Some(detail),
                });
            }
        }
    }

    // The other direction: a recipe carrying no current package at all.
    // Only registries this repo's own builds named are swept, so a repo
    // is never charged with recipes that were never meant for it.
    for registry in &registries {
        let dir = recipes_root.join(registry).join("recipes");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if current.contains_key(name.as_str()) {
                continue;
            }
            if !entry.path().join("recipe.toml").is_file() {
                continue;
            }
            let nvr = crate::recipe_nvr::load_nvr(&entry.path()).ok();
            totals.unbuilt += 1;
            rows.push(DriftRow {
                package: name,
                class: "unbuilt".to_string(),
                registry: Some(registry.clone()),
                built_version: None,
                built_release: None,
                registry_version: nvr.as_ref().map(|v| v.version.clone()),
                registry_release: nvr.as_ref().map(|v| v.release),
                built_bundle: None,
                registry_bundle: None,
                detail: None,
            });
        }
    }

    rows.sort_by(|a, b| (&a.class, &a.package).cmp(&(&b.class, &b.package)));
    DriftView {
        repo: repo.to_string(),
        available: true,
        reason: None,
        totals,
        rows,
    }
}

enum Compared {
    Clean(String),
    Unpinned(String),
    Drifted(String, Box<DriftRow>),
}

#[derive(serde::Deserialize)]
struct ProvenancePointer {
    provenance: ProvenancePointerBody,
}
#[derive(serde::Deserialize)]
struct ProvenancePointerBody {
    record: String,
}

#[derive(serde::Deserialize)]
struct ProvenanceRecord {
    buildroot: ProvenanceBuildroot,
    recipe: ProvenanceRecipe,
}
#[derive(serde::Deserialize)]
struct ProvenanceBuildroot {
    registry: String,
}
#[derive(serde::Deserialize)]
struct ProvenanceRecipe {
    /// Schema 5 and up. A record older than that pins no recipe, which
    /// is a distinct answer from a recipe that has moved.
    recipe_bundle_sha256: Option<String>,
}

/// `<name>/<subpkg>/<version>/<release>/<arch>/provenance.toml` ->
/// record -> `recipe_bundle_sha256` -> the registry tree's own address.
fn compare_one(
    repo_root: &Path,
    recipes_root: &Path,
    name: &str,
    m: &Manifest,
) -> Result<Compared, String> {
    let pointer_path = repo_root
        .join("pkgs")
        .join(name)
        .join(repo_layout::encode_subpkg_path(&m.package.subpkg))
        .join(&m.package.version)
        .join(m.package.release.to_string())
        .join(&m.package.arch)
        .join("provenance.toml");
    let pointer: ProvenancePointer = read_toml(&pointer_path)?;
    let sha = pointer
        .provenance
        .record
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("{}: record is not sha256-addressed", pointer_path.display()))?;
    let record: ProvenanceRecord = read_toml(&cas_path(&repo_root.join("provenance"), sha)?)?;

    let registry = record.buildroot.registry;
    let Some(built) = record.recipe.recipe_bundle_sha256 else {
        return Ok(Compared::Unpinned(registry));
    };
    let tree = recipes_root.join(&registry).join("recipes").join(name);
    if !tree.join("recipe.toml").is_file() {
        return Ok(Compared::Drifted(
            registry.clone(),
            Box::new(DriftRow {
                package: name.to_string(),
                class: "orphaned".to_string(),
                registry: Some(registry),
                built_version: Some(m.package.version.clone()),
                built_release: Some(m.package.release),
                registry_version: None,
                registry_release: None,
                built_bundle: Some(built),
                registry_bundle: None,
                detail: Some(format!("no recipe at {}", tree.display())),
            }),
        ));
    }
    let here = recipe_bundle::address(&tree)
        .map_err(|e| format!("address {}: {e}", tree.display()))?;
    if here == built {
        return Ok(Compared::Clean(registry));
    }
    let nvr = crate::recipe_nvr::load_nvr(&tree).ok();
    Ok(Compared::Drifted(
        registry.clone(),
        Box::new(DriftRow {
            package: name.to_string(),
            class: "modified".to_string(),
            registry: Some(registry),
            built_version: Some(m.package.version.clone()),
            built_release: Some(m.package.release),
            registry_version: nvr.as_ref().map(|v| v.version.clone()),
            registry_release: nvr.as_ref().map(|v| v.release),
            built_bundle: Some(built),
            registry_bundle: Some(here),
            detail: None,
        }),
    ))
}

fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn cas_path(store: &Path, sha: &str) -> Result<std::path::PathBuf, String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{sha}: not a sha256 hex digest"));
    }
    Ok(store.join(&sha[0..2]).join(&sha[2..4]).join(sha))
}

fn package_of(m: &Manifest) -> String {
    format!("{}/{}", m.package.name, m.package.subpkg)
}

fn provider_of(m: &Manifest, abi: &str) -> ProviderView {
    ProviderView {
        package: package_of(m),
        version: m.package.version.clone(),
        release: m.package.release,
        abi: abi.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use pkg_format::{
        Capability, Deps, License, Manifest, Meta, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };

    /// Manifest has no Default (every field is load-bearing in the
    /// format), so the deps-only shape these tests care about is built
    /// out longhand once here.
    fn manifest(name: &str, sub: &str, rel: u32) -> Manifest {
        Manifest {
            package: PackageHeader {
                name: name.to_string(),
                subpkg: sub.to_string(),
                version: "1.0".to_string(),
                release: rel,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "sha256".to_string(),
                sha256: String::new(),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Default::default(),
            license: License {
                spdx: String::new(),
                files: Vec::new(),
            },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: String::new(),
                public_key: String::new(),
                value: String::new(),
            },
        }
    }

    fn provides(m: &mut Manifest, crate_name: &str, abi: Option<&str>) {
        m.deps.provides.insert(
            Capability::new(Namespace::rustlib(), crate_name),
            ProvideAttrs {
                abi: abi.map(|s| s.to_string()),
            },
        );
    }

    fn requires(m: &mut Manifest, crate_name: &str, abi: &str) {
        m.deps
            .requires
            .insert(Capability::new(Namespace::rustlib(), crate_name), abi.to_string());
    }

    #[test]
    fn a_require_matching_a_provided_hash_is_coherent() {
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", Some("aaaa"));
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert!(v.available);
        assert_eq!(v.totals.dangling, 0);
        assert_eq!(v.totals.consumers, 1);
        assert_eq!(v.totals.edges, 1);
        assert!(v.dangling.is_empty());
    }

    #[test]
    fn a_rehashed_provider_strands_its_consumer_and_names_what_is_there() {
        // The exact shape of a mid-wave revert: the provider moved to a
        // new hash, the consumer still links the old one.
        let mut lib = manifest("rust-libc", "rustlib", 9);
        provides(&mut lib, "libc", Some("bbbb"));
        let mut consumer = manifest("rust-errno", "rustlib", 8);
        requires(&mut consumer, "libc", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        let d = &v.dangling[0];
        assert_eq!(d.package, "rust-errno/rustlib");
        assert_eq!(d.crate_name, "libc");
        assert_eq!(d.wants, "aaaa");
        // The diagnostic that matters: not just "missing" but "the repo
        // has this instead".
        assert_eq!(d.provided, vec!["bbbb".to_string()]);
    }

    #[test]
    fn a_crate_absent_entirely_reports_no_alternatives() {
        // Distinct repair from a rehash: the crate has to be filed, not
        // the consumer rebuilt. `provided` empty is how they are told
        // apart.
        let mut consumer = manifest("rust-zerocopy", "rustlib", 11);
        requires(&mut consumer, "zerocopy-derive", "aaaa");

        let v = coherence("Common", &[consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn two_current_hashes_for_one_crate_both_survive() {
        // Coexisting semver lines: rust-syn and rust-syn-3_0 both
        // provide `syn`. Keeping both providers is what lets the view
        // show that a `--extern syn=` has two candidates.
        let mut two = manifest("rust-syn", "rustlib", 9);
        provides(&mut two, "syn", Some("aaaa"));
        let mut three = manifest("rust-syn-3_0", "rustlib", 1);
        provides(&mut three, "syn", Some("bbbb"));
        let mut consumer = manifest("rust-serde_derive", "rustlib", 9);
        requires(&mut consumer, "syn", "bbbb");

        let v = coherence("Common", &[two, three, consumer]);
        assert_eq!(v.totals.dangling, 0);
        let syn = v.crates.iter().find(|c| c.crate_name == "syn").unwrap();
        assert_eq!(syn.providers.len(), 2);
        assert_eq!(syn.consumers, 1);
    }

    #[test]
    fn consumer_counts_are_the_blast_radius_of_a_recut() {
        let mut lib = manifest("rust-bitflags", "rustlib", 9);
        provides(&mut lib, "bitflags", Some("aaaa"));
        let mut a = manifest("rust-rustix", "rustlib", 9);
        requires(&mut a, "bitflags", "aaaa");
        let mut b = manifest("rust-nix", "rustlib", 2);
        requires(&mut b, "bitflags", "aaaa");

        let v = coherence("Common", &[lib, a, b]);
        let bf = v.crates.iter().find(|c| c.crate_name == "bitflags").unwrap();
        assert_eq!(bf.consumers, 2, "both consumers count toward the radius");
    }

    #[test]
    fn a_provide_without_an_abi_satisfies_nothing() {
        // A bare provider must not silently answer an exact-hash
        // require -- that would be a relaxation of resolution, and the
        // consumer would look coherent while linking nothing.
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", None);
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn non_rustlib_deps_are_not_counted() {
        let mut m = manifest("openssl", "lib", 1);
        m.deps.requires.insert(
            Capability::new(Namespace::soname(), "libc.so.6"),
            String::new(),
        );
        m.deps.provides.insert(
            Capability::new(Namespace::soname(), "libssl.so.3"),
            ProvideAttrs::default(),
        );

        let v = coherence("Common", &[m]);
        assert_eq!(v.totals.consumers, 0);
        assert_eq!(v.totals.edges, 0);
        assert_eq!(v.totals.crates_provided, 0);
        assert_eq!(v.totals.dangling, 0);
    }

    /// Build a throwaway journal with just the two tables the wave
    /// query touches. Schema knowledge is duplicated here the same way
    /// designer.rs duplicates it, and for the same reason.
    fn journal_with(rows: &[(&str, &str, Option<&str>, &str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, reaped_at TEXT);
             CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, plan_id TEXT,
                                   name TEXT, state TEXT);",
        )
        .unwrap();
        let mut seen: Vec<&str> = Vec::new();
        for (i, (closure, cstate, plan, tname, tstate)) in rows.iter().enumerate() {
            if !seen.contains(closure) {
                seen.push(closure);
                conn.execute(
                    "INSERT INTO closures (id, name, state, reaped_at) VALUES (?1, ?2, ?3, NULL)",
                    rusqlite::params![*closure, *closure, *cstate],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO targets (id, closure_id, plan_id, name, state)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![format!("t{i}"), *closure, *plan, *tname, *tstate],
            )
            .unwrap();
        }
        (dir, path)
    }

    #[test]
    fn a_plan_is_incomplete_until_every_member_is_decided() {
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "accepted"),
            ("c", "active", Some("rustplan:aaa"), "rust-syn", "blocked"),
            ("c", "active", Some("rustplan:aaa"), "rust-quote", "building"),
        ]);
        let w = load_waves(&p).unwrap();
        assert_eq!(w.len(), 1);
        let plan = &w[0].plans[0];
        assert_eq!(plan.members, 3);
        assert_eq!(plan.decided, 1);
        assert!(!plan.complete);
        assert_eq!(plan.waiting_on, vec!["rust-quote", "rust-syn"]);
    }

    #[test]
    fn an_abandoned_member_leaves_the_denominator_and_does_not_hold_the_plan() {
        // Designer's rule: a withdrawal is a decision, not an omission.
        // Counting it as a member would make the plan permanently
        // incomplete and the flush permanently held.
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", Some("rustplan:aaa"), "rust-syn-3_0", "abandoned"),
        ]);
        let plan = &load_waves(&p).unwrap()[0].plans[0];
        assert_eq!(plan.members, 1, "abandoned leaves the denominator");
        assert_eq!(plan.decided, 1);
        assert_eq!(plan.abandoned, 1);
        assert!(plan.complete, "an abandoned member must not hold the plan");
    }

    #[test]
    fn unplanned_targets_are_counted_not_charged_to_a_plan() {
        // Hand-filed members ride along in the same closure. They are
        // outside the all-or-none gate, so charging them to a plan would
        // report a plan that never completes.
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", None, "librsvg", "blocked"),
            ("c", "active", None, "rust-loupe", "proposed"),
        ]);
        let w = &load_waves(&p).unwrap()[0];
        assert_eq!(w.unplanned, 2);
        assert_eq!(w.plans.len(), 1);
        assert!(w.plans[0].complete);
    }

    #[test]
    fn one_closure_can_hold_several_plans() {
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", Some("rustplan:bbb"), "rust-clap", "blocked"),
        ]);
        let plans = &load_waves(&p).unwrap()[0].plans;
        assert_eq!(plans.len(), 2);
        assert!(plans.iter().find(|p| p.plan_id == "rustplan:aaa").unwrap().complete);
        assert!(!plans.iter().find(|p| p.plan_id == "rustplan:bbb").unwrap().complete);
    }

    #[test]
    fn an_abandoned_closure_is_not_a_head() {
        // Ten closures on this instance, eight of them abandoned. A
        // head is live work; history buries it.
        let (_d, p) = journal_with(&[
            ("live", "active", Some("rustplan:aaa"), "rust-serde", "blocked"),
            ("paused", "paused", Some("rustplan:bbb"), "rust-clap", "blocked"),
            ("dead", "abandoned", Some("rustplan:ccc"), "rust-syn", "promoted"),
        ]);
        let names: Vec<String> = load_waves(&p).unwrap().into_iter().map(|w| w.closure).collect();
        assert_eq!(names, ["live", "paused"]);
    }

    #[test]
    fn a_closure_with_no_plans_is_not_a_wave() {
        let (_d, p) = journal_with(&[("c", "active", None, "openssl", "promoted")]);
        assert!(load_waves(&p).unwrap().is_empty());
    }

    #[test]
    fn a_journal_without_plan_id_reports_no_waves_rather_than_failing() {
        // plan_id arrived in migration 0022; an older journal must not
        // fail the whole request.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, reaped_at TEXT);
             CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT);",
        )
        .unwrap();
        assert!(load_waves(&path).unwrap().is_empty());
    }

    #[test]
    fn a_missing_journal_does_not_hide_the_repos() {
        // Coherence is answerable without a journal; the request must
        // still carry it, with the reason on the side.
        let v = load_view(&[], Some(Path::new("/nonexistent/journal.sqlite")), None);
        assert!(v.waves.is_empty());
        assert!(v.waves_reason.unwrap().contains("does not exist"));
    }

    #[test]
    fn a_missing_index_is_unavailable_not_coherent() {
        // "0 dangling" on an unreadable repo would read as a clean bill
        // of health. It has to be distinguishable.
        let dir = std::env::temp_dir().join("dw-sc-missing-index");
        let (coh, dr) = load_repo(
            &RepoSpec {
                name: "Common",
                metadata_dir: &dir,
                root: dir.parent().unwrap(),
            },
            None,
        );
        assert!(!coh.available);
        assert_eq!(coh.totals.dangling, 0);
        assert!(coh.reason.unwrap().contains("resolve-index"));
        // Same for drift: an unreadable repo must not report "0 modified".
        assert!(!dr.available);
        assert_eq!(dr.totals.compared, 0);
    }

    /// A repo + registry pair on disk. The published package points at a
    /// provenance record, and the record pins a recipe bundle address --
    /// the same three-hop chain the gate walks in production.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                dir: tempfile::tempdir().unwrap(),
            }
        }
        fn repo(&self) -> PathBuf {
            self.dir.path().join("repo")
        }
        fn recipes(&self) -> PathBuf {
            self.dir.path().join("recipes")
        }

        fn write_recipe(&self, name: &str, body: &str) -> PathBuf {
            let dir = self.recipes().join("common").join("recipes").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("recipe.toml"), body).unwrap();
            dir
        }

        fn address(&self, name: &str) -> String {
            recipe_bundle::address(&self.recipes().join("common").join("recipes").join(name))
                .unwrap()
        }

        /// Publish `name` at `1.0-<rel>` with a schema-`schema` record
        /// pinning `bundle` -- `None` writes a pre-5 record, which pins
        /// no recipe at all.
        fn publish(&self, name: &str, rel: u32, schema: u32, bundle: Option<&str>) {
            let pin = bundle
                .map(|b| format!("recipe_bundle_sha256 = \"{b}\"\n"))
                .unwrap_or_default();
            let record = format!(
                "[buildroot]\nschema = {schema}\nregistry = \"common\"\n\n\
                 [recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = {rel}\n{pin}"
            );
            let sha = recipe_bundle::sha256_hex(record.as_bytes());
            let store = self
                .repo()
                .join("provenance")
                .join(&sha[0..2])
                .join(&sha[2..4]);
            std::fs::create_dir_all(&store).unwrap();
            std::fs::write(store.join(&sha), &record).unwrap();
            self.point_at(name, rel, &format!("sha256:{sha}"));
        }

        fn point_at(&self, name: &str, rel: u32, record: &str) {
            let dir = self
                .repo()
                .join("pkgs")
                .join(name)
                .join("bin")
                .join("1.0")
                .join(rel.to_string())
                .join("x86_64");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("provenance.toml"),
                format!("[provenance]\nschema = 5\nrecord = \"{record}\"\n"),
            )
            .unwrap();
        }

        fn run(&self, manifests: &[Manifest]) -> DriftView {
            drift("Common", &self.repo(), &self.recipes(), manifests)
        }
    }

    const RECIPE: &str = "[recipe]\nname = \"widget\"\nversion = \"1.0\"\nrelease = 1\n";

    #[test]
    fn a_recipe_matching_the_bundle_it_was_built_from_is_clean() {
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.clean, 1);
        assert_eq!(v.totals.modified, 0);
        assert!(v.rows.is_empty());
    }

    #[test]
    fn a_rewritten_recipe_is_modified() {
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        f.write_recipe(
            "widget",
            "[recipe]\nname = \"widget\"\nversion = \"2.0\"\nrelease = 1\n",
        );
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.modified, 1);
        assert_eq!(v.rows[0].class, "modified");
        assert_eq!(v.rows[0].registry_version.as_deref(), Some("2.0"));
        assert_eq!(v.rows[0].built_version.as_deref(), Some("1.0"));
        assert_ne!(v.rows[0].built_bundle, v.rows[0].registry_bundle);
    }

    #[test]
    fn a_comment_only_edit_is_still_drift() {
        // The ca-trust shape: a wave regenerated a recipe and dropped 28
        // comment lines. Both my verification sweeps passed anyway --
        // one compared parsed fields, and a TOML parse cannot see a
        // comment. The bundle address can, because it is over bytes.
        let f = Fixture::new();
        f.write_recipe("widget", &format!("# why this pin exists\n{RECIPE}"));
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        f.write_recipe("widget", RECIPE);
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.modified, 1);
        assert_eq!(v.totals.clean, 0);
    }

    #[test]
    fn a_dropped_patch_is_drift_even_when_recipe_toml_is_identical() {
        // The rust-loupe shape: recipe.toml unchanged, a [[patch]] file
        // gone from patches/. A recipe.toml comparison sees nothing.
        let f = Fixture::new();
        let dir = f.write_recipe("widget", RECIPE);
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        std::fs::write(dir.join("patches").join("0001-pin.patch"), b"--- a\n+++ b\n").unwrap();
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        std::fs::remove_file(dir.join("patches").join("0001-pin.patch")).unwrap();
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.modified, 1);
    }

    #[test]
    fn a_pre_schema_5_record_is_unpinned_rather_than_clean() {
        // 120 of Common's 1205 packages are schema 2. Counting them
        // clean would report a coverage this gate does not have.
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 2, None);
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.unpinned, 1);
        assert_eq!(v.totals.clean, 0);
        assert_eq!(v.totals.unreadable, 0);
        assert!(v.rows.is_empty());
    }

    #[test]
    fn a_published_package_with_no_registry_recipe_is_orphaned() {
        // Live: Common ships sqlite 3.53.4-2 and the recipe was removed
        // when sqlite moved to base.
        let f = Fixture::new();
        f.write_recipe("other", RECIPE);
        f.publish("other", 1, 5, Some(&f.address("other")));
        f.publish("widget", 1, 5, Some("0".repeat(64).as_str()));
        let v = f.run(&[manifest("widget", "bin", 1), manifest("other", "bin", 1)]);
        assert_eq!(v.totals.orphaned, 1);
        let row = v.rows.iter().find(|r| r.package == "widget").unwrap();
        assert_eq!(row.class, "orphaned");
    }

    #[test]
    fn a_registry_recipe_with_nothing_published_is_unbuilt() {
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        f.write_recipe("newcomer", RECIPE);
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.unbuilt, 1);
        let row = v.rows.iter().find(|r| r.package == "newcomer").unwrap();
        assert_eq!(row.class, "unbuilt");
        assert_eq!(row.built_version, None);
    }

    #[test]
    fn a_broken_provenance_chain_is_unreadable_rather_than_clean() {
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.point_at("widget", 1, &format!("sha256:{}", "a".repeat(64)));
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.unreadable, 1);
        assert_eq!(v.totals.clean, 0);
        assert!(v.rows[0].detail.as_ref().unwrap().contains("read "));
    }

    #[test]
    fn drift_compares_the_current_build_not_the_highest_on_disk() {
        // Why the sweep is driven from the resolution index: a repo
        // keeps superseded releases on disk, and picking the "newest"
        // by hand needs a version comparator that can disagree with the
        // one resolution uses. Release 9 here is history; the index says
        // release 1 is current, so release 1 is what is compared.
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        f.publish("widget", 9, 5, Some("0".repeat(64).as_str()));
        let v = f.run(&[manifest("widget", "bin", 1)]);
        assert_eq!(v.totals.clean, 1);
        assert_eq!(v.totals.modified, 0);
    }

    #[test]
    fn subpackages_of_one_name_are_compared_once() {
        let f = Fixture::new();
        f.write_recipe("widget", RECIPE);
        f.publish("widget", 1, 5, Some(&f.address("widget")));
        let v = f.run(&[
            manifest("widget", "bin", 1),
            manifest("widget", "lib", 1),
            manifest("widget", "data", 1),
        ]);
        assert_eq!(v.totals.compared, 1);
        assert_eq!(v.totals.clean, 1);
    }
}
