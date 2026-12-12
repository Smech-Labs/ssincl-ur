//! Backfill reconcile + the DB-row -> [`WatchEntry`] builder.
//!
//! Watch-by-default, registry-authoritative: [`reconcile`] reads each
//! repo's `registry.toml` (NOT the on-disk recipe dirs) and, taking the
//! union of every `[[recipe]]` entry across all roots as the membership
//! set, inserts a watch row for every recipe not already tracked. So a
//! newly promoted package is watched within one backfill interval with
//! no coupling to the promotion path. Membership comes from the registry
//! because a recipe moved between repos (base -> common) leaves a hollow
//! source dir behind, and only the registry says which repo now owns it.
//!
//! Three reconcile actions per pass, all non-destructive to curation:
//!   - a member with no row is inferred (github.com url -> GitHub;
//!     crates.io -> CratesIo; else Anitya by name; source-less ->
//!     `unwatchable`) and inserted;
//!   - a tracked member whose registry recipe_dir moved is repointed in
//!     place (last_seen + trail survive -- a repo move never re-submits);
//!   - a tracked row for a recipe in NO registry is auto-retired
//!     (`disabled`, reversible). Rows an operator disabled are left be.
//!
//! [`watch_entry`] rebuilds the runtime poll spec from a watched row,
//! replacing the watch-config TOML parser's entry construction.

use registry_layout::RegistryLayout;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{SourceKind, WatchConfig};
use crate::db::{Db, RowSource, UpstreamRow, WatchState};
use crate::entry::Published;
use crate::error::Error;
use crate::generate::{GenKind, infer};
use version_line::Track;
use crate::entry::WatchEntry;

const RETIRE_REASON: &str = "auto-retired: recipe not in any registry";

/// What one backfill pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Recipes declared across all registries (the membership union).
    pub scanned: usize,
    /// Names newly inserted this pass (already-tracked recipes are not
    /// listed -- they were left untouched).
    pub inserted: Vec<String>,
    /// Names whose recipe dir moved repos and were repointed in place.
    pub repointed: Vec<String>,
    /// Names auto-retired this pass (no longer in any registry).
    pub retired: Vec<String>,
    /// Auto-retired names whose recipe came back and were re-enabled.
    pub restored: Vec<String>,
}

/// One `[[recipe]]` line from a `registry.toml`: just the membership,
/// deliberately not the full recipe/source graph (that would couple us
/// to autobuilder-core -- forbidden for this crate).
#[derive(serde::Deserialize)]
struct RegistryDoc {
    #[serde(default, rename = "recipe")]
    recipes: Vec<RegistryRecipe>,
}

#[derive(serde::Deserialize)]
struct RegistryRecipe {
    path: String,
}

/// Lite view of the dispatcher topology (`dispatch.toml`) -- only the fields
/// the watcher needs to derive its targets. Unknown fields ignored.
#[derive(serde::Deserialize, Default)]
struct TopoLite {
    #[serde(default)]
    registries: Vec<RegLite>,
    #[serde(default)]
    stage_repos: Vec<SrLite>,
}
#[derive(serde::Deserialize)]
struct RegLite {
    name: String,
    local_path: PathBuf,
    #[serde(default)]
    closure: Option<String>,
}
#[derive(serde::Deserialize)]
struct SrLite {
    #[serde(default)]
    root: PathBuf,
    #[serde(default)]
    realizes: Option<String>,
    #[serde(default)]
    primary: bool,
    #[serde(default = "yes_bool")]
    watch_upstream: bool,
}
fn yes_bool() -> bool {
    true
}
fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}
fn load_topo(dispatch_path: &Path) -> Option<TopoLite> {
    toml::from_str(&std::fs::read_to_string(dispatch_path).ok()?).ok()
}

/// One registry the watcher should target, derived from the topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedRegistry {
    pub name: String,
    /// The registry's `local_path` -- its recipe-root (a repo with registry.toml).
    pub recipe_root: PathBuf,
    /// The closure this registry's bumps route into: explicit `closure`, else
    /// the default `<name>-bumps`.
    pub closure: String,
}

/// The registries to watch, derived from the dispatcher topology: those whose
/// PRIMARY realizing stage repo has `watch_upstream = true`. Each carries its
/// recipe-root and bump closure. Empty when the config is unreadable or no
/// realizer opts in -- the caller then falls back to explicit
/// `--recipe-root`/`--closure` args. This is what makes targeting
/// topology-driven: enable a repo's `watch_upstream`, and the registry it
/// realizes is watched and its bumps routed to that registry's closure.
pub fn watched_registries(dispatch_path: &Path) -> Vec<WatchedRegistry> {
    load_topo(dispatch_path).map(|d| watched_in(&d)).unwrap_or_default()
}

fn watched_in(d: &TopoLite) -> Vec<WatchedRegistry> {
    d.registries
        .iter()
        .filter(|r| primary_realizer(d, &r.name).is_some_and(|s| s.watch_upstream))
        .map(watched_registry_of)
        .collect()
}

/// Where the service's recipe-roots come from: fixed by `--recipe-root`, or
/// the topology, re-read on every reconcile tick so a registry whose
/// `watch_upstream` is turned on is picked up without a restart.
#[derive(Debug, Clone)]
pub enum WatchRoots {
    Fixed(Vec<PathBuf>),
    Topology(PathBuf),
}

/// One resolution of [`WatchRoots`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootSet {
    pub roots: Vec<PathBuf>,
    /// Registry name -> bump closure, for the registries the topology names.
    pub registry_closures: BTreeMap<String, String>,
    /// The first watched registry's closure, the fallback when no
    /// `--closure` was given.
    pub first_closure: Option<String>,
}

impl WatchRoots {
    /// `None` when the topology cannot be read or parsed: the caller keeps
    /// the set it had rather than treating a bad read as "watch nothing".
    pub fn resolve(&self) -> Option<RootSet> {
        match self {
            WatchRoots::Fixed(roots) => Some(RootSet {
                roots: roots.clone(),
                ..RootSet::default()
            }),
            WatchRoots::Topology(path) => {
                let watched = watched_in(&load_topo(path)?);
                Some(RootSet {
                    first_closure: watched.first().map(|w| w.closure.clone()),
                    roots: watched.iter().map(|w| w.recipe_root.clone()).collect(),
                    registry_closures: watched.into_iter().map(|w| (w.name, w.closure)).collect(),
                })
            }
        }
    }
}

/// The registry's primary realizing stage repo, which carries the
/// `watch_upstream` opt-in.
fn primary_realizer<'a>(d: &'a TopoLite, name: &str) -> Option<&'a SrLite> {
    d.stage_repos
        .iter()
        .find(|s| s.primary && s.realizes.as_deref() == Some(name))
}

/// The one place the `<name>-bumps` default-closure rule is spelled: the
/// service and the one-shot bump must route a registry to the same closure.
fn watched_registry_of(r: &RegLite) -> WatchedRegistry {
    WatchedRegistry {
        name: r.name.clone(),
        recipe_root: r.local_path.clone(),
        closure: r.closure.clone().unwrap_or_else(|| format!("{}-bumps", r.name)),
    }
}

/// The closure a Rust root's `rust_plan` regeneration files into.
///
/// Deliberately NOT the registry's `<name>-bumps` closure. Model R's unit
/// of change is the whole lock closure, and
/// [`rust-packaging.md`](../../docs/design/rust-packaging.md) requires that
/// "plans do not hold each other or unplanned targets in the same closure":
/// a plan flushes only once every member is decided, so one wedged crate in
/// a shared closure stalls the ordinary version bumps sitting beside it --
/// and two plans in one closure hold each other. Routing every plan to its
/// own closure is what keeps that invariant true.
///
/// Keyed by root and release so a re-plan of the same release lands back in
/// its own closure and a new release opens a fresh one. The `rustplan-`
/// prefix keeps these clear of both `*-bumps` and the hand-cut wave
/// closures (`loupe-48.2-common`, `rustc-1.98.1-epoch-common`), which
/// `submit_plan` would otherwise silently merge into -- it creates a
/// closure only when the name is absent.
pub fn rust_plan_closure(root: &str, version: &str, registry: &str) -> String {
    format!("rustplan-{root}-{version}-{registry}")
}

/// The registry that owns `recipe` (its `<local_path>/recipes/<recipe>` dir
/// exists), with that registry's recipe-root and bump closure. Used by the
/// one-shot `bump` path (cve-watcher hands a recipe name and the topology; the
/// bump lands in the recipe's own registry closure, never a fixed one). `None`
/// when the config is unreadable or no registry carries the recipe.
pub fn resolve_recipe_registry(dispatch_path: &Path, recipe: &str) -> Option<WatchedRegistry> {
    let d = load_topo(dispatch_path)?;
    d.registries.iter().find_map(|r| {
        r.local_path
            .recipe_dir(recipe)
            .is_dir()
            .then(|| watched_registry_of(r))
    })
}

/// The recipe-roots to drop because their registry's primary realizing
/// stage repo sets `watch_upstream = false` in the dispatcher topology at
/// `dispatch_path`. A root is matched to a registry by canonicalized
/// `local_path`. A missing/unreadable dispatch.toml, or a registry with no
/// primary realizer, drops nothing (fail-open -- over-watching is safe, a
/// missed disable is not harmful). Dropped roots' recipes are then retired
/// by the normal prune (absent from the membership union); re-including the
/// root rediscovers them.
pub fn watch_disabled_roots(dispatch_path: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let Some(d) = load_topo(dispatch_path) else {
        return Vec::new();
    };
    let disabled: Vec<PathBuf> = d
        .registries
        .iter()
        .filter(|r| primary_realizer(&d, &r.name).is_some_and(|s| !s.watch_upstream))
        .map(|r| canon(&r.local_path))
        .collect();
    roots
        .iter()
        .filter(|root| disabled.contains(&canon(root)))
        .cloned()
        .collect()
}

/// Authoritative membership: the union of every `registry.toml` under
/// `roots`. First root wins on a duplicate name (base is passed before
/// common).
fn members_union(roots: &[PathBuf]) -> Result<BTreeMap<String, PathBuf>, Error> {
    let mut members: BTreeMap<String, PathBuf> = BTreeMap::new();
    for root in roots {
        for (name, recipe_dir) in registry_members(root)? {
            members.entry(name).or_insert(recipe_dir);
        }
    }
    Ok(members)
}

/// Read `<root>/registry.toml` and resolve each `[[recipe]] path` to an
/// absolute recipe dir keyed by its terminal directory name (which the
/// designer target and state row key on).
fn registry_members(root: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    let manifest = root.join("registry.toml");
    let text = std::fs::read_to_string(&manifest).map_err(|source| Error::Read {
        path: manifest.clone(),
        source,
    })?;
    let doc: RegistryDoc = toml::from_str(&text).map_err(|source| Error::Parse {
        path: manifest,
        source,
    })?;
    let mut out = Vec::new();
    for rec in doc.recipes {
        let recipe_dir = root.join(&rec.path);
        let Some(name) = recipe_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        out.push((name.to_string(), recipe_dir));
    }
    Ok(out)
}

/// Reconcile the DB against the union of every `registry.toml` under
/// `roots`. `now` is an ISO-8601 stamp for the `added_at` column.
pub fn reconcile(db: &Db, roots: &[PathBuf], now: &str) -> Result<ReconcileReport, Error> {
    let members = members_union(roots)?;

    let mut report = ReconcileReport {
        scanned: members.len(),
        ..Default::default()
    };

    for (name, recipe_dir) in &members {
        let recipe_dir_s = recipe_dir.display().to_string();
        // A Rust root (builds with the rustcrate probe, not a `rust-*`
        // interior crate) drives rust_plan on release. One small recipe
        // read per member per pass.
        let is_root = recipe_is_root(recipe_dir, name);
        match db.get(name)? {
            None => {
                // infer joins recipe_root + name, so hand it the dir's parent.
                let parent = recipe_dir.parent().unwrap_or(recipe_dir);
                let (mut state, backend, param, extra) = classify(infer(parent, name)?);
                // An interior crate library (`rust-*`) is root-derived via
                // rust_plan, never reputation-bumped: record it rust-managed
                // (backend still inferred, for the record) so it never polls.
                if name.starts_with("rust-") {
                    state = WatchState::RustManaged;
                }
                let mut row = UpstreamRow::discovered(
                    name.clone(),
                    recipe_dir_s,
                    state,
                    backend,
                    param,
                    extra,
                    now,
                );
                row.rust_root = is_root;
                if db.insert_if_absent(&row)? {
                    report.inserted.push(name.clone());
                }
            }
            Some(row) => {
                if row.recipe_dir != recipe_dir_s {
                    db.set_recipe_dir(name, &recipe_dir_s)?;
                    report.repointed.push(name.clone());
                }
                // Backfill a recipe that gained (or lost) the rustcrate probe
                // after its row was first inserted.
                if row.rust_root != is_root {
                    db.set_rust_root(name, is_root)?;
                }
                if let (WatchState::Disabled, Some(RETIRE_REASON)) =
                    (row.state, row.disable_reason.as_deref())
                {
                    let state = if name.starts_with("rust-") {
                        WatchState::RustManaged
                    } else if row.backend == "none" {
                        WatchState::Unwatchable
                    } else {
                        WatchState::Watched
                    };
                    if db.restore_retired(name, state, RETIRE_REASON)? {
                        report.restored.push(name.clone());
                    }
                }
            }
        }
    }

    // Prune: retire a tracked row whose recipe left every registry.
    // Reversible (state -> disabled with a reason); operator-disabled
    // rows carry their own reason and are untouched.
    for row in db.list()? {
        if members.contains_key(&row.name) {
            continue;
        }
        if row.state == WatchState::Disabled {
            continue;
        }
        db.disable(&row.name, RETIRE_REASON)?;
        report.retired.push(row.name);
    }

    Ok(report)
}

/// One row whose inferred backend no longer matches what it was inserted
/// with. `from`/`to` are `backend backend_param` for reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reinferred {
    pub name: String,
    pub from: String,
    pub to: String,
}

/// Re-run backend inference over already-tracked AUTO rows and apply any
/// that changed. Returns what moved (empty = nothing to do).
///
/// Backfill infers a backend once, at insert. That is correct for the
/// steady state -- re-inferring on every pass would fight a curator's
/// assignment -- but it also means an improvement to inference never
/// reaches the rows that motivated it. The recipes that need a new backend
/// are, by definition, already tracked under the old one. Without this
/// verb, "packages sourced from X now use the X backend" silently means
/// "packages packaged after today".
///
/// Two rows are never touched: `manual` (a curator's decision, and the only
/// thing `make export` carries) and `disabled` (watching was turned off with
/// a reason; re-inferring a backend for it would be noise). Everything else
/// is machine-local derived state, rebuilt per machine, so correcting it in
/// place costs nothing.
pub fn reinfer(db: &Db, roots: &[PathBuf]) -> Result<Vec<Reinferred>, Error> {
    let members = members_union(roots)?;
    let mut moved = Vec::new();
    for row in db.list()? {
        if row.source != RowSource::Auto || row.state == WatchState::Disabled {
            continue;
        }
        let Some(recipe_dir) = members.get(&row.name) else {
            continue;
        };
        let parent = recipe_dir.parent().unwrap_or(recipe_dir);
        let (_, backend, param, extra) = classify(infer(parent, &row.name)?);
        if backend == row.backend && param == row.backend_param && extra == row.backend_extra {
            continue;
        }
        // An inference that lost its answer is not an improvement: a
        // transiently unreadable recipe would otherwise demote a working
        // row to `none`. Only ever move a row onto a real backend.
        if backend == "none" {
            continue;
        }
        moved.push(Reinferred {
            name: row.name.clone(),
            from: describe(&row.backend, row.backend_param.as_deref()),
            to: describe(backend, param.as_deref()),
        });
        db.set_backend_auto(&row.name, backend, param.as_deref(), extra.as_deref())?;
    }
    Ok(moved)
}

fn describe(backend: &str, param: Option<&str>) -> String {
    match param {
        Some(p) => format!("{backend} {p}"),
        None => backend.to_string(),
    }
}

/// Whether the recipe at `recipe_dir` is a Rust *root* application: it
/// forces the `rustcrate` probe (`[probes] preferred = "rustcrate"`) and
/// is not itself a `rust-*` interior crate. An unreadable or non-rust
/// recipe is not a root. Its releases drive rust_plan (crate-closure
/// regeneration) rather than a version-bump candidate.
fn recipe_is_root(recipe_dir: &Path, name: &str) -> bool {
    if name.starts_with("rust-") {
        return false;
    }
    let recipe = crate::bump::recipe_path(recipe_dir);
    match crate::bump::read_recipe_text(recipe_dir) {
        Ok(text) => crate::bump::prefers_rustcrate(&text, &recipe).unwrap_or(false),
        Err(_) => false,
    }
}

fn classify(kind: GenKind) -> (WatchState, &'static str, Option<String>, Option<String>) {
    match kind {
        GenKind::Github(repo) => (WatchState::Watched, "github", Some(repo), None),
        GenKind::CratesIo(crate_name) => (WatchState::Watched, "cratesio", Some(crate_name), None),
        GenKind::MetaCpan(distribution) => {
            (WatchState::Watched, "metacpan", Some(distribution), None)
        }
        GenKind::Anitya { distro, package } => {
            (WatchState::Watched, "anitya", Some(package), distro)
        }
        GenKind::Index { url, pattern } => (WatchState::Watched, "index", Some(url), pattern),
        GenKind::Skipped(_) => (WatchState::Unwatchable, "none", None, None),
    }
}

/// One-time migration: fold the pre-DB per-upstream TOML state into the
/// DB. `last_seen` comes from `<state_root>/<name>.toml`, the monitoring
/// trail from `<state_root>/status/<name>.toml`. Run after a
/// [`reconcile`] (rows must already exist); a file with no matching row
/// is skipped. Returns how many rows were touched. Idempotent -- re-
/// running just re-applies the same values.
pub fn import_file_state(db: &Db, state_root: &Path) -> Result<usize, Error> {
    let mut touched = std::collections::BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir(state_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let Some(name) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if db.get(name)?.is_none() {
                continue;
            }
            if let Ok(Some(ts)) = crate::state::load(state_root, name) {
                db.set_last_seen(name, &ts.last_seen)?;
                touched.insert(name.to_string());
            }
        }
    }
    for rec in crate::status::load_all(state_root)? {
        if db.get(&rec.name)?.is_none() {
            continue;
        }
        db.record_status(
            &rec.name,
            &crate::db::StatusUpdate {
                last_poll: rec.last_poll,
                outcome: &rec.outcome,
                detail: &rec.detail,
                flagged: rec.flagged,
                consecutive_failures: rec.consecutive_failures,
                available: rec.available.as_deref(),
                behind_since: rec.behind_since,
                target: rec.target.as_deref(),
            },
        )?;
        touched.insert(rec.name.clone());
    }
    Ok(touched.len())
}

/// Service-wide defaults a per-row [`WatchEntry`] inherits when it sets
/// no override of its own.
#[derive(Debug, Clone)]
pub struct ServiceDefaults {
    /// Fallback designer closure -- used for the default registry and
    /// any registry without an entry in `registry_closures`.
    pub closure: String,
    /// Per-registry closure routing: registry name (`common`, ...) ->
    /// the closure its bumps are filed into. A recipe promotes into its
    /// closure's registry, so a `common` recipe MUST land in a closure
    /// bound to `registry=common` -- otherwise a registry-less closure
    /// resolves to the default (base) and the bump misroutes. Empty =
    /// every bump uses `closure`.
    pub registry_closures: std::collections::BTreeMap<String, String>,
    /// Poll cadence when a row sets none.
    pub poll_interval: Duration,
    /// Working-dir root for staged candidates (the old `state_root`).
    pub work_root: std::path::PathBuf,
    /// The dispatcher topology, which names the repo whose published
    /// pointer answers a track's `pkgversion`. `None` leaves every
    /// `pkgversion` unresolved.
    pub topology: Option<std::path::PathBuf>,
}

impl ServiceDefaults {
    /// The closure a recipe at `recipe_dir` files into: its registry's
    /// mapped closure, else the fallback `closure`.
    pub fn closure_for(&self, recipe_dir: &str) -> String {
        registry_of(recipe_dir)
            .and_then(|reg| self.registry_closures.get(&reg).cloned())
            .unwrap_or_else(|| self.closure.clone())
    }
}

/// The registry (repo) a recipe lives in, from the canonical
/// `<root>/recipes/<registry>/recipes/<name>` layout: the grandparent
/// dir's name. `None` when the path is too shallow to fit that shape.
pub fn registry_of(recipe_dir: &str) -> Option<String> {
    Path::new(recipe_dir)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

/// Build the runtime poll spec for a watched `row`. Errors on a row
/// whose backend columns are malformed (an index row with no pattern, a
/// bad track template, an uncompilable regex) -- the same validation
/// the watch-config parser did, now at row-build time.
pub fn watch_entry(row: &UpstreamRow, defaults: &ServiceDefaults) -> Result<WatchEntry, Error> {
    let bad = |message: String| Error::WatchFile {
        path: std::path::PathBuf::from(&row.recipe_dir),
        message,
    };
    let param = || row.backend_param.clone().ok_or_else(|| bad(format!("{} backend has no param", row.backend)));
    let source_kind = match row.backend.as_str() {
        "github" => SourceKind::GithubReleases { repo: param()? },
        "cratesio" => SourceKind::CratesIo { crate_name: param()? },
        "metacpan" => SourceKind::MetaCpan {
            distribution: param()?,
        },
        "anitya" => SourceKind::ReleaseMonitoringOrg {
            distro: row.backend_extra.clone().unwrap_or_else(|| "Fedora".into()),
            package: param()?,
        },
        "index" => {
            let url = param()?;
            let pattern = match row.backend_extra.as_deref().filter(|p| !p.is_empty()) {
                Some(p) => p.to_string(),
                None => derive_index_pattern(&row.recipe_dir, &bad)?,
            };
            crate::index::compile(&pattern, &url).map_err(|e| bad(e.to_string()))?;
            SourceKind::FtpIndex {
                url,
                version_regex: pattern,
            }
        }
        other => return Err(bad(format!("unknown backend {other:?}"))),
    };
    let track = match &row.track {
        Some(t) => Some(Track::parse(t).map_err(&bad)?),
        None => None,
    };
    let pack = match &row.pack {
        Some(p) => {
            version_line::validate(p).map_err(|e| bad(format!("version pack: {e}")))?;
            Some(p.clone())
        }
        None => None,
    };
    let poll_interval = row
        .poll_interval
        .map(Duration::from_secs)
        .unwrap_or(defaults.poll_interval);
    let upstream_url = row
        .api_base
        .clone()
        .unwrap_or_else(|| source_kind.default_api_base().to_string());
    Ok(WatchEntry {
        name: row.name.clone(),
        closure: row
            .closure
            .clone()
            .unwrap_or_else(|| defaults.closure_for(&row.recipe_dir)),
        upstream_note: source_kind.provenance(),
        track,
        published: Published::new(),
        pack,
        unpack: row.unpack.clone(),
        config: WatchConfig {
            source_kind,
            upstream_url,
            recipe_dir: std::path::PathBuf::from(&row.recipe_dir),
            state_root: defaults.work_root.clone(),
            poll_interval,
        },
        origin: "upstream-watcher".to_string(),
        cause: None,
        rust_root: row.rust_root,
        rust_member: row.rust_member.clone(),
    })
}

/// [`watch_entry`] with the track's `pkgversion` reads resolved against
/// `db`. Every caller that polls or bumps builds its entry here.
pub fn watch_entry_in(db: &Db, row: &UpstreamRow, defaults: &ServiceDefaults) -> Result<WatchEntry, Error> {
    let mut entry = watch_entry(row, defaults)?;
    if let Some(track) = &entry.track {
        entry.published = track
            .references()
            .iter()
            .map(|name| (name.clone(), published_version(db, name, defaults.topology.as_deref())))
            .collect();
    }
    Ok(entry)
}

/// Where a published repo records its current pointer. Mirrors
/// `repo_server::PROVISIONAL_PINS_FILE`.
const PUBLISHED_PINS_FILE: &str = "metadata/provisional_pins.json";

/// The version the dispatcher last published for `name`: the entry in
/// `metadata/provisional_pins.json` of the primary repo realizing the
/// registry its watch-DB row lives in. Never the recipe.toml -- a promoted
/// recipe whose build has not landed is still current at what shipped.
pub fn published_version(db: &Db, name: &str, topology: Option<&Path>) -> Result<String, String> {
    let recipe_dir = match db.get(name) {
        Err(e) => return Err(e.to_string()),
        Ok(None) => return Err("no recipe of that name in any registry".to_string()),
        Ok(Some(r)) if r.disable_reason.as_deref() == Some(RETIRE_REASON) => {
            return Err("the recipe left every registry".to_string());
        }
        Ok(Some(r)) => PathBuf::from(r.recipe_dir),
    };
    let topology = topology.ok_or("no dispatcher topology to find its published repo")?;
    let d = load_topo(topology).ok_or_else(|| format!("cannot read {}", topology.display()))?;
    let dir = canon(&recipe_dir);
    let registry = d
        .registries
        .iter()
        .filter(|r| !r.local_path.as_os_str().is_empty() && dir.starts_with(canon(&r.local_path)))
        .max_by_key(|r| r.local_path.components().count())
        .ok_or("its registry is not in the dispatcher topology")?;
    let repo = primary_realizer(&d, &registry.name)
        .ok_or_else(|| format!("registry {:?} has no primary repo", registry.name))?;
    let root = topology.parent().unwrap_or(Path::new("/")).join(&repo.root);
    published_in(&root, name).ok_or_else(|| format!("not published in {}", root.display()))
}

fn published_in(repo_root: &Path, name: &str) -> Option<String> {
    let bytes = std::fs::read(repo_root.join(PUBLISHED_PINS_FILE)).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(doc.get("pins")?.get(name)?.get("version")?.as_str()?.to_string())
}

/// Auto-derive an index `version_regex` from the recipe's current
/// primary-source filename, so an `assign --index URL` with no
/// `--pattern` polls instead of wedging.
fn derive_index_pattern(recipe_dir: &str, bad: &impl Fn(String) -> Error) -> Result<String, Error> {
    let recipe = crate::bump::recipe_path(Path::new(recipe_dir));
    let text = crate::bump::read_recipe_text(Path::new(recipe_dir)).map_err(|e| {
        bad(format!(
            "index has no version_regex and {} is unreadable: {e}",
            recipe.display()
        ))
    })?;
    let (filename, version) = crate::bump::primary_filename_and_version(&text, &recipe)
        .map_err(|e| bad(format!("index has no version_regex and none can be derived: {e}")))?;
    crate::index::derive_pattern(&filename, &version).ok_or_else(|| {
        bad(format!(
            "version {version:?} not found in source filename {filename:?}; set an explicit pattern"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn watch_disabled_roots_drops_only_watch_upstream_false_registries() {
        let dir = tempdir().unwrap();
        let base_root = dir.path().join("recipes/base");
        let common_root = dir.path().join("recipes/common");
        std::fs::create_dir_all(&base_root).unwrap();
        std::fs::create_dir_all(&common_root).unwrap();
        let dispatch = dir.path().join("dispatch.toml");
        std::fs::write(
            &dispatch,
            format!(
                "[[registries]]\nname = \"base\"\ngit_url = \"x\"\nlocal_path = \"{base}\"\n\n\
                 [[registries]]\nname = \"common\"\ngit_url = \"x\"\nlocal_path = \"{common}\"\n\n\
                 [[stage_repos]]\nname = \"Base\"\nroot = \"/r/Base\"\ntrust_root_path = \"x\"\n\
                 realizes = \"base\"\nprimary = true\nwatch_upstream = false\n\n\
                 [[stage_repos]]\nname = \"Common\"\nroot = \"/r/Common\"\ntrust_root_path = \"x\"\n\
                 realizes = \"common\"\nprimary = true\n",
                base = base_root.display(),
                common = common_root.display(),
            ),
        )
        .unwrap();
        let roots = vec![base_root.clone(), common_root.clone()];
        assert_eq!(watch_disabled_roots(&dispatch, &roots), vec![base_root]);
        // Missing topology -> fail-open (nothing dropped).
        assert!(watch_disabled_roots(&dir.path().join("nope.toml"), &roots).is_empty());
    }

    fn plant(root: &Path, name: &str, body: &str) {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("recipe.toml"), body).unwrap();
    }

    /// Write a `registry.toml` at `root` declaring each `name` as
    /// `[[recipe]] path = "<name>"` (the fixture plants recipes flat, not
    /// under a `recipes/` subdir; the reconcile resolves paths verbatim).
    fn write_registry(root: &Path, names: &[&str]) {
        let mut s = String::from("[registry]\nname=\"test\"\n\n");
        for n in names {
            s.push_str(&format!("[[recipe]]\npath = \"{n}\"\n\n"));
        }
        std::fs::write(root.join("registry.toml"), s).unwrap();
    }

    fn registry() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let root = dir.path();
        plant(
            root,
            "rhash",
            "[recipe]\nname=\"rhash\"\nversion=\"1.4.6\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/v1.4.6.tar.gz\"\nsha256=\"0\"\n",
        );
        plant(
            root,
            "gnupg",
            "[recipe]\nname=\"gnupg\"\nversion=\"2.4.9\"\nrelease=1\n\n[[source]]\nurl=\"https://gnupg.org/ftp/gcrypt/gnupg/gnupg-2.4.9.tar.bz2\"\nsha256=\"0\"\n",
        );
        plant(root, "filesystem", "[recipe]\nname=\"filesystem\"\nversion=\"1\"\nrelease=1\n");
        write_registry(root, &["rhash", "gnupg", "filesystem"]);
        dir
    }

    fn roots(reg: &tempfile::TempDir) -> Vec<PathBuf> {
        vec![reg.path().to_path_buf()]
    }

    fn defaults() -> ServiceDefaults {
        ServiceDefaults {
            closure: "upstream-bumps".into(),
            registry_closures: std::collections::BTreeMap::new(),
            poll_interval: Duration::from_secs(21600),
            work_root: std::path::PathBuf::from("/var/lib/uw"),
            topology: None,
        }
    }

    // A topology whose `test` registry is `reg`, realized by a primary repo
    // that has published each `(name, version)`.
    fn published(reg: &tempfile::TempDir, pins: &[(&str, &str)]) -> tempfile::TempDir {
        let state = tempdir().unwrap();
        std::fs::write(
            state.path().join("topology.toml"),
            format!(
                "[[registries]]\nname = \"test\"\nlocal_path = \"{}\"\n\n\
                 [[stage_repos]]\nname = \"Test\"\nroot = \"repos/Test\"\nrealizes = \"test\"\nprimary = true\n",
                reg.path().display()
            ),
        )
        .unwrap();
        let pins: serde_json::Map<String, serde_json::Value> = pins
            .iter()
            .map(|(n, v)| (n.to_string(), serde_json::json!({"version": v, "release": 1})))
            .collect();
        let meta = state.path().join("repos/Test/metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("provisional_pins.json"), serde_json::json!({"pins": pins}).to_string()).unwrap();
        state
    }

    fn defaults_in(state: &tempfile::TempDir) -> ServiceDefaults {
        ServiceDefaults { topology: Some(state.path().join("topology.toml")), ..defaults() }
    }

    #[test]
    fn watch_entry_in_resolves_the_published_versions_a_track_reads() {
        let reg = registry();
        let state = published(&reg, &[("rhash", "1.4.6"), ("gnupg", "2.4.9")]);
        let defaults = defaults_in(&state);
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-10-02T00:00:00.000Z").unwrap();
        let track = "return v.major == pkgversion('rhash').major and pkgversion 'nosuch' ~= nil";
        db.set_backend("gnupg", "anitya", Some("gnupg"), Some("Fedora"), Some(track)).unwrap();
        let e = watch_entry_in(&db, &db.get("gnupg").unwrap().unwrap(), &defaults).unwrap();
        assert_eq!(e.published["rhash"], Ok("1.4.6".to_string()));
        assert_eq!(e.published["nosuch"], Err("no recipe of that name in any registry".to_string()));
        let err = e.on_track("1.9").unwrap_err().to_string();
        assert!(err.starts_with("track predicate: "), "{err}");
        assert!(err.ends_with(" on 1.9: pkgversion(\"nosuch\"): no recipe of that name in any registry"), "{err}");

        db.set_backend("gnupg", "anitya", Some("gnupg"), Some("Fedora"), Some("return v.major == pkgversion('rhash').major")).unwrap();
        let e = watch_entry_in(&db, &db.get("gnupg").unwrap().unwrap(), &defaults).unwrap();
        assert!(e.on_track("1.9.0").unwrap());
        assert!(!e.on_track("2.0.0").unwrap());
        assert!(watch_entry_in(&db, &db.get("rhash").unwrap().unwrap(), &defaults).unwrap().published.is_empty());

        let topo = defaults.topology.as_deref();
        let e = published_version(&db, "filesystem", topo).unwrap_err();
        assert!(e.starts_with("not published in "), "{e}");
        assert_eq!(
            published_version(&db, "rhash", None),
            Err("no dispatcher topology to find its published repo".to_string())
        );
        write_registry(reg.path(), &["gnupg", "filesystem"]);
        reconcile(&db, &roots(&reg), "2026-10-02T00:01:00.000Z").unwrap();
        assert_eq!(published_version(&db, "rhash", topo), Err("the recipe left every registry".to_string()));
    }

    #[test]
    fn a_promoted_but_unpublished_version_is_not_what_pkgversion_reads() {
        let reg = registry();
        let state = published(&reg, &[("rhash", "1.4.6")]);
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-10-02T00:00:00.000Z").unwrap();
        std::fs::write(
            reg.path().join("rhash/recipe.toml"),
            std::fs::read_to_string(reg.path().join("rhash/recipe.toml")).unwrap().replace("1.4.6", "2.0.0"),
        )
        .unwrap();
        let topo = state.path().join("topology.toml");
        assert_eq!(published_version(&db, "rhash", Some(&topo)), Ok("1.4.6".to_string()));
    }

    #[test]
    fn reconcile_inserts_every_recipe_watch_by_default() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        let rep = reconcile(&db, &roots(&reg), "2026-06-17T00:00:00.000Z").unwrap();
        assert_eq!(rep.scanned, 3);
        assert_eq!(rep.inserted, vec!["filesystem", "gnupg", "rhash"]);

        let rhash = db.get("rhash").unwrap().unwrap();
        assert_eq!(rhash.state, WatchState::Watched);
        assert_eq!(rhash.backend, "github");
        assert_eq!(rhash.backend_param.as_deref(), Some("rhash/RHash"));

        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.backend, "anitya");
        assert_eq!(gnupg.backend_param.as_deref(), Some("gnupg"));

        // Source-less synthetic -> unwatchable, surfaced for a decision.
        let fs = db.get("filesystem").unwrap().unwrap();
        assert_eq!(fs.state, WatchState::Unwatchable);
        assert_eq!(fs.backend, "none");
    }

    /// The perl case that motivated the verb: a CPAN recipe inserted before
    /// the metacpan backend existed sits on the Anitya fallback forever,
    /// because backfill only infers at insert.
    #[test]
    fn reinfer_moves_an_auto_row_onto_a_newly_supported_backend() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        plant(
            root,
            "perl-Class-Inspector",
            "[recipe]\nname=\"perl-Class-Inspector\"\nversion=\"1.36\"\nrelease=1\n\n[[source]]\nurl=\"https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36.tar.gz\"\nsha256=\"0\"\n",
        );
        write_registry(root, &["perl-Class-Inspector"]);
        let db = Db::open_in_memory().unwrap();
        // The row as backfill would have left it before metacpan existed.
        db.insert_if_absent(&UpstreamRow::discovered(
            "perl-Class-Inspector",
            root.join("perl-Class-Inspector").display().to_string(),
            WatchState::Watched,
            "anitya",
            Some("perl-Class-Inspector".into()),
            Some("Fedora".into()),
            "2026-06-17T00:00:00.000Z",
        ))
        .unwrap();
        db.set_last_seen("perl-Class-Inspector", "1.36").unwrap();

        let moved = reinfer(&db, &[root.to_path_buf()]).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].name, "perl-Class-Inspector");
        assert_eq!(moved[0].from, "anitya perl-Class-Inspector");
        assert_eq!(moved[0].to, "metacpan Class-Inspector");

        let row = db.get("perl-Class-Inspector").unwrap().unwrap();
        assert_eq!(row.backend, "metacpan");
        assert_eq!(row.backend_param.as_deref(), Some("Class-Inspector"));
        // Still derived state, not curation: a re-inferred backend must not
        // start being carried by `make export`.
        assert_eq!(row.source, RowSource::Auto);
        // Poll state is untouched -- this changes where we look, not what
        // we last saw.
        assert_eq!(row.last_seen.as_deref(), Some("1.36"));
        assert_eq!(row.state, WatchState::Watched);

        // Idempotent: a second pass has nothing to move.
        assert!(reinfer(&db, &[root.to_path_buf()]).unwrap().is_empty());
    }

    #[test]
    fn reinfer_leaves_curated_and_disabled_rows_alone() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-06-17T00:00:00.000Z").unwrap();
        // A curator pinned rhash to something inference would never pick.
        db.set_backend("rhash", "index", Some("https://rhash.example/"), Some("rhash-(.*)\\.tar\\.gz"), None)
            .unwrap();
        db.disable("gnupg", "tracked elsewhere").unwrap();

        assert!(reinfer(&db, &roots(&reg)).unwrap().is_empty());
        let rhash = db.get("rhash").unwrap().unwrap();
        assert_eq!(rhash.backend, "index");
        assert_eq!(rhash.source, RowSource::Manual);
        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.state, WatchState::Disabled);
    }

    /// A recipe that went unreadable mid-pass infers `none`. Demoting a
    /// working row to no-backend on that basis would turn a transient read
    /// error into a dead upstream.
    #[test]
    fn reinfer_moves_a_row_when_any_one_backend_field_changed() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-06-17T00:00:00.000Z").unwrap();
        for (backend, param) in [("github", "old/RHash"), ("metacpan", "rhash/RHash")] {
            db.set_backend_auto("rhash", backend, Some(param), None).unwrap();
            let moved = reinfer(&db, &roots(&reg)).unwrap();
            assert_eq!(moved.len(), 1, "{backend} {param}");
            assert_eq!(moved[0].to, "github rhash/RHash");
            let row = db.get("rhash").unwrap().unwrap();
            assert_eq!((row.backend.as_str(), row.backend_param.as_deref()), ("github", Some("rhash/RHash")));
        }
    }

    #[test]
    fn reinfer_never_demotes_a_row_to_no_backend() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-06-17T00:00:00.000Z").unwrap();
        std::fs::remove_file(reg.path().join("rhash/recipe.toml")).unwrap();

        assert!(reinfer(&db, &roots(&reg)).unwrap().is_empty());
        assert_eq!(db.get("rhash").unwrap().unwrap().backend, "github");
    }

    #[test]
    fn reconcile_is_idempotent_and_non_destructive() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "2026-06-17T00:00:00.000Z").unwrap();
        // Operator curation: gnupg remapped to gnupg2 + disabled-then-set.
        db.set_backend("gnupg", "anitya", Some("gnupg2"), Some("Fedora"), Some("return v.minor % 2 == 0"))
            .unwrap();
        db.set_last_seen("rhash", "1.4.6").unwrap();
        // filesystem made watchable by a curator.
        db.disable("filesystem", "synthetic, no upstream").unwrap();

        let rep = reconcile(&db, &roots(&reg), "2026-06-18T00:00:00.000Z").unwrap();
        assert!(rep.inserted.is_empty(), "rediscovery must not re-insert");
        // Curation survived the second pass untouched.
        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.backend_param.as_deref(), Some("gnupg2"));
        assert_eq!(gnupg.track.as_deref(), Some("return v.minor % 2 == 0"));
        assert_eq!(db.get("rhash").unwrap().unwrap().last_seen.as_deref(), Some("1.4.6"));
        assert_eq!(db.get("filesystem").unwrap().unwrap().state, WatchState::Disabled);
    }

    #[test]
    fn membership_is_the_registry_not_leftover_dirs() {
        // The base->common bug: a hollow source dir left behind after a
        // move must NOT be watched -- only the registry decides membership.
        let dir = tempdir().unwrap();
        let root = dir.path();
        plant(
            root,
            "rhash",
            "[recipe]\nname=\"rhash\"\nversion=\"1.4.6\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/v1.4.6.tar.gz\"\nsha256=\"0\"\n",
        );
        // A hollow leftover: on disk but absent from registry.toml.
        std::fs::create_dir_all(root.join("git/patches")).unwrap();
        write_registry(root, &["rhash"]);

        let db = Db::open_in_memory().unwrap();
        let rep = reconcile(&db, &[root.to_path_buf()], "now").unwrap();
        assert_eq!(rep.scanned, 1);
        assert_eq!(rep.inserted, vec!["rhash"]);
        assert!(db.get("git").unwrap().is_none(), "leftover dir must not be watched");
    }

    #[test]
    fn reconcile_unions_multiple_registry_roots() {
        let base = tempdir().unwrap();
        plant(
            base.path(),
            "rhash",
            "[recipe]\nname=\"rhash\"\nversion=\"1\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/rhash/RHash/archive/v1.tar.gz\"\nsha256=\"0\"\n",
        );
        write_registry(base.path(), &["rhash"]);
        let common = tempdir().unwrap();
        plant(
            common.path(),
            "rust-rustix",
            "[recipe]\nname=\"rust-rustix\"\nversion=\"1\"\nrelease=1\n\n[[source]]\nurl=\"https://static.crates.io/crates/rustix/rustix-1.0.0.crate\"\nsha256=\"0\"\n",
        );
        write_registry(common.path(), &["rust-rustix"]);

        let db = Db::open_in_memory().unwrap();
        let rep = reconcile(
            &db,
            &[base.path().to_path_buf(), common.path().to_path_buf()],
            "now",
        )
        .unwrap();
        assert_eq!(rep.scanned, 2);
        let crate_row = db.get("rust-rustix").unwrap().unwrap();
        assert_eq!(crate_row.backend, "cratesio");
        assert_eq!(crate_row.backend_param.as_deref(), Some("rustix"));
        // An interior `rust-*` crate is rust-managed (root-derived), not
        // polled -- backend is still inferred and recorded.
        assert_eq!(crate_row.state, WatchState::RustManaged);
        // A non-`rust-*` github source stays a normal watched row.
        assert_eq!(db.get("rhash").unwrap().unwrap().state, WatchState::Watched);
    }

    #[test]
    fn reconcile_flags_a_rust_root_but_not_an_interior_crate() {
        let root = tempdir().unwrap();
        // A rust root: github source + rustcrate probe, non-`rust-*` name.
        plant(
            root.path(),
            "ca-trust",
            "[recipe]\nname=\"ca-trust\"\nversion=\"1\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/sofar/ca-trust/archive/v1.tar.gz\"\nsha256=\"0\"\n\n[probes]\npreferred=\"rustcrate\"\n",
        );
        // An interior crate that also forces rustcrate is NOT a root.
        plant(
            root.path(),
            "rust-sha2",
            "[recipe]\nname=\"rust-sha2\"\nversion=\"1\"\nrelease=1\n\n[[source]]\nurl=\"https://static.crates.io/crates/sha2/sha2-1.crate\"\nsha256=\"0\"\n\n[probes]\npreferred=\"rustcrate\"\n",
        );
        write_registry(root.path(), &["ca-trust", "rust-sha2"]);

        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &[root.path().to_path_buf()], "now").unwrap();
        let ca = db.get("ca-trust").unwrap().unwrap();
        assert!(ca.rust_root, "ca-trust is a rust root");
        assert_eq!(ca.state, WatchState::Watched);
        let sha2 = db.get("rust-sha2").unwrap().unwrap();
        assert!(!sha2.rust_root, "an interior crate is never a root");
        assert_eq!(sha2.state, WatchState::RustManaged);
    }

    #[test]
    fn reconcile_backfills_rust_root_on_an_existing_row() {
        let db = Db::open_in_memory().unwrap();
        // A row that predates the rust-root classification (rust_root=false).
        db.insert_if_absent(&UpstreamRow::discovered(
            "ca-trust",
            "/unused",
            WatchState::Watched,
            "github",
            Some("sofar/ca-trust".into()),
            None,
            "now",
        ))
        .unwrap();
        assert!(!db.get("ca-trust").unwrap().unwrap().rust_root);
        // The recipe now declares the rustcrate probe; reconcile backfills.
        let root = tempdir().unwrap();
        plant(
            root.path(),
            "ca-trust",
            "[recipe]\nname=\"ca-trust\"\nversion=\"1\"\nrelease=1\n\n[[source]]\nurl=\"https://github.com/sofar/ca-trust/archive/v1.tar.gz\"\nsha256=\"0\"\n\n[probes]\npreferred=\"rustcrate\"\n",
        );
        write_registry(root.path(), &["ca-trust"]);
        reconcile(&db, &[root.path().to_path_buf()], "now").unwrap();
        assert!(db.get("ca-trust").unwrap().unwrap().rust_root);
    }

    #[test]
    fn reconcile_repoints_a_moved_recipe_and_keeps_last_seen() {
        // git tracked against base, last_seen set; the registry now places
        // it in common. Reconcile repoints in place -- no re-insert, and
        // the idempotency-critical last_seen survives (no bump storm).
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "git",
            "/data/recipes/base/recipes/git",
            WatchState::Watched,
            "anitya",
            Some("git".into()),
            None,
            "old",
        ))
        .unwrap();
        db.set_last_seen("git", "2.51.0").unwrap();

        let common = tempdir().unwrap();
        plant(
            common.path(),
            "git",
            "[recipe]\nname=\"git\"\nversion=\"2.51.0\"\nrelease=1\n\n[[source]]\nurl=\"https://mirrors.edge.kernel.org/pub/software/scm/git/git-2.51.0.tar.xz\"\nsha256=\"0\"\n",
        );
        write_registry(common.path(), &["git"]);

        let rep = reconcile(&db, &[common.path().to_path_buf()], "new").unwrap();
        assert!(rep.inserted.is_empty(), "a move must not re-insert");
        assert_eq!(rep.repointed, vec!["git"]);
        let row = db.get("git").unwrap().unwrap();
        assert_eq!(row.recipe_dir, common.path().join("git").display().to_string());
        assert_eq!(row.last_seen.as_deref(), Some("2.51.0"), "last_seen preserved");
        // Second pass is a no-op now that the dir matches.
        let rep2 = reconcile(&db, &[common.path().to_path_buf()], "newer").unwrap();
        assert!(rep2.repointed.is_empty());
    }

    #[test]
    fn reconcile_retires_a_recipe_gone_from_every_registry() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "now").unwrap();
        // rhash was operator-disabled for its own reason -- must be left be.
        db.disable("gnupg", "operator paused").unwrap();

        // A registry that no longer lists rhash (dropped from the repo).
        let shrunk = tempdir().unwrap();
        plant(shrunk.path(), "filesystem", "[recipe]\nname=\"filesystem\"\nversion=\"1\"\nrelease=1\n");
        write_registry(shrunk.path(), &["filesystem"]);

        let rep = reconcile(&db, &[shrunk.path().to_path_buf()], "now").unwrap();
        assert!(rep.retired.contains(&"rhash".to_string()));
        let rhash = db.get("rhash").unwrap().unwrap();
        assert_eq!(rhash.state, WatchState::Disabled);
        assert_eq!(rhash.disable_reason.as_deref(), Some(RETIRE_REASON));
        // The operator-disabled row keeps its own reason (not clobbered).
        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.disable_reason.as_deref(), Some("operator paused"));
        assert!(!rep.retired.contains(&"gnupg".to_string()));

        let rep = reconcile(&db, &roots(&reg), "now").unwrap();
        assert_eq!(rep.restored, vec!["rhash".to_string()]);
        let rhash = db.get("rhash").unwrap().unwrap();
        assert_eq!(rhash.state, WatchState::Watched);
        assert_eq!(rhash.disable_reason, None);
        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.state, WatchState::Disabled);
        assert_eq!(gnupg.disable_reason.as_deref(), Some("operator paused"));
    }

    #[test]
    fn closure_routes_by_registry() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("common".to_string(), "upstream-bumps-common".to_string());
        let d = ServiceDefaults {
            closure: "upstream-bumps".into(),
            registry_closures: map,
            poll_interval: Duration::from_secs(1),
            work_root: std::path::PathBuf::from("/w"),
            topology: None,
        };
        // common recipe -> the common closure.
        assert_eq!(
            d.closure_for("/data/recipes/common/recipes/rust-sha2"),
            "upstream-bumps-common"
        );
        // base recipe -> the fallback closure (base is unmapped).
        assert_eq!(
            d.closure_for("/data/recipes/base/recipes/acl"),
            "upstream-bumps"
        );
        // Unresolvable path -> the fallback closure.
        assert_eq!(d.closure_for("/r/x"), "upstream-bumps");
    }

    #[test]
    fn rust_plan_closure_is_per_root_release_and_never_a_bump_closure() {
        assert_eq!(
            rust_plan_closure("librsvg", "2.62.3", "common"),
            "rustplan-librsvg-2.62.3-common"
        );
        // A new release opens a fresh closure; the same release re-plans
        // back into its own.
        assert_ne!(
            rust_plan_closure("librsvg", "2.62.3", "common"),
            rust_plan_closure("librsvg", "2.64.0", "common")
        );
        assert_eq!(
            rust_plan_closure("librsvg", "2.62.3", "common"),
            rust_plan_closure("librsvg", "2.62.3", "common")
        );
        // Two roots never share, even at the same version.
        assert_ne!(
            rust_plan_closure("loupe", "50.0", "common"),
            rust_plan_closure("librsvg", "50.0", "common")
        );
        // `submit_plan` creates a closure only when the name is absent, so
        // a collision would silently merge a plan into someone else's
        // closure. Stay clear of the bump closures and of the hand-cut
        // wave closures already in the journal.
        for name in [
            "common-bumps",
            "upstream-bumps-common",
            "loupe-48.2-common",
            "librsvg-20260816-common",
            "rustc-1.98.1-epoch-common",
            "rustplan-smoke",
        ] {
            assert_ne!(rust_plan_closure("loupe", "48.2", "common"), name);
            assert_ne!(rust_plan_closure("librsvg", "2.62.3", "common"), name);
        }
    }

    #[test]
    fn watch_entry_routes_a_common_row_to_the_common_closure() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("common".to_string(), "upstream-bumps-common".to_string());
        let d = ServiceDefaults {
            closure: "upstream-bumps".into(),
            registry_closures: map,
            poll_interval: Duration::from_secs(1),
            work_root: std::path::PathBuf::from("/w"),
            topology: None,
        };
        let row = UpstreamRow::discovered(
            "rust-sha2",
            "/data/recipes/common/recipes/rust-sha2",
            WatchState::Watched,
            "cratesio",
            Some("sha2".into()),
            None,
            "now",
        );
        assert_eq!(watch_entry(&row, &d).unwrap().closure, "upstream-bumps-common");
    }

    #[test]
    fn a_recipe_resolves_to_the_registry_that_carries_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, common) = (tmp.path().join("base"), tmp.path().join("common"));
        std::fs::create_dir_all(base.join("recipes/zlib")).unwrap();
        std::fs::create_dir_all(common.join("recipes/gnupg")).unwrap();
        let cfg = tmp.path().join("dispatch.toml");
        std::fs::write(
            &cfg,
            format!(
                "[[registries]]\nname = \"base\"\nlocal_path = \"{}\"\n\
                 [[registries]]\nname = \"common\"\nlocal_path = \"{}\"\nclosure = \"common-x\"\n",
                base.display(),
                common.display()
            ),
        )
        .unwrap();
        let r = resolve_recipe_registry(&cfg, "gnupg").unwrap();
        assert_eq!(r.name, "common");
        assert_eq!(r.recipe_root, common);
        assert_eq!(r.closure, "common-x");
        assert_eq!(resolve_recipe_registry(&cfg, "zlib").unwrap().closure, "base-bumps");
        assert!(resolve_recipe_registry(&cfg, "absent").is_none());
        assert!(resolve_recipe_registry(&tmp.path().join("nope.toml"), "zlib").is_none());
    }

    #[test]
    fn watched_registries_derives_targets_from_topology() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("dispatch.toml");
        // dev's realizer (stage-dev) opts in; base's realizer is muted; common
        // has no realizer (a floors-only federated base). Only dev is watched;
        // its closure defaults to dev-bumps, base carries an explicit one.
        std::fs::write(
            &cfg,
            r#"
            [[registries]]
            name = "dev"
            local_path = "/data/recipes/dev"
            [[registries]]
            name = "base"
            local_path = "/data/recipes/base"
            closure = "base-custom"
            [[registries]]
            name = "common"
            local_path = "/data/recipes/common"
            [[stage_repos]]
            name = "stage-dev"
            realizes = "dev"
            primary = true
            [[stage_repos]]
            name = "Base"
            realizes = "base"
            primary = true
            watch_upstream = false
            "#,
        )
        .unwrap();
        let watched = watched_registries(&cfg);
        assert_eq!(watched.len(), 1, "only dev's realizer opts in");
        assert_eq!(watched[0].name, "dev");
        assert_eq!(watched[0].recipe_root, PathBuf::from("/data/recipes/dev"));
        assert_eq!(watched[0].closure, "dev-bumps", "default <name>-bumps");
        // Unreadable config -> empty (fall back to explicit args).
        assert!(watched_registries(&tmp.path().join("nope.toml")).is_empty());
    }

    #[test]
    fn topology_roots_resolve_fresh_each_call_and_keep_nothing_on_a_bad_read() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("topology.toml");
        let muted = r#"
            [[registries]]
            name = "opensource"
            local_path = "/data/recipes/opensource"
            [[stage_repos]]
            name = "Opensource"
            realizes = "opensource"
            primary = true
            watch_upstream = false
            "#;
        std::fs::write(&cfg, muted).unwrap();
        let roots = WatchRoots::Topology(cfg.clone());
        assert_eq!(roots.resolve(), Some(RootSet::default()), "nothing watched is a set, not a failure");

        std::fs::write(&cfg, muted.replace("watch_upstream = false", "")).unwrap();
        let set = roots.resolve().unwrap();
        assert_eq!(set.roots, vec![PathBuf::from("/data/recipes/opensource")]);
        assert_eq!(set.registry_closures.get("opensource").map(String::as_str), Some("opensource-bumps"));
        assert_eq!(set.first_closure.as_deref(), Some("opensource-bumps"));

        std::fs::write(&cfg, "not [ toml").unwrap();
        assert_eq!(roots.resolve(), None);
        assert_eq!(WatchRoots::Topology(tmp.path().join("nope.toml")).resolve(), None);
        let fixed = WatchRoots::Fixed(vec![PathBuf::from("/r")]).resolve().unwrap();
        assert_eq!(fixed.roots, vec![PathBuf::from("/r")]);
        assert!(fixed.registry_closures.is_empty());
    }

    #[test]
    fn watch_entry_rebuilds_a_github_spec() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "now").unwrap();
        let row = db.get("rhash").unwrap().unwrap();
        let e = watch_entry(&row, &defaults()).unwrap();
        assert_eq!(e.name, "rhash");
        assert_eq!(e.closure, "upstream-bumps");
        assert_eq!(e.config.poll_interval, Duration::from_secs(21600));
        assert_eq!(e.config.upstream_url, "https://api.github.com");
        match &e.config.source_kind {
            SourceKind::GithubReleases { repo } => assert_eq!(repo, "rhash/RHash"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn watch_entry_applies_track_and_overrides() {
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "gnupg",
            "/r/gnupg",
            WatchState::Watched,
            "anitya",
            Some("gnupg2".into()),
            Some("Fedora".into()),
            "now",
        ))
        .unwrap();
        db.set_backend(
            "gnupg",
            "anitya",
            Some("gnupg2"),
            Some("Fedora"),
            Some("return v.minor % 2 == 0"),
        )
        .unwrap();
        let row = db.get("gnupg").unwrap().unwrap();
        let e = watch_entry(&row, &defaults()).unwrap();
        let track = e.track.as_ref().unwrap();
        assert!(track.matches("2.4.9").unwrap());
        assert!(!track.matches("2.5.20").unwrap());
        match &e.config.source_kind {
            SourceKind::ReleaseMonitoringOrg { distro, package } => {
                assert_eq!(distro, "Fedora");
                assert_eq!(package, "gnupg2");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn import_file_state_folds_last_seen_and_status_into_rows() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, &roots(&reg), "now").unwrap();

        let state_root = tempdir().unwrap();
        crate::state::store(
            state_root.path(),
            "rhash",
            &crate::state::TreeState {
                last_seen: "v1.4.6".into(),
            },
        )
        .unwrap();
        crate::status::write(
            state_root.path(),
            &crate::status::StatusRecord {
                name: "rhash".into(),
                last_poll: 1234,
                outcome: "submitted".into(),
                detail: "1.4.5 -> 1.4.6".into(),
                flagged: false,
                consecutive_failures: 0,
                available: Some("v1.4.6".into()),
                behind_since: Some(1000),
                target: Some("01TGT".into()),
            },
        )
        .unwrap();
        // A stale file for a name no longer in the registry is skipped.
        crate::state::store(
            state_root.path(),
            "ghost",
            &crate::state::TreeState {
                last_seen: "9".into(),
            },
        )
        .unwrap();

        let n = import_file_state(&db, state_root.path()).unwrap();
        assert_eq!(n, 1);
        let rhash = db.get("rhash").unwrap().unwrap();
        assert_eq!(rhash.last_seen.as_deref(), Some("v1.4.6"));
        assert_eq!(rhash.outcome.as_deref(), Some("submitted"));
        assert_eq!(rhash.available.as_deref(), Some("v1.4.6"));
        assert_eq!(rhash.behind_since, Some(1000));
        assert_eq!(rhash.target.as_deref(), Some("01TGT"));
        assert!(db.get("ghost").unwrap().is_none());
    }

    #[test]
    fn watch_entry_rejects_an_index_row_whose_pattern_cannot_be_derived() {
        // No pattern AND no readable recipe to derive one from.
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&UpstreamRow::discovered(
            "isl",
            "/r/isl",
            WatchState::Watched,
            "index",
            Some("https://libisl.sourceforge.io/".into()),
            None,
            "now",
        ))
        .unwrap();
        let row = db.get("isl").unwrap().unwrap();
        let err = watch_entry(&row, &defaults()).unwrap_err();
        assert!(matches!(err, Error::WatchFile { .. }), "{err:?}");
        assert!(err.to_string().contains("is unreadable"), "{err}");
    }

    fn index_row(dir: &Path, extra: Option<&str>) -> UpstreamRow {
        UpstreamRow::discovered(
            "libXau",
            dir.to_str().unwrap(),
            WatchState::Watched,
            "index",
            Some("https://mirror.example/x.org/individual/lib/".into()),
            extra.map(str::to_string),
            "now",
        )
    }

    /// `assign --index URL` leaves version_regex null. The DB path used
    /// to hard-error on that, and the caller silently dropped the row --
    /// 78 of 80 index rows went unpolled while still showing their last
    /// stale outcome. Derive the pattern from the recipe instead, the
    /// same way the watch-config path always has.
    #[test]
    fn watch_entry_derives_a_missing_index_pattern_from_the_recipe() {
        let dir = tempdir().unwrap();
        plant(
            dir.path(),
            "libXau",
            "[recipe]\nname=\"libXau\"\nversion=\"1.0.11\"\nrelease=1\n\n[[source]]\nurl=\"https://mirror.example/x.org/individual/lib/libXau-1.0.11.tar.gz\"\nsha256=\"0\"\n",
        );
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&index_row(&dir.path().join("libXau"), None)).unwrap();
        let row = db.get("libXau").unwrap().unwrap();
        let e = watch_entry(&row, &defaults()).unwrap();
        match &e.config.source_kind {
            SourceKind::FtpIndex { version_regex, .. } => {
                assert_eq!(version_regex, r"libXau\-([0-9]+(?:[._][0-9]+)*)\.tar\.gz");
            }
            other => panic!("{other:?}"),
        }
    }

    /// An empty string is the same "no pattern" state as null -- it must
    /// derive too, not compile to a capture-less regex.
    #[test]
    fn watch_entry_treats_an_empty_index_pattern_as_absent() {
        let dir = tempdir().unwrap();
        plant(
            dir.path(),
            "libXau",
            "[recipe]\nname=\"libXau\"\nversion=\"1.0.11\"\nrelease=1\n\n[[source]]\nurl=\"https://mirror.example/x.org/individual/lib/libXau-1.0.11.tar.gz\"\nsha256=\"0\"\n",
        );
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&index_row(&dir.path().join("libXau"), Some(""))).unwrap();
        let row = db.get("libXau").unwrap().unwrap();
        assert!(watch_entry(&row, &defaults()).is_ok());
    }

    /// An explicit pattern is curation and always wins over derivation.
    #[test]
    fn watch_entry_keeps_an_explicit_index_pattern() {
        let dir = tempdir().unwrap();
        plant(
            dir.path(),
            "libXau",
            "[recipe]\nname=\"libXau\"\nversion=\"1.0.11\"\nrelease=1\n\n[[source]]\nurl=\"https://mirror.example/x.org/individual/lib/libXau-1.0.11.tar.gz\"\nsha256=\"0\"\n",
        );
        let db = Db::open_in_memory().unwrap();
        let re = r"libXau-([0-9.]+)\.tar\.xz";
        db.insert_if_absent(&index_row(&dir.path().join("libXau"), Some(re))).unwrap();
        let row = db.get("libXau").unwrap().unwrap();
        let e = watch_entry(&row, &defaults()).unwrap();
        match &e.config.source_kind {
            SourceKind::FtpIndex { version_regex, .. } => assert_eq!(version_regex, re),
            other => panic!("{other:?}"),
        }
    }

    /// A recipe whose filename does not spell its version cannot be
    /// derived from -- fail loud rather than guess a pattern.
    #[test]
    fn watch_entry_reports_an_underivable_filename() {
        let dir = tempdir().unwrap();
        plant(
            dir.path(),
            "libXau",
            "[recipe]\nname=\"libXau\"\nversion=\"1.0.11\"\nrelease=1\n\n[[source]]\nurl=\"https://mirror.example/x.org/individual/lib/libXau-latest.tar.gz\"\nsha256=\"0\"\n",
        );
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&index_row(&dir.path().join("libXau"), None)).unwrap();
        let row = db.get("libXau").unwrap().unwrap();
        let err = watch_entry(&row, &defaults()).unwrap_err();
        assert!(err.to_string().contains("not found in source filename"), "{err}");
    }

    #[test]
    fn watch_entry_reports_a_source_less_index_recipe() {
        let dir = tempdir().unwrap();
        plant(dir.path(), "libXau", "[recipe]\nname=\"libXau\"\nversion=\"1.0.11\"\nrelease=1\n");
        let db = Db::open_in_memory().unwrap();
        db.insert_if_absent(&index_row(&dir.path().join("libXau"), None)).unwrap();
        let row = db.get("libXau").unwrap().unwrap();
        let err = watch_entry(&row, &defaults()).unwrap_err();
        assert!(err.to_string().contains("none can be derived"), "{err}");
    }
}
