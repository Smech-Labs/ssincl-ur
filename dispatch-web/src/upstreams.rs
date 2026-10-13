//! `GET /local/upstreams`: the upstream-watcher health + coverage
//! view, read from the watcher's SQLite registry.
//!
//! The watcher consolidated its state into one DB
//! (`<data-dir>/state/upstream-watcher/upstreams.db`): one row per
//! registry recipe, watch-by-default. This endpoint opens it read-only
//! and projects it into the SPA wire shape -- the watched rows (sorted
//! actionable-first), the unwatchable/disabled rows that want a curator
//! decision, and the state counts. No dependency on the upstream-watcher
//! crate; the table is small and reviewable against
//! upstream-watcher/migrations/0001_initial.sql.
//!
//! Local read, like the other `/local/*` endpoints: launched without a
//! data-dir, or with no DB present, returns 404.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dispatch_token::verify::PasetoVerifier;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::designer::open_read_only;

/// Axum state: the data-dir holding `state/upstream-watcher/upstreams.db`,
/// plus the token verifier that gates curation writes. `verifier` is
/// `None` when dispatch-web was launched without an auth key -- then the
/// write endpoints fail closed (503), reads are unaffected.
#[derive(Clone, Default)]
pub struct LocalUpstreams {
    pub data_dir: Option<Arc<PathBuf>>,
    pub verifier: Option<Arc<PasetoVerifier>>,
    /// The daemon's topology.toml, which names the repo whose published
    /// pointer answers a track's `pkgversion`.
    pub topology_path: Option<Arc<PathBuf>>,
}

impl LocalUpstreams {
    /// The watch DB path under the data-dir, if a data-dir is set.
    pub fn db_path(&self) -> Option<PathBuf> {
        self.data_dir
            .as_deref()
            .map(|d| d.join("state/upstream-watcher/upstreams.db"))
    }
}

/// Body of `POST /local/upstreams/{name}/disable`.
#[derive(Debug, Deserialize)]
pub struct DisableBody {
    pub reason: Option<String>,
}

/// Body of `POST /local/upstreams/{name}/assign`. Exactly one of
/// github/anitya/index selects the backend. An omitted `track` resets the
/// row to follow-latest, as the watcher's own set_backend does.
#[derive(Debug, Clone, Deserialize)]
pub struct AssignBody {
    pub github: Option<String>,
    pub anitya: Option<String>,
    pub index: Option<String>,
    pub distro: Option<String>,
    pub pattern: Option<String>,
    pub track: Option<String>,
}

/// Curator opt-out: mark `name` disabled with a reason. `Ok(false)`
/// when no such row (-> 404). Opens RW with a busy timeout so it does
/// not collide with the watcher service's status writes (WAL).
/// The registry `name`'s recipe lives in, for scoping a curation write.
/// `None` when there is no such row or its recipe_dir names no registry.
pub fn row_registry(db_path: &Path, name: &str) -> Result<Option<String>, String> {
    let conn = open_read_only(db_path)?;
    let dir: Option<String> = conn
        .query_row("SELECT recipe_dir FROM upstreams WHERE name = ?1", params![name], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(dir.as_deref().and_then(registry_of))
}

pub fn disable_upstream(db_path: &Path, name: &str, reason: &str) -> Result<bool, String> {
    let conn = open_rw(db_path)?;
    let n = conn
        .execute(
            "UPDATE upstreams SET state = 'disabled', disable_reason = ?2 WHERE name = ?1",
            params![name, reason],
        )
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

/// Curator assignment: give `name` a backend and start watching it
/// (marks the row `manual`). Validates the body to exactly one backend;
/// an index needs a pattern. `Ok(false)` when no such row (-> 404).
pub fn assign_upstream(db_path: &Path, name: &str, body: &AssignBody) -> Result<bool, String> {
    let track = validate_track(body.track.as_deref())?;
    let conn = open_rw(db_path)?;
    let (backend, param, extra) = match (&body.github, &body.anitya, &body.index) {
        (Some(repo), None, None) => ("github", repo.clone(), None),
        // The form does not send a distro, so a re-assign keeps the one
        // the row has; only a row new to anitya starts at Fedora.
        (None, Some(pkg), None) => {
            let distro = match &body.distro {
                Some(d) => d.clone(),
                None => existing_anitya_distro(&conn, name)?.unwrap_or_else(|| "Fedora".into()),
            };
            ("anitya", pkg.clone(), Some(distro))
        }
        // A pattern-less index row is the norm, not an error: the CLI
        // leaves version_regex empty and reconcile derives it from the
        // recipe's primary-source filename. Rejecting that here made every
        // such row uneditable from the web (422 on any field, including a
        // track edit that never touches the pattern). Absent a supplied
        // pattern, keep whatever the row already has -- clearing a derived
        // or hand-set regex is not what "edit the track" asked for.
        (None, None, Some(url)) => {
            let pattern = match &body.pattern {
                Some(p) => Some(p.clone()),
                None => existing_extra(&conn, name)?,
            };
            ("index", url.clone(), pattern)
        }
        _ => return Err("exactly one of github / anitya / index is required".into()),
    };
    let n = conn
        .execute(
            "UPDATE upstreams SET backend = ?2, backend_param = ?3, backend_extra = ?4, \
             track = ?5, state = 'watched', source = 'manual', disable_reason = NULL \
             WHERE name = ?1",
            params![name, backend, param, extra, track],
        )
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

/// The distro of a row already watched through anitya, or `None`; a
/// non-anitya row's `backend_extra` is something else (an index regex).
fn existing_anitya_distro(conn: &Connection, name: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT backend_extra FROM upstreams WHERE name = ?1 AND backend = 'anitya'",
        params![name],
        |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .map(Option::flatten)
    .map_err(|e| e.to_string())
}

/// The row's current `backend_extra`, so an assign that does not supply
/// one leaves it as it was. `None` for a missing row -- the UPDATE below
/// then matches nothing and the caller reports 404.
fn existing_extra(conn: &Connection, name: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT backend_extra FROM upstreams WHERE name = ?1",
        params![name],
        |r| r.get::<_, Option<String>>(0),
    )
    .or_else(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other.to_string()),
    })
}

/// Body of the track-only edit: `null` clears the predicate (follow
/// latest), a string sets it.
#[derive(Debug, Deserialize)]
pub struct TrackBody {
    pub track: Option<String>,
}

/// Curator edit of the version-track predicate alone. Distinct from
/// `assign_upstream` because a track has nothing to do with backend
/// addressing: routing it through assign forced the caller to restate the
/// backend, param and pattern to change one field, and got them a 422
/// when the row had no pattern to restate. Validates the Lua before
/// storing -- the watcher runs this per poll, and a broken snippet there
/// is a wedged row rather than an error anyone sees.
pub fn set_track(db_path: &Path, name: &str, track: Option<&str>) -> Result<bool, String> {
    let track = validate_track(track)?;
    let conn = open_rw(db_path)?;
    let n = conn
        .execute(
            "UPDATE upstreams SET track = ?2 WHERE name = ?1",
            params![name, track],
        )
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

/// Trimmed predicate, refused when empty or when the Lua does not parse.
fn validate_track(track: Option<&str>) -> Result<Option<&str>, String> {
    let Some(src) = track else { return Ok(None) };
    let src = src.trim();
    if src.is_empty() {
        return Err("track predicate is empty; send null to clear it".into());
    }
    version_line::Track::parse(src)?;
    Ok(Some(src))
}

/// Body of the read-only track preview: the draft predicate.
#[derive(Debug, Deserialize)]
pub struct TrackCheckBody {
    pub track: String,
}

/// What a draft track would decide for a row, for the editor to show
/// while it is typed. `error` is a parse error; nothing else is filled.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TrackCheck {
    pub error: Option<String>,
    /// Every `pkgversion` name, with the published version the watcher
    /// would read for it.
    pub refs: Vec<TrackRef>,
    /// The row's known versions, each run through the predicate.
    pub samples: Vec<TrackSample>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TrackRef {
    pub name: String,
    pub version: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TrackSample {
    /// `current` (the recipe), `last seen`, `available`.
    pub label: String,
    pub version: String,
    pub on_track: Option<bool>,
    pub error: Option<String>,
}

/// Evaluate a draft track for `name` without storing it. `Ok(None)` when
/// no such row (-> 404).
pub fn check_track(
    db_path: &Path,
    topology: Option<&Path>,
    name: &str,
    src: &str,
) -> Result<Option<TrackCheck>, String> {
    let conn = open_ro(db_path)?;
    let row = conn
        .query_row(
            "SELECT recipe_dir, last_seen, available FROM upstreams WHERE name = ?1",
            params![name],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((recipe_dir, last_seen, available)) = row else {
        return Ok(None);
    };
    let track = match version_line::Track::parse(src) {
        Ok(t) => t,
        Err(e) => {
            return Ok(Some(TrackCheck {
                error: Some(e),
                refs: Vec::new(),
                samples: Vec::new(),
            }));
        }
    };
    let published: std::collections::BTreeMap<String, Result<String, String>> = track
        .references()
        .iter()
        .map(|n| (n.clone(), published_version(&conn, n, topology)))
        .collect();
    let refs = published
        .iter()
        .map(|(n, v)| TrackRef {
            name: n.clone(),
            version: v.as_ref().ok().cloned(),
            error: v.as_ref().err().cloned(),
        })
        .collect();
    let mut samples: Vec<TrackSample> = Vec::new();
    let current = current_version(&recipe_dir);
    let known = [("current", Some(current)), ("last seen", last_seen), ("available", available)];
    for (label, version) in known {
        let Some(version) = version.filter(|v| v != "-") else { continue };
        if samples.iter().any(|s| s.version == version) {
            continue;
        }
        let lookup = |n: &str| published.get(n).cloned().unwrap_or_else(|| Err("not resolved".into()));
        let (on_track, error) = match track.matches_with(&version, &lookup) {
            Ok(b) => (Some(b), None),
            Err(e) => (None, Some(e)),
        };
        samples.push(TrackSample {
            label: label.to_string(),
            version,
            on_track,
            error,
        });
    }
    Ok(Some(TrackCheck {
        error: None,
        refs,
        samples,
    }))
}

/// Where a published repo records its current pointer. Mirrors
/// `repo_server::PROVISIONAL_PINS_FILE`.
const PUBLISHED_PINS_FILE: &str = "metadata/provisional_pins.json";

/// The watcher's `reconcile::published_version`, read the same way: the
/// version in `metadata/provisional_pins.json` of the primary repo realizing
/// the registry the recipe's watch-DB row lives in.
fn published_version(conn: &Connection, name: &str, topology: Option<&Path>) -> Result<String, String> {
    const RETIRE_REASON: &str = "auto-retired: recipe not in any registry";
    let row = conn
        .query_row(
            "SELECT recipe_dir, disable_reason FROM upstreams WHERE name = ?1",
            params![name],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let dir = match row {
        None => return Err("no recipe of that name in any registry".into()),
        Some((_, Some(reason))) if reason == RETIRE_REASON => return Err("the recipe left every registry".into()),
        Some((dir, _)) => dir,
    };
    let topology = topology.ok_or("no dispatcher topology to find its published repo")?;
    let topo = crate::topology::read(Some(topology));
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let dir = canon(Path::new(&dir));
    let registry = topo
        .registries
        .iter()
        .filter(|r| !r.local_path.is_empty() && dir.starts_with(canon(Path::new(&r.local_path))))
        .max_by_key(|r| Path::new(&r.local_path).components().count())
        .ok_or("its registry is not in the dispatcher topology")?;
    let repo = topo
        .stage_repos
        .iter()
        .find(|s| s.primary && s.realizes.as_deref() == Some(registry.name.as_str()))
        .ok_or_else(|| format!("registry {:?} has no primary repo", registry.name))?;
    let root = topology.parent().unwrap_or(Path::new("/")).join(&repo.root);
    std::fs::read(root.join(PUBLISHED_PINS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|d| Some(d.get("pins")?.get(name)?.get("version")?.as_str()?.to_string()))
        .ok_or_else(|| format!("not published in {}", root.display()))
}

fn open_ro(db_path: &Path) -> Result<Connection, String> {
    if !db_path.exists() {
        return Err("no watch DB under the data tree".into());
    }
    open_read_only(db_path)
}

/// Curator request: re-emit `name`'s in-flight bump candidate. Sets the
/// flag the watcher honors on its next poll (re-fork the canonical
/// recipe, re-submit at a bumped release). `Ok(false)` when no such row
/// (-> 404). Like disable/assign, a WAL-safe RW write.
pub fn request_regenerate(db_path: &Path, name: &str) -> Result<bool, String> {
    let conn = open_rw(db_path)?;
    let n = conn
        .execute(
            "UPDATE upstreams SET regenerate_requested = 1 WHERE name = ?1",
            params![name],
        )
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

fn open_rw(db_path: &Path) -> Result<Connection, String> {
    if !db_path.exists() {
        return Err("no watch DB under the data tree".into());
    }
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    Ok(conn)
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamsView {
    pub db_path: String,
    pub counts: Counts,
    /// Every row in one list, actionable-first: rows needing a backend
    /// decision (unwatchable) at the top, then poll errors, waiting
    /// releases, flagged, healthy, then deliberately off-track pins, and
    /// disabled rows at the bottom.
    pub upstreams: Vec<UpstreamRow>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub watched: usize,
    pub unwatchable: usize,
    pub disabled: usize,
    /// Interior `rust-*` crates: root-derived via rust_plan, never polled.
    /// Covered, not drift -- their own coverage class.
    pub rust_managed: usize,
    /// Watched rows with no successful upstream check inside
    /// [`STALE_SECS`]. A hard error: the row looks alive (it is polled
    /// every interval) but has learned nothing about its upstream in a
    /// month, so its backend config is wrong, not merely unlucky.
    pub stale: usize,
}

/// A watched row with no successful check inside this window is a hard
/// error, not a slow one. 30 days.
pub const STALE_SECS: u64 = 30 * 86_400;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamRow {
    pub name: String,
    /// The repo the recipe belongs to (`base` | `common` | ...), from
    /// the `<root>/recipes/<registry>/recipes/<name>` layout. `None` when
    /// the path does not fit that shape.
    pub registry: Option<String>,
    /// `watched` | `unwatchable` | `disabled` | `rustmanaged`.
    pub state: String,
    /// e.g. `github rhash/RHash`, `anitya gnupg2`, `index <url>`, `none`.
    pub backend: String,
    /// Raw backend kind (`github` | `anitya` | `index` | `none`), for
    /// prefilling the assign form from the persisted assignment.
    pub backend_kind: String,
    /// Raw backend addressing param (repo / package / index url), for
    /// prefilling the assign form. `None` on unwatchable rows.
    pub backend_param: Option<String>,
    /// Version-track Lua predicate (e.g. `return v.minor % 2 == 0`),
    /// or `None`.
    pub track: Option<String>,
    /// The index backend's filename regex, or `None` for non-index rows.
    pub regex: Option<String>,
    /// The recipe's current `[recipe] version` (read from recipe.toml),
    /// or `-` when unreadable.
    pub current: String,
    /// Unix secs of the last poll that reached the upstream and
    /// determined a version -- unlike the last *poll*, this does not
    /// advance on an error. `None` when it has never succeeded.
    pub last_success: Option<u64>,
    /// Humanized age of `last_success` (`3w`), or `never`.
    pub last_success_age: String,
    /// No successful check inside [`STALE_SECS`] on a watched row.
    pub stale: bool,
    /// Last poll outcome, or `never polled`.
    pub outcome: String,
    pub detail: String,
    pub failures: u32,
    pub flagged: bool,
    /// A newer upstream version the recipe has not adopted, or `None`.
    pub available: Option<String>,
    /// Humanized age of `available` (`3w`): how long the recipe lags.
    pub behind_age: Option<String>,
    /// The designer target the waiting bump lives on, for a direct link.
    pub target: Option<String>,
    /// Curator note on a disabled row.
    pub disable_reason: Option<String>,
    /// Sort key (not serialized): unix secs the lag began, else MAX.
    #[serde(skip)]
    behind_since: u64,
}

/// One raw row off the `upstreams` table.
struct Row {
    name: String,
    state: String,
    backend: String,
    backend_param: Option<String>,
    backend_extra: Option<String>,
    track: Option<String>,
    disable_reason: Option<String>,
    recipe_dir: String,
    outcome: Option<String>,
    detail: Option<String>,
    last_success: Option<u64>,
    flagged: bool,
    consecutive_failures: u32,
    available: Option<String>,
    behind_since: Option<u64>,
    target: Option<String>,
}

/// Resolve and project the upstreams view under `data_dir`. `now` is
/// unix seconds (injected for testability). `None` (-> 404) when the
/// watch DB does not exist yet.
pub fn load_upstreams(data_dir: &Path, now: u64) -> Result<Option<UpstreamsView>, String> {
    let db_path = data_dir.join("state/upstream-watcher/upstreams.db");
    if !db_path.exists() {
        return Ok(None);
    }
    let conn = open_read_only(&db_path)?;
    let rows = read_rows(&conn).map_err(|e| format!("read {}: {e}", db_path.display()))?;

    let mut counts = Counts {
        watched: 0,
        unwatchable: 0,
        disabled: 0,
        rust_managed: 0,
        stale: 0,
    };
    let mut upstreams: Vec<UpstreamRow> = rows
        .into_iter()
        .map(|r| {
            match r.state.as_str() {
                "disabled" => counts.disabled += 1,
                "unwatchable" => counts.unwatchable += 1,
                "rustmanaged" => counts.rust_managed += 1,
                _ => counts.watched += 1,
            }
            let stale = r.state == "watched"
                && r.last_success.map(|t| now.saturating_sub(t) > STALE_SECS).unwrap_or(true);
            if stale {
                counts.stale += 1;
            }
            let backend = backend_label(&r);
            let registry = registry_of(&r.recipe_dir);
            let current = current_version(&r.recipe_dir);
            let regex = if r.backend == "index" {
                r.backend_extra.clone()
            } else {
                None
            };
            let track = r.track.clone();
            let backend_kind = r.backend.clone();
            let backend_param = r.backend_param.clone();
            UpstreamRow {
                name: r.name,
                registry,
                state: r.state,
                backend,
                backend_kind,
                backend_param,
                track,
                regex,
                current,
                last_success: r.last_success,
                last_success_age: match r.last_success {
                    Some(t) => age(now, t),
                    None => "never".into(),
                },
                stale,
                outcome: r.outcome.unwrap_or_else(|| "never polled".into()),
                detail: r.detail.unwrap_or_default(),
                failures: r.consecutive_failures,
                flagged: r.flagged,
                behind_age: r.behind_since.map(|t| age(now, t)),
                available: r.available,
                target: r.target,
                disable_reason: r.disable_reason,
                behind_since: r.behind_since.unwrap_or(u64::MAX),
            }
        })
        .collect();
    // One list, actionable-first: needs-a-decision (unwatchable) at the
    // top, then errors, waiting releases (longest first), flagged, healthy,
    // deliberately off-track pins, and disabled rows bubbling to the bottom.
    upstreams.sort_by(|a, b| {
        row_rank(a)
            .cmp(&row_rank(b))
            .then(a.behind_since.cmp(&b.behind_since))
            .then(a.name.cmp(&b.name))
    });

    Ok(Some(UpstreamsView {
        db_path: db_path.display().to_string(),
        counts,
        upstreams,
    }))
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct EventsView {
    pub name: String,
    pub events: Vec<EventRow>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct EventRow {
    /// Unix seconds the event was recorded.
    pub at: u64,
    pub outcome: String,
    pub detail: String,
}

/// The poll-history timeline for one recipe (newest first), for the
/// per-recipe detail view. `None` (-> 404) when the watch DB is absent.
/// A DB without the events table (pre-migration-0002) reads as empty.
pub fn load_upstream_events(data_dir: &Path, name: &str) -> Result<Option<EventsView>, String> {
    let db_path = data_dir.join("state/upstream-watcher/upstreams.db");
    if !db_path.exists() {
        return Ok(None);
    }
    let conn = open_read_only(&db_path)?;
    let events = match read_events(&conn, name) {
        Ok(v) => v,
        Err(rusqlite::Error::SqliteFailure(_, Some(m))) if m.starts_with("no such table") => {
            Vec::new()
        }
        Err(e) => return Err(format!("read events from {}: {e}", db_path.display())),
    };
    Ok(Some(EventsView {
        name: name.to_string(),
        events,
    }))
}

fn read_events(conn: &Connection, name: &str) -> rusqlite::Result<Vec<EventRow>> {
    let mut stmt = conn.prepare(
        "SELECT at, outcome, detail FROM upstream_events WHERE name = ?1 ORDER BY id DESC LIMIT 100",
    )?;
    let rows = stmt.query_map([name], |r| {
        Ok(EventRow {
            at: r.get::<_, i64>(0)? as u64,
            outcome: r.get(1)?,
            detail: r.get(2)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn read_rows(conn: &Connection) -> rusqlite::Result<Vec<Row>> {
    let mut stmt = conn.prepare(
        "SELECT name, state, backend, backend_param, backend_extra, track, disable_reason, \
         recipe_dir, outcome, detail, flagged, consecutive_failures, \
         available, behind_since, target, last_success FROM upstreams",
    )?;
    let rows = stmt.query_map([], |r| {
        let behind_since: Option<i64> = r.get(13)?;
        let last_success: Option<i64> = r.get(15)?;
        Ok(Row {
            name: r.get(0)?,
            state: r.get(1)?,
            backend: r.get(2)?,
            backend_param: r.get(3)?,
            backend_extra: r.get(4)?,
            track: r.get(5)?,
            disable_reason: r.get(6)?,
            recipe_dir: r.get(7)?,
            outcome: r.get(8)?,
            detail: r.get(9)?,
            flagged: r.get::<_, i64>(10)? != 0,
            consecutive_failures: r.get::<_, i64>(11)? as u32,
            available: r.get(12)?,
            behind_since: behind_since.map(|v| v as u64),
            target: r.get(14)?,
            last_success: last_success.map(|v| v as u64),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn backend_label(r: &Row) -> String {
    match (r.backend.as_str(), &r.backend_param, &r.backend_extra) {
        // index: just the url; its regex is surfaced as a separate field.
        ("index", Some(url), _) => format!("index {url}"),
        (_, Some(p), Some(e)) => format!("{} {p} ({e})", r.backend),
        (_, Some(p), None) => format!("{} {p}", r.backend),
        _ => r.backend.clone(),
    }
}

/// The recipe's current `[recipe] version`, read from
/// `<recipe_dir>/recipe.toml`. `-` when the recipe is unreadable.
fn current_version(recipe_dir: &str) -> String {
    #[derive(Deserialize)]
    struct RecipeFile {
        recipe: RecipeMeta,
    }
    #[derive(Deserialize)]
    struct RecipeMeta {
        version: String,
    }
    std::fs::read_to_string(Path::new(recipe_dir).join("recipe.toml"))
        .ok()
        .and_then(|t| toml::from_str::<RecipeFile>(&t).ok())
        .map(|d| d.recipe.version)
        .unwrap_or_else(|| "-".into())
}

/// The registry (repo) a recipe lives in, from the canonical
/// `<root>/recipes/<registry>/recipes/<name>` layout: the grandparent
/// dir's name. `None` when the path is too shallow to fit that shape.
fn registry_of(recipe_dir: &str) -> Option<String> {
    Path::new(recipe_dir)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

/// Actionability rank -- lower sorts higher. Top of the list is what
/// needs a curator decision now: no backend (unwatchable), then a failing
/// poll (wrong backend to fix), the waiting releases (a bump is already
/// filed), and flagged rows. Healthy rows follow. Off-track sinks to just
/// above disabled: an observed version the track deliberately rejects (a
/// pin held past an upstream major) is expected, not an error -- it re-fires
/// on every poll and should stay calm and out of the way, not grab
/// attention like a real failure. Disabled rows sit at the very bottom.
fn row_rank(r: &UpstreamRow) -> u8 {
    // A month with no successful check outranks everything: the row is
    // being polled, so nothing else on it flags, yet it has told us
    // nothing about its upstream since before the last release.
    if r.stale {
        return 0;
    }
    match r.state.as_str() {
        "unwatchable" => 1,
        // rust-managed rows are a large, calm, expected class (interior
        // crates, never polled); sink them near disabled, above nothing
        // actionable.
        "rustmanaged" => 7,
        "disabled" => 8,
        _ => {
            if r.outcome == "error" {
                2
            } else if r.available.is_some() {
                3
            } else if r.flagged {
                4
            } else if r.outcome == "off-track" {
                6
            } else {
                5
            }
        }
    }
}

/// Now in unix seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn age(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h", s / 3600)
    } else if s < 604_800 {
        format!("{}d", s / 86400)
    } else {
        format!("{}w", s / 604_800)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    const SCHEMA: &str = include_str!("../../upstream-watcher/migrations/0001_initial.sql");
    const SCHEMA2: &str = include_str!("../../upstream-watcher/migrations/0002_events.sql");
    const SCHEMA3: &str = include_str!("../../upstream-watcher/migrations/0003_regeneration.sql");
    const SCHEMA4: &str = include_str!("../../upstream-watcher/migrations/0004_base_release.sql");
    const SCHEMA8: &str = include_str!("../../upstream-watcher/migrations/0008_last_success.sql");

    fn db(root: &Path) -> Connection {
        let path = root.join("state/upstream-watcher/upstreams.db");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute_batch(SCHEMA2).unwrap();
        conn.execute_batch(SCHEMA3).unwrap();
        conn.execute_batch(SCHEMA4).unwrap();
        conn.execute_batch(SCHEMA8).unwrap();
        conn
    }

    fn db_file(root: &Path) -> PathBuf {
        root.join("state/upstream-watcher/upstreams.db")
    }

    fn watched_index(conn: &Connection, name: &str, extra: Option<&str>) {
        insert(
            conn,
            name,
            "watched",
            "index",
            Some("u"),
            extra,
            None,
            None,
            None,
            None,
            None,
            None,
        );
    }

    fn index_body(track: Option<&str>, pattern: Option<&str>) -> AssignBody {
        AssignBody {
            github: None,
            anitya: None,
            index: Some("https://x/librsvg/2.58/".into()),
            distro: None,
            pattern: pattern.map(str::to_string),
            track: track.map(str::to_string),
        }
    }

    fn col(conn: &Connection, name: &str, col: &str) -> Option<String> {
        let sql = format!("SELECT {col} FROM upstreams WHERE name = ?1");
        conn.query_row(&sql, params![name], |r| r.get(0)).unwrap()
    }

    /// Regression: the CLI leaves an index row's version_regex empty and
    /// lets reconcile derive it, so most index rows have none -- and this
    /// path rejected exactly those, 422ing every edit, including a track
    /// change that never touches the pattern.
    #[test]
    fn assign_accepts_a_pattern_less_index_row() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        watched_index(&conn, "librsvg", None);
        let body = index_body(Some("return v.patch < 90"), None);
        let r = assign_upstream(&db_file(d.path()), "librsvg", &body);
        assert_eq!(r, Ok(true));
        let extra = col(&conn, "librsvg", "backend_extra");
        assert_eq!(extra, None, "no pattern must be invented");
        let track = col(&conn, "librsvg", "track");
        assert_eq!(track.as_deref(), Some("return v.patch < 90"));
    }

    #[test]
    fn assign_keeps_an_existing_pattern_when_none_is_sent() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        let re = "librsvg-(.+)\\.tar";
        watched_index(&conn, "librsvg", Some(re));
        let body = index_body(Some("return true"), None);
        let r = assign_upstream(&db_file(d.path()), "librsvg", &body);
        assert_eq!(r, Ok(true));
        let extra = col(&conn, "librsvg", "backend_extra");
        assert_eq!(extra.as_deref(), Some(re), "regex must survive");
    }

    #[test]
    fn set_track_sets_and_clears_without_touching_the_backend() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        watched_index(&conn, "librsvg", Some("re"));
        let path = db_file(d.path());
        let pred = "return v.minor % 2 == 0 and v.patch < 90";
        assert_eq!(set_track(&path, "librsvg", Some(pred)), Ok(true));
        assert_eq!(col(&conn, "librsvg", "track").as_deref(), Some(pred));
        // Backend addressing is untouched -- that was the whole point.
        let param = col(&conn, "librsvg", "backend_param");
        assert_eq!(param.as_deref(), Some("u"));
        let extra = col(&conn, "librsvg", "backend_extra");
        assert_eq!(extra.as_deref(), Some("re"));
        // null clears it back to follow-latest.
        assert_eq!(set_track(&path, "librsvg", None), Ok(true));
        assert_eq!(col(&conn, "librsvg", "track"), None);
    }

    /// The watcher evaluates this every poll; a snippet that does not
    /// parse wedges the row silently. The API is the last place that can
    /// still refuse it.
    #[test]
    fn set_track_refuses_a_predicate_that_does_not_parse() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        watched_index(&conn, "librsvg", None);
        let path = db_file(d.path());
        assert!(set_track(&path, "librsvg", Some("return v.patch <")).is_err());
        assert!(set_track(&path, "librsvg", Some("   ")).is_err());
        let track = col(&conn, "librsvg", "track");
        assert_eq!(track, None, "a rejected predicate is not stored");
    }

    #[test]
    fn assign_refuses_a_predicate_that_does_not_parse() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        watched_index(&conn, "librsvg", None);
        let path = db_file(d.path());
        assert!(assign_upstream(&path, "librsvg", &index_body(Some("return ("), None)).is_err());
        assert!(assign_upstream(&path, "librsvg", &index_body(Some("  "), None)).is_err());
        assert_eq!(col(&conn, "librsvg", "track"), None, "a rejected predicate is not stored");
        assert_eq!(col(&conn, "librsvg", "backend_param").as_deref(), Some("u"));
    }

    #[test]
    fn assign_stores_a_trimmed_predicate_and_resets_an_omitted_one() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        watched_index(&conn, "librsvg", None);
        let path = db_file(d.path());
        let body = index_body(Some("  return true \n"), None);
        assert_eq!(assign_upstream(&path, "librsvg", &body), Ok(true));
        assert_eq!(col(&conn, "librsvg", "track").as_deref(), Some("return true"));
        assert_eq!(assign_upstream(&path, "librsvg", &index_body(None, None)), Ok(true));
        assert_eq!(col(&conn, "librsvg", "track"), None);
    }

    #[test]
    fn set_track_on_an_unknown_row_is_not_found() {
        let d = tempfile::tempdir().unwrap();
        let _conn = db(d.path());
        let r = set_track(&db_file(d.path()), "ghost", Some("return true"));
        assert_eq!(r, Ok(false));
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        conn: &Connection,
        name: &str,
        state: &str,
        backend: &str,
        param: Option<&str>,
        extra: Option<&str>,
        reason: Option<&str>,
        outcome: Option<&str>,
        last_poll: Option<i64>,
        available: Option<&str>,
        behind_since: Option<i64>,
        target: Option<&str>,
    ) {
        conn.execute(
            "INSERT INTO upstreams (name, state, backend, backend_param, backend_extra, \
             disable_reason, recipe_dir, added_at, outcome, last_poll, available, behind_since, \
             target, last_success) VALUES (?1,?2,?3,?4,?5,?6,?7,'now',?8,?9,?10,?11,?12,?9)",
            params![
                name,
                state,
                backend,
                param,
                extra,
                reason,
                format!("/r/{name}"),
                outcome,
                last_poll,
                available,
                behind_since,
                target,
            ],
        )
        .unwrap();
    }

    #[test]
    fn missing_db_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_upstreams(d.path(), 1000).unwrap(), None);
    }

    #[test]
    fn projects_one_list_actionable_first() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        // healthy watched, behind watched, unwatchable, rust-managed, disabled.
        insert(&conn, "zlib", "watched", "github", Some("madler/zlib"), None, None, Some("unchanged"), Some(1_999_900), None, None, None);
        insert(&conn, "acl", "watched", "anitya", Some("acl"), None, None, Some("submitted"), Some(1_999_950), Some("2.3.2"), Some(185_600), Some("01TGTACL"));
        insert(&conn, "filesystem", "unwatchable", "none", None, None, None, None, None, None, None, None);
        insert(&conn, "rust-serde", "rustmanaged", "cratesio", Some("serde"), None, None, None, None, None, None, None);
        insert(&conn, "bash", "disabled", "anitya", Some("bash"), None, Some("tracking a fork"), None, None, None, None, None);
        drop(conn);

        let v = load_upstreams(root, 2_000_000).unwrap().unwrap();
        assert_eq!(
            v.counts,
            Counts { watched: 2, unwatchable: 1, disabled: 1, rust_managed: 1, stale: 0 }
        );
        // One list: unwatchable (needs decision) -> behind -> healthy ->
        // rust-managed (calm) -> disabled (bottom).
        assert_eq!(
            v.upstreams.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["filesystem", "acl", "zlib", "rust-serde", "bash"]
        );
        let acl = &v.upstreams[1];
        assert_eq!(acl.state, "watched");
        assert_eq!(acl.available.as_deref(), Some("2.3.2"));
        assert_eq!(acl.behind_age.as_deref(), Some("3w"));
        assert_eq!(acl.target.as_deref(), Some("01TGTACL"));
        // current is "-" -- the inserted recipe_dir (/r/acl) does not exist.
        assert_eq!(acl.current, "-");
        let bash = v.upstreams.iter().find(|u| u.name == "bash").unwrap();
        assert_eq!(bash.state, "disabled");
        assert_eq!(bash.disable_reason.as_deref(), Some("tracking a fork"));
    }

    #[test]
    fn a_freshly_polled_row_that_never_succeeds_is_stale_and_outranks_everything() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        let now = 100_000_000;
        // kcoreaddons is the live shape: polled 20 minutes ago, every poll
        // an error, so last_poll looks healthy and last_success is null.
        insert(&conn, "kcoreaddons", "watched", "anitya", Some("kcoreaddons"), Some("Fedora"), None, Some("error"), None, None, None, None);
        conn.execute("UPDATE upstreams SET last_poll = ?1 WHERE name = 'kcoreaddons'", params![now - 1200]).unwrap();
        insert(&conn, "filesystem", "unwatchable", "none", None, None, None, None, None, None, None, None);
        insert(&conn, "zlib", "watched", "github", Some("madler/zlib"), None, None, Some("unchanged"), Some(now - 3600), None, None, None);
        drop(conn);

        let v = load_upstreams(root, now as u64).unwrap().unwrap();
        assert_eq!(v.counts.stale, 1);
        // Stale sorts above even an unwatchable row wanting a decision.
        assert_eq!(
            v.upstreams.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["kcoreaddons", "filesystem", "zlib"]
        );
        let k = &v.upstreams[0];
        assert!(k.stale);
        assert_eq!(k.last_success, None);
        assert_eq!(k.last_success_age, "never");
        let z = v.upstreams.iter().find(|u| u.name == "zlib").unwrap();
        assert!(!z.stale);
        assert_eq!(z.last_success_age, "1h");
    }

    #[test]
    fn staleness_turns_over_at_thirty_days_and_only_for_watched_rows() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        let now: i64 = 100_000_000;
        let day = 86_400;
        insert(&conn, "just-inside", "watched", "anitya", Some("a"), None, None, Some("unchanged"), Some(now - 30 * day), None, None, None);
        insert(&conn, "just-outside", "watched", "anitya", Some("b"), None, None, Some("unchanged"), Some(now - 30 * day - 1), None, None, None);
        // Never-polled rows in a deliberate opt-out state are not stale --
        // they are a curation decision, not a broken backend.
        insert(&conn, "rust-serde", "rustmanaged", "cratesio", Some("serde"), None, None, None, None, None, None, None);
        insert(&conn, "bash", "disabled", "anitya", Some("bash"), None, Some("forked"), None, None, None, None, None);
        insert(&conn, "filesystem", "unwatchable", "none", None, None, None, None, None, None, None, None);
        drop(conn);

        let v = load_upstreams(root, now as u64).unwrap().unwrap();
        assert_eq!(v.counts.stale, 1, "only just-outside crosses the window");
        let by = |n: &str| v.upstreams.iter().find(|u| u.name == n).unwrap();
        assert!(!by("just-inside").stale);
        assert!(by("just-outside").stale);
        assert!(!by("rust-serde").stale);
        assert!(!by("bash").stale);
        assert!(!by("filesystem").stale);
    }

    #[test]
    fn migration_backfills_last_success_from_the_event_trail() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("state/upstream-watcher/upstreams.db");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute_batch(SCHEMA2).unwrap();
        conn.execute_batch(SCHEMA3).unwrap();
        conn.execute_batch(SCHEMA4).unwrap();
        // Pre-migration shape: an erroring row whose trail remembers when it
        // last worked, and one that has only ever errored.
        for (n, o) in [("attica", "error"), ("kio", "error")] {
            conn.execute(
                "INSERT INTO upstreams (name, state, backend, recipe_dir, added_at, outcome, last_poll) \
                 VALUES (?1, 'watched', 'anitya', ?2, 'now', ?3, 99_000_000)",
                params![n, format!("/r/{n}"), o],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO upstream_events (name, at, outcome, detail) VALUES ('attica', 90000000, 'unchanged', '')", []).unwrap();
        conn.execute("INSERT INTO upstream_events (name, at, outcome, detail) VALUES ('attica', 95000000, 'error', 'http 404')", []).unwrap();
        conn.execute("INSERT INTO upstream_events (name, at, outcome, detail) VALUES ('kio', 95000000, 'error', 'no mapping')", []).unwrap();
        conn.execute_batch(SCHEMA8).unwrap();
        drop(conn);

        let v = load_upstreams(d.path(), 100_000_000).unwrap().unwrap();
        let by = |n: &str| v.upstreams.iter().find(|u| u.name == n).unwrap();
        // The newest non-error event, not the error that overwrote the row.
        assert_eq!(by("attica").last_success, Some(90_000_000));
        assert_eq!(by("kio").last_success, None);
        assert_eq!(v.counts.stale, 2, "both are months past a success");
    }

    #[test]
    fn registry_is_derived_from_the_recipe_dir_layout() {
        assert_eq!(
            registry_of("/data/recipes/common/recipes/git").as_deref(),
            Some("common")
        );
        assert_eq!(
            registry_of("/data/recipes/base/recipes/acl").as_deref(),
            Some("base")
        );
        // Too shallow to fit <root>/recipes/<registry>/recipes/<name>:
        // /r/acl -> /r -> / (no file_name) -> None. So the test rows that
        // use /r/<name> project registry = None, unchanged.
        assert_eq!(registry_of("/r/acl"), None);
        assert_eq!(registry_of("acl"), None);
    }

    #[test]
    fn off_track_pins_sink_below_healthy() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        // A deliberate pin (off-track) must sort below a healthy row and a
        // waiting bump, just above disabled -- it re-fires every poll and is
        // expected, not a failure that should grab attention.
        insert(&conn, "zlib", "watched", "github", Some("madler/zlib"), None, None, Some("unchanged"), Some(1_999_900), None, None, None);
        insert(&conn, "clang", "watched", "github", Some("llvm/llvm-project"), None, None, Some("off-track"), Some(1_999_900), None, None, None);
        insert(&conn, "acl", "watched", "anitya", Some("acl"), None, None, Some("submitted"), Some(1_999_900), Some("2.3.2"), Some(1), Some("01TGTACL"));
        insert(&conn, "bash", "disabled", "anitya", Some("bash"), None, Some("forked"), None, None, None, None, None);
        drop(conn);
        let v = load_upstreams(root, 2_000_000).unwrap().unwrap();
        assert_eq!(
            v.upstreams.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["acl", "zlib", "clang", "bash"]
        );
    }

    #[test]
    fn exposes_track_and_index_regex_separately() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        insert(&conn, "isl", "watched", "index", Some("https://libisl.sourceforge.io/"), Some("isl-(.+)\\.tar"), None, Some("unchanged"), Some(999), None, None, None);
        conn.execute("UPDATE upstreams SET track = 'return v.minor % 2 == 0' WHERE name = 'isl'", []).unwrap();
        insert(&conn, "zlib", "watched", "github", Some("madler/zlib"), None, None, Some("unchanged"), Some(999), None, None, None);
        drop(conn);
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        let isl = v.upstreams.iter().find(|u| u.name == "isl").unwrap();
        assert_eq!(isl.backend, "index https://libisl.sourceforge.io/"); // url only
        assert_eq!(isl.regex.as_deref(), Some("isl-(.+)\\.tar"));
        assert_eq!(isl.track.as_deref(), Some("return v.minor % 2 == 0"));
        // Raw kind/param, for prefilling the assign form from the row.
        assert_eq!(isl.backend_kind, "index");
        assert_eq!(isl.backend_param.as_deref(), Some("https://libisl.sourceforge.io/"));
        let zlib = v.upstreams.iter().find(|u| u.name == "zlib").unwrap();
        assert!(zlib.regex.is_none(), "non-index row has no regex");
        assert!(zlib.track.is_none());
        assert_eq!(zlib.backend_kind, "github");
        assert_eq!(zlib.backend_param.as_deref(), Some("madler/zlib"));
    }

    fn planted(conn: &Connection, root: &Path, name: &str, version: &str, reason: Option<&str>) {
        let dir = root.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), format!("[recipe]\nname=\"{name}\"\nversion=\"{version}\"\nrelease=1\n")).unwrap();
        insert(conn, name, "watched", "github", Some("o/r"), None, reason, None, None, None, None, None);
        conn.execute("UPDATE upstreams SET recipe_dir = ?2 WHERE name = ?1", params![name, dir.display().to_string()])
            .unwrap();
    }

    // A topology under `root` whose `test` registry is `root` itself,
    // realized by a primary repo that has published each `(name, version)`.
    fn published(root: &Path, pins: &[(&str, &str)]) -> PathBuf {
        let topology = root.join("topology.toml");
        std::fs::write(
            &topology,
            format!(
                "[[registries]]\nname = \"test\"\nlocal_path = \"{}\"\n\n\
                 [[stage_repos]]\nname = \"Test\"\nroot = \"repos/Test\"\nrealizes = \"test\"\nprimary = true\n",
                root.display()
            ),
        )
        .unwrap();
        let pins: serde_json::Map<String, serde_json::Value> = pins
            .iter()
            .map(|(n, v)| (n.to_string(), serde_json::json!({"version": v, "release": 1})))
            .collect();
        let meta = root.join("repos/Test/metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("provisional_pins.json"), serde_json::json!({"pins": pins}).to_string()).unwrap();
        topology
    }

    #[test]
    fn check_track_runs_a_draft_against_the_row_and_its_pkgversion_reads() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        let topo = published(d.path(), &[("llvm", "21.1.8")]);
        let topo = Some(topo.as_path());
        planted(&conn, d.path(), "llvm", "21.1.8", None);
        planted(&conn, d.path(), "spirv", "21.1.11", None);
        planted(&conn, d.path(), "gone", "1.0", Some("auto-retired: recipe not in any registry"));
        conn.execute(
            "UPDATE upstreams SET last_seen = 'v23.1.2', available = '23.1.2' WHERE name = 'spirv'",
            [],
        )
        .unwrap();
        let path = db_file(d.path());

        let c = check_track(&path, topo, "spirv", "return v.major == pkgversion(\"llvm\").major").unwrap().unwrap();
        assert_eq!(c.error, None);
        assert_eq!(c.refs, vec![TrackRef { name: "llvm".into(), version: Some("21.1.8".into()), error: None }]);
        let verdicts: Vec<_> = c.samples.iter().map(|s| (s.label.as_str(), s.version.as_str(), s.on_track)).collect();
        assert_eq!(
            verdicts,
            vec![("current", "21.1.11", Some(true)), ("last seen", "v23.1.2", Some(false)), ("available", "23.1.2", Some(false))]
        );

        let c = check_track(&path, topo, "spirv", "return pkgversion('gone').major == 1 or pkgversion('nosuch')").unwrap().unwrap();
        assert_eq!(c.refs[0].error.as_deref(), Some("the recipe left every registry"));
        assert_eq!(c.refs[1].error.as_deref(), Some("no recipe of that name in any registry"));
        assert!(c.samples.iter().all(|s| s.on_track.is_none() && s.error.as_deref().unwrap().contains("left every registry")));

        let c = check_track(&path, topo, "spirv", "return v.major ==").unwrap().unwrap();
        assert!(c.error.is_some() && c.samples.is_empty());
        let c = check_track(&path, topo, "spirv", "return pkgversion(x).major == 1").unwrap().unwrap();
        assert!(c.error.unwrap().contains("literal recipe name"));
        assert_eq!(check_track(&path, topo, "nosuch", "return true").unwrap(), None);
    }

    #[test]
    fn set_track_refuses_a_non_literal_pkgversion() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        planted(&conn, d.path(), "spirv", "21.1.11", None);
        let e = set_track(&db_file(d.path()), "spirv", Some("return pkgversion(n).major == 1")).unwrap_err();
        assert!(e.contains("literal recipe name"), "{e}");
    }

    #[test]
    fn current_version_reads_recipe_toml() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("acl");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), "[recipe]\nname=\"acl\"\nversion=\"2.3.1\"\nrelease=1\n").unwrap();
        assert_eq!(current_version(&dir.display().to_string()), "2.3.1");
        assert_eq!(current_version("/nonexistent/x"), "-");
    }

    #[test]
    fn never_polled_watched_row_has_placeholder() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        insert(&conn, "gnupg", "watched", "anitya", Some("gnupg2"), Some("Fedora"), None, None, None, None, None, None);
        drop(conn);
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        let r = &v.upstreams[0];
        assert_eq!(r.outcome, "never polled");
        assert_eq!(r.current, "-");
        assert_eq!(r.backend, "anitya gnupg2 (Fedora)");
    }

    #[test]
    fn disable_then_assign_mutate_the_row() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        insert(&conn, "filesystem", "unwatchable", "none", None, None, None, None, None, None, None, None);
        drop(conn);
        let db_path = root.join("state/upstream-watcher/upstreams.db");

        assert!(disable_upstream(&db_path, "filesystem", "synthetic").unwrap());
        assert!(!disable_upstream(&db_path, "absent", "x").unwrap(), "unknown name -> false (404)");
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        assert_eq!(v.counts.disabled, 1);
        let fs = v.upstreams.iter().find(|u| u.name == "filesystem").unwrap();
        assert_eq!(fs.state, "disabled");
        assert_eq!(fs.disable_reason.as_deref(), Some("synthetic"));

        let assign = AssignBody {
            github: None,
            anitya: Some("filesystem".into()),
            index: None,
            distro: None,
            pattern: None,
            track: None,
        };
        assert!(assign_upstream(&db_path, "filesystem", &assign).unwrap());
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        let row = v.upstreams.iter().find(|u| u.name == "filesystem").unwrap();
        assert_eq!(row.backend, "anitya filesystem (Fedora)");

        // A re-assign without a distro (the web form sends none) keeps the
        // row's; it used to stamp Fedora over it.
        let debian = AssignBody { distro: Some("Debian".into()), ..assign.clone() };
        assert!(assign_upstream(&db_path, "filesystem", &debian).unwrap());
        assert!(assign_upstream(&db_path, "filesystem", &assign).unwrap());
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        let row = v.upstreams.iter().find(|u| u.name == "filesystem").unwrap();
        assert_eq!(row.backend, "anitya filesystem (Debian)");

        // An index without a pattern is accepted: the CLI leaves the
        // version_regex empty and reconcile derives it from the recipe, so
        // that is the normal shape of an index row. This used to be
        // rejected, which made every such row uneditable from the web.
        let no_pattern = AssignBody {
            github: None,
            anitya: None,
            index: Some("https://x/".into()),
            distro: None,
            pattern: None,
            track: None,
        };
        assert_eq!(assign_upstream(&db_path, "filesystem", &no_pattern), Ok(true));

        // Still rejected: an ambiguous body naming more than one backend.
        let two = AssignBody {
            github: Some("o/r".into()),
            anitya: Some("filesystem".into()),
            index: None,
            distro: None,
            pattern: None,
            track: None,
        };
        assert!(
            assign_upstream(&db_path, "filesystem", &two)
                .unwrap_err()
                .contains("exactly one")
        );
    }

    #[test]
    fn request_regenerate_sets_the_flag_and_404s_on_unknown() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        insert(&conn, "json-c", "watched", "anitya", Some("json-c"), None, None,
               Some("submitted"), Some(1), Some("0.19"), Some(1), Some("01TGT"));
        let db_path = root.join("state/upstream-watcher/upstreams.db");

        assert!(request_regenerate(&db_path, "json-c").unwrap());
        assert!(
            !request_regenerate(&db_path, "absent").unwrap(),
            "unknown name -> false (404)"
        );
        let flag: i64 = conn
            .query_row(
                "SELECT regenerate_requested FROM upstreams WHERE name = 'json-c'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(flag, 1);
    }

    #[test]
    fn request_regenerate_errs_without_a_db() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("state/upstream-watcher/upstreams.db");
        assert!(request_regenerate(&missing, "json-c").is_err());
    }

    #[test]
    fn events_newest_first_and_missing_table_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(db_file(root).parent().unwrap()).unwrap();
        let conn = Connection::open(db_file(root)).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        // A pre-0002 DB reads as empty history, not an error.
        assert!(load_upstream_events(root, "acl").unwrap().unwrap().events.is_empty());
        conn.execute_batch(SCHEMA2).unwrap();
        conn.execute("INSERT INTO upstream_events (name,at,outcome,detail) VALUES ('acl',100,'unchanged','')", []).unwrap();
        conn.execute("INSERT INTO upstream_events (name,at,outcome,detail) VALUES ('acl',200,'submitted','2.3.1 -> 2.3.2')", []).unwrap();
        drop(conn);
        let v = load_upstream_events(root, "acl").unwrap().unwrap();
        assert_eq!(v.events.len(), 2);
        assert_eq!(v.events[0].at, 200); // newest first
        assert_eq!(v.events[0].outcome, "submitted");
        assert!(load_upstream_events(root, "zlib").unwrap().unwrap().events.is_empty());
    }

    #[test]
    fn a_corrupt_watch_db_is_an_error_not_an_empty_timeline() {
        let d = tempfile::tempdir().unwrap();
        let db_path = d.path().join("state/upstream-watcher/upstreams.db");
        std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        std::fs::write(&db_path, vec![0x5au8; 4096]).unwrap();
        let err = load_upstream_events(d.path(), "acl").unwrap_err();
        assert!(err.contains("read events"), "{err}");
    }

    #[test]
    fn age_buckets_to_weeks() {
        assert_eq!(age(100 + 59, 100), "59s");
        assert_eq!(age(100 + 60, 100), "1m");
        assert_eq!(age(100 + 3600, 100), "1h");
        assert_eq!(age(100 + 86_400, 100), "1d");
        assert_eq!(age(100 + 604_800, 100), "1w");
        assert_eq!(age(100 + 3 * 604_800, 100), "3w");
    }

    #[test]
    fn now_unix_is_the_wall_clock() {
        assert!(now_unix() > 1_700_000_000);
    }

    #[test]
    fn a_param_without_an_extra_is_labelled_with_the_param() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        insert(&conn, "a", "watched", "github", Some("o/r"), None, None, None, None, None, None, None);
        insert(&conn, "b", "watched", "github", Some("o/r"), Some("tags"), None, None, None, None, None, None);
        insert(&conn, "c", "watched", "github", None, None, None, None, None, None, None, None);
        let rows = read_rows(&conn).unwrap();
        let label = |n: &str| backend_label(rows.iter().find(|r| r.name == n).unwrap());
        assert_eq!(label("a"), "github o/r");
        assert_eq!(label("b"), "github o/r (tags)");
        assert_eq!(label("c"), "github");
    }

    #[test]
    fn pkgversion_reads_the_published_pointer_not_the_recipe() {
        let d = tempfile::tempdir().unwrap();
        let conn = db(d.path());
        let topo = published(d.path(), &[("held", "2.0")]);
        let topo = Some(topo.as_path());
        planted(&conn, d.path(), "held", "3.0", Some("curator: held"));
        assert_eq!(published_version(&conn, "held", topo).unwrap(), "2.0");
        planted(&conn, d.path(), "fresh", "1.0", None);
        let e = published_version(&conn, "fresh", topo).unwrap_err();
        assert!(e.starts_with("not published in ") && e.ends_with("repos/Test"), "{e}");
        assert_eq!(
            published_version(&conn, "held", None).unwrap_err(),
            "no dispatcher topology to find its published repo"
        );
        let other = tempfile::tempdir().unwrap();
        let elsewhere = published(other.path(), &[("held", "2.0")]);
        assert_eq!(
            published_version(&conn, "held", Some(&elsewhere)).unwrap_err(),
            "its registry is not in the dispatcher topology"
        );
    }
}
