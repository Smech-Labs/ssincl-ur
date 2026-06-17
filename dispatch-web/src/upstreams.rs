//! `GET /local/upstreams`: the upstream-watcher health + coverage
//! view. Reads the watcher's canonical watch-config
//! (`<data-dir>/config/upstream-watch.toml`), the per-upstream status
//! records the watch scheduler writes, and the registry coverage
//! diff, and projects them into one wire shape for the SPA.
//!
//! Self-contained on purpose: like the local-designer endpoint reads
//! the journal schema directly rather than depending on the (unstable)
//! designer crate, this reads the watch-config / status TOML shapes
//! with minimal local structs rather than pulling upstream-watcher's
//! whole dependency tree (ureq/regex/mcp-stdio) into the web build.
//! The shapes are small and reviewable against
//! upstream-watcher/src/{watchfile,status,generate}.rs.
//!
//! Local read, like the other `/local/*` endpoints: launched without
//! a data-dir, or with no watch-config present, returns 404.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Axum state: the data-dir holding `config/upstream-watch.toml`.
#[derive(Clone, Default)]
pub struct LocalUpstreams {
    pub data_dir: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamsView {
    pub config_path: String,
    pub upstreams: Vec<UpstreamRow>,
    pub coverage: Option<CoverageView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamRow {
    pub name: String,
    /// e.g. `github rhash/RHash`, `anitya gnupg2`, `index <url>`.
    pub backend: String,
    /// Last poll outcome, or `never polled`.
    pub outcome: String,
    pub detail: String,
    /// Humanized age of the last poll (`3h`, `5m`), or `-`.
    pub age: String,
    pub failures: u32,
    pub flagged: bool,
    /// A newer upstream version the canonical recipe has not adopted
    /// yet (a submitted-but-unpromoted bump), or `None` when caught up.
    /// The actionable headline -- what release is waiting.
    pub available: Option<String>,
    /// Humanized age of `available` (`3w`, `5d`): how long the recipe
    /// has lagged that release. `None` when caught up.
    pub behind_age: Option<String>,
    /// The designer target the waiting bump lives on, for a direct link
    /// from the row. `None` when caught up (or the submit predates the
    /// status file).
    pub target: Option<String>,
    /// Sort key only (not serialized): unix seconds the lag began, or
    /// `u64::MAX` when not behind, so caught-up rows fall after.
    #[serde(skip)]
    behind_since: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CoverageView {
    pub watched: usize,
    pub drift: Vec<String>,
    pub excluded: Vec<String>,
    pub unwatchable: Vec<String>,
}

// --- minimal mirrors of the watcher's on-disk shapes ---

#[derive(Deserialize)]
struct WatchConfig {
    state_root: Option<PathBuf>,
    recipe_root: Option<PathBuf>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    upstream: Vec<RawUpstream>,
}

#[derive(Deserialize)]
struct RawUpstream {
    name: String,
    github: Option<String>,
    anitya: Option<String>,
    index: Option<String>,
}

#[derive(Deserialize)]
struct StatusRecord {
    name: String,
    last_poll: u64,
    outcome: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    flagged: bool,
    #[serde(default)]
    consecutive_failures: u32,
    #[serde(default)]
    available: Option<String>,
    #[serde(default)]
    behind_since: Option<u64>,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct RecipeDoc {
    #[serde(default, rename = "source")]
    sources: Vec<RecipeSource>,
}

#[derive(Deserialize)]
struct RecipeSource {
    url: Option<String>,
}

/// Resolve and project the upstreams view under `data_dir`. `now` is
/// unix seconds (injected for testability).
pub fn load_upstreams(data_dir: &Path, now: u64) -> Result<Option<UpstreamsView>, String> {
    let config_path = data_dir.join("config/upstream-watch.toml");
    let text = match std::fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", config_path.display())),
    };
    let cfg: WatchConfig = toml::from_str(&text)
        .map_err(|e| format!("parse {}: {e}", config_path.display()))?;

    let state_root = cfg.state_root.clone().or_else(default_state_root);
    let status = state_root
        .as_deref()
        .map(load_status)
        .unwrap_or_default();

    let watched: BTreeSet<&str> = cfg.upstream.iter().map(|u| u.name.as_str()).collect();
    let mut upstreams: Vec<UpstreamRow> = cfg
        .upstream
        .iter()
        .map(|u| {
            let st = status.iter().find(|s| s.name == u.name);
            let available = st.and_then(|s| s.available.clone());
            let behind_since_unix = st.and_then(|s| s.behind_since);
            UpstreamRow {
                name: u.name.clone(),
                backend: backend_label(u),
                outcome: st.map(|s| s.outcome.clone()).unwrap_or_else(|| "never polled".into()),
                detail: st.map(|s| s.detail.clone()).unwrap_or_default(),
                age: st.map(|s| age(now, s.last_poll)).unwrap_or_else(|| "-".into()),
                failures: st.map(|s| s.consecutive_failures).unwrap_or(0),
                flagged: st.map(|s| s.flagged).unwrap_or(false),
                behind_age: behind_since_unix.map(|t| age(now, t)),
                target: st.and_then(|s| s.target.clone()),
                available,
                behind_since: behind_since_unix.unwrap_or(u64::MAX),
            }
        })
        .collect();
    // Bubble the actionable up: recipes lagging a release first
    // (longest-waiting first), then erroring, then off-track, then the
    // healthy remainder by name. A fresh "last polled" must not bury a
    // release that has been waiting weeks.
    upstreams.sort_by(|a, b| {
        row_rank(a)
            .cmp(&row_rank(b))
            .then(a.behind_since.cmp(&b.behind_since))
            .then(a.name.cmp(&b.name))
    });

    let coverage = cfg
        .recipe_root
        .as_deref()
        .map(|root| coverage(root, &watched, &cfg.exclude));

    Ok(Some(UpstreamsView {
        config_path: config_path.display().to_string(),
        upstreams,
        coverage,
    }))
}

/// Actionability rank for the upstreams table -- lower sorts higher.
/// A waiting release outranks a poll error outranks an off-track
/// observation outranks a flagged-but-handled bump outranks the
/// healthy steady state.
fn row_rank(r: &UpstreamRow) -> u8 {
    if r.available.is_some() {
        0
    } else if r.outcome == "error" {
        1
    } else if r.outcome == "off-track" {
        2
    } else if r.flagged {
        3
    } else {
        4
    }
}

fn backend_label(u: &RawUpstream) -> String {
    if let Some(repo) = &u.github {
        format!("github {repo}")
    } else if let Some(pkg) = &u.anitya {
        format!("anitya {pkg}")
    } else if let Some(url) = &u.index {
        format!("index {url}")
    } else {
        "?".into()
    }
}

fn load_status(state_root: &Path) -> Vec<StatusRecord> {
    let dir = state_root.join("status");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(rec) = toml::from_str::<StatusRecord>(&text) {
                out.push(rec);
            }
        }
    }
    out
}

fn coverage(recipe_root: &Path, watched: &BTreeSet<&str>, exclude: &[String]) -> CoverageView {
    let excluded_set: BTreeSet<&str> = exclude.iter().map(String::as_str).collect();
    let mut cov = CoverageView {
        watched: 0,
        drift: Vec::new(),
        excluded: Vec::new(),
        unwatchable: Vec::new(),
    };
    let Ok(entries) = std::fs::read_dir(recipe_root) else {
        return cov;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if watched.contains(name.as_str()) {
            cov.watched += 1;
            continue;
        }
        if excluded_set.contains(name.as_str()) {
            cov.excluded.push(name);
            continue;
        }
        if recipe_has_source(&entry.path()) {
            cov.drift.push(name);
        } else {
            cov.unwatchable.push(name);
        }
    }
    cov.drift.sort();
    cov.excluded.sort();
    cov.unwatchable.sort();
    cov
}

fn recipe_has_source(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("recipe.toml"))
        .ok()
        .and_then(|t| toml::from_str::<RecipeDoc>(&t).ok())
        .map(|d| d.sources.iter().any(|s| s.url.is_some()))
        .unwrap_or(false)
}

/// `$XDG_STATE_HOME/upstream-watcher` else
/// `~/.local/state/upstream-watcher` -- mirrors the watcher's default
/// so a config that omits `state_root` still finds the status dir.
fn default_state_root() -> Option<PathBuf> {
    state_root_from_env(
        std::env::var("XDG_STATE_HOME").ok(),
        std::env::var("HOME").ok(),
    )
}

fn state_root_from_env(xdg: Option<String>, home: Option<String>) -> Option<PathBuf> {
    if let Some(xdg) = xdg {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("upstream-watcher"));
        }
    }
    home.filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local/state/upstream-watcher"))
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
    use std::fs;

    fn write(p: &Path, body: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    #[test]
    fn missing_config_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_upstreams(d.path(), 1000).unwrap(), None);
    }

    #[test]
    fn projects_upstreams_status_and_coverage() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        // registry: a watched recipe, a drifter, an excluded one, a synthetic.
        write(&root.join("recipes/rhash/recipe.toml"), "[[source]]\nurl = \"https://github.com/rhash/RHash/x.tar.gz\"\n");
        write(&root.join("recipes/drifter/recipe.toml"), "[[source]]\nurl = \"https://x/d.tar.gz\"\n");
        write(&root.join("recipes/zlib/recipe.toml"), "[[source]]\nurl = \"https://zlib.net/z.tar.gz\"\n");
        write(&root.join("recipes/filesystem/recipe.toml"), "[recipe]\nname = \"filesystem\"\n");
        // watch-config
        write(
            &root.join("config/upstream-watch.toml"),
            &format!(
                "state_root = \"{0}/state\"\nrecipe_root = \"{0}/recipes\"\nexclude = [\"zlib\"]\n\n[[upstream]]\nname = \"rhash\"\ngithub = \"rhash/RHash\"\n",
                root.display()
            ),
        );
        // a status record for rhash
        write(
            &root.join("state/status/rhash.toml"),
            "name = \"rhash\"\nlast_poll = 940\noutcome = \"submitted\"\ndetail = \"1.4.5 -> 1.4.6\"\nflagged = true\nconsecutive_failures = 0\n",
        );

        let v = load_upstreams(root, 1000).unwrap().unwrap();
        assert_eq!(v.upstreams.len(), 1);
        let r = &v.upstreams[0];
        assert_eq!(r.name, "rhash");
        assert_eq!(r.backend, "github rhash/RHash");
        assert_eq!(r.outcome, "submitted");
        assert_eq!(r.age, "1m"); // 1000 - 940 = 60s
        assert!(r.flagged);

        let cov = v.coverage.unwrap();
        assert_eq!(cov.watched, 1);
        assert_eq!(cov.drift, vec!["drifter"]);
        assert_eq!(cov.excluded, vec!["zlib"]);
        assert_eq!(cov.unwatchable, vec!["filesystem"]);
    }

    #[test]
    fn behind_upstreams_bubble_to_the_top_with_age() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        // Three watched upstreams; only `acl` lags a release.
        write(
            &root.join("config/upstream-watch.toml"),
            &format!(
                "state_root = \"{0}/state\"\n\n[[upstream]]\nname = \"zlib\"\ngithub = \"madler/zlib\"\n\n[[upstream]]\nname = \"acl\"\nanitya = \"acl\"\n\n[[upstream]]\nname = \"bash\"\nanitya = \"bash\"\n",
                root.display()
            ),
        );
        // zlib + bash healthy; acl behind 3 weeks (now 2_000_000 -
        // behind_since 2_000_000 - 3*604800).
        write(
            &root.join("state/status/zlib.toml"),
            "name = \"zlib\"\nlast_poll = 1999900\noutcome = \"unchanged\"\n",
        );
        write(
            &root.join("state/status/bash.toml"),
            "name = \"bash\"\nlast_poll = 1999000\noutcome = \"unchanged\"\n",
        );
        write(
            &root.join("state/status/acl.toml"),
            "name = \"acl\"\nlast_poll = 1999950\noutcome = \"submitted\"\ndetail = \"2.3.1 -> 2.3.2\"\navailable = \"2.3.2\"\nbehind_since = 185600\ntarget = \"01TGTACL\"\n",
        );
        let v = load_upstreams(root, 2_000_000).unwrap().unwrap();
        // acl sorts first despite a stale-looking submit; zlib/bash by name.
        assert_eq!(
            v.upstreams.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["acl", "bash", "zlib"]
        );
        let acl = &v.upstreams[0];
        assert_eq!(acl.available.as_deref(), Some("2.3.2"));
        assert_eq!(acl.behind_age.as_deref(), Some("3w"));
        assert_eq!(acl.target.as_deref(), Some("01TGTACL"));
        assert!(v.upstreams[1].available.is_none());
        assert!(v.upstreams[1].target.is_none());
    }

    #[test]
    fn never_polled_upstream_has_placeholder_row() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        write(
            &root.join("config/upstream-watch.toml"),
            "[[upstream]]\nname = \"gnupg\"\nanitya = \"gnupg2\"\n",
        );
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        assert_eq!(v.upstreams[0].outcome, "never polled");
        assert_eq!(v.upstreams[0].backend, "anitya gnupg2");
        assert_eq!(v.upstreams[0].age, "-");
        assert!(v.coverage.is_none()); // no recipe_root
    }

    #[test]
    fn unreadable_config_is_an_error_not_none() {
        let d = tempfile::tempdir().unwrap();
        // A directory at the config path makes read_to_string fail with
        // a kind other than NotFound, which must surface as Err.
        fs::create_dir_all(d.path().join("config/upstream-watch.toml")).unwrap();
        assert!(load_upstreams(d.path(), 1000).is_err());
    }

    #[test]
    fn age_buckets_by_second_minute_hour_day() {
        assert_eq!(age(100, 100), "0s");
        assert_eq!(age(159, 100), "59s");
        assert_eq!(age(160, 100), "1m");
        assert_eq!(age(100 + 3599, 100), "59m");
        assert_eq!(age(100 + 3600, 100), "1h");
        assert_eq!(age(100 + 86_399, 100), "23h");
        assert_eq!(age(100 + 86_400, 100), "1d");
        assert_eq!(age(100 + 604_799, 100), "6d");
        assert_eq!(age(100 + 604_800, 100), "1w");
        assert_eq!(age(100 + 3 * 604_800, 100), "3w");
    }

    #[test]
    fn age_saturates_when_then_is_in_the_future() {
        assert_eq!(age(100, 500), "0s");
    }

    #[test]
    fn now_unix_is_a_recent_timestamp() {
        assert!(now_unix() > 1_700_000_000);
    }

    #[test]
    fn state_root_prefers_xdg_then_home() {
        assert_eq!(
            state_root_from_env(Some("/x/state".into()), Some("/home/u".into())),
            Some(PathBuf::from("/x/state/upstream-watcher"))
        );
        assert_eq!(
            state_root_from_env(None, Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.local/state/upstream-watcher"))
        );
        // Empty values are ignored, not treated as a root.
        assert_eq!(
            state_root_from_env(Some(String::new()), Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.local/state/upstream-watcher"))
        );
        assert_eq!(state_root_from_env(None, Some(String::new())), None);
        assert_eq!(state_root_from_env(None, None), None);
    }

    #[test]
    fn default_state_root_resolves_a_named_path_from_ambient_env() {
        if std::env::var_os("HOME").is_none() && std::env::var_os("XDG_STATE_HOME").is_none() {
            return; // no ambient env to resolve against
        }
        let p = default_state_root().expect("a state root from ambient env");
        assert!(p.ends_with("upstream-watcher"), "got {p:?}");
    }
}
