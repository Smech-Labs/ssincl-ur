//! Backfill reconcile + the DB-row -> [`WatchEntry`] builder.
//!
//! Watch-by-default: [`reconcile`] scans the canonical recipe registry
//! and inserts a watch row for every recipe not already tracked, so a
//! newly promoted package is watched within one backfill interval with
//! no coupling to the promotion path. Inference (github.com url ->
//! GitHub; else Anitya by name; source-less -> `unwatchable`) is the
//! same `generate::infer` the old seeding generator used. Existing rows
//! are never disturbed -- their last_seen, monitoring trail, manual
//! overrides, and disable decisions survive every reconcile.
//!
//! [`watch_entry`] rebuilds the runtime poll spec from a watched row,
//! replacing the watch-config TOML parser's entry construction.

use std::path::Path;
use std::time::Duration;

use crate::config::{SourceKind, WatchConfig};
use crate::db::{Db, UpstreamRow, WatchState};
use crate::error::Error;
use crate::generate::{GenKind, infer};
use crate::track::Track;
use crate::watchfile::WatchEntry;

/// What one backfill pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Recipe directories scanned.
    pub scanned: usize,
    /// Names newly inserted this pass (already-tracked recipes are not
    /// listed -- they were left untouched).
    pub inserted: Vec<String>,
}

/// Scan `recipe_root` and upsert a watch row for every recipe absent
/// from `db`. `now` is an ISO-8601 stamp for the `added_at` column.
pub fn reconcile(db: &Db, recipe_root: &Path, now: &str) -> Result<ReconcileReport, Error> {
    let mut names = Vec::new();
    let dir = std::fs::read_dir(recipe_root).map_err(|source| Error::Read {
        path: recipe_root.to_path_buf(),
        source,
    })?;
    for entry in dir {
        let entry = entry.map_err(|source| Error::Read {
            path: recipe_root.to_path_buf(),
            source,
        })?;
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();

    let mut report = ReconcileReport {
        scanned: names.len(),
        inserted: Vec::new(),
    };
    for name in names {
        let recipe_dir = recipe_root.join(&name).display().to_string();
        let (state, backend, param, extra) = match infer(recipe_root, &name)? {
            GenKind::Github(repo) => (WatchState::Watched, "github", Some(repo), None),
            GenKind::Anitya { distro, package } => {
                (WatchState::Watched, "anitya", Some(package), distro)
            }
            GenKind::Index { url, pattern } => (WatchState::Watched, "index", Some(url), pattern),
            // infer never returns Excluded (that is overrides-only); a
            // source-less or unreadable recipe is unwatchable.
            GenKind::Skipped(_) | GenKind::Excluded => (WatchState::Unwatchable, "none", None, None),
        };
        let row = UpstreamRow::discovered(name.clone(), recipe_dir, state, backend, param, extra, now);
        if db.insert_if_absent(&row)? {
            report.inserted.push(name);
        }
    }
    Ok(report)
}

/// Service-wide defaults a per-row [`WatchEntry`] inherits when it sets
/// no override of its own.
#[derive(Debug, Clone)]
pub struct ServiceDefaults {
    /// Designer closure bumps are filed into.
    pub closure: String,
    /// Poll cadence when a row sets none.
    pub poll_interval: Duration,
    /// Working-dir root for staged candidates (the old `state_root`).
    pub work_root: std::path::PathBuf,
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
        "anitya" => SourceKind::ReleaseMonitoringOrg {
            distro: row.backend_extra.clone().unwrap_or_else(|| "Fedora".into()),
            package: param()?,
        },
        "index" => {
            let url = param()?;
            let pattern = row
                .backend_extra
                .clone()
                .ok_or_else(|| bad("index backend has no version_regex".into()))?;
            crate::index::compile(&pattern, &url).map_err(|e| bad(e.to_string()))?;
            SourceKind::FtpIndex {
                url,
                version_regex: pattern,
            }
        }
        other => return Err(bad(format!("unknown backend {other:?}"))),
    };
    let track = match &row.track {
        Some(t) => Some(Track::parse(t).map_err(|e| bad(e))?),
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
        closure: row.closure.clone().unwrap_or_else(|| defaults.closure.clone()),
        upstream_note: source_kind.provenance(),
        track,
        config: WatchConfig {
            source_kind,
            upstream_url,
            recipe_dir: std::path::PathBuf::from(&row.recipe_dir),
            state_root: defaults.work_root.clone(),
            poll_interval,
        },
        origin: "upstream-watcher".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn plant(root: &Path, name: &str, body: &str) {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("recipe.toml"), body).unwrap();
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
        dir
    }

    fn defaults() -> ServiceDefaults {
        ServiceDefaults {
            closure: "upstream-bumps".into(),
            poll_interval: Duration::from_secs(21600),
            work_root: std::path::PathBuf::from("/var/lib/uw"),
        }
    }

    #[test]
    fn reconcile_inserts_every_recipe_watch_by_default() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        let rep = reconcile(&db, reg.path(), "2026-06-17T00:00:00.000Z").unwrap();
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

    #[test]
    fn reconcile_is_idempotent_and_non_destructive() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, reg.path(), "2026-06-17T00:00:00.000Z").unwrap();
        // Operator curation: gnupg remapped to gnupg2 + disabled-then-set.
        db.set_backend("gnupg", "anitya", Some("gnupg2"), Some("Fedora"), Some("{int}.{even}"))
            .unwrap();
        db.set_last_seen("rhash", "1.4.6").unwrap();
        // filesystem made watchable by a curator.
        db.disable("filesystem", "synthetic, no upstream").unwrap();

        let rep = reconcile(&db, reg.path(), "2026-06-18T00:00:00.000Z").unwrap();
        assert!(rep.inserted.is_empty(), "rediscovery must not re-insert");
        // Curation survived the second pass untouched.
        let gnupg = db.get("gnupg").unwrap().unwrap();
        assert_eq!(gnupg.backend_param.as_deref(), Some("gnupg2"));
        assert_eq!(gnupg.track.as_deref(), Some("{int}.{even}"));
        assert_eq!(db.get("rhash").unwrap().unwrap().last_seen.as_deref(), Some("1.4.6"));
        assert_eq!(db.get("filesystem").unwrap().unwrap().state, WatchState::Disabled);
    }

    #[test]
    fn watch_entry_rebuilds_a_github_spec() {
        let reg = registry();
        let db = Db::open_in_memory().unwrap();
        reconcile(&db, reg.path(), "now").unwrap();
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
        db.set_backend("gnupg", "anitya", Some("gnupg2"), Some("Fedora"), Some("{int}.{even}"))
            .unwrap();
        let row = db.get("gnupg").unwrap().unwrap();
        let e = watch_entry(&row, &defaults()).unwrap();
        let track = e.track.as_ref().unwrap();
        assert!(track.matches("2.4.9"));
        assert!(!track.matches("2.5.20"));
        match &e.config.source_kind {
            SourceKind::ReleaseMonitoringOrg { distro, package } => {
                assert_eq!(distro, "Fedora");
                assert_eq!(package, "gnupg2");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn watch_entry_rejects_an_index_row_without_a_pattern() {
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
    }
}
