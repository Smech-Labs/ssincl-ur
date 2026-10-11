//! Watcher state: last-seen upstream version per watched upstream.
//!
//! State lives in a watcher-owned state root, one file per watched
//! upstream at `<state_root>/<name>.toml` -- never inside the
//! watched recipe tree, which the watcher treats as read-only. The
//! watcher reads it fresh per poll and writes it back (atomic
//! rename) only after a successful designer handoff. No in-memory
//! cache backs this file -- restart idempotency depends on it being
//! authoritative.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// Last-seen-version record for one watched upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeState {
    pub last_seen: String,
}

/// The prior poll's recipe-behind-upstream signal, carried forward so
/// `behind_since` accrues and the designer `target` link survives past
/// the poll that submitted it.
#[derive(Debug, Clone, Default)]
pub struct PriorStatus {
    pub available: Option<String>,
    pub behind_since: Option<u64>,
    pub target: Option<String>,
    /// Canonical body hash the in-flight candidate was forked from
    /// (None when no candidate is in flight or the store does not track
    /// it). Drives staleness detection.
    pub base_recipe_hash: Option<String>,
    /// A curator's pending manual regenerate request.
    pub regenerate_requested: bool,
    /// Release the in-flight candidate was stamped with; a regenerate
    /// re-submits at `base_release + 1`.
    pub base_release: Option<u32>,
}

/// One poll's monitoring result to persist (the non-idempotency trail).
#[derive(Debug, Clone)]
pub struct StatusWrite<'a> {
    pub last_poll: u64,
    pub outcome: &'a str,
    pub detail: &'a str,
    pub flagged: bool,
    pub consecutive_failures: u32,
    pub available: Option<&'a str>,
    pub behind_since: Option<u64>,
    pub target: Option<&'a str>,
}

/// Did this poll outcome reach the upstream and determine a version?
///
/// True for every outcome except a hard `error` and the `rust-managed`
/// skip (an interior crate whose version comes from a consumer root, so
/// no upstream was ever contacted). Drives the `last_success` column:
/// a watched row whose last success is over 30 days old is a hard error
/// in the curation view, regardless of how recently it was polled.
pub fn is_successful_check(outcome: &str) -> bool {
    matches!(
        outcome,
        "unchanged" | "already-current" | "submitted" | "off-track" | "planned" | "plan-skipped"
    )
}

/// Pluggable watcher state: the idempotency-critical last-seen plus the
/// per-poll monitoring trail, behind one interface. [`FileStore`] backs
/// it with `<state_root>/<name>.toml` + `status/<name>.toml` (the one-
/// shot CLI); `db::DbStore` backs it with the watch DB (the service).
pub trait LastSeenStore {
    fn last_seen(&self, name: &str) -> Result<Option<String>, Error>;
    fn set_last_seen(&self, name: &str, last_seen: &str) -> Result<(), Error>;
    /// The prior poll's behind signal (empty when never polled).
    fn prior_status(&self, name: &str) -> PriorStatus;
    /// Persist this poll's monitoring result.
    fn write_status(&self, name: &str, w: &StatusWrite) -> Result<(), Error>;
    /// Record the fork point of a freshly submitted candidate: the
    /// canonical body hash it was forked from and the release it was
    /// stamped with. Stores that do not track regeneration no-op.
    fn record_candidate_base(
        &self,
        _name: &str,
        _hash: &str,
        _release: u32,
    ) -> Result<(), Error> {
        Ok(())
    }
    /// Clear a manual regenerate request once honored. Stores that do
    /// not track regeneration no-op.
    fn clear_regenerate_requested(&self, _name: &str) -> Result<(), Error> {
        Ok(())
    }
    /// Forget the fork point of a candidate that is no longer in review
    /// (promoted, abandoned, gone). Without this the recorded hash keeps
    /// diverging from the canonical body forever, and the row takes the
    /// regenerate branch on every tick instead of polling. Stores that
    /// do not track regeneration no-op.
    fn clear_candidate_base(&self, _name: &str) -> Result<(), Error> {
        Ok(())
    }
}

/// The file-backed [`LastSeenStore`] over a watcher state root.
pub struct FileStore<'a> {
    state_root: &'a Path,
}

impl<'a> FileStore<'a> {
    pub fn new(state_root: &'a Path) -> Self {
        Self { state_root }
    }
}

impl LastSeenStore for FileStore<'_> {
    fn last_seen(&self, name: &str) -> Result<Option<String>, Error> {
        Ok(load(self.state_root, name)?.map(|s| s.last_seen))
    }

    fn set_last_seen(&self, name: &str, last_seen: &str) -> Result<(), Error> {
        store(
            self.state_root,
            name,
            &TreeState {
                last_seen: last_seen.to_string(),
            },
        )
    }

    fn prior_status(&self, name: &str) -> PriorStatus {
        match crate::status::load(self.state_root, name) {
            Some(r) => PriorStatus {
                available: r.available,
                behind_since: r.behind_since,
                target: r.target,
                // The file-backed store (one-shot CLI) does not track
                // regeneration; the service uses the DB-backed store.
                base_recipe_hash: None,
                regenerate_requested: false,
                base_release: None,
            },
            None => PriorStatus::default(),
        }
    }

    fn write_status(&self, name: &str, w: &StatusWrite) -> Result<(), Error> {
        crate::status::write(
            self.state_root,
            &crate::status::StatusRecord {
                name: name.to_string(),
                last_poll: w.last_poll,
                outcome: w.outcome.to_string(),
                detail: w.detail.to_string(),
                flagged: w.flagged,
                consecutive_failures: w.consecutive_failures,
                available: w.available.map(str::to_string),
                behind_since: w.behind_since,
                target: w.target.map(str::to_string),
            },
        )
    }
}

/// Path the state file for the upstream `name` lives at, inside
/// `state_root`.
pub fn state_path(state_root: &Path, name: &str) -> PathBuf {
    state_root.join(format!("{name}.toml"))
}

/// The state root when `--state-root` is omitted: the deployment's
/// canonical `state/upstream-watcher`, so a hand-run `reconcile`/`watch`
/// lands exactly where dispatch-web reads and the systemd unit writes.
pub fn default_state_root() -> PathBuf {
    deploy_env::Layout::system().state().join("upstream-watcher")
}

/// Load the state file for the upstream `name`.
///
/// Returns `Ok(None)` when the file does not exist -- the natural
/// "never polled" case, distinct from a parse failure.
pub fn load(state_root: &Path, name: &str) -> Result<Option<TreeState>, Error> {
    let path = state_path(state_root, name);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(Error::Read { path, source }),
    };
    let state: TreeState = toml::from_str(&text).map_err(|source| Error::Parse {
        path: path.clone(),
        source,
    })?;
    if state.last_seen.is_empty() {
        return Err(Error::StateLastSeenEmpty { path });
    }
    Ok(Some(state))
}

/// Persist `state` for the upstream `name`, replacing any prior
/// content. Atomic-rename via `repo_layout::atomic_write` (tmp +
/// fsync + rename + parent-dir fsync) -- readers never observe a
/// truncated state file.
pub fn store(state_root: &Path, name: &str, state: &TreeState) -> Result<(), Error> {
    let path = state_path(state_root, name);
    if state.last_seen.is_empty() {
        return Err(Error::StateLastSeenEmpty { path });
    }
    let text = toml::to_string(state).map_err(|source| Error::Serialize { source })?;
    repo_layout::atomic_write(&path, text.as_bytes())
        .map_err(|source| Error::Write { path, source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn the_file_store_reads_back_the_lag_it_recorded() {
        let dir = tempdir().unwrap();
        let fs = FileStore::new(dir.path());
        assert_eq!(fs.prior_status("repo").available, None);
        let w = StatusWrite {
            last_poll: 100,
            outcome: "submitted",
            detail: "d",
            flagged: false,
            consecutive_failures: 0,
            available: Some("1.2.3"),
            behind_since: Some(90),
            target: Some("01TGT"),
        };
        fs.write_status("repo", &w).unwrap();
        let p = fs.prior_status("repo");
        assert_eq!(p.available.as_deref(), Some("1.2.3"));
        assert_eq!(p.behind_since, Some(90));
        assert_eq!(p.target.as_deref(), Some("01TGT"));
        assert_eq!(p.base_recipe_hash, None);
        assert!(!p.regenerate_requested);
    }

    #[test]
    fn load_returns_none_when_missing() {
        let dir = tempdir().unwrap();
        assert_eq!(load(dir.path(), "bash").unwrap(), None);
    }

    #[test]
    fn load_propagates_a_non_notfound_read_error() {
        // A directory sitting where the state file should be makes
        // read_to_string fail with IsADirectory (not NotFound); the
        // `e.kind() == NotFound` guard must NOT swallow it into Ok(None).
        let dir = tempdir().unwrap();
        std::fs::create_dir(state_path(dir.path(), "bash")).unwrap();
        assert!(load(dir.path(), "bash").is_err());
    }

    #[test]
    fn store_then_load_roundtrips() {
        let dir = tempdir().unwrap();
        let state = TreeState {
            last_seen: "1.2.3".into(),
        };
        store(dir.path(), "bash", &state).unwrap();
        assert_eq!(load(dir.path(), "bash").unwrap(), Some(state));
    }

    #[test]
    fn state_is_per_name() {
        let dir = tempdir().unwrap();
        store(
            dir.path(),
            "bash",
            &TreeState {
                last_seen: "5.3".into(),
            },
        )
        .unwrap();
        assert_eq!(load(dir.path(), "zlib").unwrap(), None);
    }

    #[test]
    fn store_overwrites_prior_state() {
        let dir = tempdir().unwrap();
        store(
            dir.path(),
            "bash",
            &TreeState {
                last_seen: "1.0.0".into(),
            },
        )
        .unwrap();
        store(
            dir.path(),
            "bash",
            &TreeState {
                last_seen: "2.0.0".into(),
            },
        )
        .unwrap();
        assert_eq!(
            load(dir.path(), "bash").unwrap().unwrap().last_seen,
            "2.0.0"
        );
    }

    #[test]
    fn store_uses_atomic_rename() {
        // After a successful store, nothing but <name>.toml remains
        // (no tmp sibling of any spelling).
        let dir = tempdir().unwrap();
        store(
            dir.path(),
            "bash",
            &TreeState {
                last_seen: "9.9".into(),
            },
        )
        .unwrap();
        let entries: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["bash.toml".to_string()],
            "leftover files: {entries:?}"
        );
    }

    #[test]
    fn store_creates_state_root_if_missing() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("state");
        assert!(!root.exists());
        store(
            &root,
            "bash",
            &TreeState {
                last_seen: "0.1".into(),
            },
        )
        .unwrap();
        assert!(root.is_dir());
    }

    #[test]
    fn load_rejects_empty_last_seen() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("bash.toml"), "last_seen = \"\"\n").unwrap();
        let err = load(dir.path(), "bash").unwrap_err();
        assert!(matches!(err, Error::StateLastSeenEmpty { .. }), "{err:?}");
    }

    #[test]
    fn store_rejects_empty_last_seen() {
        let dir = tempdir().unwrap();
        let err = store(
            dir.path(),
            "bash",
            &TreeState {
                last_seen: String::new(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::StateLastSeenEmpty { .. }), "{err:?}");
        // And no state file should have been created.
        assert!(!state_path(dir.path(), "bash").exists());
    }

    #[test]
    fn load_surfaces_parse_error() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("bash.toml"), "this isn't valid = = toml\n").unwrap();
        let err = load(dir.path(), "bash").unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn state_path_is_name_keyed_under_root() {
        let p = state_path(Path::new("/var/lib/uw"), "util-linux");
        assert_eq!(p, Path::new("/var/lib/uw/util-linux.toml"));
    }
}
