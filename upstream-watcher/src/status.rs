//! Per-upstream observability records: what the last poll did, so a
//! `status` view can answer "when was each upstream last checked,
//! which are erroring, which are off-track or flagged" without
//! tailing the journal.
//!
//! Distinct from [`crate::state`]: that holds the idempotency-
//! critical `last_seen` (written only when it advances); this holds
//! the monitoring trail (written after EVERY poll, including
//! unchanged and error). One `<state_root>/status/<name>.toml` per
//! upstream, atomic-rename like everything else. Best-effort -- a
//! status-write failure never fails a poll.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// What the last poll of one upstream did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRecord {
    pub name: String,
    /// Wall-clock of the last poll, unix seconds.
    pub last_poll: u64,
    /// `unchanged` | `off-track` | `already-current` | `downgrade` |
    /// `submitted` | `error`.
    pub outcome: String,
    /// Human one-liner: the version transition, target id + flag, or
    /// the error message.
    pub detail: String,
    /// A branch-anomaly flag fired on this poll.
    #[serde(default)]
    pub flagged: bool,
    /// Consecutive failures (drives backoff); 0 when healthy.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// When the canonical recipe lags upstream: the newer version
    /// `last_seen` advanced to (a submitted bump) that the recipe has
    /// not adopted yet. `None` once the recipe catches up. This is the
    /// actionable signal -- a release waiting on review/promotion --
    /// distinct from `last_poll`, which only says when we last looked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<String>,
    /// Unix seconds the `available` lag was first observed; carried
    /// across polls while the lagging version is unchanged, so its age
    /// measures how long the release has waited, not since the last poll.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_since: Option<u64>,
    /// The designer target the `available` bump was submitted to,
    /// captured at submit time and carried across polls -- the link a
    /// reviewer follows to act on the waiting release. `None` when
    /// caught up, or when the submit predates this status file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Seconds since the unix epoch, now. Saturates to 0 before 1970
/// (clock skew) rather than panicking.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn status_dir(state_root: &Path) -> PathBuf {
    state_root.join("status")
}

/// Path the status record for `name` lives at.
pub fn status_path(state_root: &Path, name: &str) -> PathBuf {
    status_dir(state_root).join(format!("{name}.toml"))
}

/// Write `rec` for its upstream (atomic rename; creates `status/`).
pub fn write(state_root: &Path, rec: &StatusRecord) -> Result<(), Error> {
    let path = status_path(state_root, &rec.name);
    let text = toml::to_string(rec).map_err(|source| Error::Serialize { source })?;
    repo_layout::atomic_write(&path, text.as_bytes()).map_err(|source| Error::Write { path, source })
}

/// Load one upstream's status record, or `None` if it was never
/// polled (or the file is unreadable -- best-effort, like
/// [`load_all`]). Used to carry `behind_since` forward across polls.
pub fn load(state_root: &Path, name: &str) -> Option<StatusRecord> {
    let text = std::fs::read_to_string(status_path(state_root, name)).ok()?;
    toml::from_str(&text).ok()
}

/// Load every status record under `state_root`, sorted by name. A
/// missing `status/` dir is the never-run case -> empty, not an
/// error.
pub fn load_all(state_root: &Path) -> Result<Vec<StatusRecord>, Error> {
    let dir = status_dir(state_root);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(Error::Read { path: dir, source }),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|source| Error::Read {
                path: dir.clone(),
                source,
            })?
            .path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let rec: StatusRecord = toml::from_str(&text).map_err(|source| Error::Parse {
            path: path.clone(),
            source,
        })?;
        out.push(rec);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn rec(name: &str, outcome: &str) -> StatusRecord {
        StatusRecord {
            name: name.into(),
            last_poll: 1_700_000_000,
            outcome: outcome.into(),
            detail: "d".into(),
            flagged: false,
            consecutive_failures: 0,
            available: None,
            behind_since: None,
            target: None,
        }
    }

    #[test]
    fn write_then_load_roundtrips_sorted() {
        let dir = tempdir().unwrap();
        write(dir.path(), &rec("zlib", "unchanged")).unwrap();
        write(dir.path(), &rec("acl", "submitted")).unwrap();
        let all = load_all(dir.path()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "acl");
        assert_eq!(all[1].name, "zlib");
    }

    #[test]
    fn behind_fields_roundtrip_and_single_load() {
        let dir = tempdir().unwrap();
        let mut r = rec("acl", "submitted");
        r.available = Some("2.3.2".into());
        r.behind_since = Some(1_700_000_500);
        write(dir.path(), &r).unwrap();
        let got = load(dir.path(), "acl").unwrap();
        assert_eq!(got.available.as_deref(), Some("2.3.2"));
        assert_eq!(got.behind_since, Some(1_700_000_500));
        // A caught-up record omits both keys from the file entirely.
        write(dir.path(), &rec("zlib", "unchanged")).unwrap();
        let text = std::fs::read_to_string(status_path(dir.path(), "zlib")).unwrap();
        assert!(!text.contains("available"), "{text}");
        assert!(!text.contains("behind_since"), "{text}");
        assert!(load(dir.path(), "never-polled").is_none());
    }

    #[test]
    fn load_all_skips_non_toml_and_surfaces_a_corrupt_record() {
        let dir = tempdir().unwrap();
        let sd = status_dir(dir.path());
        std::fs::create_dir_all(&sd).unwrap();
        std::fs::write(sd.join("notes.txt"), "ignored").unwrap();
        assert!(load_all(dir.path()).unwrap().is_empty());
        std::fs::write(sd.join("bad.toml"), "name = ").unwrap();
        let err = load_all(dir.path()).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
        std::fs::remove_file(sd.join("bad.toml")).unwrap();
        std::fs::create_dir(sd.join("dir.toml")).unwrap();
        let err = load_all(dir.path()).unwrap_err();
        assert!(matches!(err, Error::Read { .. }), "{err:?}");
    }

    #[test]
    fn load_all_is_empty_before_any_poll() {
        let dir = tempdir().unwrap();
        assert!(load_all(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn now_unix_is_a_recent_timestamp() {
        // A constant stub (0 or 1) makes every age computation absurd;
        // pin it to something well past 2023.
        assert!(now_unix() > 1_700_000_000);
    }

    #[test]
    fn load_all_propagates_a_non_notfound_read_dir_error() {
        // A plain file where the status/ dir should be makes read_dir
        // fail with NotADirectory (not NotFound); the guard must not
        // swallow it into Ok(empty).
        let dir = tempdir().unwrap();
        std::fs::write(status_dir(dir.path()), "i am a file").unwrap();
        assert!(load_all(dir.path()).is_err());
    }

    #[test]
    fn write_creates_the_status_dir_and_uses_atomic_rename() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("state");
        write(&root, &rec("acl", "unchanged")).unwrap();
        assert!(root.join("status").is_dir());
        let entries: Vec<String> = std::fs::read_dir(root.join("status"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["acl.toml".to_string()]);
    }

    #[test]
    fn write_overwrites_prior_record() {
        let dir = tempdir().unwrap();
        write(dir.path(), &rec("acl", "unchanged")).unwrap();
        let mut updated = rec("acl", "submitted");
        updated.flagged = true;
        write(dir.path(), &updated).unwrap();
        let all = load_all(dir.path()).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].outcome, "submitted");
        assert!(all[0].flagged);
    }
}
