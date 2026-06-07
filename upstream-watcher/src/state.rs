//! Tree-state metadata: last-seen upstream version for one upstream.
//!
//! State lives in the watched per-upstream directory at
//! `.upstream-watcher/state.toml`. The watcher reads it fresh per
//! poll and writes it back (atomic rename) only after a successful
//! designer handoff. No in-memory cache backs this file -- restart
//! idempotency depends on it being authoritative.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

const STATE_DIR: &str = ".upstream-watcher";
const STATE_FILE: &str = "state.toml";

/// Last-seen-version record for one watched upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeState {
    pub last_seen: String,
}

/// Path the state file lives at, inside `recipe_dir`.
pub fn state_path(recipe_dir: &Path) -> PathBuf {
    recipe_dir.join(STATE_DIR).join(STATE_FILE)
}

/// Load the state file for `recipe_dir`.
///
/// Returns `Ok(None)` when the file does not exist -- the natural
/// "never polled" case, distinct from a parse failure.
pub fn load(recipe_dir: &Path) -> Result<Option<TreeState>, Error> {
    let path = state_path(recipe_dir);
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

/// Persist `state` to the state file inside `recipe_dir`, replacing
/// any prior content. Atomic-rename via `repo_layout::atomic_write`
/// (tmp + fsync + rename + parent-dir fsync) -- readers never
/// observe a truncated state.toml.
pub fn store(recipe_dir: &Path, state: &TreeState) -> Result<(), Error> {
    let path = state_path(recipe_dir);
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
    fn load_returns_none_when_missing() {
        let dir = tempdir().unwrap();
        assert_eq!(load(dir.path()).unwrap(), None);
    }

    #[test]
    fn store_then_load_roundtrips() {
        let dir = tempdir().unwrap();
        let state = TreeState {
            last_seen: "1.2.3".into(),
        };
        store(dir.path(), &state).unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(state));
    }

    #[test]
    fn store_overwrites_prior_state() {
        let dir = tempdir().unwrap();
        store(
            dir.path(),
            &TreeState {
                last_seen: "1.0.0".into(),
            },
        )
        .unwrap();
        store(
            dir.path(),
            &TreeState {
                last_seen: "2.0.0".into(),
            },
        )
        .unwrap();
        assert_eq!(load(dir.path()).unwrap().unwrap().last_seen, "2.0.0");
    }

    #[test]
    fn store_uses_atomic_rename() {
        // After a successful store, nothing but state.toml remains
        // (no tmp sibling of any spelling).
        let dir = tempdir().unwrap();
        store(
            dir.path(),
            &TreeState {
                last_seen: "9.9".into(),
            },
        )
        .unwrap();
        let entries: Vec<String> = fs::read_dir(dir.path().join(STATE_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec![STATE_FILE.to_string()],
            "leftover files: {entries:?}"
        );
    }

    #[test]
    fn store_creates_state_dir_if_missing() {
        let dir = tempdir().unwrap();
        assert!(!dir.path().join(STATE_DIR).exists());
        store(
            dir.path(),
            &TreeState {
                last_seen: "0.1".into(),
            },
        )
        .unwrap();
        assert!(dir.path().join(STATE_DIR).is_dir());
    }

    #[test]
    fn load_rejects_empty_last_seen() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join(STATE_DIR);
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(state_dir.join(STATE_FILE), "last_seen = \"\"\n").unwrap();
        let err = load(dir.path()).unwrap_err();
        assert!(matches!(err, Error::StateLastSeenEmpty { .. }), "{err:?}");
    }

    #[test]
    fn store_rejects_empty_last_seen() {
        let dir = tempdir().unwrap();
        let err = store(
            dir.path(),
            &TreeState {
                last_seen: String::new(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::StateLastSeenEmpty { .. }), "{err:?}");
        // And no state.toml should have been created.
        assert!(!state_path(dir.path()).exists());
    }

    #[test]
    fn load_surfaces_parse_error() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join(STATE_DIR);
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(state_dir.join(STATE_FILE), "this isn't valid = = toml\n").unwrap();
        let err = load(dir.path()).unwrap_err();
        assert!(matches!(err, Error::Parse { .. }), "{err:?}");
    }

    #[test]
    fn state_path_is_under_state_dir() {
        let p = state_path(Path::new("/tmp/tree"));
        assert_eq!(p, Path::new("/tmp/tree/.upstream-watcher/state.toml"));
    }
}
