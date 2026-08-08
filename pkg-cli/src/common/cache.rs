//! Where pkg keeps its per-user caches.
//!
//! Deliberately per-user and never under `--state-root`: asking what is
//! current, and pre-downloading what an upgrade would install, are both
//! read-only questions an operator must be able to ask without being root.
//! A system timer running as root simply gets root's cache.
//!
//! Also deliberately never `/tmp`, which is frequently a small tmpfs -- a
//! staged upgrade is measured in hundreds of MB.

use std::path::PathBuf;

/// Disk-backed per-user base: `$XDG_CACHE_HOME/pkg`, else `~/.cache/pkg`,
/// else `$PWD/.pkg-cache`.
pub fn base() -> PathBuf {
    if let Ok(v) = std::env::var("XDG_CACHE_HOME") {
        if !v.is_empty() {
            return PathBuf::from(v).join("pkg");
        }
    }
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h).join(".cache/pkg");
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(".pkg-cache")
}

/// Verified TUF metadata (see `pkg_fetch_blob::MetadataCache`). Holding this
/// is what makes a cheap "did anything change?" possible at all.
pub fn metadata_dir() -> PathBuf {
    base().join("metadata")
}

/// Content-addressed payload blobs staged by `pkg stage-update`.
pub fn blobs_dir() -> PathBuf {
    base().join("blobs")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The cache must never land under the root-owned state root, or an
    // unprivileged check-update cannot write it.
    #[test]
    fn honors_xdg_then_home() {
        temp_env(&[("XDG_CACHE_HOME", Some("/xdg")), ("HOME", Some("/home/u"))], || {
            assert_eq!(base(), PathBuf::from("/xdg/pkg"));
            assert_eq!(metadata_dir(), PathBuf::from("/xdg/pkg/metadata"));
            assert_eq!(blobs_dir(), PathBuf::from("/xdg/pkg/blobs"));
        });
        temp_env(&[("XDG_CACHE_HOME", None), ("HOME", Some("/home/u"))], || {
            assert_eq!(base(), PathBuf::from("/home/u/.cache/pkg"));
        });
        // An empty XDG_CACHE_HOME is unset, not a relative cache at "pkg".
        temp_env(&[("XDG_CACHE_HOME", Some("")), ("HOME", Some("/home/u"))], || {
            assert_eq!(base(), PathBuf::from("/home/u/.cache/pkg"));
        });
    }

    /// Env is process-global; these tests are serialized by a mutex so a
    /// parallel test runner cannot interleave them.
    fn temp_env(vars: &[(&str, Option<&str>)], f: impl FnOnce()) {
        use std::sync::Mutex;
        static LOCK: Mutex<()> = Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(String, Option<String>)> =
            vars.iter().map(|(k, _)| ((*k).to_string(), std::env::var(k).ok())).collect();
        for (k, v) in vars {
            match v {
                Some(v) => unsafe { std::env::set_var(k, v) },
                None => unsafe { std::env::remove_var(k) },
            }
        }
        f();
        for (k, v) in saved {
            match v {
                Some(v) => unsafe { std::env::set_var(&k, v) },
                None => unsafe { std::env::remove_var(&k) },
            }
        }
    }
}
