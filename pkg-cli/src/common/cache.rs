//! Where pkg keeps its caches. There are two, scoped differently on purpose.
//!
//! **Metadata** is per-user. `pkg check-update` must work for an unprivileged
//! operator, a desktop applet, and a user timer, so its cache follows `$HOME`.
//! A system timer running as root simply gets root's copy; the files are a few
//! KB and duplicating them costs nothing.
//!
//! **Staged blobs follow the state root**, not `$HOME`. They are written by
//! one invocation and read by another, and the two are routinely different
//! users: staging is something an operator does, applying is something root
//! does. Keying that cache on `$HOME` meant `pkg stage-update` wrote to
//! `~/.cache` while `sudo pkg upgrade` looked in `/root/.cache` -- sudo sets
//! HOME from the target user under the default `env_reset` -- so the staged
//! bytes were silently invisible and the upgrade re-fetched everything. The
//! cache has to be keyed on something both invocations already agree about,
//! and `--state-root` is exactly that: it identifies the system being
//! operated on, which is what the blobs are for.
//!
//! The consequence is that staging needs write access to the state root. That
//! is correct rather than unfortunate -- pre-loading bytes for a system
//! upgrade is a system operation, and the command that consumes them needs
//! the same privilege anyway.
//!
//! Neither cache is ever `/tmp`, which is frequently a small tmpfs; a staged
//! upgrade is measured in hundreds of MB.

use std::path::{Path, PathBuf};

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

/// Content-addressed payload blobs staged by `pkg stage-update`, for the
/// system rooted at `state_root`.
///
/// Follows the state root rather than `$HOME` so that whoever stages and
/// whoever applies land on the same directory. Under `/var/lib/urlinux`
/// rather than `/var/cache` because the binding that matters is to the state
/// being operated on: a second state root (a staged tree, a test, an image
/// being composed) must get its own blobs, not share one global cache.
pub fn blobs_dir(state_root: &Path) -> PathBuf {
    state_root.join("cache/blobs")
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
        });
        temp_env(&[("XDG_CACHE_HOME", None), ("HOME", Some("/home/u"))], || {
            assert_eq!(base(), PathBuf::from("/home/u/.cache/pkg"));
        });
        // An empty XDG_CACHE_HOME is unset, not a relative cache at "pkg".
        temp_env(&[("XDG_CACHE_HOME", Some("")), ("HOME", Some("/home/u"))], || {
            assert_eq!(base(), PathBuf::from("/home/u/.cache/pkg"));
        });
    }

    // Staged blobs must follow the state root, not the user: this is the
    // property that makes `stage-update` as an operator and `sudo upgrade`
    // agree on one directory.
    #[test]
    fn blobs_follow_the_state_root_not_the_environment() {
        let a = blobs_dir(Path::new("/var/lib/urlinux"));
        temp_env(&[("HOME", Some("/root")), ("XDG_CACHE_HOME", None)], || {
            assert_eq!(blobs_dir(Path::new("/var/lib/urlinux")), a);
        });
        temp_env(&[("HOME", Some("/home/u")), ("XDG_CACHE_HOME", Some("/xdg"))], || {
            assert_eq!(blobs_dir(Path::new("/var/lib/urlinux")), a);
        });
        assert_eq!(a, PathBuf::from("/var/lib/urlinux/cache/blobs"));
        // A different system gets different blobs.
        assert_ne!(blobs_dir(Path::new("/other/root")), a);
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
