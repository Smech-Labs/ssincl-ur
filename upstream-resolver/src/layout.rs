//! State directory layout the resolver reads/writes.
//!
//! The resolver is stateless with respect to the design journal; the
//! only files it touches are the GPG key cache and the append-only
//! bootstrap fingerprint list, both anchored at the deployment state
//! root (NOT under the designer's subtree).

use std::path::PathBuf;

use deploy_env::Layout;

/// Paths the resolver reads/writes, derived from the deployment layout.
#[derive(Debug, Clone)]
pub struct DataDirs {
    /// The deployment layout these paths came from.
    pub layout: Layout,
    /// `<state>/upstream-keys-cache/` -- armored-key cache, keyed by
    /// uppercase fingerprint (`<FPR>.asc`).
    pub keys_cache: PathBuf,
    /// `<state>/upstream-keys-bootstrap.list` -- append-only list of
    /// `<FPR>  # <package>: <maintainer>` lines.
    pub bootstrap_list: PathBuf,
    /// Daemon state dir.
    pub state: PathBuf,
}

impl DataDirs {
    pub fn new(layout: Layout) -> Self {
        Self {
            // Resolver-specific files, not part of the shared deployment
            // layout -- they sit at the state root by this crate's choice.
            keys_cache: layout.statedir().join("upstream-keys-cache"),
            bootstrap_list: layout.statedir().join("upstream-keys-bootstrap.list"),
            state: layout.state(),
            layout,
        }
    }

    /// This crate's own config file, alongside the operator's other config.
    pub fn config_file(&self) -> PathBuf {
        self.layout.config_file("upstream-resolver.toml")
    }

    /// Default Unix socket path for the HTTP API.
    pub fn default_socket(&self) -> PathBuf {
        self.layout.socket("upstream-resolver-api")
    }
}

/// Create the key-cache directory if missing. The bootstrap list and
/// socket directory are created lazily by their writers.
pub fn ensure_keys_cache(dirs: &DataDirs) -> std::io::Result<()> {
    if !dirs.keys_cache.exists() {
        std::fs::create_dir_all(&dirs.keys_cache)?;
    }
    Ok(())
}

/// Path of the cached armored key for `fingerprint` (already
/// normalized to uppercase hex, no spaces).
pub fn cache_path_for(dirs: &DataDirs, fingerprint: &str) -> PathBuf {
    dirs.keys_cache.join(format!("{fingerprint}.asc"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn paths_anchor_at_the_state_root() {
        let dirs = DataDirs::new(Layout::system());
        assert_eq!(
            dirs.keys_cache,
            Path::new("/var/lib/dispatcher/upstream-keys-cache")
        );
        assert_eq!(
            dirs.bootstrap_list,
            Path::new("/var/lib/dispatcher/upstream-keys-bootstrap.list")
        );
        assert_eq!(
            dirs.config_file(),
            Path::new("/etc/dispatcher/upstream-resolver.toml")
        );
        assert_eq!(
            dirs.default_socket(),
            Path::new("/run/dispatcher/upstream-resolver-api.sock")
        );
    }

    #[test]
    fn a_test_prefix_reroots_every_resolver_path() {
        let dirs = DataDirs::new(Layout::under("/stage"));
        assert_eq!(
            dirs.keys_cache,
            Path::new("/stage/var/lib/dispatcher/upstream-keys-cache")
        );
        assert_eq!(
            dirs.default_socket(),
            Path::new("/stage/run/dispatcher/upstream-resolver-api.sock")
        );
    }

    #[test]
    fn cache_path_uses_fingerprint() {
        let dirs = DataDirs::new(Layout::system());
        assert_eq!(
            cache_path_for(&dirs, "ABCD"),
            Path::new("/var/lib/dispatcher/upstream-keys-cache/ABCD.asc")
        );
    }

    #[test]
    fn ensure_keys_cache_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::new(Layout::under(tmp.path()));
        ensure_keys_cache(&dirs).unwrap();
        ensure_keys_cache(&dirs).unwrap();
        assert!(dirs.keys_cache.is_dir());
    }
}
