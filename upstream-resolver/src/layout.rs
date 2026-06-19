//! Workspace `data/` directory layout the resolver reads/writes.
//!
//! The resolver is stateless with respect to the design journal; the
//! only files it touches are the per-clone GPG key cache and the
//! append-only bootstrap fingerprint list, both anchored at the
//! workspace `data/` root (NOT under `data/designer/`).

use std::path::PathBuf;

/// Paths the resolver reads/writes, anchored at the workspace `data/`
/// directory.
#[derive(Debug, Clone)]
pub struct DataDirs {
    /// `data/`
    pub root: PathBuf,
    /// `data/upstream-keys-cache/` -- per-clone armored-key cache,
    /// keyed by uppercase fingerprint (`<FPR>.asc`).
    pub keys_cache: PathBuf,
    /// `data/upstream-keys-bootstrap.list` -- append-only list of
    /// `<FPR>  # <package>: <maintainer>` lines primed across clones.
    pub bootstrap_list: PathBuf,
    /// `data/state/` -- where the API socket lives by default.
    pub state: PathBuf,
}

impl DataDirs {
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let layout = deploy_env::Layout::new(&root);
        Self {
            // Resolver-specific files, not part of the shared deployment
            // layout -- they sit at the root by this crate's own choice.
            keys_cache: root.join("upstream-keys-cache"),
            bootstrap_list: root.join("upstream-keys-bootstrap.list"),
            // Shared deployment dirs come from deploy-env, so the socket
            // location stays in lockstep with every other api binary.
            state: layout.state(),
            root,
        }
    }

    /// Default Unix socket path for the HTTP API
    /// (`<root>/state/upstream-resolver-api.sock`, via deploy-env Layout).
    pub fn default_socket(&self) -> PathBuf {
        deploy_env::Layout::new(&self.root).socket("upstream-resolver-api")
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
    fn paths_anchor_at_root() {
        let dirs = DataDirs::at("/tmp/data-x");
        assert_eq!(dirs.root, Path::new("/tmp/data-x"));
        assert_eq!(
            dirs.keys_cache,
            Path::new("/tmp/data-x/upstream-keys-cache")
        );
        assert_eq!(
            dirs.bootstrap_list,
            Path::new("/tmp/data-x/upstream-keys-bootstrap.list")
        );
        assert_eq!(
            dirs.default_socket(),
            Path::new("/tmp/data-x/state/upstream-resolver-api.sock")
        );
    }

    #[test]
    fn cache_path_uses_fingerprint() {
        let dirs = DataDirs::at("/tmp/data-x");
        assert_eq!(
            cache_path_for(&dirs, "ABCD"),
            Path::new("/tmp/data-x/upstream-keys-cache/ABCD.asc")
        );
    }

    #[test]
    fn ensure_keys_cache_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("data"));
        ensure_keys_cache(&dirs).unwrap();
        ensure_keys_cache(&dirs).unwrap();
        assert!(dirs.keys_cache.is_dir());
    }
}
