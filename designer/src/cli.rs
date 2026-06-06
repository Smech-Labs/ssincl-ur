//! Shared CLI-shim helpers for the three binaries.

/// The subtree the designer binaries own under the data root.
pub const DATA_SUFFIX: &str = "designer";

/// Resolve an omitted `<data-dir>` the way the systemd units do:
/// `$URLINUX_DATA_ROOT`, then `~/.config/urlinux/deploy.env`,
/// suffixed `/designer`. Returns `(dir, source)` so the caller can
/// log where the implied dir came from, or the error text to print.
pub fn implied_data_dir() -> Result<(String, String), String> {
    match deploy_env::resolve_data_dir(None, DATA_SUFFIX) {
        Ok(r) => Ok((r.path.display().to_string(), r.source.to_string())),
        Err(e) => Err(e.to_string()),
    }
}
