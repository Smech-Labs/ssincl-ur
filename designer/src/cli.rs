//! Shared CLI-shim helpers for the three binaries.

/// The subtree the designer binaries own under the data root.
pub const DATA_SUFFIX: &str = "designer";

/// Resolve the designer data dir from a `<data-root>` argument.
///
/// The argument is the data ROOT (`/data`), never the component
/// subdir: `/designer` is appended here, the same way an omitted
/// argument resolves via `$URLINUX_DATA_ROOT` / deploy.env and gets
/// the suffix. So `Some("/data")` and `None` (with the env set) both
/// yield `/data/designer` -- the operator never types `/designer`.
/// Passing the already-suffixed `/data/designer` is a hard error
/// (deploy_env::resolve_component). Returns `(dir, source)` for
/// logging, or the error text to print.
pub fn resolve_data_dir(explicit_root: Option<String>) -> Result<(String, String), String> {
    match deploy_env::resolve_component(explicit_root.map(std::path::PathBuf::from), DATA_SUFFIX) {
        Ok(r) => Ok((r.path.display().to_string(), r.source.to_string())),
        Err(e) => Err(e.to_string()),
    }
}

/// The fully-implied form (no argument). Thin wrapper over
/// [`resolve_data_dir`] for call sites that never take a positional.
pub fn implied_data_dir() -> Result<(String, String), String> {
    resolve_data_dir(None)
}
