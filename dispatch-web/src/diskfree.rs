//! `GET /local/diskfree`: free / total space on the filesystem
//! backing the dispatch-web data dir. Surfaced in the header so an
//! operator can see at a glance when the builder host is running low
//! (the autobuilder fills `<data-dir>/state/work/` with per-job build
//! trees -- see dispatcher's builder GC).
//!
//! Local read, like the other `/local/*` endpoints: when dispatch-web
//! was launched without a data-dir the endpoint returns 404 and the
//! header indicator stays hidden.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

/// Axum state: the data-dir to stat. `None` (explicit-config startup,
/// no data tree) makes the endpoint 404.
#[derive(Clone, Default)]
pub struct LocalDiskFree {
    pub data_dir: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DiskFreeView {
    pub path: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Project `statvfs` for the filesystem containing `path`. Free space
/// is `f_bavail` (blocks available to an unprivileged caller, i.e.
/// excluding the root reserve) so the number matches what a build
/// running as the dispatcher user can actually use.
pub fn load_diskfree(path: &Path) -> Result<DiskFreeView, String> {
    let stat = statvfs(path)?;
    let frsize = stat.f_frsize;
    Ok(DiskFreeView {
        path: path.display().to_string(),
        free_bytes: usable_bytes(stat.f_bavail, frsize),
        total_bytes: usable_bytes(stat.f_blocks, frsize),
    })
}

fn usable_bytes(blocks: u64, frsize: u64) -> u64 {
    blocks * frsize
}

fn statvfs(path: &Path) -> Result<libc::statvfs, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| format!("data-dir path contains NUL: {e}"))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "statvfs {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(stat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_plausible_space_for_a_real_dir() {
        let d = tempfile::tempdir().unwrap();
        let v = load_diskfree(d.path()).unwrap();
        assert_eq!(v.path, d.path().display().to_string());
        assert!(v.total_bytes > 0, "total should be positive");
        assert!(v.free_bytes <= v.total_bytes, "free must not exceed total");
    }

    #[test]
    fn usable_bytes_multiplies_blocks_by_fragment_size() {
        assert_eq!(usable_bytes(3, 1024), 3072);
        assert_eq!(usable_bytes(0, 4096), 0);
    }

    #[test]
    fn errors_on_nonexistent_path() {
        let err = load_diskfree(Path::new("/nonexistent/dispatch-web-diskfree")).unwrap_err();
        assert!(err.contains("statvfs"), "got {err}");
    }
}
