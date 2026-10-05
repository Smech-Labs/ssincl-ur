//! `GET /local/diskfree`: free / total space on the filesystems backing
//! the dispatch-web data dir and the dispatcher cache dir. Surfaced in the
//! header so an operator can see at a glance when the builder host is
//! running low. The cache is usually its own volume and is the one builds
//! fill (`work/`, `scratch-repos/`), so the top-level figures are the
//! tighter of the two and `volumes` lists each.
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
    /// Skipped when it cannot be stat'd: a dev node may have no cache dir.
    pub cache_dir: Option<Arc<PathBuf>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Volume {
    pub path: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DiskFreeView {
    pub path: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub volumes: Vec<Volume>,
}

/// The data dir must stat; each extra dir is reported when it does and is on
/// a filesystem not already listed. The top level is the volume with the
/// smallest free fraction.
pub fn load_volumes(data_dir: &Path, extra: &[&Path]) -> Result<DiskFreeView, String> {
    let first = statvfs(data_dir)?;
    let mut seen = vec![first.f_fsid];
    let mut volumes = vec![volume(data_dir, &first)];
    for dir in extra {
        let Ok(st) = statvfs(dir) else { continue };
        if seen.contains(&st.f_fsid) {
            continue;
        }
        seen.push(st.f_fsid);
        volumes.push(volume(dir, &st));
    }
    let tight = tightest(&volumes).clone();
    Ok(DiskFreeView {
        path: tight.path,
        free_bytes: tight.free_bytes,
        total_bytes: tight.total_bytes,
        volumes,
    })
}

fn volume(path: &Path, st: &libc::statvfs) -> Volume {
    Volume {
        path: path.display().to_string(),
        free_bytes: usable_bytes(st.f_bavail, st.f_frsize),
        total_bytes: usable_bytes(st.f_blocks, st.f_frsize),
    }
}

fn tightest(volumes: &[Volume]) -> &Volume {
    volumes
        .iter()
        .min_by(|a, b| {
            let lhs = u128::from(a.free_bytes) * u128::from(b.total_bytes.max(1));
            let rhs = u128::from(b.free_bytes) * u128::from(a.total_bytes.max(1));
            lhs.cmp(&rhs)
        })
        .expect("at least the data dir")
}

/// Free space is `f_bavail` (blocks available to an unprivileged caller,
/// i.e. excluding the root reserve) so the number matches what a build
/// running as the dispatcher user can actually use.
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
        let v = load_volumes(d.path(), &[]).unwrap();
        assert_eq!(v.path, d.path().display().to_string());
        assert!(v.total_bytes > 0, "total should be positive");
        assert!(v.free_bytes <= v.total_bytes, "free must not exceed total");
    }

    fn vol(path: &str, free: u64, total: u64) -> Volume {
        Volume {
            path: path.into(),
            free_bytes: free,
            total_bytes: total,
        }
    }

    #[test]
    fn the_tightest_volume_is_the_smallest_free_fraction_not_the_fewest_bytes() {
        let v = [vol("/lib", 1_000, 2_000), vol("/cache", 50, 2_000), vol("/small", 40, 100)];
        assert_eq!(tightest(&v).path, "/cache");
        let v = [vol("/lib", 1_000, 2_000), vol("/empty", 0, 0)];
        assert_eq!(tightest(&v).path, "/empty");
    }

    #[test]
    fn one_filesystem_is_listed_once_and_an_unstatable_extra_is_skipped() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("cache");
        std::fs::create_dir(&sub).unwrap();
        let missing = d.path().join("nope");
        let v = load_volumes(d.path(), &[&sub, &missing]).unwrap();
        assert_eq!(v.volumes.len(), 1, "{v:?}");
        assert_eq!(v.path, d.path().display().to_string());
    }

    #[test]
    fn usable_bytes_multiplies_blocks_by_fragment_size() {
        assert_eq!(usable_bytes(3, 1024), 3072);
        assert_eq!(usable_bytes(0, 4096), 0);
    }

    #[test]
    fn errors_on_nonexistent_path() {
        let err = load_volumes(Path::new("/nonexistent/dispatch-web-diskfree"), &[]).unwrap_err();
        assert!(err.contains("statvfs"), "got {err}");
    }
}
