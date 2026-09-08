//! The mount syscalls this init makes, and the overlay it assembles.

use std::ffi::CString;
use std::io;
use std::path::Path;

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))
}

fn path_cstr(p: &Path) -> io::Result<CString> {
    cstr(p.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "path is not utf-8")
    })?)
}

/// `mount(2)`. `source` may be a device node or a filesystem-specific token.
pub fn mount(source: &str, target: &Path, fstype: &str, flags: u64, data: &str) -> io::Result<()> {
    let source = cstr(source)?;
    let target = path_cstr(target)?;
    let fstype = cstr(fstype)?;
    let data = cstr(data)?;
    let data_ptr = if data.as_bytes().is_empty() {
        std::ptr::null()
    } else {
        data.as_ptr().cast()
    };
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Move an already-mounted filesystem to a new location.
///
/// Used to carry the lower and the persistence mounts across the switch_root:
/// unmounting them would pull the overlay's own backing out from under it,
/// and leaving them where they are makes them unreachable once the old root
/// is gone.
pub fn move_mount(from: &Path, to: &Path) -> io::Result<()> {
    let from = path_cstr(from)?;
    let to = path_cstr(to)?;
    let rc = unsafe {
        libc::mount(
            from.as_ptr(),
            to.as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The overlay `data=` string for a persistent upper.
///
/// Separated from the syscall so the escaping and the ordering can be tested
/// without root. Order matters to overlayfs only in that all three must be
/// present; the fixed order here keeps the string reproducible.
pub fn overlay_options(lower: &Path, upper: &Path, work: &Path) -> String {
    format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    )
}

/// Mount the writable overlay of `upper` over `lower` at `target`.
pub fn overlay(target: &Path, lower: &Path, upper: &Path, work: &Path) -> io::Result<()> {
    mount(
        "overlay",
        target,
        "overlay",
        0,
        &overlay_options(lower, upper, work),
    )
}

/// Mount a tmpfs, which is what backs the overlay when there is no usable
/// persistence partition.
pub fn tmpfs(target: &Path) -> io::Result<()> {
    mount("tmpfs", target, "tmpfs", 0, "mode=0755")
}

/// The API filesystems an init needs before it can do anything else.
///
/// devtmpfs is the load-bearing one: without it there are no block device
/// nodes to scan, because an initramfs has no udev to create them.
pub fn mount_api_filesystems(root: &Path) -> io::Result<()> {
    for (source, rel, fstype, data) in [
        ("proc", "proc", "proc", ""),
        ("sysfs", "sys", "sysfs", ""),
        ("devtmpfs", "dev", "devtmpfs", "mode=0755"),
    ] {
        let target = root.join(rel);
        std::fs::create_dir_all(&target)?;
        mount(source, &target, fstype, 0, data)?;
    }
    Ok(())
}

/// Replace the initramfs root with `new_root` and exec `init` there.
///
/// This is the `switch_root` sequence rather than `pivot_root`: an initramfs
/// is a rootfs and cannot be pivoted off, so the way out is to move the new
/// root over `/` and `chroot` into it. Never returns on success.
pub fn switch_root(new_root: &Path, init: &str) -> io::Error {
    if let Err(e) = std::env::set_current_dir(new_root) {
        return e;
    }
    if let Err(e) = move_mount(new_root, Path::new("/")) {
        return e;
    }
    let dot = match cstr(".") {
        Ok(c) => c,
        Err(e) => return e,
    };
    if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
        return io::Error::last_os_error();
    }
    if let Err(e) = std::env::set_current_dir("/") {
        return e;
    }
    let init_c = match cstr(init) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let argv = [init_c.as_ptr(), std::ptr::null()];
    unsafe { libc::execv(init_c.as_ptr(), argv.as_ptr()) };
    io::Error::last_os_error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_overlay_option_string_names_all_three_directories() {
        let s = overlay_options(
            Path::new("/lower"),
            Path::new("/persist/upper"),
            Path::new("/persist/work"),
        );
        assert_eq!(
            s,
            "lowerdir=/lower,upperdir=/persist/upper,workdir=/persist/work"
        );
    }

    #[test]
    fn a_path_with_an_interior_nul_is_refused_rather_than_truncated() {
        let err = cstr("a\0b").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Not root, so the syscall must fail -- the point is that it reports the
    /// errno rather than panicking or silently succeeding.
    #[test]
    fn a_mount_failure_surfaces_as_an_os_error() {
        let tmp = tempfile::tempdir().unwrap();
        let err = mount("proc", tmp.path(), "proc", 0, "").unwrap_err();
        assert!(err.raw_os_error().is_some(), "expected an errno, got {err:?}");
    }
}
