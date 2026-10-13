//! Single files a trigger generates; packages must not ship them.
//! Each entry must be some rule's write_path (tests/ghost.rs).

pub fn ghost_paths() -> &'static [&'static str] {
    &[
        "/etc/ld.so.cache",
        "/etc/ld.so.cache~",
        "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "/usr/share/info/dir",
        "/var/cache/udev/hwdb.bin",
    ]
}
