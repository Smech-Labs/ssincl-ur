//! Integration tests for the default ruleset.
//!
//! Each test seeds a small FileEntry list, runs the default classifier, and
//! asserts which bucket each path landed in. These cover the spec's "every
//! default rule path" requirement and the "empty subpkgs not emitted" invariant.

use std::collections::BTreeMap;

use autobuilder_classify::{default_classifier, Classifier};
use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};

fn reg(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.to_string(),
        mode: 0o644,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

fn sym(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.to_string(),
        target: target.to_string(),
        uid: 0,
        gid: 0,
    })
}

fn dir(path: &str) -> FileEntry {
    FileEntry::Directory(DirectoryEntry {
        path: path.to_string(),
        mode: 0o755,
        uid: 0,
        gid: 0,
    })
}

fn paths_in(by_pkg: &BTreeMap<String, Vec<FileEntry>>, name: &str) -> Vec<String> {
    by_pkg
        .get(name)
        .map(|v| v.iter().map(|f| f.path().to_string()).collect())
        .unwrap_or_default()
}

fn classify_all(c: &Classifier, files: &[FileEntry]) -> BTreeMap<String, Vec<FileEntry>> {
    c.classify(files)
}

#[test]
fn libs_versioned_so() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.so.1.2.3"),
        reg("/usr/lib/libssl.so.3"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(
        paths_in(&out, "libs"),
        vec![
            "/usr/lib64/libfoo.so.1",
            "/usr/lib64/libfoo.so.1.2.3",
            "/usr/lib/libssl.so.3",
        ]
    );
}

#[test]
fn devel_headers_and_pkgconfig() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/include/foo.h"),
        reg("/usr/include/sys/types.h"),
        reg("/usr/lib64/pkgconfig/foo.pc"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(
        paths_in(&out, "devel"),
        vec![
            "/usr/include/foo.h",
            "/usr/include/sys/types.h",
            "/usr/lib64/pkgconfig/foo.pc",
        ]
    );
}

#[test]
fn aclocal_macros_land_in_devel() {
    // aclocal `.m4` macros are build-time-only: other packages'
    // autoreconf reads them. They ship in devel, not main.
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/aclocal/npth.m4"),
        reg("/usr/share/aclocal/gettext.m4"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "devel"),
        vec!["/usr/share/aclocal/npth.m4", "/usr/share/aclocal/gettext.m4"],
    );
    assert!(out.get("main").is_none());
}

#[test]
fn static_archives() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.a"),
        reg("/usr/lib/libbar.a"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "static"), vec!["/usr/lib64/libfoo.a", "/usr/lib/libbar.a"]);
}

#[test]
fn unversioned_so_symlink_lands_in_devel() {
    // The unversioned `libfoo.so` is what the linker resolves at
    // build time; ships with the development headers, not the
    // runtime libs subpackage (which carries the versioned soname
    // `libfoo.so.N`).
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libcrypt.so"),
        reg("/usr/lib/libfoo.so"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "devel"),
        vec!["/usr/lib64/libcrypt.so", "/usr/lib/libfoo.so"],
    );
    assert!(out.get("main").is_none());
    assert!(out.get("libs").is_none());
}

#[test]
fn libtool_archive_la_lands_in_devel() {
    // libtool `.la` archives are build-time artefacts; some
    // distributions strip them entirely. Ship in devel so they
    // travel with the rest of the link-time surface.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libcrypt.la"),
        reg("/usr/lib/libfoo.la"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "devel"),
        vec!["/usr/lib64/libcrypt.la", "/usr/lib/libfoo.la"],
    );
    assert!(out.get("main").is_none());
}

#[test]
fn versioned_so_still_lands_in_libs_after_unversioned_devel_rule() {
    // Regression: the new `lib*.so` -> devel rule must not eat
    // versioned sonames -- `libfoo.so.1.2.3` is a runtime library
    // and belongs in libs, not devel.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.so.1.2.3"),
        reg("/usr/lib64/libfoo.so"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "libs"),
        vec!["/usr/lib64/libfoo.so.1", "/usr/lib64/libfoo.so.1.2.3"],
    );
    assert_eq!(paths_in(&out, "devel"), vec!["/usr/lib64/libfoo.so"]);
}

#[test]
fn doc_man_and_docdir() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/man/man1/foo.1"),
        reg("/usr/share/man/man3/bar.3"),
        reg("/usr/share/doc/foo/README"),
        reg("/usr/share/info/foo.info"),
        reg("/usr/share/info/foo.info-1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("doc").unwrap().len(), 5);
}

#[test]
fn locale_per_language_split() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/locale/en_US/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de_DE/LC_MESSAGES/foo.mo"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 3);
    assert!(out.contains_key("lang/en_US"));
    assert!(out.contains_key("lang/de"));
    assert!(out.contains_key("lang/de_DE"));
}

#[test]
fn main_bins_and_sbins() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/bin/foo"),
        reg("/usr/bin/bar"),
        reg("/usr/sbin/baz"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "main"), vec!["/usr/bin/foo", "/usr/bin/bar", "/usr/sbin/baz"]);
}

#[test]
fn unmatched_falls_to_main() {
    let c = default_classifier();
    let files = vec![
        reg("/etc/foo.conf"),
        reg("/usr/share/foo/data"),
        reg("/var/lib/foo/state"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("main").unwrap().len(), 3);
}

#[test]
fn empty_buckets_not_emitted() {
    let c = default_classifier();
    let files = vec![reg("/usr/bin/only-thing")];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert!(out.contains_key("main"));
    assert!(!out.contains_key("libs"));
    assert!(!out.contains_key("devel"));
    assert!(!out.contains_key("doc"));
}

#[test]
fn symlinks_and_directories_classify_by_path() {
    let c = default_classifier();
    let files = vec![
        sym("/usr/lib64/libfoo.so.1", "libfoo.so.1.2.3"),
        sym("/usr/lib64/libfoo.so", "libfoo.so.1"),
        dir("/usr/include/foo"),
        dir("/usr/share/doc/foo"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "libs"), vec!["/usr/lib64/libfoo.so.1"]);
    // Unversioned .so symlink is the linker target; devel ships it.
    assert_eq!(paths_in(&out, "devel"), vec!["/usr/lib64/libfoo.so", "/usr/include/foo"]);
    assert_eq!(paths_in(&out, "doc"), vec!["/usr/share/doc/foo"]);
}

#[test]
fn first_match_wins_devel_pkgconfig_before_unrelated_lib() {
    let c = default_classifier();
    let files = vec![reg("/usr/lib64/pkgconfig/zlib.pc")];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "devel"), vec!["/usr/lib64/pkgconfig/zlib.pc"]);
}

#[test]
fn debug_tree_routes_to_debuginfo_and_wins_over_libs() {
    let c = default_classifier();
    let files = vec![
        // A library's separated debug data must not fall into `libs`.
        reg("/usr/lib/debug/usr/lib64/libfoo.so.1.debug"),
        reg("/usr/lib/debug/usr/bin/foo.debug"),
        // The build-id symlink lives in the same tree.
        sym("/usr/lib/debug/.build-id/ab/cdef.debug", "../../usr/bin/foo.debug"),
        // The stripped runtime binary still routes normally.
        reg("/usr/lib64/libfoo.so.1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "debuginfo"),
        vec![
            "/usr/lib/debug/usr/lib64/libfoo.so.1.debug",
            "/usr/lib/debug/usr/bin/foo.debug",
            "/usr/lib/debug/.build-id/ab/cdef.debug",
        ]
    );
    assert_eq!(paths_in(&out, "libs"), vec!["/usr/lib64/libfoo.so.1"]);
}

#[test]
fn mixed_tree_split_sanity() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/bin/foo"),
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.a"),
        reg("/usr/include/foo.h"),
        reg("/usr/share/man/man1/foo.1"),
        reg("/usr/share/locale/fr/LC_MESSAGES/foo.mo"),
    ];
    let out = classify_all(&c, &files);
    let buckets: Vec<&str> = out.keys().map(String::as_str).collect();
    assert_eq!(buckets, vec!["devel", "doc", "lang/fr", "libs", "main", "static"]);

    let total_in: usize = files.len();
    let total_out: usize = out.values().map(Vec::len).sum();
    assert_eq!(total_in, total_out);
}
