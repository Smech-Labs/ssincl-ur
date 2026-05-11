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
    })
}

fn sym(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.to_string(),
        target: target.to_string(),
    })
}

fn dir(path: &str) -> FileEntry {
    FileEntry::Directory(DirectoryEntry {
        path: path.to_string(),
        mode: 0o755,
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
fn doc_man_and_docdir() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/man/man1/foo.1"),
        reg("/usr/share/man/man3/bar.3"),
        reg("/usr/share/doc/foo/README"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("doc").unwrap().len(), 3);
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
    assert_eq!(paths_in(&out, "main"), vec!["/usr/lib64/libfoo.so"]);
    assert_eq!(paths_in(&out, "devel"), vec!["/usr/include/foo"]);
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
