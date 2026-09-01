//! The commit phase is all-or-nothing.
//!
//! Staging writes and verifies every byte before `commit_all` renames
//! anything, so a failure in the commit loop is pure metadata: the
//! destination turned out to be a directory, a parent vanished, the
//! filesystem went read-only. The caller (pkg-install) extracts
//! *before* it opens a pkg-state transaction, so anything stranded by a
//! half-finished commit is untracked residue on a live rootfs. These
//! tests drive that failure with the one trigger that needs no fault
//! injection -- a destination that is already a directory -- and assert
//! the tree comes back unchanged.

mod common;

use std::path::Path;

use common::{finalize_outer, make_manifest, populate_staging, regular, symlink};
use pkg_payload::{open, write_payload};
use tempfile::tempdir;

fn build_payload(
    files: Vec<pkg_format::FileEntry>,
    staging_files: &[(&str, &[u8])],
) -> (pkg_format::Manifest, Vec<u8>) {
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), staging_files);
    let mut manifest = make_manifest(files);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);
    (manifest, buf)
}

/// Every `*.pkg-payload-tmp.*` (staging tmp or `.bak` move-aside)
/// still under `root`. The commit phase owns all of them; none may
/// outlive the call on either the success or the failure path.
fn residue(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.contains(".pkg-payload-tmp.") {
                out.push(e.path().strip_prefix(root).unwrap().display().to_string());
            }
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            }
        }
    }
    out.sort();
    out
}

#[test]
fn a_failed_commit_unwinds_the_files_it_already_committed() {
    let (manifest, buf) = build_payload(
        vec![regular("/a/keep", 0o644, b"new"), regular("/b/clash", 0o644, b"new")],
        &[("/a/keep", b"new"), ("/b/clash", b"new")],
    );

    let dest = tempdir().unwrap();
    // `/b/clash` is a live directory: its rename is the one that fails.
    std::fs::create_dir_all(dest.path().join("b/clash")).unwrap();

    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();

    assert!(
        matches!(&err, pkg_payload::Error::CommitRolledBack { path, .. }
            if path.ends_with("b/clash")),
        "got {err:?}"
    );
    assert!(
        !dest.path().join("a/keep").exists(),
        "a file committed before the failure was left behind on the rootfs"
    );
    assert!(dest.path().join("b/clash").is_dir(), "the live directory must survive");
    assert_eq!(residue(dest.path()), Vec::<String>::new(), "staging residue left behind");
}

#[test]
fn a_failed_commit_restores_the_originals_it_overwrote() {
    let (manifest, buf) = build_payload(
        vec![regular("/etc/conf", 0o644, b"new contents"), regular("/z/clash", 0o644, b"new")],
        &[("/etc/conf", b"new contents"), ("/z/clash", b"new")],
    );

    let dest = tempdir().unwrap();
    populate_staging(dest.path(), &[("/etc/conf", b"original contents")]);
    std::fs::create_dir_all(dest.path().join("z/clash")).unwrap();

    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, pkg_payload::Error::CommitRolledBack { .. }), "got {err:?}");

    assert_eq!(
        std::fs::read(dest.path().join("etc/conf")).unwrap(),
        b"original contents",
        "an overwritten file was not restored -- this is the upgrade corruption case"
    );
    assert_eq!(residue(dest.path()), Vec::<String>::new(), "staging residue left behind");
}

#[test]
fn a_clean_commit_overwrites_and_leaves_no_move_aside_behind() {
    let (manifest, buf) = build_payload(
        vec![regular("/etc/conf", 0o644, b"new contents")],
        &[("/etc/conf", b"new contents")],
    );

    let dest = tempdir().unwrap();
    populate_staging(dest.path(), &[("/etc/conf", b"original contents")]);

    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();

    assert_eq!(std::fs::read(dest.path().join("etc/conf")).unwrap(), b"new contents");
    assert_eq!(residue(dest.path()), Vec::<String>::new(), "the .bak move-aside was not reaped");
}

#[test]
fn the_keep_dir_carve_out_still_commits_the_rest_of_the_payload() {
    // A KeepDir symlink whose destination is a real directory is
    // deliberately dropped, not an error. It records no undo, so the
    // entries around it must still commit normally.
    let (manifest, buf) = build_payload(
        vec![regular("/usr/bin/tool", 0o755, b"elf"), symlink("/usr/lib64", "lib")],
        &[("/usr/bin/tool", b"elf")],
    );

    let dest = tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("usr/lib64")).unwrap();

    open(&buf[..], &manifest)
        .extract_to_deferred_dir_chmod(
            dest.path(),
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .unwrap();

    assert_eq!(std::fs::read(dest.path().join("usr/bin/tool")).unwrap(), b"elf");
    assert!(dest.path().join("usr/lib64").is_dir());
    assert_eq!(residue(dest.path()), Vec::<String>::new(), "staging residue left behind");
}
