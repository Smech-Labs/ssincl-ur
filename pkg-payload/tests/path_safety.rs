mod common;

use common::{finalize_outer, make_manifest, populate_staging, regular, sha256_hex};
use pkg_format::{FileEntry, RegularFile};
use pkg_payload::{Error, open, write_payload};
use tempfile::tempdir;

#[test]
fn invalid_manifest_path_rejected_in_writer() {
    let staging = tempdir().unwrap();
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "etc/passwd".into(),
        mode: 0o644,
        sha256: sha256_hex(b""),
        size: 0,
        uid: 0,
        gid: 0,
    })]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(matches!(err, Error::InvalidManifestPath(_)));
}

#[test]
fn curdir_segment_in_manifest_rejected() {
    // Regression: pre-fix, `/foo/./bar` slipped past manifest_to_relative
    // (only ParentDir / Prefix / RootDir were rejected) but the tar-side
    // normalize_tar_path stripped the `.` segment. The desync made
    // by_path lookup miss and surface as ExtraTarEntry / MissingTarEntry
    // instead of the correct InvalidManifestPath -- a misleading error
    // for a manifest format that should refuse non-canonical paths up
    // front. The writer's manifest_to_relative validates every entry
    // upfront, so this test pins the rejection there. The reader gains
    // the same upfront pass; both directions agree.
    let staging = tempdir().unwrap();
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "/usr/./bin/foo".into(),
        mode: 0o644,
        sha256: sha256_hex(b""),
        size: 0,
        uid: 0,
        gid: 0,
    })]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(
        matches!(err, Error::InvalidManifestPath(_)),
        "expected InvalidManifestPath for `.` segment, got {err:?}"
    );
}

#[test]
fn curdir_segment_rejected_on_reader_upfront() {
    // The reader runs the same validation upfront before opening the
    // zstd decoder, so a manifest with a `.` segment fails fast
    // without ever allocating the OuterHasher.
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "/usr/./bin/foo".into(),
        mode: 0o644,
        sha256: sha256_hex(b""),
        size: 0,
        uid: 0,
        gid: 0,
    })]);
    let dest = tempdir().unwrap();
    let err = open(&[][..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidManifestPath(_)),
        "expected InvalidManifestPath on reader path, got {err:?}"
    );
}

#[test]
fn parent_dir_in_manifest_rejected() {
    let staging = tempdir().unwrap();
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "/usr/../etc/passwd".into(),
        mode: 0o644,
        sha256: sha256_hex(b""),
        size: 0,
        uid: 0,
        gid: 0,
    })]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(matches!(err, Error::PathTraversal(_)));
}

#[test]
fn extraction_rejects_traversal_via_synthetic_tar() {
    use tar::{EntryType, Header};

    let mut tar_buf: Vec<u8> = Vec::new();
    {
        let encoder = zstd::stream::write::Encoder::new(&mut tar_buf, 0).unwrap();
        let mut builder = tar::Builder::new(encoder);
        let payload = b"escape!";
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(payload.len() as u64);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        // bypass tar crate validation by writing path bytes directly
        let bad = b"../escape";
        let name = &mut header.as_old_mut().name;
        for slot in name.iter_mut() { *slot = 0; }
        name[..bad.len()].copy_from_slice(bad);
        header.set_cksum();
        builder.append(&header, &payload[..]).unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    let mut manifest = make_manifest(vec![regular("/escape", 0o644, b"escape!")]);
    finalize_outer(&mut manifest, &tar_buf);

    let dest = tempdir().unwrap();
    let err = open(&tar_buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::InvalidTarPath(_) | Error::ExtraTarEntry(_)));
}

#[test]
fn extraction_does_not_follow_symlinks() {
    let outside = tempdir().unwrap();
    std::fs::write(outside.path().join("victim"), b"untouched").unwrap();

    // build a payload with a symlink and verify extraction creates the symlink, not the target
    let staging = tempdir().unwrap();
    let mut manifest = make_manifest(vec![
        common::symlink("/usr/bin/escape", "../../../tmp/whatever"),
    ]);
    populate_staging(staging.path(), &[]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    let target = std::fs::read_link(dest.path().join("usr/bin/escape")).unwrap();
    assert_eq!(target.to_str().unwrap(), "../../../tmp/whatever");

    // we did not write through the symlink target
    assert_eq!(std::fs::read(outside.path().join("victim")).unwrap(), b"untouched");
}
