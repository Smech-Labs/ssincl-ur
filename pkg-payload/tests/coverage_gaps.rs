// Targeted tests for error paths the topical files do not reach.
// Each test names the branch it covers in a comment so a future
// refactor stays honest about what it loses.

mod common;

use std::io::Write;

use common::{
    directory, empty_deps, empty_license, empty_signature, finalize_outer, make_manifest,
    populate_staging, regular, sha256_hex, symlink,
};
use pkg_format::{
    Drops, FileEntry, Manifest, MultiInstallable, PackageHeader, PayloadRef, RegularFile,
};
use pkg_payload::{Error, open, write_payload};
use sha2::{Digest, Sha256};
use tar::{EntryType, Header};
use tempfile::tempdir;

// ---- Manual tar.zst builder for malformed-entry coverage ----

fn fill_common(header: &mut Header, mode: u32, size: u64) {
    header.set_mode(mode);
    header.set_size(size);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("").ok();
    header.set_groupname("").ok();
    header.set_device_major(0).ok();
    header.set_device_minor(0).ok();
}

fn raw_regular(builder: &mut tar::Builder<impl Write>, rel: &str, content: &[u8]) {
    let mut header = Header::new_gnu();
    header.set_path(rel).unwrap();
    header.set_entry_type(EntryType::Regular);
    fill_common(&mut header, 0o644, content.len() as u64);
    header.set_cksum();
    builder.append(&header, content).unwrap();
}

fn raw_symlink(builder: &mut tar::Builder<impl Write>, rel: &str, target: &str) {
    let mut header = Header::new_gnu();
    header.set_path(rel).unwrap();
    header.set_link_name(target).unwrap();
    header.set_entry_type(EntryType::Symlink);
    fill_common(&mut header, 0o777, 0);
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
}

fn raw_directory(builder: &mut tar::Builder<impl Write>, rel: &str, mode: u32) {
    let mut header = Header::new_gnu();
    header.set_path(rel).unwrap();
    header.set_entry_type(EntryType::Directory);
    fill_common(&mut header, mode, 0);
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
}

fn raw_typed(
    builder: &mut tar::Builder<impl Write>,
    rel: &str,
    entry_type: EntryType,
    size: u64,
) {
    let mut header = Header::new_gnu();
    header.set_path(rel).unwrap();
    header.set_entry_type(entry_type);
    fill_common(&mut header, 0o644, size);
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
}

fn build_zst<F: FnOnce(&mut tar::Builder<Vec<u8>>)>(write_entries: F) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    builder.follow_symlinks(false);
    write_entries(&mut builder);
    let tar_bytes = builder.into_inner().unwrap();

    let mut zst_bytes: Vec<u8> = Vec::new();
    let mut encoder = zstd::stream::write::Encoder::new(&mut zst_bytes, 0).unwrap();
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap();
    zst_bytes
}

// ---- Tests ----

#[test]
fn payload_reader_consumed_twice_extract_then_extract() {
    // Calling extract_to twice on the same PayloadReader is a usage bug;
    // the second call must return a clean error rather than silently no-op.
    let content = b"hello";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/file", content)]);
    let mut manifest = make_manifest(vec![regular("/file", 0o644, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let mut reader = open(&buf[..], &manifest);
    let dest1 = tempdir().unwrap();
    reader.extract_to(dest1.path()).unwrap();
    let dest2 = tempdir().unwrap();
    let err = reader.extract_to(dest2.path()).unwrap_err();
    let msg = format!("{}", err);
    assert!(msg.contains("consumed"), "msg: {msg}");
}

#[test]
fn payload_reader_consumed_twice_verify_then_verify() {
    // Same as above, but with verify_only.
    let content = b"hello";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/file", content)]);
    let mut manifest = make_manifest(vec![regular("/file", 0o644, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let mut reader = open(&buf[..], &manifest);
    reader.verify_only().unwrap();
    let err = reader.verify_only().unwrap_err();
    let msg = format!("{}", err);
    assert!(msg.contains("consumed"), "msg: {msg}");
}

#[test]
fn verify_only_does_not_write_to_disk() {
    // Coverage for the verify_only success path -- the in-memory pipeline
    // runs end to end with the same hash checks but no dest writes.
    let content = b"verify-me";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/file", content)]);
    let mut manifest = make_manifest(vec![regular("/file", 0o644, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    open(&buf[..], &manifest).verify_only().unwrap();
}

#[test]
fn duplicate_tar_entry_rejected() {
    // Two tar entries with the same path -- the second triggers the seen-
    // set tripwire in process_entry.
    let payload = build_zst(|builder| {
        raw_regular(builder, "file", b"first");
        raw_regular(builder, "file", b"first");
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"first")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::DuplicateTarEntry(_)), "{err:?}");
}

#[test]
fn multi_chunk_regular_file_extracts_correctly() {
    // File larger than the 64 KiB read buffer exercises the chunk
    // loop more than once. Crucially, it ALSO kills the `>` -> `<`
    // mutant on the `copied > r.size` guard: under that mutation
    // the first 64 KiB chunk would trip `copied < r.size` and the
    // extract would fail with OversizedFile.
    let actual = vec![b'A'; 200 * 1024];
    let payload = build_zst(|builder| {
        raw_regular(builder, "big", &actual);
    });
    let mut manifest = make_manifest(vec![regular("/big", 0o644, &actual)]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    open(&payload[..], &manifest)
        .extract_to(dest.path())
        .expect("multi-chunk extract");
    let got = std::fs::read(dest.path().join("big")).unwrap();
    assert_eq!(got.len(), actual.len());
    assert_eq!(got, actual);
}

#[test]
fn outer_size_mismatch_when_manifest_size_too_large() {
    // The OuterHasher caps the reader at manifest.payload.size; if the
    // manifest declares a larger size than the payload actually has, the
    // post-loop check sees count < expected and returns OuterSizeMismatch.
    let content = b"hello";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/file", content)]);
    let mut manifest = make_manifest(vec![regular("/file", 0o644, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);
    manifest.payload.size = buf.len() as u64 + 100;
    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSizeMismatch { .. }), "{err:?}");
}

#[test]
fn tar_regular_against_manifest_symlink_is_type_mismatch() {
    // Tar entry is a regular file, manifest declares it as a symlink.
    // The TypeMismatch error path for the symlink branch fires.
    let payload = build_zst(|builder| {
        raw_regular(builder, "link", b"contents");
    });
    let mut manifest = make_manifest(vec![symlink("/link", "/target")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { expected, actual, .. } => {
            assert_eq!(expected, "symlink");
            assert_eq!(actual, "regular");
        }
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn tar_regular_against_manifest_directory_is_type_mismatch() {
    // And the directory branch.
    let payload = build_zst(|builder| {
        raw_regular(builder, "d", b"x");
    });
    let mut manifest = make_manifest(vec![directory("/d", 0o755)]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { expected, actual, .. } => {
            assert_eq!(expected, "directory");
            assert_eq!(actual, "regular");
        }
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn tar_hardlink_with_no_target_in_manifest_is_unknown_target() {
    // EntryType::Link against a manifest regular file is no longer a
    // type mismatch -- the reader now accepts tar hardlinks. But the
    // linkname must point at another manifest regular entry; if it
    // doesn't, surfacing the broken reference is the right error.
    let payload = build_zst(|builder| {
        let mut header = Header::new_gnu();
        header.set_path("file").unwrap();
        header.set_link_name("other").unwrap();
        header.set_entry_type(EntryType::Link);
        fill_common(&mut header, 0o644, 0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::HardlinkTargetUnknown { target, .. } => assert_eq!(target, "/other"),
        other => panic!("expected HardlinkTargetUnknown, got {other:?}"),
    }
}

#[test]
fn tar_fifo_against_manifest_regular_is_type_mismatch() {
    // FIFO via type_name's Fifo branch.
    let payload = build_zst(|builder| {
        raw_typed(builder, "file", EntryType::Fifo, 0);
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { actual, .. } => assert_eq!(actual, "fifo"),
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn type_name_symlink_branch_via_directory_manifest() {
    // tar entry is a symlink, manifest says directory -- the TypeMismatch
    // names "symlink" via the Symlink branch of type_name.
    let payload = build_zst(|builder| {
        raw_symlink(builder, "x", "target");
    });
    let mut manifest = make_manifest(vec![directory("/x", 0o755)]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { actual, .. } => assert_eq!(actual, "symlink"),
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn type_name_directory_branch_via_regular_manifest() {
    // tar entry is a directory, manifest says regular -- type_name returns
    // "directory" through the Directory branch.
    let payload = build_zst(|builder| {
        raw_directory(builder, "x", 0o755);
    });
    let mut manifest = make_manifest(vec![regular("/x", 0o644, b"")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { actual, .. } => assert_eq!(actual, "directory"),
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn type_name_hardlink_branch_via_directory_manifest() {
    // tar entry is a hardlink (EntryType::Link), manifest says directory.
    // A Link only short-circuits to the hardlink path when the manifest
    // entry is Regular; against a Directory it falls through to
    // extract_directory's type check, which names the tar type via
    // type_name's Link arm -> "hardlink".
    let payload = build_zst(|builder| {
        let mut header = Header::new_gnu();
        header.set_path("x").unwrap();
        header.set_link_name("target").unwrap();
        header.set_entry_type(EntryType::Link);
        fill_common(&mut header, 0o755, 0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    });
    let mut manifest = make_manifest(vec![directory("/x", 0o755)]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::TypeMismatch { actual, .. } => assert_eq!(actual, "hardlink"),
        other => panic!("expected TypeMismatch, got {other:?}"),
    }
}

#[test]
fn type_name_char_and_block_branches() {
    // type_name has dedicated arms for char-device and block-device tar
    // entries. The catchall `_ => "other"` is reserved for tar extension
    // headers (GNULongName, XHeader, etc.) that the tar crate consumes
    // and resolves before yielding an entry -- it's defensive code that
    // isn't reachable through well-formed user input.
    for (entry_type, expected) in [
        (EntryType::Char, "char-device"),
        (EntryType::Block, "block-device"),
    ] {
        let payload = build_zst(|builder| {
            raw_typed(builder, "x", entry_type, 0);
        });
        let mut manifest = make_manifest(vec![regular("/x", 0o644, b"")]);
        finalize_outer(&mut manifest, &payload);
        let dest = tempdir().unwrap();
        let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
        match err {
            Error::TypeMismatch { actual, .. } => assert_eq!(actual, expected, "for {entry_type:?}"),
            other => panic!("expected TypeMismatch for {entry_type:?}, got {other:?}"),
        }
    }
}

#[test]
fn regular_tar_header_size_mismatch_detected_before_streaming() {
    // The tar header advertises a size that doesn't match the manifest's
    // declared size -- SizeMismatch fires before any bytes are streamed.
    let payload = build_zst(|builder| {
        raw_regular(builder, "file", b"twelve_bytes");
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"twelve_bytes")]);
    if let FileEntry::Regular(r) = &mut manifest.files[0] {
        r.size = 99;
    }
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::SizeMismatch { .. }), "{err:?}");
}

#[test]
fn symlink_target_with_invalid_utf8_rejected() {
    // tar's link-name field is a byte string; on Linux it can be any
    // non-NUL bytes including non-UTF-8 sequences. Our reader maps
    // non-UTF-8 link names to SymlinkTargetMismatch rather than
    // panicking through Path::to_str. Build a Path from raw bytes via
    // OsStrExt and feed it through set_link_name.
    use std::os::unix::ffi::OsStrExt;
    let payload = build_zst(|builder| {
        let mut header = Header::new_gnu();
        header.set_path("link").unwrap();
        header.set_entry_type(EntryType::Symlink);
        fill_common(&mut header, 0o777, 0);
        let bad_bytes: &[u8] = &[0xff, 0xfe, 0x80];
        let bad = std::ffi::OsStr::from_bytes(bad_bytes);
        header.set_link_name(std::path::Path::new(bad)).unwrap();
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    });
    let mut manifest = make_manifest(vec![symlink("/link", "/target")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::SymlinkTargetMismatch { .. }), "{err:?}");
}

#[test]
fn symlink_target_mismatch_detected() {
    // Tar entry points somewhere different than the manifest expects.
    let payload = build_zst(|builder| {
        raw_symlink(builder, "link", "/wrong");
    });
    let mut manifest = make_manifest(vec![symlink("/link", "/expected")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::SymlinkTargetMismatch { .. }), "{err:?}");
}

#[test]
fn directory_extracted_with_manifest_mode_applied() {
    // Coverage for the success path of extract_directory and for the
    // chmod after create_dir_all.
    let payload = build_zst(|builder| {
        raw_directory(builder, "etc/foo", 0o750);
    });
    let mut manifest = make_manifest(vec![directory("/etc/foo", 0o750)]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    open(&payload[..], &manifest).extract_to(dest.path()).unwrap();
    let meta = std::fs::metadata(dest.path().join("etc/foo")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o750);
}

#[test]
fn minimum_manifest_path_length_two_accepted() {
    // manifest_to_relative rejects path.len() < 2; "/x" (len 2) is the
    // shortest accepted path. This pins the < boundary: any mutation
    // that turns < into <= or == breaks here.
    let content = b"y";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/x", content)]);
    let mut manifest = make_manifest(vec![regular("/x", 0o644, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);
    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(std::fs::read(dest.path().join("x")).unwrap(), content);
}

#[test]
fn manifest_path_with_double_slash_is_invalid() {
    // manifest_to_relative rejects paths like "//file" -- after stripping
    // the leading slash, "/file" parses as RootDir + Normal, hitting the
    // Component::RootDir error branch in path.rs. To reach the post-loop
    // check that calls manifest_to_relative on the bad entry, build a
    // payload with no tar entries so the per-entry loop is a no-op.
    let payload = build_zst(|_builder| {});
    let mut manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "//file".into(),
        mode: 0o644,
        sha256: sha256_hex(b"x"),
        size: 1,
        uid: 0,
        gid: 0,
        build_id: None,
    })]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::InvalidManifestPath(_)), "{err:?}");
}

#[test]
fn tar_path_with_curdir_components_normalises() {
    // A tar entry whose path begins with "./" is legal (tar writers emit
    // it routinely). The normaliser strips CurDir components and the
    // entry maps to the expected manifest path.
    let payload = build_zst(|builder| {
        raw_regular(builder, "./file", b"data");
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"data")]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    open(&payload[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(std::fs::read(dest.path().join("file")).unwrap(), b"data");
}

#[test]
fn tar_path_only_curdir_is_invalid() {
    // A tar entry whose normalised path is empty (only "./" components)
    // gets rejected by normalize_tar_path.
    let payload = build_zst(|builder| {
        // tar's set_path on "./" can fail; write a header manually with
        // the empty-path edge instead.
        let mut header = Header::new_gnu();
        // path "./" normalises to empty in our normaliser.
        header.set_path("./").unwrap();
        header.set_entry_type(EntryType::Directory);
        fill_common(&mut header, 0o755, 0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    });
    let manifest = empty_files_manifest_with_outer(&payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::InvalidTarPath(_)), "{err:?}");
}

#[test]
fn bad_sha256_hex_too_short() {
    // A manifest sha256 string that decodes to fewer than 32 bytes is
    // rejected by decode_sha256 with BadSha256Hex.
    let payload = build_zst(|builder| {
        raw_regular(builder, "file", b"data");
    });
    let mut manifest = make_manifest(vec![regular("/file", 0o644, b"data")]);
    if let FileEntry::Regular(r) = &mut manifest.files[0] {
        r.sha256 = "deadbeef".into();
    }
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::BadSha256Hex(_)), "{err:?}");
}

#[test]
fn writer_staging_size_mismatch() {
    // write_payload reads the staged file's actual size and refuses if it
    // diverges from the manifest's declared size. Trips the
    // StagingSizeMismatch branch in writer.rs.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/file", b"actual-12-bytes")]);
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "/file".into(),
        mode: 0o644,
        sha256: sha256_hex(b"actual-12-bytes"),
        size: 999, // wrong on purpose
        uid: 0,
        gid: 0,
        build_id: None,
    })]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(matches!(err, Error::StagingSizeMismatch { .. }), "{err:?}");
}

// ---- Hardlink tests ----

fn raw_hardlink(builder: &mut tar::Builder<impl Write>, rel: &str, link_to: &str, mode: u32) {
    let mut header = Header::new_gnu();
    header.set_path(rel).unwrap();
    header.set_link_name(link_to).unwrap();
    header.set_entry_type(EntryType::Link);
    fill_common(&mut header, mode, 0);
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
}

#[test]
fn hardlink_roundtrip_extracts_both_paths_with_shared_content() {
    let content = b"shared inode body";
    let sha = sha256_hex(content);
    let payload = build_zst(|builder| {
        raw_regular(builder, "a", content);
        raw_hardlink(builder, "b", "a", 0o644);
    });
    let mut manifest = make_manifest(vec![
        FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: sha.clone(),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Regular(RegularFile {
            path: "/b".into(),
            mode: 0o644,
            sha256: sha,
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
    ]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    open(&payload[..], &manifest)
        .extract_to(dest.path())
        .unwrap();
    let a = std::fs::read(dest.path().join("a")).unwrap();
    let b = std::fs::read(dest.path().join("b")).unwrap();
    assert_eq!(a, content);
    assert_eq!(b, content);
    use std::os::unix::fs::MetadataExt;
    let mda = std::fs::metadata(dest.path().join("a")).unwrap();
    let mdb = std::fs::metadata(dest.path().join("b")).unwrap();
    assert_eq!(
        mda.ino(),
        mdb.ino(),
        "extracted hardlinks should share an inode"
    );
}

#[test]
fn hardlink_verify_only_accepts_well_formed_payload() {
    let content = b"verify mode payload";
    let sha = sha256_hex(content);
    let payload = build_zst(|builder| {
        raw_regular(builder, "a", content);
        raw_hardlink(builder, "b", "a", 0o644);
    });
    let mut manifest = make_manifest(vec![
        FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: sha.clone(),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Regular(RegularFile {
            path: "/b".into(),
            mode: 0o644,
            sha256: sha,
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
    ]);
    finalize_outer(&mut manifest, &payload);
    open(&payload[..], &manifest).verify_only().unwrap();
}

#[test]
fn hardlink_inconsistent_sha_rejected() {
    let content = b"first body";
    let sha = sha256_hex(content);
    let other_sha = sha256_hex(b"different body");
    let payload = build_zst(|builder| {
        raw_regular(builder, "a", content);
        raw_hardlink(builder, "b", "a", 0o644);
    });
    let mut manifest = make_manifest(vec![
        FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: sha,
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Regular(RegularFile {
            path: "/b".into(),
            mode: 0o644,
            sha256: other_sha,
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
    ]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::HardlinkInconsistent { .. }),
        "got {err:?}"
    );
}

#[test]
fn hardlink_target_is_symlink_rejected() {
    // Link in tar pointing at a manifest symlink entry -- the
    // reader requires the target to be Regular.
    let payload = build_zst(|builder| {
        raw_symlink(builder, "a", "/elsewhere");
        raw_hardlink(builder, "b", "a", 0o644);
    });
    let mut manifest = make_manifest(vec![
        symlink("/a", "/elsewhere"),
        FileEntry::Regular(RegularFile {
            path: "/b".into(),
            mode: 0o644,
            sha256: sha256_hex(b""),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
    ]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::HardlinkTargetNotRegular { .. }),
        "got {err:?}"
    );
}

#[test]
fn hardlink_out_of_order_rejected() {
    let content = b"out of order";
    let sha = sha256_hex(content);
    let payload = build_zst(|builder| {
        // Link first, target second -- tar --sort=name wouldn't do
        // this for a real shared inode, but a malformed payload
        // could.
        raw_hardlink(builder, "a", "b", 0o644);
        raw_regular(builder, "b", content);
    });
    let mut manifest = make_manifest(vec![
        FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: sha.clone(),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Regular(RegularFile {
            path: "/b".into(),
            mode: 0o644,
            sha256: sha,
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
    ]);
    finalize_outer(&mut manifest, &payload);
    let dest = tempdir().unwrap();
    let err = open(&payload[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::HardlinkOutOfOrder { .. }),
        "got {err:?}"
    );
}

/// Both modes must refuse, and extract_to must leave no file behind.
fn assert_rejected_both_modes(payload: &[u8], manifest: &Manifest, check: impl Fn(&Error)) {
    check(&open(payload, manifest).verify_only().unwrap_err());
    let dest = tempdir().unwrap();
    check(&open(payload, manifest).extract_to(dest.path()).unwrap_err());
    assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
}

#[test]
fn hardlink_whose_target_never_streamed_is_out_of_order_in_both_modes() {
    let content = b"never streamed";
    let cases: [&dyn Fn(&mut tar::Builder<Vec<u8>>); 3] = [
        // a <-> b cycle: neither body is ever in the tar.
        &|b| {
            raw_hardlink(b, "a", "b", 0o644);
            raw_hardlink(b, "b", "a", 0o644);
        },
        // a -> a, plus a real b.
        &|b| {
            raw_hardlink(b, "a", "a", 0o644);
            raw_regular(b, "b", content);
        },
        // Link before its target.
        &|b| {
            raw_hardlink(b, "a", "b", 0o644);
            raw_regular(b, "b", content);
        },
    ];
    for write in cases {
        let payload = build_zst(|b| write(b));
        let mut manifest =
            make_manifest(vec![regular("/a", 0o644, content), regular("/b", 0o644, content)]);
        finalize_outer(&mut manifest, &payload);
        assert_rejected_both_modes(&payload, &manifest, |e| {
            assert!(matches!(e, Error::HardlinkOutOfOrder { .. }), "got {e:?}")
        });
    }
}

#[test]
fn hardlink_with_a_different_mode_is_inconsistent() {
    // One inode cannot carry two modes; before this check the link's
    // chmod silently made the 0644 target setuid.
    let content = b"one inode";
    let payload = build_zst(|b| {
        raw_regular(b, "a", content);
        raw_hardlink(b, "b", "a", 0o4755);
    });
    let mut manifest =
        make_manifest(vec![regular("/a", 0o644, content), regular("/b", 0o4755, content)]);
    finalize_outer(&mut manifest, &payload);
    assert_rejected_both_modes(&payload, &manifest, |e| {
        assert!(matches!(e, Error::HardlinkInconsistent { .. }), "got {e:?}")
    });
}

fn empty_files_manifest_with_outer(payload: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "demo".into(),
            subpkg: "bin".into(),
            version: "1.0.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: {
                let mut h = Sha256::new();
                h.update(payload);
                hex::encode(h.finalize())
            },
            size: payload.len() as u64,
        },
        deps: empty_deps(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: empty_license(),
        files: vec![],
        signature: empty_signature(),
    }
}
