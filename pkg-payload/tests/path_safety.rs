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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
        build_id: None,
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
    // normalize_tar_path refuses `..` before the manifest lookup.
    assert!(matches!(err, Error::InvalidTarPath(_)), "{err:?}");
    assert!(!dest.path().parent().unwrap().join("escape").exists());
}

#[test]
fn root_directory_entry_round_trips() {
    // Some upstream RPMs (Fedora's `filesystem`) declare ownership
    // of `/` so other packages can rely on it existing with a
    // specific mode. The writer skips it (the dest root materializes
    // `/` implicitly) and the reader pre-marks it as seen so the
    // strict tar/manifest correspondence check passes.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[]);
    let mut manifest = make_manifest(vec![common::directory("/", 0o555)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest)
        .extract_to(dest.path())
        .expect("root entry should extract as a no-op");
    // Dest root still exists (it always did) -- and no spurious
    // files appeared.
    assert!(dest.path().is_dir());
    let dir_count = std::fs::read_dir(dest.path()).unwrap().count();
    assert_eq!(dir_count, 0, "no entries should have been written");
}

#[test]
fn root_directory_alongside_other_entries_round_trips() {
    // Realistic shape: a manifest with `/` plus normal entries.
    // The root entry is implicit; the others extract normally.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("usr/bin/hello", b"hello\n")]);
    let mut manifest = make_manifest(vec![
        common::directory("/", 0o555),
        common::directory("/usr", 0o755),
        common::directory("/usr/bin", 0o755),
        regular("/usr/bin/hello", 0o755, b"hello\n"),
    ]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    assert!(dest.path().join("usr/bin/hello").is_file());
    assert_eq!(
        std::fs::read(dest.path().join("usr/bin/hello")).unwrap(),
        b"hello\n"
    );
}

#[test]
fn root_path_for_regular_or_symlink_rejected() {
    // Only Directory entries can have path "/". A regular file or
    // symlink at "/" would mean clobbering the dest root, which is
    // nonsensical -- the writer refuses it loudly.
    let staging = tempdir().unwrap();
    let manifest = make_manifest(vec![FileEntry::Regular(RegularFile {
        path: "/".into(),
        mode: 0o644,
        sha256: sha256_hex(b""),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(
        matches!(err, Error::InvalidManifestPath(_)),
        "expected InvalidManifestPath for regular at /, got {err:?}"
    );

    let manifest = make_manifest(vec![common::symlink("/", "anything")]);
    let mut buf: Vec<u8> = Vec::new();
    let err = write_payload(staging.path(), &manifest, &mut buf).unwrap_err();
    assert!(
        matches!(err, Error::InvalidManifestPath(_)),
        "expected InvalidManifestPath for symlink at /, got {err:?}"
    );
}

#[test]
fn reader_refuses_regular_or_symlink_at_root() {
    // No tar entry is ever read for "/", so a non-directory there
    // would be owned without a byte of it being checked.
    let empty_tar = {
        let mut out = Vec::new();
        let tar = tar::Builder::new(Vec::new()).into_inner().unwrap();
        zstd::stream::copy_encode(&tar[..], &mut out, 0).unwrap();
        out
    };
    for fe in [regular("/", 0o644, b"secret content"), common::symlink("/", "anything")] {
        let mut manifest = make_manifest(vec![fe]);
        finalize_outer(&mut manifest, &empty_tar);
        let err = open(&empty_tar[..], &manifest).verify_only().unwrap_err();
        assert!(matches!(err, Error::InvalidManifestPath(ref p) if p == "/"), "{err:?}");
        let dest = tempdir().unwrap();
        let err = open(&empty_tar[..], &manifest).extract_to(dest.path()).unwrap_err();
        assert!(matches!(err, Error::InvalidManifestPath(ref p) if p == "/"), "{err:?}");
    }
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

#[test]
fn extraction_refuses_to_follow_a_sibling_packages_committed_symlink() {
    // Shared-dest extraction (pkg-sysroot layering many packages into
    // one tree): package #1 commits a symlink at dest/escape -> outside.
    // A second package whose file lands at /escape/loot must NOT have its
    // parent-dir creation / file open follow that symlink, or the staged
    // tree escapes dest. We plant the symlink directly -- it is exactly
    // the post-commit on-disk state package #1 would leave behind.
    let outside = tempdir().unwrap();
    let dest = tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dest.path().join("escape")).unwrap();

    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("escape/loot", b"loot\n")]);
    let mut manifest = make_manifest(vec![regular("/escape/loot", 0o644, b"loot\n")]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let err = open(&buf[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::UnsafePathComponent { .. }),
        "expected UnsafePathComponent, got {err:?}"
    );
    // Nothing was written through the symlink into the outside tree.
    assert!(
        !outside.path().join("loot").exists(),
        "extraction must not have written through the committed symlink"
    );
}

#[test]
fn directory_entry_refuses_symlink_in_the_way() {
    // Same vector via a Directory entry: dest/escape is a symlink, the
    // manifest declares /escape/sub as a directory. create_dir_all_beneath
    // must refuse rather than mkdir through the symlink.
    let outside = tempdir().unwrap();
    let dest = tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dest.path().join("escape")).unwrap();

    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[]);
    let mut manifest = make_manifest(vec![common::directory("/escape/sub", 0o755)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let err = open(&buf[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    assert!(
        matches!(err, Error::UnsafePathComponent { .. }),
        "expected UnsafePathComponent, got {err:?}"
    );
    assert!(!outside.path().join("sub").exists());
}

#[test]
fn writer_names_a_missing_staging_file() {
    let staging = tempdir().unwrap();
    let manifest = make_manifest(vec![regular("/usr/bin/absent", 0o755, b"x")]);
    let err = write_payload(staging.path(), &manifest, Vec::new()).unwrap_err();
    assert!(matches!(err, Error::IoAt { op: "open", .. }), "{err:?}");
    assert!(err.to_string().contains("usr/bin/absent"), "{err}");
}

#[test]
fn extract_names_the_directory_it_could_not_create() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/bin/x", b"x")]);
    let mut manifest = make_manifest(vec![regular("/usr/bin/x", 0o755, b"x")]);
    let mut buf = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    let usr = dest.path().join("usr");
    std::fs::create_dir(&usr).unwrap();
    std::fs::set_permissions(&usr, std::os::unix::fs::PermissionsExt::from_mode(0o555)).unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    std::fs::set_permissions(&usr, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert!(matches!(err, Error::IoAt { op: "mkdir", ref path, .. } if *path == usr.join("bin")), "{err:?}");
    assert!(err.to_string().contains("usr/bin"), "{err}");
}

#[test]
fn invalid_manifest_path_message_names_the_rule() {
    let msg = Error::InvalidManifestPath("/usr/lib/".into()).to_string();
    assert!(msg.contains("canonical") && msg.contains("trailing '/'"), "{msg}");
    assert!(!msg.contains("not absolute or is empty"), "{msg}");
}

#[test]
fn extract_names_the_component_it_could_not_stat() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/bin/x", b"x")]);
    let mut manifest = make_manifest(vec![regular("/usr/bin/x", 0o755, b"x")]);
    let mut buf = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    // An unsearchable parent makes the stat fail EACCES, not NotFound; it
    // must not be taken for "absent, create it".
    let dest = tempdir().unwrap();
    let usr = dest.path().join("usr");
    std::fs::create_dir(&usr).unwrap();
    std::fs::set_permissions(&usr, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    std::fs::set_permissions(&usr, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert!(matches!(err, Error::IoAt { op: "stat", ref path, .. } if *path == usr.join("bin")), "{err:?}");
}
