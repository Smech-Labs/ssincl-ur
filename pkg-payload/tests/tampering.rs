mod common;

use common::{finalize_outer, make_manifest, populate_staging, regular, sha256_hex};
use pkg_format::{FileEntry, RegularFile};
use pkg_payload::{Error, open, write_payload};
use tempfile::tempdir;

fn fixture() -> (pkg_format::Manifest, Vec<u8>) {
    let content = b"hello world";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/bin/hello", content)]);
    let mut manifest = make_manifest(vec![regular("/usr/bin/hello", 0o755, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);
    (manifest, buf)
}

fn count_dest_files(dest: &std::path::Path) -> usize {
    walkdir(dest)
}

fn walkdir(p: &std::path::Path) -> usize {
    let mut count = 0;
    for entry in std::fs::read_dir(p).unwrap() {
        let entry = entry.unwrap();
        let ft = entry.file_type().unwrap();
        if ft.is_dir() {
            count += walkdir(&entry.path());
        } else {
            count += 1;
        }
    }
    count
}

#[test]
fn outer_sha_mismatch_when_payload_byte_flipped() {
    let (manifest, mut buf) = fixture();
    let mid = buf.len() / 2;
    buf[mid] = buf[mid].wrapping_add(1);

    let dest = tempdir().unwrap();
    let res = open(&buf[..], &manifest).extract_to(dest.path());
    assert!(res.is_err());
    assert_eq!(count_dest_files(dest.path()), 0, "no files committed on error");
}

#[test]
fn outer_sha_mismatch_when_manifest_outer_sha_wrong() {
    let (mut manifest, buf) = fixture();
    manifest.payload.sha256 = "00".repeat(32);

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSha256Mismatch { .. }));
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn per_file_sha_mismatch_when_manifest_file_sha_wrong() {
    let (mut manifest, buf) = fixture();
    if let FileEntry::Regular(r) = &mut manifest.files[0] {
        r.sha256 = "11".repeat(32);
    }
    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::Sha256Mismatch { .. }));
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn empty_input_rejected() {
    let (manifest, _) = fixture();
    let dest = tempdir().unwrap();
    let res = open(&[][..], &manifest).extract_to(dest.path());
    assert!(res.is_err());
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn truncated_zst_frame_rejected() {
    let (manifest, mut buf) = fixture();
    buf.truncate(buf.len().saturating_sub(8));
    let dest = tempdir().unwrap();
    let res = open(&buf[..], &manifest).extract_to(dest.path());
    assert!(res.is_err());
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn declared_outer_size_too_small_caps_reader() {
    let (mut manifest, buf) = fixture();
    manifest.payload.size = 1;
    let dest = tempdir().unwrap();
    let res = open(&buf[..], &manifest).extract_to(dest.path());
    assert!(res.is_err());
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn extra_tar_entry_rejected() {
    let content = b"hello world";
    let extra = b"surprise";
    let staging = tempdir().unwrap();
    populate_staging(
        staging.path(),
        &[("/usr/bin/hello", content), ("/usr/bin/extra", extra)],
    );
    // manifest only declares one of them
    let mut tar_manifest = make_manifest(vec![
        regular("/usr/bin/hello", 0o755, content),
        regular("/usr/bin/extra", 0o755, extra),
    ]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &tar_manifest, &mut buf).unwrap();
    finalize_outer(&mut tar_manifest, &buf);

    // now drop the second entry from the manifest the verifier sees
    let mut verifier_manifest = tar_manifest.clone();
    verifier_manifest.files.pop();

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &verifier_manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::ExtraTarEntry(_)));
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn missing_tar_entry_rejected() {
    let content = b"present";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/bin/present", content)]);
    let mut producer_manifest = make_manifest(vec![regular("/usr/bin/present", 0o755, content)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &producer_manifest, &mut buf).unwrap();
    finalize_outer(&mut producer_manifest, &buf);

    // verifier expects an extra file the tar does not contain
    let mut verifier_manifest = producer_manifest.clone();
    verifier_manifest.files.push(FileEntry::Regular(RegularFile {
        path: "/usr/bin/missing".into(),
        mode: 0o755,
        sha256: sha256_hex(b"absent"),
        size: 6,
    }));

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &verifier_manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::MissingTarEntry(_)));
}
