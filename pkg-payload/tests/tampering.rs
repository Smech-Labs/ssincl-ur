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
    // The walk trips on the damaged tar header first, but the outer
    // mismatch is the root cause and is what gets reported.
    let (manifest, mut buf) = fixture();
    let mid = buf.len() / 2;
    buf[mid] = buf[mid].wrapping_add(1);

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSha256Mismatch { .. }), "{err:?}");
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
    let err = open(&[][..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSizeMismatch { actual: 0, .. }), "{err:?}");
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn trailing_bytes_past_zstd_frame_are_rejected() {
    // Regression: pre-fix, the outer SHA-256 hashed only the bytes
    // the zstd decoder consumed (the frame). The tar reader stops at
    // its trailing zero blocks; zstd stops at its frame-end marker;
    // neither drained the underlying reader to EOF. A producer (or
    // attacker) shipping `zstd(tar) || trailer` could substitute
    // arbitrary trailing bytes without payload.sha256 ever seeing
    // them. Post-fix, the reader drains any bytes past the frame
    // through OuterHasher and the size check surfaces the mismatch.
    let (manifest, mut buf) = fixture();
    // Append a small trailer past the legitimate zstd frame end.
    buf.extend_from_slice(b"surprise");

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    match err {
        Error::OuterSizeExceeded { declared, observed } => {
            assert_eq!(declared, manifest.payload.size);
            assert!(
                observed > declared,
                "observed ({observed}) must exceed declared ({declared}) -- the trailer is unaccounted bytes"
            );
        }
        other => panic!("expected OuterSizeExceeded for trailer, got {other:?}"),
    }
    assert_eq!(count_dest_files(dest.path()), 0, "no files committed on trailer");
}

#[test]
fn truncated_zst_frame_rejected() {
    let (manifest, mut buf) = fixture();
    buf.truncate(buf.len().saturating_sub(8));
    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSizeMismatch { .. }), "{err:?}");
    assert_eq!(count_dest_files(dest.path()), 0);
}

#[test]
fn declared_outer_size_too_small_caps_reader() {
    let (mut manifest, buf) = fixture();
    manifest.payload.size = 1;
    let dest = tempdir().unwrap();
    let err = open(&buf[..], &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::OuterSizeExceeded { declared: 1, .. }), "{err:?}");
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
        uid: 0,
        gid: 0,
        build_id: None,
    }));

    let dest = tempdir().unwrap();
    let err = open(&buf[..], &verifier_manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::MissingTarEntry(ref p) if p == "/usr/bin/missing"), "{err:?}");
    assert_eq!(count_dest_files(dest.path()), 0);
}

struct FailsAfter<'a> {
    data: &'a [u8],
    left: usize,
}

impl std::io::Read for FailsAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("connection reset"));
        }
        let n = buf.len().min(self.left);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn a_read_error_is_reported_not_taken_for_a_hash_mismatch() {
    // The digest of a cut-off read says nothing about the payload.
    let (manifest, buf) = fixture();
    let dest = tempdir().unwrap();
    let reader = FailsAfter { data: &buf, left: buf.len() / 2 };
    let err = open(reader, &manifest).extract_to(dest.path()).unwrap_err();
    assert!(matches!(err, Error::Io(ref e) if e.to_string() == "connection reset"), "{err:?}");
    assert_eq!(count_dest_files(dest.path()), 0);
}
