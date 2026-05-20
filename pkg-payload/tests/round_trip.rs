mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::{
    directory, finalize_outer, make_manifest, populate_staging, regular, sha256_hex, symlink,
};
use pkg_payload::{open, write_payload};
use tempfile::tempdir;

fn build_payload(files: Vec<pkg_format::FileEntry>, staging_files: &[(&str, &[u8])]) -> (pkg_format::Manifest, Vec<u8>, PathBuf) {
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), staging_files);
    let mut manifest = make_manifest(files);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);
    (manifest, buf, staging.keep())
}

#[test]
fn round_trip_empty() {
    let (manifest, buf, _staging) = build_payload(vec![], &[]);
    open(&buf[..], &manifest).verify_only().unwrap();

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
}

#[test]
fn round_trip_single_regular() {
    let content = b"hello world";
    let (manifest, buf, _staging) = build_payload(
        vec![regular("/usr/bin/hello", 0o755, content)],
        &[("/usr/bin/hello", content)],
    );

    open(&buf[..], &manifest).verify_only().unwrap();

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    let extracted = std::fs::read(dest.path().join("usr/bin/hello")).unwrap();
    assert_eq!(extracted, content);
    let mode = std::fs::metadata(dest.path().join("usr/bin/hello"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o755);
}

#[test]
fn round_trip_multi_with_symlink_and_dir() {
    let lib_content: Vec<u8> = (0u8..=255).cycle().take(8000).collect();
    let bin_content = b"main binary";
    let files = vec![
        directory("/usr/lib64", 0o755),
        regular("/usr/lib64/libfoo.so.2.4.1", 0o755, &lib_content),
        symlink("/usr/lib64/libfoo.so.2", "libfoo.so.2.4.1"),
        symlink("/usr/lib64/libfoo.so", "libfoo.so.2"),
        regular("/usr/bin/foo", 0o755, bin_content),
    ];
    let (manifest, buf, _staging) = build_payload(
        files,
        &[
            ("/usr/lib64/libfoo.so.2.4.1", &lib_content),
            ("/usr/bin/foo", bin_content),
        ],
    );

    open(&buf[..], &manifest).verify_only().unwrap();

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(
        std::fs::read(dest.path().join("usr/lib64/libfoo.so.2.4.1")).unwrap(),
        lib_content
    );
    let target = std::fs::read_link(dest.path().join("usr/lib64/libfoo.so.2")).unwrap();
    assert_eq!(target.to_str().unwrap(), "libfoo.so.2.4.1");
    let target = std::fs::read_link(dest.path().join("usr/lib64/libfoo.so")).unwrap();
    assert_eq!(target.to_str().unwrap(), "libfoo.so.2");
    assert_eq!(
        std::fs::read(dest.path().join("usr/bin/foo")).unwrap(),
        bin_content
    );
    let dirmode = std::fs::metadata(dest.path().join("usr/lib64"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(dirmode, 0o755);
}

#[test]
fn stale_tmp_blocks_regular_extract_with_typed_error() {
    // Regression: extract_regular has always used create_new(true),
    // so an EEXIST on the staging tmp produced Error::Io with
    // ErrorKind::AlreadyExists. extract_symlink and extract_hardlink
    // previously called `let _ = remove_file(&tmp)` first, silently
    // overwriting the stale tmp. Three different policies for one
    // semantic. All three now refuse the stale tmp and surface the
    // typed Error::StalePayloadTmp { path } so the operator knows
    // what to clean up.
    let content = b"x";
    let (manifest, buf, _staging) = build_payload(
        vec![regular("/usr/bin/x", 0o755, content)],
        &[("/usr/bin/x", content)],
    );

    let dest = tempdir().unwrap();
    // Prepare the destination tree and plant a stale tmp at the
    // exact name extract_to would stage to. counter is 1 for the
    // first regular entry (process counts entries from 1).
    std::fs::create_dir_all(dest.path().join("usr/bin")).unwrap();
    let stale = dest.path().join("usr/bin/x.pkg-payload-tmp.1");
    std::fs::write(&stale, b"leftover").unwrap();

    let err = open(&buf[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    match err {
        pkg_payload::Error::StalePayloadTmp { path } => {
            assert_eq!(path, stale, "must name the conflicting tmp");
        }
        other => panic!("expected StalePayloadTmp, got {other:?}"),
    }

    // No partial state visible to readers: the leftover stays but
    // the final destination is untouched (no /usr/bin/x committed).
    assert!(!dest.path().join("usr/bin/x").exists());
    assert!(stale.exists(), "stale tmp left for operator to triage");
}

#[test]
fn stale_tmp_blocks_symlink_extract_with_typed_error() {
    // Pre-fix, extract_symlink did `let _ = remove_file(&tmp)`
    // before symlink(), silently overwriting any leftover from a
    // crashed prior extract. Now it refuses with StalePayloadTmp,
    // same as extract_regular.
    let (manifest, buf, _staging) = build_payload(
        vec![symlink("/usr/bin/link", "real-target")],
        &[],
    );

    let dest = tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("usr/bin")).unwrap();
    let stale = dest.path().join("usr/bin/link.pkg-payload-tmp.1");
    std::fs::write(&stale, b"leftover").unwrap();

    let err = open(&buf[..], &manifest)
        .extract_to(dest.path())
        .unwrap_err();
    match err {
        pkg_payload::Error::StalePayloadTmp { path } => {
            assert_eq!(path, stale);
        }
        other => panic!("expected StalePayloadTmp on symlink path, got {other:?}"),
    }
}

#[test]
fn write_payload_is_deterministic() {
    let content = b"determinism";
    let staging1 = tempdir().unwrap();
    let staging2 = tempdir().unwrap();
    populate_staging(staging1.path(), &[("/usr/bin/x", content)]);
    populate_staging(staging2.path(), &[("/usr/bin/x", content)]);
    let manifest = make_manifest(vec![regular("/usr/bin/x", 0o755, content)]);

    let mut a: Vec<u8> = Vec::new();
    let mut b: Vec<u8> = Vec::new();
    write_payload(staging1.path(), &manifest, &mut a).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    write_payload(staging2.path(), &manifest, &mut b).unwrap();

    assert_eq!(sha256_hex(&a), sha256_hex(&b));
    assert_eq!(a, b);
}
