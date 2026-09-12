mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::{
    directory, finalize_outer, make_manifest, populate_staging, regular, sha256_hex, symlink,
};
use pkg_payload::{apply_pending_dir_chmods, open, write_payload};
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
fn fsync_skip_extracts_identical_content_and_mode() {
    // The Fsync flag controls durability only, never output: a build
    // sysroot extracted with Fsync::Skip must yield byte-identical
    // content and the declared mode, same as the durable path.
    let content = b"hello world";
    let (manifest, buf, _staging) = build_payload(
        vec![regular("/usr/bin/hello", 0o755, content)],
        &[("/usr/bin/hello", content)],
    );

    let dest = tempdir().unwrap();
    let pending = open(&buf[..], &manifest)
        .extract_to_deferred_dir_chmod(
            dest.path(),
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .unwrap();
    apply_pending_dir_chmods(&pending).unwrap();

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
fn extract_to_with_fsync_skip_still_applies_directory_modes() {
    // Unlike the deferred-chmod variant, durability is the only thing
    // extract_to_with changes: directory modes land before it returns.
    let content = b"hello world";
    let (manifest, buf, _staging) = build_payload(
        vec![
            directory("/usr/share/private", 0o750),
            regular("/usr/share/private/hello", 0o644, content),
        ],
        &[("/usr/share/private/hello", content)],
    );

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest)
        .extract_to_with(dest.path(), pkg_payload::Fsync::Skip)
        .unwrap();

    let extracted = std::fs::read(dest.path().join("usr/share/private/hello")).unwrap();
    assert_eq!(extracted, content);
    let mode = |p: &str| {
        std::fs::metadata(dest.path().join(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode("usr/share/private"), 0o750);
    assert_eq!(mode("usr/share/private/hello"), 0o644);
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
    // exact name extract_to would stage to: the tag is the first
    // 12 hex chars of the payload sha, counter is 1 for the first
    // regular entry (process counts entries from 1).
    std::fs::create_dir_all(dest.path().join("usr/bin")).unwrap();
    let stale = dest
        .path()
        .join(format!("usr/bin/x.pkg-payload-tmp.{}.1", &manifest.payload.sha256[..12]));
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
    let stale = dest
        .path()
        .join(format!("usr/bin/link.pkg-payload-tmp.{}.1", &manifest.payload.sha256[..12]));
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
fn same_path_in_two_payloads_stages_to_distinct_tmps() {
    // Regression: the staging-tmp counter restarts at 1 per payload,
    // so two packages of one assembly shipping the same path used to
    // stage to the identical <path>.pkg-payload-tmp.1 -- a concurrent
    // same-dest extraction (pkg-sysroot fans packages across worker
    // threads) then failed with a spurious StalePayloadTmp. The tmp
    // name now embeds a payload-sha tag, so package B's staging name
    // never matches package A's. Proven deterministically: plant A's
    // in-flight tmp, then extract B over it -- B must not collide.
    let (manifest_a, _buf_a, _staging_a) = build_payload(
        vec![regular("/usr/bin/x", 0o755, b"from package A")],
        &[("/usr/bin/x", b"from package A")],
    );
    let (manifest_b, buf_b, _staging_b) = build_payload(
        vec![regular("/usr/bin/x", 0o755, b"from package B")],
        &[("/usr/bin/x", b"from package B")],
    );
    assert_ne!(manifest_a.payload.sha256, manifest_b.payload.sha256);

    let dest = tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("usr/bin")).unwrap();
    let a_tmp = dest
        .path()
        .join(format!("usr/bin/x.pkg-payload-tmp.{}.1", &manifest_a.payload.sha256[..12]));
    std::fs::write(&a_tmp, b"package A, mid-extraction").unwrap();

    open(&buf_b[..], &manifest_b).extract_to(dest.path()).unwrap();
    assert_eq!(
        std::fs::read(dest.path().join("usr/bin/x")).unwrap(),
        b"from package B"
    );
    assert!(a_tmp.exists(), "package A's staging tmp untouched by B");
}

#[test]
fn round_trip_long_paths_exceeding_ustar_name_field() {
    // Regression: gcc's libstdc++ ships headers like
    // /usr/include/c++/15.2.0/ext/pb_ds/detail/cc_hash_table_map_/
    // constructor_destructor_no_store_hash_fn_imps.hpp -- 106 bytes,
    // over tar's 100-byte name field, though no single component is
    // oversized. The writer used Header::new_gnu() + set_path(),
    // which errors at >100 bytes instead of emitting a GNU long-name
    // entry. Switching to append_data/append_link fixed it; this
    // test pins the round trip for regular, directory, and a symlink
    // whose target is itself long.
    let deep_dir =
        "/usr/include/c++/15.2.0/ext/pb_ds/detail/cc_hash_table_map_";
    let deep_file = format!(
        "{deep_dir}/constructor_destructor_no_store_hash_fn_imps.hpp"
    );
    assert!(deep_file.trim_start_matches('/').len() > 100, "fixture must exceed the 100-byte name field");
    let long_target =
        "../../../../../../../usr/include/c++/15.2.0/ext/pb_ds/detail/cc_hash_table_map_/constructor_destructor_no_store_hash_fn_imps.hpp";
    assert!(long_target.len() > 100, "link target must exceed the 100-byte field");
    let content = b"#pragma once\n";
    let files = vec![
        directory(deep_dir, 0o755),
        regular(&deep_file, 0o644, content),
        symlink("/usr/include/c++/15.2.0/ext/pb_ds/detail/alias.hpp", long_target),
    ];
    let (manifest, buf, _staging) = build_payload(
        files,
        &[(deep_file.as_str(), content)],
    );

    open(&buf[..], &manifest).verify_only().unwrap();

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    assert_eq!(
        std::fs::read(dest.path().join(deep_file.trim_start_matches('/'))).unwrap(),
        content
    );
    let link = dest
        .path()
        .join("usr/include/c++/15.2.0/ext/pb_ds/detail/alias.hpp");
    assert_eq!(std::fs::read_link(&link).unwrap().to_str().unwrap(), long_target);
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

#[test]
fn restrictive_dir_mode_does_not_block_child_writes() {
    // Regression for the Fedora `filesystem` rpm shape:
    // `/root` is mode 0550 (no owner-write) yet ships with no
    // children. Before the chmod-deferral fix, extract_directory
    // applied the restrictive mode eagerly, which would block
    // any later tar entry that needed to write inside the dir.
    // This test is the explicit pattern: declare a 0500 parent
    // AND a child file underneath, assert both materialize and
    // the parent ends up at the declared mode.
    let content = b"inside-restrictive";
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/var/lockdown/secret", content)]);
    let mut manifest = make_manifest(vec![
        directory("/var", 0o755),
        directory("/var/lockdown", 0o500),
        regular("/var/lockdown/secret", 0o400, content),
    ]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest)
        .extract_to(dest.path())
        .expect("write into restrictive parent should succeed via two-pass chmod");
    assert_eq!(
        std::fs::read(dest.path().join("var/lockdown/secret")).unwrap(),
        content
    );
    let m = std::fs::metadata(dest.path().join("var/lockdown")).unwrap();
    assert_eq!(
        m.permissions().mode() & 0o7777,
        0o500,
        "restrictive parent should end at declared mode 0500"
    );
}

#[test]
fn nested_restrictive_dirs_chmod_in_reverse_depth_order() {
    // Three restrictive dirs at increasing depth; the deepest
    // must chmod first so its parent stays permissive while its
    // own chmod runs. If we did parents-first, /a/b chmod 0500
    // would prevent /a/b/c from being chmod'd at all.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/a/b/c/leaf", b"x")]);
    let mut manifest = make_manifest(vec![
        directory("/a", 0o500),
        directory("/a/b", 0o500),
        directory("/a/b/c", 0o500),
        regular("/a/b/c/leaf", 0o400, b"x"),
    ]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    for sub in ["a", "a/b", "a/b/c"] {
        let m = std::fs::metadata(dest.path().join(sub)).unwrap();
        assert_eq!(
            m.permissions().mode() & 0o7777,
            0o500,
            "{sub} should be chmod'd to 0500"
        );
    }
}

#[test]
fn deferred_dir_chmod_returns_declared_modes_without_applying_them() {
    // extract_to_deferred_dir_chmod must RETURN the pending (path, mode)
    // pairs for the caller to apply later, and must NOT apply them itself.
    // The existing chmod tests only go through extract_to (which applies
    // internally), so the returned Vec was never asserted -- it could
    // collapse to empty or a placeholder without a test noticing.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/var/lockdown/secret", b"x")]);
    let mut manifest = make_manifest(vec![
        directory("/var", 0o755),
        directory("/var/lockdown", 0o500),
        regular("/var/lockdown/secret", 0o400, b"x"),
    ]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    let pending = open(&buf[..], &manifest)
        .extract_to_deferred_dir_chmod(
            dest.path(),
            pkg_payload::Fsync::Each,
            pkg_payload::SymlinkDirConflict::Fail,
        )
        .unwrap();

    // The returned list carries exactly the two declared dirs at their
    // declared modes (root "/" is never in the list; here there is none).
    let got: std::collections::BTreeMap<PathBuf, u32> =
        pending.iter().map(|(p, m)| (p.clone(), m & 0o7777)).collect();
    assert_eq!(got.len(), 2, "expected the two declared dirs, got: {pending:?}");
    assert_eq!(got.get(&dest.path().join("var")).copied(), Some(0o755));
    assert_eq!(got.get(&dest.path().join("var/lockdown")).copied(), Some(0o500));

    // Deferral really deferred: the restrictive dir is still permissive on
    // disk (created under the write-pass umask), not yet at 0o500.
    let on_disk =
        std::fs::metadata(dest.path().join("var/lockdown")).unwrap().permissions().mode() & 0o7777;
    assert_ne!(on_disk, 0o500, "deferred chmod must not have been applied yet");

    // Applying the returned list lands the declared mode.
    apply_pending_dir_chmods(&pending).unwrap();
    let applied =
        std::fs::metadata(dest.path().join("var/lockdown")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(applied, 0o500, "applying the pending list must set the declared mode");
}

#[test]
fn root_directory_entry_does_not_chmod_the_dest() {
    // The dest is the caller's responsibility; pkg-payload must
    // not chmod it from underneath. This matters most for
    // pkg-sysroot, which extracts many packages into one sysroot:
    // if package #1's `/` entry chmod'd the sysroot to 0555,
    // package #2's extraction would fail.
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[]);
    let mut manifest = make_manifest(vec![directory("/", 0o555)]);
    let mut buf: Vec<u8> = Vec::new();
    write_payload(staging.path(), &manifest, &mut buf).unwrap();
    finalize_outer(&mut manifest, &buf);

    let dest = tempdir().unwrap();
    // Note the pre-extract mode -- whatever tempdir picked.
    let mode_before = std::fs::metadata(dest.path()).unwrap().permissions().mode() & 0o7777;
    open(&buf[..], &manifest).extract_to(dest.path()).unwrap();
    let mode_after = std::fs::metadata(dest.path()).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        mode_before, mode_after,
        "dest mode must not be touched by extraction (was {mode_before:o}, now {mode_after:o})"
    );
}

#[test]
fn keep_dir_drops_symlink_that_would_clobber_existing_dir() {
    // usrmerge skew: our `filesystem` declares /usr/lib64 -> lib, but a
    // build sysroot seeded from a non-merged floor (the Fedora stage0
    // seed) already has /usr/lib64 as a real directory full of libs.
    // KeepDir keeps the directory and drops the redundant compat symlink
    // instead of failing EISDIR.
    let (manifest, buf, _staging) = build_payload(vec![symlink("/usr/lib64", "lib")], &[]);

    let dest = tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("usr/lib64")).unwrap();

    open(&buf[..], &manifest)
        .extract_to_deferred_dir_chmod(
            dest.path(),
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::KeepDir,
        )
        .unwrap();

    let md = std::fs::symlink_metadata(dest.path().join("usr/lib64")).unwrap();
    assert!(md.is_dir(), "the real directory must win over the compat symlink");
}

#[test]
fn fail_policy_errors_when_symlink_would_clobber_existing_dir() {
    // The durable install path (extract_to) must never silently drop a
    // manifest symlink; the same skew under Fail surfaces as an error.
    let (manifest, buf, _staging) = build_payload(vec![symlink("/usr/lib64", "lib")], &[]);

    let dest = tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("usr/lib64")).unwrap();

    let err = open(&buf[..], &manifest)
        .extract_to_deferred_dir_chmod(
            dest.path(),
            pkg_payload::Fsync::Skip,
            pkg_payload::SymlinkDirConflict::Fail,
        )
        .unwrap_err();
    // The commit phase is transactional now, so the refusal arrives as
    // a rollback report rather than a bare io error. Nothing preceded
    // this entry, so the unwind is trivially clean.
    assert!(
        matches!(&err, pkg_payload::Error::CommitRolledBack { source, .. }
            if source.kind() == std::io::ErrorKind::IsADirectory),
        "got {err:?}"
    );
}
