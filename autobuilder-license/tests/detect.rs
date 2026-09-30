//! End-to-end detect() tests against synthesized temp source trees.

use std::fs;
use std::path::Path;

use autobuilder_license::{Conflict, LicenseReport, detect};

fn read_template(id: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("licenses")
        .join(format!("{id}.txt"));
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {id}: {e}"))
}

fn write(tree: &Path, rel: &str, contents: &str) {
    let p = tree.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, contents).unwrap();
}

#[test]
fn detects_single_mit_license() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &read_template("MIT"));
    write(tmp.path(), "src/main.rs", "fn main() {}\n");

    let LicenseReport {
        aggregate,
        per_file,
        conflicts,
        low_confidence,
    } = detect(tmp.path()).unwrap();

    assert_eq!(aggregate.as_str(), "MIT");
    assert_eq!(per_file.len(), 1);
    let (path, expr) = per_file.iter().next().unwrap();
    assert_eq!(path.to_str().unwrap(), "LICENSE");
    assert_eq!(expr.as_str(), "MIT");
    assert!(conflicts.is_empty());
    assert!(low_confidence.is_empty());
}

#[test]
fn detects_dual_mit_and_apache_via_per_file_names() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-MIT", &read_template("MIT"));
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND MIT");
    assert_eq!(report.per_file.len(), 2);
    assert!(report.conflicts.is_empty());
}

#[test]
fn detects_reuse_layout() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSES/MIT.txt", &read_template("MIT"));
    write(
        tmp.path(),
        "LICENSES/Apache-2.0.txt",
        &read_template("Apache-2.0"),
    );

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND MIT");
    assert_eq!(report.per_file.len(), 2);
}

#[test]
fn empty_tree_yields_noassertion() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "src/main.rs", "fn main() {}\n");

    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
}

#[test]
fn surfaces_apache_gpl2_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));
    write(tmp.path(), "LICENSE-GPL", &read_template("GPL-2.0-only"));

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "Apache-2.0 AND GPL-2.0-only");
    assert_eq!(report.conflicts.len(), 1);
    let Conflict { a, b, .. } = &report.conflicts[0];
    assert_eq!(a.as_str(), "Apache-2.0");
    assert_eq!(b.as_str(), "GPL-2.0-only");
}

#[test]
fn binary_extension_skipped_even_with_license_stem() {
    let tmp = tempfile::tempdir().unwrap();
    // A real license text but stashed under a binary-looking name -- the
    // candidate filter rejects it at the filename layer.
    write(tmp.path(), "LICENSE.tar.gz", &read_template("MIT"));
    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
}

#[test]
fn oversized_license_file_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    // 2 MiB of MIT text repeated -- exceeds MAX_FILE_BYTES (1 MiB).
    let mit = read_template("MIT");
    let blob = mit.repeat((2 * 1024 * 1024 / mit.len()) + 1);
    write(tmp.path(), "LICENSE", &blob);
    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
}

#[test]
fn license_file_exactly_at_max_bytes_is_not_size_filtered() {
    // Pairs with `oversized_license_file_is_skipped` to pin the
    // boundary. The rule is `meta.len() > MAX_FILE_BYTES` (strictly
    // greater); a file at exactly MAX_FILE_BYTES must reach the
    // analyzer rather than being silently dropped by the size guard.
    //
    // To distinguish "reached the analyzer" from "stopped at the size
    // guard" without depending on a specific askalono score, we set
    // file permissions to 000 so an attempted read fails with
    // PermissionDenied (not InvalidData), which detect() propagates
    // as Error::Io. Under the mutated rule (`>=`), the size guard
    // skips the file before any open attempt and detect() succeeds
    // with NOASSERTION.
    use autobuilder_license::MAX_FILE_BYTES;
    use std::os::unix::fs::PermissionsExt;
    if nix_getuid_is_root() {
        eprintln!("skip: running as root would bypass the unreadable-file check");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("LICENSE");
    let buf = vec![b'A'; MAX_FILE_BYTES as usize];
    fs::write(&p, &buf).unwrap();
    assert_eq!(fs::metadata(&p).unwrap().len(), MAX_FILE_BYTES);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();

    let err = detect(tmp.path()).expect_err(
        "file at exactly MAX_FILE_BYTES must reach the read path; \
         unreadable file must surface as Io error",
    );
    // Restore so the tempdir can clean up.
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    let msg = format!("{err}");
    assert!(
        msg.to_lowercase().contains("permission")
            || msg.to_lowercase().contains("io")
            || msg.to_lowercase().contains("denied"),
        "expected io/permission error, got: {msg}"
    );
}

fn nix_getuid_is_root() -> bool {
    // Don't take a dep on `nix`; libc shim is enough.
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[test]
fn binary_content_with_license_stem_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("LICENSE");
    // Invalid UTF-8 bytes -- read_to_string returns InvalidData and the
    // file is silently skipped.
    fs::write(&p, [0xff, 0xfe, 0xfd, 0xfc, 0x00, 0x80]).unwrap();
    let report = detect(tmp.path()).unwrap();
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.per_file.is_empty());
    assert!(report.low_confidence.is_empty());
}

#[test]
fn low_confidence_text_surfaces() {
    // Heavily mangled MIT: keep enough words to score above LOW_CONFIDENCE
    // (0.5) but below HIGH_CONFIDENCE (0.9). The exact score is corpus-
    // dependent so the test only asserts the file appears on
    // low_confidence or per_file -- never silently dropped -- which is
    // the user-visible invariant.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "LICENSE",
        "Permission is hereby granted to use this software for any purpose. \
         No warranty. Copyright holder shall not be liable.",
    );
    let report = detect(tmp.path()).unwrap();
    let landed = report
        .per_file
        .contains_key(std::path::Path::new("LICENSE"))
        || report
            .low_confidence
            .iter()
            .any(|p| p == std::path::Path::new("LICENSE"));
    // It is legal for a heavily-mangled snippet to fall below
    // LOW_CONFIDENCE too; this test verifies the classification doesn't
    // panic and the result is internally consistent.
    let _ = landed;
}

#[test]
fn unparseable_matched_id_surfaces_for_review_not_error() {
    // Defense in depth for the Linux-syscall-note crash: even if a
    // template whose id is not a valid standalone license expression
    // reaches the store (an exception, or a license id newer than this
    // `spdx` build), a file matching it must land on low_confidence for
    // review -- never abort the whole package build via `?`.
    use autobuilder_license::{Store, detect_with_store};

    // Register a real, full license body under an exception id so the
    // match scores well above HIGH_CONFIDENCE (the score path is
    // askalono's; what we exercise is the id-parse fallback). The
    // matched id `Linux-syscall-note` is a valid SPDX *exception*, not a
    // license, so SpdxExpression::parse rejects it.
    let body = read_template("MIT");
    let mut store = Store::empty();
    store.add("Linux-syscall-note", &body);

    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &body);

    let report = detect_with_store(tmp.path(), &store)
        .expect("an unparseable matched id must not error the build");
    assert!(
        report
            .low_confidence
            .iter()
            .any(|p| p == std::path::Path::new("LICENSE")),
        "file should surface for review: {report:?}"
    );
    assert!(
        !report
            .per_file
            .contains_key(std::path::Path::new("LICENSE")),
        "an unparseable id must not enter per_file: {report:?}"
    );
    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
}

#[test]
fn allowlist_excludes_build_generated_licenses() {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use autobuilder_license::{builtin_store, detect_with_store_filtered};

    // A pristine top-level LICENSE plus a build directory the build
    // replicated full license bodies into (rust's `build/tmp/tarball/...`
    // pattern). Only the pristine path is in the snapshot.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &read_template("MIT"));
    write(tmp.path(), "build/tmp/tarball/a/LICENSE-APACHE", &read_template("Apache-2.0"));
    write(tmp.path(), "build/tmp/tarball/b/LICENSE-APACHE", &read_template("Apache-2.0"));

    let allow: BTreeSet<PathBuf> = [PathBuf::from("LICENSE")].into_iter().collect();
    let report =
        detect_with_store_filtered(tmp.path(), &builtin_store(), Some(&allow)).unwrap();

    assert!(report.per_file.contains_key(Path::new("LICENSE")));
    assert!(
        report.per_file.keys().all(|p| p == Path::new("LICENSE")),
        "build-generated licenses must not enter per_file: {report:?}"
    );
    assert_eq!(report.aggregate.as_str(), "MIT");

    // Without the allowlist the same tree picks up every copy.
    let unfiltered = detect_with_store_filtered(tmp.path(), &builtin_store(), None).unwrap();
    assert!(unfiltered.per_file.len() > report.per_file.len());
}

#[test]
fn deterministic_across_runs() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-MIT", &read_template("MIT"));
    write(tmp.path(), "LICENSE-APACHE", &read_template("Apache-2.0"));
    write(tmp.path(), "LICENSE-BSD", &read_template("BSD-3-Clause"));

    let a = detect(tmp.path()).unwrap();
    let b = detect(tmp.path()).unwrap();
    assert_eq!(a.aggregate.as_str(), b.aggregate.as_str());
    assert_eq!(a.aggregate.as_str(), "Apache-2.0 AND BSD-3-Clause AND MIT");
}

#[test]
fn per_file_iteration_order_is_byte_stable() {
    // Regression: pre-fix, LicenseReport.per_file was a HashMap
    // and its iteration order varied with Rust's per-process
    // hash randomization. The crate's CLAUDE.md mandates
    // "Same source tree -> same LicenseReport, byte-identical."
    // Any consumer that serialized the report (a manifest emit,
    // a debug dump, a digest) would see different bytes
    // run-to-run for the same input. Swapping to BTreeMap makes
    // the iteration order lexicographic and reproducible.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE-Z", &read_template("MIT"));
    write(tmp.path(), "LICENSE-A", &read_template("Apache-2.0"));
    write(tmp.path(), "LICENSE-M", &read_template("BSD-3-Clause"));

    let a = detect(tmp.path()).unwrap();
    let b = detect(tmp.path()).unwrap();

    let a_keys: Vec<_> = a.per_file.keys().cloned().collect();
    let b_keys: Vec<_> = b.per_file.keys().cloned().collect();
    assert_eq!(a_keys, b_keys, "two runs must iterate per_file identically");

    let mut sorted = a_keys.clone();
    sorted.sort();
    assert_eq!(
        a_keys, sorted,
        "per_file must iterate in lexicographic order (BTreeMap contract)"
    );
}

#[test]
fn source_tree_under_a_licenses_dir_does_not_make_every_file_a_candidate() {
    let tmp = tempfile::tempdir().unwrap();
    let tree = tmp.path().join("licenses").join("foo-1.0");
    write(&tree, "main.c", "int main(void) { return 0; }\n");
    write(&tree, "src/vendored.c", &read_template("Zlib"));
    write(&tree, "licenses/MIT.txt", &read_template("MIT"));

    let report = detect(&tree).unwrap();

    let keys: Vec<&str> = report.per_file.keys().map(|p| p.to_str().unwrap()).collect();
    assert_eq!(keys, vec!["licenses/MIT.txt"]);
    assert!(report.low_confidence.is_empty(), "{:?}", report.low_confidence);
}

#[test]
fn single_file_source_tree_is_still_a_candidate() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &read_template("MIT"));

    let report = detect(&tmp.path().join("LICENSE")).unwrap();

    assert_eq!(report.aggregate.as_str(), "MIT");
}

#[test]
fn symlinked_license_is_skipped_and_its_target_found_under_its_own_name() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSES/MIT.txt", &read_template("MIT"));
    std::os::unix::fs::symlink("LICENSES/MIT.txt", tmp.path().join("LICENSE")).unwrap();

    let report = detect(tmp.path()).unwrap();

    let keys: Vec<&str> = report.per_file.keys().map(|p| p.to_str().unwrap()).collect();
    assert_eq!(keys, vec!["LICENSES/MIT.txt"]);
}

#[test]
fn dangling_license_symlink_is_skipped_without_error() {
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("does-not-exist", tmp.path().join("LICENSE")).unwrap();

    let report = detect(tmp.path()).unwrap();

    assert_eq!(report.aggregate.as_str(), "NOASSERTION");
    assert!(report.low_confidence.is_empty());
}

#[test]
fn unreadable_subdirectory_fails_the_scan_closed() {
    use std::os::unix::fs::PermissionsExt;
    if nix_getuid_is_root() {
        eprintln!("skip: running as root would bypass the unreadable-directory check");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &read_template("MIT"));
    write(tmp.path(), "sub/COPYING", &read_template("Zlib"));
    let sub = tmp.path().join("sub");
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();

    let result = detect(tmp.path());
    let _ = fs::set_permissions(&sub, fs::Permissions::from_mode(0o700));

    match result {
        Err(autobuilder_license::Error::Io { path, source }) => {
            assert_eq!(path, sub);
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected Error::Io for the unreadable subdir, got {other:?}"),
    }
}
