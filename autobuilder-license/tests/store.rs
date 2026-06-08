use askalono::TextData;
use autobuilder_license::builtin_store;

#[test]
fn builtin_store_contains_expected_corpus() {
    let store = builtin_store();
    let expected = [
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-4-Clause-UC",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-3.0-only",
        "MIT",
        "MPL-2.0",
        "Unlicense",
        "Zlib",
    ];
    let names: std::collections::BTreeSet<_> = store.inner().licenses().cloned().collect();
    for id in expected {
        assert!(names.contains(id), "missing {id} in builtin store");
    }
    assert_eq!(store.len(), expected.len());
}

#[test]
fn mit_text_matches_mit() {
    let store = builtin_store();
    let mit = include_str!("../licenses/MIT.txt");
    let result = store.inner().analyze(&TextData::from(mit));
    assert_eq!(result.name, "MIT");
    assert!(result.score > 0.9, "score was {}", result.score);
}

#[test]
fn apache_text_matches_apache() {
    let store = builtin_store();
    let apache = include_str!("../licenses/Apache-2.0.txt");
    let result = store.inner().analyze(&TextData::from(apache));
    assert_eq!(result.name, "Apache-2.0");
    assert!(result.score > 0.9, "score was {}", result.score);
}

#[test]
fn bsd_4_clause_uc_text_matches_itself() {
    let store = builtin_store();
    let bsd4 = include_str!("../licenses/BSD-4-Clause-UC.txt");
    let result = store.inner().analyze(&TextData::from(bsd4));
    assert_eq!(result.name, "BSD-4-Clause-UC");
    assert!(result.score > 0.9, "score was {}", result.score);
}

#[test]
fn empty_store_reports_empty() {
    let store = autobuilder_license::Store::empty();
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn populated_store_does_not_report_empty() {
    // Pairs with empty_store_reports_empty to kill the mutant that
    // would make is_empty() unconditionally return true.
    let store = builtin_store();
    assert!(!store.is_empty(), "builtin store must not be empty");
    let mut adhoc = autobuilder_license::Store::empty();
    adhoc.add("MIT", include_str!("../licenses/MIT.txt"));
    assert!(
        !adhoc.is_empty(),
        "store with one template must not be empty"
    );
}

#[test]
fn invalid_spdx_returns_error() {
    let err = autobuilder_license::SpdxExpression::parse("Not A Valid Expression !!!").unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("invalid SPDX expression"), "msg was {msg}");
}

#[test]
fn empty_text_yields_low_score() {
    let store = builtin_store();
    let result = store.inner().analyze(&TextData::from(""));
    assert!(result.score < 0.5, "score was {}", result.score);
}

#[test]
fn extend_from_reference_dir_loads_texts_and_skips_deprecated() {
    let dir = tempfile::tempdir().unwrap();
    // Distinct from every builtin template so it is not deduped away.
    std::fs::write(
        dir.path().join("CC0-1.0.txt"),
        "Unique reference license body for the load test.\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("deprecated_GPL-2.0.txt"), "old text").unwrap();
    std::fs::write(dir.path().join("README"), "not a template").unwrap();

    let mut store = builtin_store();
    let before = store.len();
    let loaded = store.extend_from_reference_dir(dir.path());
    assert_eq!(loaded, 1, "only the one non-deprecated .txt loads");
    assert_eq!(store.len(), before + 1);
}

// Regression: SPDX ships byte-identical texts under distinct ids (every
// `-only`/`-or-later` pair). Loading both leaves askalono's `analyze` to
// break the resulting top-score tie with a parallel unstable sort, whose
// winner flips between processes -- the manifest `[license].files[].spdx`
// diverges between the two reproducibility build passes and the repro gate
// rejects the package (observed live on util-linux 2.42.1). The store must
// collapse identical texts to one canonical id so no tie can form.
#[test]
fn extend_from_reference_dir_collapses_byte_identical_texts() {
    let gpl3 = include_str!("../licenses/GPL-3.0-only.txt");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("GPL-3.0-only.txt"), gpl3).unwrap();
    std::fs::write(dir.path().join("GPL-3.0-or-later.txt"), gpl3).unwrap();

    let mut store = autobuilder_license::Store::empty();
    let loaded = store.extend_from_reference_dir(dir.path());
    assert_eq!(loaded, 1, "identical texts collapse to a single template");

    let names: std::collections::BTreeSet<_> = store.inner().licenses().cloned().collect();
    // `-only` sorts before `-or-later`, so it is the canonical survivor.
    assert!(names.contains("GPL-3.0-only"), "kept id was {names:?}");
    assert!(
        !names.contains("GPL-3.0-or-later"),
        "the identical-text duplicate must not coexist: {names:?}"
    );

    // With only one matching template, the winner is deterministic.
    let m = store.inner().analyze(&askalono::TextData::from(gpl3));
    assert_eq!(m.name, "GPL-3.0-only");
}

#[test]
fn extend_from_reference_dir_dedupes_against_builtin_templates() {
    // The live util-linux case: builtin already has GPL-3.0-only, and the
    // reference set adds GPL-3.0-or-later with the byte-identical text.
    let gpl3 = include_str!("../licenses/GPL-3.0-only.txt");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("GPL-3.0-or-later.txt"), gpl3).unwrap();

    let mut store = builtin_store();
    let before = store.len();
    let loaded = store.extend_from_reference_dir(dir.path());
    assert_eq!(loaded, 0, "duplicate of a builtin template is dropped");
    assert_eq!(store.len(), before);

    let names: std::collections::BTreeSet<_> = store.inner().licenses().cloned().collect();
    assert!(
        !names.contains("GPL-3.0-or-later"),
        "must not add an id whose text duplicates a builtin: {names:?}"
    );
}

// Regression: the SPDX reference set ships exception bodies
// (Linux-syscall-note, GCC-exception-3.1, ...) as their own
// `<id>.txt`. A bare exception id is not a valid SPDX license
// expression, so a source file matched to one fails to parse
// downstream and aborts the whole package build (observed live on a
// meson build: "invalid SPDX expression: Linux-syscall-note"). The
// loader must drop exception texts and keep real licenses.
#[test]
fn extend_from_reference_dir_skips_exceptions() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Linux-syscall-note.txt"),
        "NOTE! This copyright does *not* cover user programs that use kernel \
services by normal system calls - this is merely considered normal use of \
the kernel, and does *not* fall under the heading of derived work.\n",
    )
    .unwrap();
    // A genuine license sharing no bytes with any builtin template.
    std::fs::write(
        dir.path().join("CC0-1.0.txt"),
        "Unique reference license body for the exception-skip test.\n",
    )
    .unwrap();

    let mut store = builtin_store();
    let before = store.len();
    let loaded = store.extend_from_reference_dir(dir.path());
    assert_eq!(loaded, 1, "only the real license loads; the exception is skipped");
    assert_eq!(store.len(), before + 1);

    let names: std::collections::BTreeSet<_> = store.inner().licenses().cloned().collect();
    assert!(
        !names.contains("Linux-syscall-note"),
        "exception id must not enter the matcher store: {names:?}"
    );
    assert!(names.contains("CC0-1.0"), "real license must load: {names:?}");
}

#[test]
fn extend_from_reference_dir_missing_dir_is_noop() {
    let mut store = builtin_store();
    let before = store.len();
    let loaded =
        store.extend_from_reference_dir(std::path::Path::new("/nonexistent/reference"));
    assert_eq!(loaded, 0);
    assert_eq!(store.len(), before);
}
