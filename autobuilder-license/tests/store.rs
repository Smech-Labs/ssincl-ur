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
    std::fs::write(
        dir.path().join("CC0-1.0.txt"),
        include_str!("../licenses/MIT.txt"),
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

#[test]
fn extend_from_reference_dir_missing_dir_is_noop() {
    let mut store = builtin_store();
    let before = store.len();
    let loaded =
        store.extend_from_reference_dir(std::path::Path::new("/nonexistent/reference"));
    assert_eq!(loaded, 0);
    assert_eq!(store.len(), before);
}
