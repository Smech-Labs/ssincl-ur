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
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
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
fn empty_text_yields_low_score() {
    let store = builtin_store();
    let result = store.inner().analyze(&TextData::from(""));
    assert!(result.score < 0.5, "score was {}", result.score);
}
