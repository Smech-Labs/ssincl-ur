//! Override application tests.
//!
//! Verifies that ClassifyOverrides.prepend rules preempt the default ruleset
//! on first-match-wins, including for paths that the default ruleset would
//! otherwise have routed to `main` or `libs`.

use autobuilder_classify::{default_classifier, from_overrides, ClassifyOverrides, Rule};
use pkg_format::{FileEntry, RegularFile};

fn reg(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.to_string(),
        mode: 0o644,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

#[test]
fn override_demotes_unversioned_so_back_to_main() {
    // Unversioned `.so` normally lands in devel under the default
    // ruleset, but a package shipping plugin-loaded shared objects
    // unversioned in /usr/lib*/ may want them in main. An override
    // prepends a rule that wins first-match before the default
    // devel rule fires.
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/usr/lib*/lib*.so", "main")],
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/usr/lib64/libfoo.so"),
        reg("/usr/lib64/libfoo.so.1"),
    ];
    let out = c.classify(&files);
    assert_eq!(
        out.get("main").map(|v| v.iter().map(|f| f.path()).collect::<Vec<_>>()),
        Some(vec!["/usr/lib64/libfoo.so"]),
    );
    assert_eq!(
        out.get("libs").map(|v| v.iter().map(|f| f.path()).collect::<Vec<_>>()),
        Some(vec!["/usr/lib64/libfoo.so.1"]),
    );
    assert!(out.get("devel").is_none(), "default devel rule must be preempted");
}

#[test]
fn override_creates_new_subpackage_with_extras_in_name() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/opt/foo/**", "extras")],
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/opt/foo/bin/foo"),
        reg("/opt/foo/etc/foo.conf"),
        reg("/usr/bin/foo-cli"),
    ];
    let out = c.classify(&files);
    assert_eq!(out.get("extras").unwrap().len(), 2);
    assert_eq!(out.get("main").unwrap().len(), 1);
}

#[test]
fn override_redirects_locale_to_main() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/usr/share/locale/**", "main")],
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/usr/share/locale/en_US/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de/LC_MESSAGES/foo.mo"),
    ];
    let out = c.classify(&files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("main").unwrap().len(), 2);
    assert!(!out.keys().any(|k| k.starts_with("lang/")));
}

#[test]
fn override_can_carve_locale_into_custom_bucket() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::locale("/usr/share/locale/<L>/**", "i18n")],
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![reg("/usr/share/locale/fr/LC_MESSAGES/foo.mo")];
    let out = c.classify(&files);
    assert!(out.contains_key("i18n/fr"));
    assert!(!out.contains_key("lang/fr"));
}

#[test]
fn empty_overrides_match_defaults() {
    let base = default_classifier();
    let c = from_overrides(&base, &ClassifyOverrides::default());
    assert_eq!(c.rules.len(), base.rules.len());
}

#[test]
fn override_does_not_mutate_the_baseline() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/opt/**", "extras")],
    };
    let _c = from_overrides(&base, &overrides);
    let fresh = default_classifier();
    assert_eq!(base.rules.len(), fresh.rules.len());
}
