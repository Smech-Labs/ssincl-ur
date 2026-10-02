//! Override application tests.
//!
//! Verifies that ClassifyOverrides.prepend rules preempt the default ruleset
//! on first-match-wins, including for paths that the default ruleset would
//! otherwise have routed to `data` or `lib`.

use autobuilder_classify::{
    arch_neutral_from_overrides, arch_specific_from_overrides, default_arch_neutral,
    default_classifier, from_overrides, ArchNeutral, ClassifyOverrides, EntryKind, Pattern, Rule, Target,
};
use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};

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
fn override_demotes_unversioned_so_back_to_bin() {
    // Unversioned `.so` normally lands in dev under the default
    // ruleset, but a package shipping plugin-loaded shared objects
    // unversioned in /usr/lib*/ may want them in bin. An override
    // prepends a rule that wins first-match before the default
    // dev rule fires.
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/usr/lib*/lib*.so", "bin")],
        ..Default::default()
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/usr/lib64/libfoo.so"),
        reg("/usr/lib64/libfoo.so.1"),
    ];
    let out = c.classify(&files);
    assert_eq!(
        out.get("bin").map(|v| v.iter().map(|f| f.path()).collect::<Vec<_>>()),
        Some(vec!["/usr/lib64/libfoo.so"]),
    );
    assert_eq!(
        out.get("lib").map(|v| v.iter().map(|f| f.path()).collect::<Vec<_>>()),
        Some(vec!["/usr/lib64/libfoo.so.1"]),
    );
    assert!(!out.contains_key("dev"), "default dev rule must be preempted");
}

#[test]
fn override_creates_new_subpackage_with_extras_in_name() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/opt/foo/**", "extras")],
        ..Default::default()
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/opt/foo/bin/foo"),
        reg("/opt/foo/etc/foo.conf"),
        reg("/usr/bin/foo-cli"),
    ];
    let out = c.classify(&files);
    assert_eq!(out.get("extras").unwrap().len(), 2);
    assert_eq!(out.get("bin").unwrap().len(), 1);
}

#[test]
fn override_redirects_locale_to_data() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::fixed("/usr/share/locale/**", "data")],
        ..Default::default()
    };
    let c = from_overrides(&base, &overrides);
    let files = vec![
        reg("/usr/share/locale/en_US/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de/LC_MESSAGES/foo.mo"),
    ];
    let out = c.classify(&files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("data").unwrap().len(), 2);
    assert!(!out.keys().any(|k| k.starts_with("lang/")));
}

#[test]
fn override_can_carve_locale_into_custom_bucket() {
    let base = default_classifier();
    let overrides = ClassifyOverrides {
        prepend: vec![Rule::locale("/usr/share/locale/<L>/**", "i18n")],
        ..Default::default()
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
        ..Default::default()
    };
    let _c = from_overrides(&base, &overrides);
    let fresh = default_classifier();
    assert_eq!(base.rules.len(), fresh.rules.len());
}

#[test]
fn default_arch_neutral_covers_the_firmware_tree_and_nothing_else() {
    let n = default_arch_neutral();
    assert!(n.matches("/usr/lib/firmware/qcom/sm8550/adsp.mbn"));
    assert!(n.matches("/usr/lib/firmware/ath11k/board-2.bin"));
    // The firmware rule is anchored: a libdir sibling must stay a
    // candidate arch object.
    assert!(!n.matches("/usr/lib/firmware-tools/helper"));
    assert!(!n.matches("/usr/lib64/libfoo.so.1"));
    assert!(!n.matches("/usr/share/doc/foo/README"));
}

#[test]
fn recipe_arch_neutral_adds_to_the_defaults_rather_than_replacing_them() {
    let sample = "/usr/share/doc/gettext/examples/build-aux/csharpexec-test.exe";
    let overrides = ClassifyOverrides {
        arch_neutral: vec![Pattern::compile(sample)],
        ..Default::default()
    };
    let n = arch_neutral_from_overrides(&default_arch_neutral(), &overrides);
    assert!(n.matches(sample));
    assert!(n.matches("/usr/lib/firmware/amdgpu/vega10_ce.bin"));
    assert!(!n.matches("/usr/share/doc/gettext/examples/README"));
}

#[test]
fn arch_neutral_defaults_to_empty_and_matches_nothing() {
    let n = ArchNeutral::default();
    assert!(n.patterns.is_empty());
    assert!(!n.matches("/usr/lib/firmware/anything"));
}

fn kind_rule(pattern: &str, name: &str, kind: EntryKind) -> Rule {
    Rule {
        entry: Some(kind),
        ..Rule::fixed(pattern, name)
    }
}

fn entries_at(path: &str) -> Vec<FileEntry> {
    vec![
        reg(path),
        FileEntry::Symlink(SymlinkEntry {
            path: path.to_string(),
            target: "x".to_string(),
            uid: 0,
            gid: 0,
        }),
        FileEntry::Directory(DirectoryEntry {
            path: path.to_string(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        }),
    ]
}

#[test]
fn regular_and_directory_rules_reject_other_entry_kinds() {
    let overrides = ClassifyOverrides {
        prepend: vec![
            kind_rule("/opt/x", "r", EntryKind::Regular),
            kind_rule("/opt/x", "d", EntryKind::Directory),
        ],
        ..Default::default()
    };
    let out = from_overrides(&default_classifier(), &overrides).classify(&entries_at("/opt/x"));
    assert!(matches!(out["r"].as_slice(), [FileEntry::Regular(_)]));
    assert!(matches!(out["d"].as_slice(), [FileEntry::Directory(_)]));
    assert!(matches!(out["data"].as_slice(), [FileEntry::Symlink(_)]));
    assert_eq!(out.len(), 3);
}

#[test]
fn locale_target_without_capture_uses_the_bare_prefix() {
    let rule = Rule {
        target: Target::Locale("lang".to_string()),
        ..Rule::fixed("/opt/locale/**", "unused")
    };
    let overrides = ClassifyOverrides {
        prepend: vec![rule],
        ..Default::default()
    };
    let out = from_overrides(&default_classifier(), &overrides).classify(&[reg("/opt/locale/x")]);
    assert_eq!(out.keys().collect::<Vec<_>>(), vec!["lang"]);
}

#[test]
fn arch_specific_compiles_the_override_globs() {
    let overrides = ClassifyOverrides {
        arch_specific: vec![Pattern::compile("/usr/lib/kernel/*/vmlinuz")],
        ..Default::default()
    };
    let spec = arch_specific_from_overrides(&overrides);
    assert!(spec.matches("/usr/lib/kernel/6.9.0/vmlinuz"));
    assert!(!spec.matches("/usr/lib/kernel/6.9.0/config"));
}

#[test]
fn arch_specific_matches_nothing_without_overrides() {
    let spec = arch_specific_from_overrides(&ClassifyOverrides::default());
    assert!(!spec.matches("/usr/lib/kernel/6.9.0/vmlinuz"));
    assert!(!spec.matches("/usr/lib/firmware/x.bin"));
}

#[test]
fn arch_specific_globs_do_not_leak_into_arch_neutral() {
    let overrides = ClassifyOverrides {
        arch_specific: vec![Pattern::compile("/boot/**")],
        ..Default::default()
    };
    let neutral = arch_neutral_from_overrides(&default_arch_neutral(), &overrides);
    assert_eq!(neutral, default_arch_neutral());
    assert!(!neutral.matches("/boot/vmlinuz"));
}
