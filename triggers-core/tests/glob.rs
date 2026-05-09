//! Glob matcher behavior. Single `*` is segment-bounded (does not consume
//! `/`), double `**` is segment-spanning. Both are anchored: the pattern
//! must consume the full text. These properties are what make
//! `affected_rules` predictable -- a rule's watch glob does not silently
//! match a different subtree.

use triggers_core::glob;

#[test]
fn literal_pattern_matches_only_exact_text() {
    assert!(glob::matches("/usr/lib", "/usr/lib"));
    assert!(!glob::matches("/usr/lib", "/usr/lib/"));
    assert!(!glob::matches("/usr/lib", "/usr/lib/foo"));
    assert!(!glob::matches("/usr/lib", "/usr"));
}

#[test]
fn single_star_matches_within_one_segment() {
    assert!(glob::matches("/usr/lib*/foo", "/usr/lib/foo"));
    assert!(glob::matches("/usr/lib*/foo", "/usr/lib64/foo"));
    assert!(!glob::matches("/usr/lib*/foo", "/usr/share/foo"));
}

#[test]
fn single_star_does_not_consume_slash() {
    assert!(!glob::matches("/usr/*", "/usr/lib/foo"));
    assert!(glob::matches("/usr/*", "/usr/lib"));
    assert!(glob::matches("/usr/*", "/usr/"));
}

#[test]
fn double_star_consumes_slashes() {
    assert!(glob::matches("/usr/share/icons/**", "/usr/share/icons/hicolor"));
    assert!(glob::matches(
        "/usr/share/icons/**",
        "/usr/share/icons/hicolor/16x16/foo.png"
    ));
    // ** matches the empty trailing tail too -- the directory itself with a
    // trailing slash counts as a descendant.
    assert!(glob::matches("/usr/share/icons/**", "/usr/share/icons/"));
    // The directory entry without trailing slash is the parent, not a
    // descendant; that does not match.
    assert!(!glob::matches("/usr/share/icons/**", "/usr/share/icons"));
    // Sibling subtree must not leak in.
    assert!(!glob::matches("/usr/share/icons/**", "/usr/share/applications/x"));
}

#[test]
fn star_within_filename() {
    assert!(glob::matches("/usr/lib/lib*.so*", "/usr/lib/libc.so.6"));
    assert!(glob::matches("/usr/lib/lib*.so*", "/usr/lib/libc.so"));
    assert!(!glob::matches("/usr/lib/lib*.so*", "/usr/lib/foo.txt"));
}

#[test]
fn extension_match() {
    assert!(glob::matches("/x/*.pp", "/x/foo.pp"));
    assert!(glob::matches("/x/*.pp", "/x/.pp"));
    assert!(!glob::matches("/x/*.pp", "/x/foo.po"));
    assert!(!glob::matches("/x/*.pp", "/x/sub/foo.pp"));
}

#[test]
fn empty_pattern_matches_only_empty_text() {
    assert!(glob::matches("", ""));
    assert!(!glob::matches("", "a"));
    assert!(!glob::matches("a", ""));
}

#[test]
fn double_star_alone_matches_anything() {
    assert!(glob::matches("**", ""));
    assert!(glob::matches("**", "/"));
    assert!(glob::matches("**", "/usr/lib/foo"));
}

#[test]
fn pattern_with_trailing_chars_after_star_must_match_tail() {
    assert!(glob::matches("/usr/*/lib", "/usr/local/lib"));
    assert!(!glob::matches("/usr/*/lib", "/usr/local/lib/foo"));
    assert!(!glob::matches("/usr/*/lib", "/usr/lib"));
}

#[test]
fn anchoring_rejects_partial_matches() {
    assert!(!glob::matches("/usr/lib", "/usr/lib/extra"));
    assert!(!glob::matches("/usr/lib", "extra/usr/lib"));
}
