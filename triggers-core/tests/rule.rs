//! TriggerRule and PathPattern surface tests not covered by the
//! glob/affected/default suites: round-tripping the pattern through
//! `as_str`, and rejecting non-UTF-8 paths cleanly (the matcher is
//! UTF-8-only because the watch globs and the changed-path universe both
//! come from filesystem layouts we own).

use std::path::{Path, PathBuf};
use std::time::Duration;

use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};

#[test]
fn pathpattern_as_str_returns_original_pattern() {
    let p = PathPattern::new("/usr/share/icons/**");
    assert_eq!(p.as_str(), "/usr/share/icons/**");
}

#[test]
fn pathpattern_new_accepts_string_and_str() {
    let from_str = PathPattern::new("/a/*");
    let from_string = PathPattern::new(String::from("/a/*"));
    assert_eq!(from_str, from_string);
    assert_eq!(from_string.as_str(), "/a/*");
}

#[test]
fn pathpattern_does_not_match_non_utf8_path() {
    // Construct a path whose bytes are not valid UTF-8. On Unix this is
    // representable; the matcher returns false rather than panicking or
    // doing a lossy conversion.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"/usr/lib/\xff\xfe.so");
        let p = PathPattern::new("/usr/lib/*.so");
        assert!(!p.matches(Path::new(bad)));
    }
}

#[test]
fn trigger_rule_matches_path_is_disjunction_over_watches() {
    let rule = TriggerRule {
        name: "fan-in".to_string(),
        watch: vec![
            PathPattern::new("/a/**"),
            PathPattern::new("/b/**"),
            PathPattern::new("/c/**"),
        ],
        command: Command::new("/bin/true", vec![]),
        timeout: Duration::from_secs(5),
        sandbox: SandboxSpec::default(),
        priority: Default::default(),
    };
    assert!(rule.matches_path(&PathBuf::from("/a/x")));
    assert!(rule.matches_path(&PathBuf::from("/b/x")));
    assert!(rule.matches_path(&PathBuf::from("/c/x")));
    assert!(!rule.matches_path(&PathBuf::from("/d/x")));
}

#[test]
fn trigger_rule_with_no_watches_matches_nothing() {
    let rule = TriggerRule {
        name: "empty".to_string(),
        watch: vec![],
        command: Command::new("/bin/true", vec![]),
        timeout: Duration::from_secs(5),
        sandbox: SandboxSpec::default(),
        priority: Default::default(),
    };
    assert!(!rule.matches_path(&PathBuf::from("/anything")));
}

#[test]
fn command_new_preserves_program_and_args() {
    let c = Command::new("/usr/bin/foo", vec!["-a".to_string(), "b".to_string()]);
    assert_eq!(c.program, "/usr/bin/foo");
    assert_eq!(c.args, vec!["-a".to_string(), "b".to_string()]);
}

#[test]
fn sandboxspec_default_is_empty() {
    let s = SandboxSpec::default();
    assert!(s.read_paths.is_empty());
    assert!(s.write_paths.is_empty());
}
