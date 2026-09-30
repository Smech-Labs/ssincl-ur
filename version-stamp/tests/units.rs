use version_stamp::{VERSION, pick, stamp};

#[test]
fn substituted_tarball_version_wins() {
    assert_eq!(pick(Some("v0.4.1\n"), Some("v0.9-3-gabc"), Some("0.0.0")), "v0.4.1");
}

#[test]
fn unsubstituted_placeholder_falls_through_to_describe() {
    assert_eq!(
        pick(Some("$Format:%(describe:tags)$\n"), Some("v0.9-3-gabc"), Some("0.0.0")),
        "v0.9-3-gabc"
    );
}

#[test]
fn empty_or_missing_version_file_falls_through_to_describe() {
    assert_eq!(pick(Some("  \n"), Some("v0.9"), Some("0.0.0")), "v0.9");
    assert_eq!(pick(None, Some("v0.9"), Some("0.0.0")), "v0.9");
}

#[test]
fn cargo_version_is_the_last_resort() {
    assert_eq!(pick(None, None, Some("0.0.0")), "0.0.0");
    assert_eq!(pick(Some("$Format:x$"), Some(""), Some("0.0.0")), "0.0.0");
}

#[test]
fn nothing_at_all_is_unknown() {
    assert_eq!(pick(None, None, None), "unknown");
    assert_eq!(pick(Some(""), Some(" "), Some("")), "unknown");
}

#[test]
fn describe_output_is_trimmed() {
    assert_eq!(pick(None, Some("v0.9-3-gabc-dirty\n"), None), "v0.9-3-gabc-dirty");
}

#[test]
fn only_the_first_line_is_kept() {
    assert_eq!(pick(Some("v1\nv2\n"), None, None), "v1");
    assert_eq!(pick(None, Some("\n v0.9-3-gabc \nextra"), None), "v0.9-3-gabc");
    assert_eq!(pick(None, None, Some("0.1\r\n0.2")), "0.1");
}

#[test]
fn format_prefix_is_only_a_placeholder_in_the_version_file() {
    assert_eq!(pick(None, Some("$Format-ish"), Some("0.0.0")), "$Format-ish");
}

#[test]
fn baked_version_is_not_the_placeholder() {
    assert!(!VERSION.is_empty());
    assert!(!VERSION.starts_with("$Format"));
    if std::path::Path::new("../.git").exists() {
        assert_ne!(VERSION, "0.0.0");
    }
}

#[test]
fn stamp_is_component_slash_version() {
    assert_eq!(stamp("dispatch"), format!("dispatch/{VERSION}"));
}
