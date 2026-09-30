use version_stamp::{VERSION, stamp};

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
