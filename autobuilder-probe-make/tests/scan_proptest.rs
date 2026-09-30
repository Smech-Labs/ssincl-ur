use autobuilder_core::Probe;
use autobuilder_probe_make::probe;
use proptest::prelude::*;
use tempfile::TempDir;

fn makefile_text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("include ".to_string()),
        Just("-include ".to_string()),
        Just("install".to_string()),
        Just(".PHONY".to_string()),
        Just("%".to_string()),
        Just("$(X)".to_string()),
        "[a-z:=#%$(){}\\\\ \t\r\n.;*?-]{1,12}",
        "[\u{e9}\u{3000}\u{1f600}:#\t\n]{1,4}",
    ];
    prop::collection::vec(piece, 0..40).prop_map(|v| v.concat())
}

fn applies_to(text: &str) -> bool {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), text).unwrap();
    probe().applies(td.path())
}

proptest! {
    #[test]
    fn scanning_arbitrary_text_never_panics(text in makefile_text()) {
        applies_to(&text);
    }

    #[test]
    fn appending_an_install_rule_always_applies(text in makefile_text()) {
        let with_install = format!("{text}\ninstall:\n");
        prop_assert!(applies_to(&with_install));
    }
}
