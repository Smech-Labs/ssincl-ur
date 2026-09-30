use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_gradle::probe;
use proptest::prelude::*;

fn applies_to(file: &str, body: &str) -> bool {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join(file), body).unwrap();
    probe().applies(t.path())
}

proptest! {
    #[test]
    fn arbitrary_scripts_never_panic(body in any::<String>(), kts in any::<bool>()) {
        let file = if kts { "build.gradle.kts" } else { "build.gradle" };
        let _ = applies_to(file, &body);
    }

    #[test]
    fn fully_line_commented_scripts_never_apply(lines in prop::collection::vec("[^\r\n]*", 0..16)) {
        let body: String = lines.iter().map(|l| format!("// {l}\n")).collect();
        prop_assert!(!applies_to("build.gradle", &body));
    }

    #[test]
    fn a_block_commented_app_plugin_never_applies(pre in "[a-z ]{0,8}", post in "[a-z ]{0,8}") {
        let body = format!("plugins {{\n  /* {pre} id 'application' {post} */\n}}\n");
        prop_assert!(!applies_to("build.gradle", &body));
    }
}
