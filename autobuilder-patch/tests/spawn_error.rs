// Lives in its own test binary because it mutates PATH in-process; isolating
// it from the other integration tests keeps cargo's parallel test runner from
// having sibling tests inherit the empty PATH.

use std::fs;

use autobuilder_patch::{Error, PatchStage, apply_stage, parse_series};

#[test]
fn spawn_error_when_patch_tool_missing() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello\n").unwrap();
    fs::write(
        dir.path().join("p.patch"),
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-Hello\n+World\n",
    )
    .unwrap();
    let series = dir.path().join("series.toml");
    fs::write(
        &series,
        r#"
[[patches]]
file = "p.patch"
"#,
    )
    .unwrap();
    let parsed = parse_series(&series).unwrap();

    let empty = tempfile::tempdir().unwrap();
    // SAFETY: only test in this binary; no other thread is reading PATH.
    unsafe {
        std::env::set_var("PATH", empty.path());
    }
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(err, Error::Spawn(_)));
    assert!(err.to_string().contains("patch tool"));
}
