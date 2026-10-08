// Lives in its own test binary because it mutates PATH in-process; isolating
// it from the other integration tests keeps cargo's parallel test runner from
// having sibling tests inherit the empty PATH.

use std::fs;

use autobuilder_patch::{Error, PatchEntry, PatchSeries, PatchStage, apply_stage};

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
    let parsed = PatchSeries {
        patches: vec![PatchEntry {
            file: dir.path().join("p.patch"),
            stage: PatchStage::Build,
            strip: 1,
        }],
    };

    let empty = tempfile::tempdir().unwrap();
    // SAFETY: only test in this binary; no other thread is reading PATH.
    unsafe {
        std::env::set_var("PATH", empty.path());
    }
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(&err, Error::Spawn { file, .. } if file.ends_with("p.patch")));
    let msg = err.to_string();
    assert!(msg.contains("p.patch") && msg.contains("`patch` from PATH"), "{msg}");
}
