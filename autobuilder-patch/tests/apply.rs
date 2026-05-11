use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_patch::{Error, PatchStage, apply_stage, parse_series};

fn write_series(dir: &Path, body: &str) -> PathBuf {
    let p = dir.join("series.toml");
    fs::write(&p, body).unwrap();
    p
}

fn write(path: PathBuf, body: &str) -> PathBuf {
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn applies_a_single_build_patch() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello, World!\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, World!\n\
         +Hello, urlinux!\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "0001.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(
        fs::read_to_string(source.join("hello.txt")).unwrap(),
        "Hello, urlinux!\n"
    );
}

#[test]
fn only_patches_in_matching_stage_apply() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.txt"), "A\n").unwrap();
    fs::write(source.join("b.txt"), "B\n").unwrap();
    write(
        dir.path().join("a.patch"),
        "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-A\n+AA\n",
    );
    write(
        dir.path().join("b.patch"),
        "--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-B\n+BB\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "a.patch"
stage = "pre-probe"

[[patches]]
file = "b.patch"
stage = "build"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("a.txt")).unwrap(), "A\n");
    assert_eq!(fs::read_to_string(source.join("b.txt")).unwrap(), "BB\n");
}

#[test]
fn pre_probe_and_post_build_stages_each_isolate() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("p.txt"), "P\n").unwrap();
    fs::write(source.join("q.txt"), "Q\n").unwrap();
    write(
        dir.path().join("p.patch"),
        "--- a/p.txt\n+++ b/p.txt\n@@ -1 +1 @@\n-P\n+PP\n",
    );
    write(
        dir.path().join("q.patch"),
        "--- a/q.txt\n+++ b/q.txt\n@@ -1 +1 @@\n-Q\n+QQ\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "p.patch"
stage = "pre-probe"

[[patches]]
file = "q.patch"
stage = "post-build"
"#,
    );
    let parsed = parse_series(&series).unwrap();

    apply_stage(&parsed, PatchStage::PreProbe, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("p.txt")).unwrap(), "PP\n");
    assert_eq!(fs::read_to_string(source.join("q.txt")).unwrap(), "Q\n");

    apply_stage(&parsed, PatchStage::PostBuild, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("q.txt")).unwrap(), "QQ\n");
}

#[test]
fn failing_patch_rolls_back_previously_applied() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello, World!\n").unwrap();
    fs::write(source.join("other.txt"), "kept\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, World!\n\
         +Hello, urlinux!\n",
    );
    write(
        dir.path().join("0002.patch"),
        "--- a/missing.txt\n\
         +++ b/missing.txt\n\
         @@ -1 +1 @@\n\
         -this won't match\n\
         +nope\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "0001.patch"

[[patches]]
file = "0002.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    match &err {
        Error::PatchFailed { file, .. } => {
            assert!(file.ends_with("0002.patch"));
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert!(err.to_string().contains("0002.patch"));
    // First patch reverse-applied: hello.txt back to original.
    assert_eq!(
        fs::read_to_string(source.join("hello.txt")).unwrap(),
        "Hello, World!\n"
    );
    assert_eq!(fs::read_to_string(source.join("other.txt")).unwrap(), "kept\n");
}

#[test]
fn series_order_preserved_within_stage() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello, World!\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, World!\n\
         +Hello, urlinux!\n",
    );
    write(
        dir.path().join("0002.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, urlinux!\n\
         +Hello, urlinux 2!\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "0001.patch"

[[patches]]
file = "0002.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(
        fs::read_to_string(source.join("hello.txt")).unwrap(),
        "Hello, urlinux 2!\n"
    );
}

#[test]
fn empty_stage_is_no_op() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let series = write_series(dir.path(), "patches = []");
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    apply_stage(&parsed, PatchStage::PreProbe, &source).unwrap();
    apply_stage(&parsed, PatchStage::PostBuild, &source).unwrap();
}

#[test]
fn strip_argument_respected() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello\n").unwrap();
    write(
        dir.path().join("p.patch"),
        "--- foo/bar/hello.txt\n\
         +++ foo/bar/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello\n\
         +World\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "p.patch"
strip = 2
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("hello.txt")).unwrap(), "World\n");
}

#[test]
fn missing_patch_file_surfaces_failure() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let series = write_series(
        dir.path(),
        r#"
[[patches]]
file = "missing.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(err, Error::PatchFailed { .. }));
}

