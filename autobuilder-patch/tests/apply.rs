use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_patch::{Error, PatchEntry, PatchSeries, PatchStage, apply_stage, parse_series};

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
         +Hello, ur!\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patch]]
file = "0001.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(
        fs::read_to_string(source.join("hello.txt")).unwrap(),
        "Hello, ur!\n"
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
[[patch]]
file = "a.patch"
stage = "pre-probe"

[[patch]]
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
[[patch]]
file = "p.patch"
stage = "pre-probe"

[[patch]]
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
         +Hello, ur!\n",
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
[[patch]]
file = "0001.patch"

[[patch]]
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
         +Hello, ur!\n",
    );
    write(
        dir.path().join("0002.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, ur!\n\
         +Hello, ur 2!\n",
    );
    let series = write_series(
        dir.path(),
        r#"
[[patch]]
file = "0001.patch"

[[patch]]
file = "0002.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(
        fs::read_to_string(source.join("hello.txt")).unwrap(),
        "Hello, ur 2!\n"
    );
}

#[test]
fn empty_stage_is_no_op() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let series = write_series(dir.path(), "patch = []");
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
[[patch]]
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
[[patch]]
file = "missing.patch"
"#,
    );
    let parsed = parse_series(&series).unwrap();
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(err, Error::PatchFailed { .. }));
}


fn assert_failed_and_pristine(source: &Path, parsed_series: &Path, files: &[(&str, &str)]) {
    let parsed = parse_series(parsed_series).unwrap();
    let err = apply_stage(&parsed, PatchStage::Build, source).unwrap_err();
    assert!(matches!(err, Error::PatchFailed { .. }), "got {err:?}");
    for (name, body) in files {
        assert_eq!(fs::read_to_string(source.join(name)).unwrap(), *body, "{name}");
    }
}

#[test]
fn multi_file_patch_failing_on_second_file_leaves_tree_pristine() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.txt"), "a\n").unwrap();
    fs::write(source.join("b.txt"), "b\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n\
         --- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-nomatch\n+B\n",
    );
    let series = write_series(dir.path(), "[[patch]]\nfile = \"0001.patch\"\n");
    assert_failed_and_pristine(&source, &series, &[("a.txt", "a\n"), ("b.txt", "b\n")]);
}

#[test]
fn multi_hunk_patch_failing_on_later_hunk_leaves_tree_pristine() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let body: String = (1..=20).map(|i| format!("line{i}\n")).collect();
    fs::write(source.join("f.txt"), &body).unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/f.txt\n+++ b/f.txt\n\
         @@ -1,3 +1,3 @@\n-line1\n+LINE1\n line2\n line3\n\
         @@ -18,3 +18,3 @@\n line18\n-nomatch\n+LINE19\n line20\n",
    );
    let series = write_series(dir.path(), "[[patch]]\nfile = \"0001.patch\"\n");
    assert_failed_and_pristine(&source, &series, &[("f.txt", &body)]);
}

#[test]
fn failure_after_applied_patch_restores_both() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.txt"), "a\n").unwrap();
    fs::write(source.join("b.txt"), "b\n").unwrap();
    fs::write(source.join("c.txt"), "c\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n",
    );
    write(
        dir.path().join("0002.patch"),
        "--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-b\n+B\n\
         --- a/c.txt\n+++ b/c.txt\n@@ -1 +1 @@\n-nomatch\n+C\n",
    );
    let series = write_series(
        dir.path(),
        "[[patch]]\nfile = \"0001.patch\"\n\n[[patch]]\nfile = \"0002.patch\"\n",
    );
    assert_failed_and_pristine(
        &source,
        &series,
        &[("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c\n")],
    );
}

#[test]
fn relative_patch_path_resolves_against_cwd_not_source_tree() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello\n").unwrap();
    let abs = write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-Hello\n+World\n",
    );
    let cwd = std::env::current_dir().unwrap();
    let common = cwd.ancestors().find(|a| abs.starts_with(a)).unwrap();
    let mut rel = PathBuf::new();
    for _ in cwd.strip_prefix(common).unwrap().components() {
        rel.push("..");
    }
    rel.push(abs.strip_prefix(common).unwrap());
    assert!(!source.join(&rel).exists());
    let series = PatchSeries {
        patches: vec![PatchEntry {
            file: rel,
            stage: PatchStage::Build,
            strip: 1,
        }],
    };
    apply_stage(&series, PatchStage::Build, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("hello.txt")).unwrap(), "World\n");
}

#[test]
fn empty_patch_path_is_read_error() {
    let dir = tempfile::tempdir().unwrap();
    let series = PatchSeries {
        patches: vec![PatchEntry {
            file: PathBuf::new(),
            stage: PatchStage::Build,
            strip: 1,
        }],
    };
    let err = apply_stage(&series, PatchStage::Build, dir.path()).unwrap_err();
    assert!(matches!(err, Error::Read { .. }), "got {err:?}");
}
