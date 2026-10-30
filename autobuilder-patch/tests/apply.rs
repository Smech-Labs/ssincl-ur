use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_patch::{Error, PatchEntry, PatchSeries, PatchStage, apply_stage};

fn series_of(dir: &Path, entries: &[(&str, PatchStage, u32)]) -> PatchSeries {
    PatchSeries {
        patches: entries
            .iter()
            .map(|&(file, stage, strip)| PatchEntry {
                file: dir.join(file),
                stage,
                strip,
            })
            .collect(),
    }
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
    let parsed = series_of(dir.path(), &[("0001.patch", PatchStage::Build, 1)]);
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
    let parsed = series_of(
        dir.path(),
        &[
            ("a.patch", PatchStage::PreProbe, 1),
            ("b.patch", PatchStage::Build, 1),
        ],
    );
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
    let parsed = series_of(
        dir.path(),
        &[
            ("p.patch", PatchStage::PreProbe, 1),
            ("q.patch", PatchStage::PostBuild, 1),
        ],
    );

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
    let parsed = series_of(
        dir.path(),
        &[
            ("0001.patch", PatchStage::Build, 1),
            ("0002.patch", PatchStage::Build, 1),
        ],
    );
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
fn a_patch_already_in_the_tree_fails_instead_of_reversing() {
    // A backported fix that upstream merged: the tree already reads the way
    // the patch would leave it. Plain `--batch` "assumed -R" and put the old
    // line back with exit 0, in the dry run and the real run alike.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello, ur!\n").unwrap();
    write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, World!\n\
         +Hello, ur!\n",
    );
    let parsed = series_of(dir.path(), &[("0001.patch", PatchStage::Build, 1)]);
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    match &err {
        Error::PatchFailed { file, stderr, .. } => {
            assert!(file.ends_with("0001.patch"));
            assert!(stderr.contains("previously applied"), "{stderr}");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert_eq!(fs::read_to_string(source.join("hello.txt")).unwrap(), "Hello, ur!\n");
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
    let parsed = series_of(
        dir.path(),
        &[
            ("0001.patch", PatchStage::Build, 1),
            ("0002.patch", PatchStage::Build, 1),
        ],
    );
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
    let parsed = series_of(dir.path(), &[]);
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
    let parsed = series_of(dir.path(), &[("p.patch", PatchStage::Build, 2)]);
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert_eq!(fs::read_to_string(source.join("hello.txt")).unwrap(), "World\n");
}

#[test]
fn missing_patch_file_surfaces_failure() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let parsed = series_of(dir.path(), &[("missing.patch", PatchStage::Build, 1)]);
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(err, Error::PatchFailed { .. }));
}


fn assert_failed_and_pristine(source: &Path, series: &PatchSeries, files: &[(&str, &str)]) {
    let err = apply_stage(series, PatchStage::Build, source).unwrap_err();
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
    let series = series_of(dir.path(), &[("0001.patch", PatchStage::Build, 1)]);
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
    let series = series_of(dir.path(), &[("0001.patch", PatchStage::Build, 1)]);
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
    let series = series_of(
        dir.path(),
        &[
            ("0001.patch", PatchStage::Build, 1),
            ("0002.patch", PatchStage::Build, 1),
        ],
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

fn hostile_apply(dir: &Path, patch_body: &str, strip: u32) {
    let source = dir.join("src");
    let patch = write(dir.join("hostile.patch"), patch_body);
    let series = PatchSeries {
        patches: vec![PatchEntry {
            file: patch,
            stage: PatchStage::Build,
            strip,
        }],
    };
    assert!(apply_stage(&series, PatchStage::Build, &source).is_err());
}

fn hostile_setup() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("src")).unwrap();
    fs::create_dir(dir.path().join("out")).unwrap();
    let outside = dir.path().join("out").join("escape.txt");
    fs::write(&outside, "x\n").unwrap();
    (dir, outside)
}

#[test]
fn parent_traversal_in_patch_header_cannot_escape_source_tree() {
    let (dir, outside) = hostile_setup();
    hostile_apply(
        dir.path(),
        "--- a/../out/escape.txt\n+++ b/../out/escape.txt\n@@ -1 +1 @@\n-x\n+PWNED\n",
        1,
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "x\n");
}

#[test]
fn absolute_path_in_patch_header_cannot_escape_source_tree() {
    let (dir, outside) = hostile_setup();
    let o = outside.display();
    hostile_apply(
        dir.path(),
        &format!("--- {o}\n+++ {o}\n@@ -1 +1 @@\n-x\n+PWNED\n"),
        0,
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "x\n");
}

#[test]
fn symlinked_directory_in_tree_cannot_redirect_a_write() {
    let (dir, outside) = hostile_setup();
    std::os::unix::fs::symlink("../out", dir.path().join("src").join("link")).unwrap();
    hostile_apply(
        dir.path(),
        "--- a/link/escape.txt\n+++ b/link/escape.txt\n@@ -1 +1 @@\n-x\n+PWNED\n",
        1,
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "x\n");
}

#[test]
fn symlinked_file_in_tree_is_not_followed() {
    let (dir, outside) = hostile_setup();
    std::os::unix::fs::symlink(&outside, dir.path().join("src").join("f.txt")).unwrap();
    hostile_apply(
        dir.path(),
        "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-x\n+PWNED\n",
        1,
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "x\n");
}

#[test]
fn cumulative_patches_roll_back_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f.txt"), "v0\n").unwrap();
    for (n, from, to) in [(1, "v0", "v1"), (2, "v1", "v2"), (3, "v2", "v3")] {
        write(
            dir.path().join(format!("000{n}.patch")),
            &format!("--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-{from}\n+{to}\n"),
        );
    }
    write(
        dir.path().join("0004.patch"),
        "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-nomatch\n+v4\n",
    );
    let series = series_of(
        dir.path(),
        &[
            ("0001.patch", PatchStage::Build, 1),
            ("0002.patch", PatchStage::Build, 1),
            ("0003.patch", PatchStage::Build, 1),
            ("0004.patch", PatchStage::Build, 1),
        ],
    );
    assert_failed_and_pristine(&source, &series, &[("f.txt", "v0\n")]);
}
