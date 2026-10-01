//! Real-world patch fixtures.
//!
//! Each test stands up a source tree representative of an upstream tarball
//! layout, builds a patch series modeled on patterns seen in
//! the wild (multi-hunk single-file, multi-file in one patch, new file via
//! /dev/null, deletion via /dev/null, large context window with fuzz, and
//! cross-stage staging), and runs apply_stage end to end.

use std::fs;
use std::path::Path;

use autobuilder_patch::{PatchEntry, PatchSeries, PatchStage, apply_stage};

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

fn write_patch(dir: &Path, name: &str, body: &str) {
    fs::write(dir.join(name), body).unwrap();
}

fn write_source(source: &Path, rel: &str, body: &str) {
    let path = source.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

// --------------------------------------------------------------------------
// fixture 1: zlib-style three-hunk CVE backport in a single file.

#[test]
fn zlib_style_multi_hunk_single_file() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("zlib-1.3");
    write_source(
        &source,
        "inflate.c",
        "/* header */\n\
         int a = 0;\n\
         int b = 0;\n\
         int c = 0;\n\
         int d = 0;\n\
         int e = 0;\n\
         int f = 0;\n\
         int g = 0;\n\
         int h = 0;\n\
         int i = 0;\n\
         int j = 0;\n\
         /* footer */\n",
    );
    write_patch(
        dir.path(),
        "0001-CVE-2024-fake-bounds.patch",
        "--- a/inflate.c\n\
         +++ b/inflate.c\n\
         @@ -1,5 +1,5 @@\n\
         \x20/* header */\n\
         -int a = 0;\n\
         +int a = 1;\n\
         \x20int b = 0;\n\
         \x20int c = 0;\n\
         \x20int d = 0;\n\
         @@ -6,3 +6,3 @@\n\
         \x20int e = 0;\n\
         -int f = 0;\n\
         +int f = 6;\n\
         \x20int g = 0;\n\
         @@ -10,3 +10,3 @@\n\
         \x20int i = 0;\n\
         -int j = 0;\n\
         +int j = 9;\n\
         \x20/* footer */\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-CVE-2024-fake-bounds.patch", PatchStage::Build, 1),
        ],
    );
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();

    let out = fs::read_to_string(source.join("inflate.c")).unwrap();
    assert!(out.contains("int a = 1;"));
    assert!(out.contains("int f = 6;"));
    assert!(out.contains("int j = 9;"));
    // Untouched lines remain.
    assert!(out.contains("int b = 0;"));
}

// --------------------------------------------------------------------------
// fixture 2: coreutils-style multi-file patch in a single unified diff.

#[test]
fn coreutils_style_multi_file_in_one_patch() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("coreutils-9.5");
    write_source(&source, "src/cat.c", "int cat(void) { return 0; }\n");
    write_source(&source, "src/ls.c", "int ls(void) { return 0; }\n");
    write_patch(
        dir.path(),
        "0001-fix-return-codes.patch",
        "--- a/src/cat.c\n\
         +++ b/src/cat.c\n\
         @@ -1 +1 @@\n\
         -int cat(void) { return 0; }\n\
         +int cat(void) { return EXIT_SUCCESS; }\n\
         --- a/src/ls.c\n\
         +++ b/src/ls.c\n\
         @@ -1 +1 @@\n\
         -int ls(void) { return 0; }\n\
         +int ls(void) { return EXIT_SUCCESS; }\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-fix-return-codes.patch", PatchStage::Build, 1),
        ],
    );
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();

    assert_eq!(
        fs::read_to_string(source.join("src/cat.c")).unwrap(),
        "int cat(void) { return EXIT_SUCCESS; }\n"
    );
    assert_eq!(
        fs::read_to_string(source.join("src/ls.c")).unwrap(),
        "int ls(void) { return EXIT_SUCCESS; }\n"
    );
}

// --------------------------------------------------------------------------
// fixture 3: a Debian-style patch that creates a brand new file via /dev/null.

#[test]
fn debian_style_new_file_via_dev_null() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("openssl-3.3");
    fs::create_dir(&source).unwrap();
    write_source(&source, "README", "openssl\n");
    write_patch(
        dir.path(),
        "0001-add-debian-changelog.patch",
        "--- /dev/null\n\
         +++ b/debian/changelog\n\
         @@ -0,0 +1,3 @@\n\
         +openssl (3.3.0-1) unstable; urgency=medium\n\
         +\n\
         +  * Initial upload.\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-add-debian-changelog.patch", PatchStage::Build, 1),
        ],
    );
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();

    let created = fs::read_to_string(source.join("debian/changelog")).unwrap();
    assert!(created.contains("openssl (3.3.0-1) unstable"));
    assert!(created.contains("Initial upload."));
    // Pre-existing files remain.
    assert_eq!(fs::read_to_string(source.join("README")).unwrap(), "openssl\n");
}

// --------------------------------------------------------------------------
// fixture 4: a patch that deletes a file via /dev/null on the +++ side.

#[test]
fn delete_file_via_dev_null_target() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("oldpkg-1.0");
    write_source(&source, "obsolete.c", "void obsolete(void) {}\n");
    write_source(&source, "main.c", "int main(void) { return 0; }\n");
    write_patch(
        dir.path(),
        "0001-drop-obsolete.patch",
        "--- a/obsolete.c\n\
         +++ /dev/null\n\
         @@ -1 +0,0 @@\n\
         -void obsolete(void) {}\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-drop-obsolete.patch", PatchStage::Build, 1),
        ],
    );
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();

    // GNU patch leaves an empty file behind by default; what matters is
    // that the original content is gone.
    let remaining = fs::read_to_string(source.join("obsolete.c")).unwrap_or_default();
    assert!(!remaining.contains("void obsolete"));
    // Sibling files untouched.
    assert_eq!(
        fs::read_to_string(source.join("main.c")).unwrap(),
        "int main(void) { return 0; }\n"
    );
}

// --------------------------------------------------------------------------
// fixture 5: large context window with line-drift fuzz tolerance.
// GNU patch tolerates up to 2 lines of context drift by default.

#[test]
fn patch_with_context_drift_is_tolerated() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("util-linux-2.40");
    // The upstream file has two extra leading lines compared to the
    // patch's expected context -- patch should still locate the hunk.
    write_source(
        &source,
        "src/mount.c",
        "// SPDX-License-Identifier: GPL-2.0\n\
         // upstream header\n\
         #include <stdio.h>\n\
         #include <string.h>\n\
         #include <unistd.h>\n\
         \n\
         int mount_one(const char *src) {\n\
         \treturn 0;\n\
         }\n",
    );
    write_patch(
        dir.path(),
        "0001-mount-bump-default.patch",
        "--- a/src/mount.c\n\
         +++ b/src/mount.c\n\
         @@ -1,7 +1,7 @@\n\
         \x20#include <stdio.h>\n\
         \x20#include <string.h>\n\
         \x20#include <unistd.h>\n\
         \x20\n\
         \x20int mount_one(const char *src) {\n\
         -\treturn 0;\n\
         +\treturn 42;\n\
         \x20}\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-mount-bump-default.patch", PatchStage::Build, 1),
        ],
    );
    apply_stage(&parsed, PatchStage::Build, &source).unwrap();

    let out = fs::read_to_string(source.join("src/mount.c")).unwrap();
    assert!(out.contains("return 42;"));
    // Original leading comment lines preserved.
    assert!(out.starts_with("// SPDX-License-Identifier: GPL-2.0"));
}

// --------------------------------------------------------------------------
// fixture 6: an autotools-style cross-stage workflow -- one patch in
// pre-probe (e.g., autotools regeneration prep), one in build (compile
// fix), one in post-build (install-tree fixup).

#[test]
fn autotools_style_three_stage_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("foo-1.0");
    write_source(&source, "configure.ac", "AC_INIT([foo],[1.0])\n");
    write_source(&source, "src/foo.c", "int answer = 0;\n");
    write_source(&source, "Makefile.in", "all:\n\t@echo build\n");

    write_patch(
        dir.path(),
        "0001-configure-bump.patch",
        "--- a/configure.ac\n\
         +++ b/configure.ac\n\
         @@ -1 +1 @@\n\
         -AC_INIT([foo],[1.0])\n\
         +AC_INIT([foo],[1.0.1])\n",
    );
    write_patch(
        dir.path(),
        "0002-fix-answer.patch",
        "--- a/src/foo.c\n\
         +++ b/src/foo.c\n\
         @@ -1 +1 @@\n\
         -int answer = 0;\n\
         +int answer = 42;\n",
    );
    write_patch(
        dir.path(),
        "0003-makefile-quiet.patch",
        "--- a/Makefile.in\n\
         +++ b/Makefile.in\n\
         @@ -1,2 +1,2 @@\n\
         \x20all:\n\
         -\t@echo build\n\
         +\t@echo built quietly\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001-configure-bump.patch", PatchStage::PreProbe, 1),
            ("0002-fix-answer.patch", PatchStage::Build, 1),
            ("0003-makefile-quiet.patch", PatchStage::PostBuild, 1),
        ],
    );

    // Pre-probe stage first.
    apply_stage(&parsed, PatchStage::PreProbe, &source).unwrap();
    assert!(
        fs::read_to_string(source.join("configure.ac"))
            .unwrap()
            .contains("1.0.1")
    );
    // Build and post-build files untouched at this point.
    assert!(
        fs::read_to_string(source.join("src/foo.c"))
            .unwrap()
            .contains("answer = 0")
    );

    apply_stage(&parsed, PatchStage::Build, &source).unwrap();
    assert!(
        fs::read_to_string(source.join("src/foo.c"))
            .unwrap()
            .contains("answer = 42")
    );

    apply_stage(&parsed, PatchStage::PostBuild, &source).unwrap();
    assert!(
        fs::read_to_string(source.join("Makefile.in"))
            .unwrap()
            .contains("built quietly")
    );
}

// --------------------------------------------------------------------------
// fixture 7: kernel-style series with three small consecutive patches that
// edit the same file -- exercises within-stage ordering for cumulative
// edits and that rollback after the third patch restores all three.

#[test]
fn kernel_style_cumulative_patches_then_failure() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("linux-6.7");
    write_source(&source, "kernel/sched/core.c", "const int v = 1;\n");

    // Three cumulative patches: 1 -> 2 -> 3.
    write_patch(
        dir.path(),
        "0001.patch",
        "--- a/kernel/sched/core.c\n\
         +++ b/kernel/sched/core.c\n\
         @@ -1 +1 @@\n\
         -const int v = 1;\n\
         +const int v = 2;\n",
    );
    write_patch(
        dir.path(),
        "0002.patch",
        "--- a/kernel/sched/core.c\n\
         +++ b/kernel/sched/core.c\n\
         @@ -1 +1 @@\n\
         -const int v = 2;\n\
         +const int v = 3;\n",
    );
    write_patch(
        dir.path(),
        "0003-broken.patch",
        "--- a/kernel/sched/core.c\n\
         +++ b/kernel/sched/core.c\n\
         @@ -1 +1 @@\n\
         -const int v = 99;\n\
         +const int v = 100;\n",
    );
    let parsed = series_of(
        dir.path(),
        &[
            ("0001.patch", PatchStage::Build, 1),
            ("0002.patch", PatchStage::Build, 1),
            ("0003-broken.patch", PatchStage::Build, 1),
        ],
    );
    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();
    assert!(matches!(
        err,
        autobuilder_patch::Error::PatchFailed { .. }
    ));
    // Rollback of 0002 then 0001 restores the original content.
    assert_eq!(
        fs::read_to_string(source.join("kernel/sched/core.c")).unwrap(),
        "const int v = 1;\n"
    );
}
