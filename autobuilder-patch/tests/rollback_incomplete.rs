// Lives in its own test binary because it mutates PATH in-process to install a
// shim `patch` that succeeds on forward apply and fails on reverse apply.
// Isolated from the other integration tests so cargo's parallel test runner
// does not inherit the mutated PATH in sibling tests.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use autobuilder_patch::{Error, PatchEntry, PatchSeries, PatchStage, apply_stage};

fn real_patch_path() -> String {
    let out = Command::new("/usr/bin/env")
        .args(["sh", "-c", "command -v patch"])
        .output()
        .expect("locate real patch");
    assert!(out.status.success(), "real patch not on PATH for setup");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn rollback_failure_surfaces_as_rollback_incomplete() {
    // Regression: pre-fix apply_stage rollback loop discarded reverse-apply
    // errors via `let _ = run_patch(...)`. A patch that succeeds forward but
    // fails reverse left the tree partway between "fully applied N-1" and
    // "fully restored" while the caller saw only the original PatchFailed
    // and assumed the documented "fully restored on failure" invariant held.
    // Post-fix the rollback failures are collected into
    // Error::RollbackIncomplete so the caller knows the tree is inconsistent.
    let real = real_patch_path();

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("hello.txt"), "Hello, World!\n").unwrap();

    fs::write(
        dir.path().join("0001.patch"),
        "--- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -Hello, World!\n\
         +Hello, ur!\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("0002.patch"),
        "--- a/missing.txt\n\
         +++ b/missing.txt\n\
         @@ -1 +1 @@\n\
         -nope\n\
         +nope2\n",
    )
    .unwrap();
    let parsed = PatchSeries {
        patches: ["0001.patch", "0002.patch"]
            .into_iter()
            .map(|f| PatchEntry {
                file: dir.path().join(f),
                stage: PatchStage::Build,
                strip: 1,
            })
            .collect(),
    };

    // Shim `patch`: forwards every invocation to the real patch unless the
    // argv contains "--reverse", in which case it exits 1 with a marker on
    // stderr. The shim is invoked via apply_stage's hardcoded `patch`
    // lookup, so it must live in a dir that comes first on PATH.
    let shim_dir = tempfile::tempdir().unwrap();
    let shim = shim_dir.path().join("patch");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = \"--reverse\" ]; then\n\
                 echo 'shim refused reverse apply' 1>&2\n\
                 exit 1\n\
               fi\n\
             done\n\
             exec {real} \"$@\"\n",
            real = real
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&shim).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&shim, perms).unwrap();

    let original_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", shim_dir.path().display(), original_path);
    // SAFETY: only this test in this binary; no other thread is reading PATH.
    unsafe {
        std::env::set_var("PATH", &new_path);
    }

    let err = apply_stage(&parsed, PatchStage::Build, &source).unwrap_err();

    // Restore PATH before any assertion can panic so the binary exit does
    // not leave a polluted environment for sibling test binaries (cargo
    // does re-exec per binary, so this is belt-and-braces).
    unsafe {
        std::env::set_var("PATH", original_path);
    }

    match err {
        Error::RollbackIncomplete {
            original,
            rollback_failures,
        } => {
            match *original {
                Error::PatchFailed { ref file, .. } => {
                    assert!(file.ends_with("0002.patch"), "original was {file:?}");
                }
                other => panic!("unexpected original failure: {other:?}"),
            }
            assert_eq!(
                rollback_failures.len(),
                1,
                "expected exactly one rollback failure (patch 0001 reverse-apply); got {rollback_failures:?}"
            );
            match &rollback_failures[0] {
                Error::PatchFailed { file, stderr, .. } => {
                    assert!(file.ends_with("0001.patch"), "rollback failure file: {file:?}");
                    assert!(
                        stderr.contains("shim refused reverse apply"),
                        "rollback stderr did not surface shim message: {stderr:?}"
                    );
                }
                other => panic!("unexpected rollback failure variant: {other:?}"),
            }
        }
        other => panic!("expected RollbackIncomplete, got {other:?}"),
    }
}
