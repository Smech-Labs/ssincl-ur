// Own test binary: it mutates PATH to install a shim `patch`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use autobuilder_patch::{Error, PatchEntry, PatchSeries, PatchStage, apply_stage};

#[test]
fn a_failed_middle_rollback_does_not_stop_the_others() {
    let out = Command::new("/usr/bin/env")
        .args(["sh", "-c", "command -v patch"])
        .output()
        .unwrap();
    let real = String::from_utf8(out.stdout).unwrap().trim().to_string();

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let mut patches = Vec::new();
    for name in ["a", "b", "c"] {
        fs::write(source.join(format!("{name}.txt")), "x\n").unwrap();
        let p = dir.path().join(format!("{name}.patch"));
        fs::write(
            &p,
            format!("--- a/{name}.txt\n+++ b/{name}.txt\n@@ -1 +1 @@\n-x\n+y\n"),
        )
        .unwrap();
        patches.push(p);
    }
    let bad = dir.path().join("d.patch");
    fs::write(&bad, "--- a/d.txt\n+++ b/d.txt\n@@ -1 +1 @@\n-x\n+y\n").unwrap();
    patches.push(bad);
    let series = PatchSeries {
        patches: patches
            .into_iter()
            .map(|file| PatchEntry {
                file,
                stage: PatchStage::Build,
                strip: 1,
            })
            .collect(),
    };

    let shim_dir = tempfile::tempdir().unwrap();
    let shim = shim_dir.path().join("patch");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\n\
             case \"$*\" in *b.patch*--reverse*) echo refused 1>&2; exit 1;; esac\n\
             exec {real} \"$@\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();

    let original_path = std::env::var("PATH").unwrap_or_default();
    // SAFETY: the only test in this binary; no other thread reads PATH.
    unsafe {
        std::env::set_var("PATH", format!("{}:{original_path}", shim_dir.path().display()));
    }
    let err = apply_stage(&series, PatchStage::Build, &source).unwrap_err();
    unsafe {
        std::env::set_var("PATH", original_path);
    }

    match err {
        Error::RollbackIncomplete {
            rollback_failures, ..
        } => {
            assert_eq!(rollback_failures.len(), 1, "{rollback_failures:?}");
            assert!(
                matches!(&rollback_failures[0], Error::PatchFailed { file, .. } if file.ends_with("b.patch"))
            );
        }
        other => panic!("expected RollbackIncomplete, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(source.join("a.txt")).unwrap(), "x\n");
    assert_eq!(fs::read_to_string(source.join("b.txt")).unwrap(), "y\n");
    assert_eq!(fs::read_to_string(source.join("c.txt")).unwrap(), "x\n");
}
