use std::path::Path;
use std::process::Command;

use crate::{Error, PatchEntry, PatchSeries, PatchStage};

pub fn apply_stage(
    series: &PatchSeries,
    stage: PatchStage,
    source_tree: &Path,
) -> Result<(), Error> {
    let to_apply: Vec<&PatchEntry> = series
        .patches
        .iter()
        .filter(|p| p.stage == stage)
        .collect();
    let mut applied: Vec<&PatchEntry> = Vec::new();
    for entry in &to_apply {
        let result = run_patch(entry, source_tree, false, true)
            .and_then(|()| run_patch(entry, source_tree, false, false));
        match result {
            Ok(()) => applied.push(entry),
            Err(e) => {
                let mut rollback_failures: Vec<Error> = Vec::new();
                for back in applied.iter().rev() {
                    if let Err(rb) = run_patch(back, source_tree, true, false) {
                        rollback_failures.push(rb);
                    }
                }
                if rollback_failures.is_empty() {
                    return Err(e);
                }
                return Err(Error::RollbackIncomplete {
                    original: Box::new(e),
                    rollback_failures,
                });
            }
        }
    }
    Ok(())
}

fn run_patch(
    entry: &PatchEntry,
    source_tree: &Path,
    reverse: bool,
    dry_run: bool,
) -> Result<(), Error> {
    let input = std::path::absolute(&entry.file).map_err(|source| Error::Read {
        path: entry.file.clone(),
        source,
    })?;
    let mut cmd = Command::new("patch");
    cmd.arg(format!("-p{}", entry.strip))
        .arg("--directory")
        .arg(source_tree)
        .arg("--input")
        .arg(&input)
        .arg("--batch")
        // `--batch` alone takes a patch whose change is already in the tree
        // for a reversed one, applies it backwards and exits 0, so a fix
        // upstream merged would be silently undone by the recipe still
        // carrying it. `--forward` skips it and fails instead; on a rollback
        // it fails a patch that is not applied rather than applying it.
        .arg("--forward")
        .arg("--no-backup-if-mismatch")
        .arg("--reject-file=-");
    if reverse {
        cmd.arg("--reverse");
    }
    if dry_run {
        cmd.arg("--dry-run");
    }
    let output = cmd.output().map_err(|source| Error::Spawn {
        file: entry.file.clone(),
        source,
    })?;
    if !output.status.success() {
        let mut diag = String::from_utf8_lossy(&output.stderr).into_owned();
        diag.push_str(&String::from_utf8_lossy(&output.stdout));
        return Err(Error::PatchFailed {
            file: entry.file.clone(),
            code: output.status.code(),
            stderr: diag,
        });
    }
    Ok(())
}
