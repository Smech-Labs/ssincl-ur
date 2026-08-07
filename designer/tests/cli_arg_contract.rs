//! Exit-code + stderr contract for the `import-registry`, `add-seed`,
//! and `redo` subcommands' argument handling.
//!
//! These spawn the built binary (cargo-mutants rebuilds it per mutant),
//! so a wrong exit code or a missing/duplicated diagnostic here fails the
//! mutated build. They pin the handlers against the whole-body `-> SUCCESS`
//! replacement, the `--recipe-path` absolute-path `!` guards, the
//! arg-form detection (`leading_count(..) == 2`), the too-few-args guard
//! (`args.len() < 3`), and the flag-parse loop bound and index arithmetic.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_designer");

fn run(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn import_registry_with_no_args_exits_2() {
    // Pins the whole-body `-> SUCCESS` replacement: a handler that
    // silently succeeds on a usage error is the worst failure mode.
    let out = run(&["import-registry"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("needs"), "{}", stderr(&out));
}

#[test]
fn import_registry_rejects_unknown_flag() {
    // Drives the flag loop (kills the `while i < args.len()` bound and
    // the `args.len() < 3` -> `>` mutants, which both reroute away from
    // the "unknown flag" diagnostic).
    let out = run(&["import-registry", "d", "closure", "tree", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown flag"), "{}", stderr(&out));
}

#[test]
fn import_registry_note_without_value_exits_2() {
    // Exercises the `--note` branch index bump (`i += 1`): under `-=`
    // the loop spins forever (caught as a timeout); under `*=` it falls
    // through and never reports the missing value.
    let out = run(&["import-registry", "d", "closure", "tree", "--note"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--note needs a value"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn import_registry_three_explicit_args_skip_the_implied_form() {
    // A 3-positional invocation must NOT take the implied-data-dir
    // branch (`leading_count(..) == 2`) and must NOT trip the too-few
    // guard (`args.len() < 3`). A path-like first positional would be
    // rejected by reject_pathlike if the implied branch ran, and the
    // too-few guard would print "needs" -- neither must appear. Pins
    // the `== 2` -> `!= 2` and the `< 3` -> `== 3` / `<= 3` mutants.
    let t = tempfile::tempdir().unwrap();
    let out = run(&[
        "import-registry",
        t.path().to_str().unwrap(),
        "closure",
        "tree",
    ]);
    let err = stderr(&out);
    assert!(!err.contains("looks like a path"), "{err}");
    assert!(!err.contains("needs"), "{err}");
    // The empty flag loop must not run an extra iteration: `< 3` -> `<=`
    // would index args[len] and panic instead of skipping the loop.
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn import_registry_paused_flag_completes_the_loop() {
    // A recognised no-value flag must advance the loop index (`i += 1`
    // at the loop tail). Under `-=`, the index walks back onto the
    // `tree` positional and reports it as an unknown flag; under `*=`
    // the loop spins (timeout). Either way the real path never emits
    // "unknown flag" here.
    let t = tempfile::tempdir().unwrap();
    let out = run(&[
        "import-registry",
        t.path().to_str().unwrap(),
        "closure",
        "tree",
        "--paused",
    ]);
    assert!(!stderr(&out).contains("unknown flag"), "{}", stderr(&out));
}

#[test]
fn add_seed_with_no_args_exits_2() {
    let out = run(&["add-seed"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("needs"), "{}", stderr(&out));
}

#[test]
fn add_seed_rejects_unknown_flag() {
    let out = run(&["add-seed", "d", "closure", "name", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown flag"), "{}", stderr(&out));
}

#[test]
fn add_seed_rejects_relative_recipe_path() {
    // Pins the `!Path::is_absolute()` guard (the `delete !` mutant would
    // accept a relative path and silently proceed).
    let t = tempfile::tempdir().unwrap();
    let out = run(&[
        "add-seed",
        t.path().to_str().unwrap(),
        "closure",
        "name",
        "--recipe-path",
        "relative/path",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("must be absolute"), "{}", stderr(&out));
}

#[test]
fn redo_with_no_args_exits_2() {
    let out = run(&["redo"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("needs"), "{}", stderr(&out));
}

#[test]
fn redo_rejects_relative_recipe_path() {
    // Pins redo's `!src.is_absolute()` guard (the `delete !` mutant).
    let out = run(&[
        "redo",
        "d",
        "closure",
        "name",
        "--recipe-path",
        "relative/path",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("must be absolute"), "{}", stderr(&out));
}

// --- closure lifecycle: create / pause / resume / abandon ---

#[test]
fn create_with_no_args_exits_2() {
    let out = run(&["create"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("missing <closure>"), "{}", stderr(&out));
}

#[test]
fn create_rejects_unknown_flag() {
    let t = tempfile::tempdir().unwrap();
    let out = run(&["create", t.path().to_str().unwrap(), "c", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown flag"), "{}", stderr(&out));
}

#[test]
fn create_registry_without_value_exits_2() {
    // Exercises the `--registry` branch index bump: a wrong `i += 1`
    // mutation either spins (timeout) or skips the missing-value report.
    let t = tempfile::tempdir().unwrap();
    let out = run(&["create", t.path().to_str().unwrap(), "c", "--registry"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--registry needs a value"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn pause_with_no_args_exits_2() {
    let out = run(&["pause"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("missing <closure>"), "{}", stderr(&out));
}

#[test]
fn resume_rejects_unexpected_argument() {
    let t = tempfile::tempdir().unwrap();
    let out = run(&["resume", t.path().to_str().unwrap(), "c", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("unexpected argument"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn abandon_requires_reason() {
    // Pins the required-`--reason` guard: without it the closure would
    // go terminal carrying no operator note.
    let t = tempfile::tempdir().unwrap();
    let out = run(&["abandon", t.path().to_str().unwrap(), "c"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--reason TEXT is required"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn abandon_reason_without_value_exits_2() {
    let t = tempfile::tempdir().unwrap();
    let out = run(&["abandon", t.path().to_str().unwrap(), "c", "--reason"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--reason needs a value"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn abandon_accepts_force_as_a_bare_flag() {
    // --force is the documented escape from the staged-member guard, so
    // it must parse rather than land in the unexpected-argument arm.
    let t = tempfile::tempdir().unwrap();
    let out = run(&["abandon", t.path().to_str().unwrap(), "c", "--force"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--reason TEXT is required"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn closure_lifecycle_create_resume_pause_abandon_reap() {
    // End-to-end state machine over the real binary: create (paused) ->
    // resume (active) -> pause (paused) -> abandon (terminal) -> reap.
    // Pins every transition's exit code and the allowed_from gating.
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_str().unwrap();

    assert!(run(&["init", root]).status.success());

    let created = run(&["create", root, "life", "--note", "n"]);
    assert!(created.status.success(), "{}", stderr(&created));
    assert!(
        String::from_utf8_lossy(&created.stdout).contains("state:        paused"),
        "{}",
        String::from_utf8_lossy(&created.stdout)
    );

    // Duplicate create fails (exit 1), not a silent success.
    assert_eq!(run(&["create", root, "life"]).status.code(), Some(1));

    assert!(run(&["resume", root, "life"]).status.success());
    // Resuming an already-active closure is illegal (not in [paused]).
    assert_eq!(run(&["resume", root, "life"]).status.code(), Some(1));

    assert!(run(&["pause", root, "life"]).status.success());

    let abandoned = run(&["abandon", root, "life", "--reason", "done"]);
    assert!(abandoned.status.success(), "{}", stderr(&abandoned));

    // Terminal closure is now reapable; a non-terminal one is refused
    // above by construction (never abandoned).
    assert!(run(&["reap", root, "life", "--dry-run"]).status.success());
}
