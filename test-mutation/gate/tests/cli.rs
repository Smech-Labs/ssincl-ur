//! End-to-end CLI checks: spawn the binary, hand it real fixtures,
//! assert on stdout/exit. Mirrors what CI will do.

use std::io::Write;
use std::process::Command;

use tempfile::{NamedTempFile, TempDir};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_smech-test-mutation-gate")
}

fn write_schedule(targets: &[(&str, u32)]) -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    for (id, target) in targets {
        writeln!(
            f,
            "[[crate]]\nid = \"{id}\"\nkill_rate_target = {target}\n"
        )
        .unwrap();
    }
    f
}

fn write_outcomes(by_package: &[(&str, u32, u32, u32, u32)]) -> NamedTempFile {
    let mut entries: Vec<String> = vec![
        r#"{ "scenario": "Baseline", "summary": "Success" }"#.to_string(),
    ];
    for (pkg, caught, missed, unviable, timeout) in by_package {
        for _ in 0..*caught {
            entries.push(format!(
                r#"{{ "scenario": {{ "Mutant": {{ "package": "{pkg}" }} }}, "summary": "CaughtMutant" }}"#
            ));
        }
        for _ in 0..*missed {
            entries.push(format!(
                r#"{{ "scenario": {{ "Mutant": {{ "package": "{pkg}" }} }}, "summary": "MissedMutant" }}"#
            ));
        }
        for _ in 0..*unviable {
            entries.push(format!(
                r#"{{ "scenario": {{ "Mutant": {{ "package": "{pkg}" }} }}, "summary": "Unviable" }}"#
            ));
        }
        for _ in 0..*timeout {
            entries.push(format!(
                r#"{{ "scenario": {{ "Mutant": {{ "package": "{pkg}" }} }}, "summary": "Timeout" }}"#
            ));
        }
    }
    let mut f = NamedTempFile::new().unwrap();
    write!(f, r#"{{"outcomes":[{}]}}"#, entries.join(",")).unwrap();
    f
}

#[test]
fn verify_exits_zero_when_kill_rate_clears_target() {
    let schedule = write_schedule(&[("pkg-sign", 80)]);
    let outcomes = write_outcomes(&[("pkg-sign", 18, 1, 12, 0)]); // 94.7%

    let out = Command::new(bin_path())
        .args([
            "verify",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--crate",
            "pkg-sign",
            "--outcomes",
            outcomes.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0, stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PASS"), "stdout: {stdout}");
    assert!(stdout.contains("pkg-sign"), "stdout: {stdout}");
}

#[test]
fn verify_exits_one_when_kill_rate_below_target() {
    let schedule = write_schedule(&[("pkg-payload", 80)]);
    // 7 caught, 3 missed = 70.0% < 80
    let outcomes = write_outcomes(&[("pkg-payload", 7, 3, 0, 0)]);

    let out = Command::new(bin_path())
        .args([
            "verify",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--crate",
            "pkg-payload",
            "--outcomes",
            outcomes.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("FAIL"), "stdout: {stdout}");
}

#[test]
fn verify_all_aggregates_across_crates() {
    let schedule = write_schedule(&[("pkg-sign", 80), ("pkg-format", 80)]);
    let outcomes_dir = TempDir::new().unwrap();

    let mut f_sign = std::fs::File::create(outcomes_dir.path().join("pkg-sign.json")).unwrap();
    write!(
        f_sign,
        r#"{{"outcomes":[{}]}}"#,
        std::iter::repeat_n(r#"{ "scenario": { "Mutant": { "package": "pkg-sign" } }, "summary": "CaughtMutant" }"#, 18)
            .chain(std::iter::once(r#"{ "scenario": { "Mutant": { "package": "pkg-sign" } }, "summary": "MissedMutant" }"#))
            .collect::<Vec<_>>()
            .join(",")
    )
    .unwrap();

    let mut f_format = std::fs::File::create(outcomes_dir.path().join("pkg-format.json")).unwrap();
    write!(
        f_format,
        r#"{{"outcomes":[{}]}}"#,
        std::iter::repeat_n(r#"{ "scenario": { "Mutant": { "package": "pkg-format" } }, "summary": "CaughtMutant" }"#, 107)
            .collect::<Vec<_>>()
            .join(",")
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args([
            "verify-all",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--outcomes-dir",
            outcomes_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("pkg-sign"), "stdout: {stdout}");
    assert!(stdout.contains("pkg-format"), "stdout: {stdout}");
    assert!(stdout.contains("2/2 crates pass"), "stdout: {stdout}");
}

#[test]
fn verify_all_missing_outcomes_file_fails_not_aborts() {
    // A gated crate whose <crate>.json is absent must FAIL the gate
    // (exit 1), not abort the whole run as an I/O error (exit 3): a
    // crashed cargo-mutants run for one crate has to be distinguishable
    // from clean. pkg-sign has outcomes; pkg-format's file is missing.
    let schedule = write_schedule(&[("pkg-sign", 80), ("pkg-format", 80)]);
    let outcomes_dir = TempDir::new().unwrap();
    let mut f_sign = std::fs::File::create(outcomes_dir.path().join("pkg-sign.json")).unwrap();
    write!(
        f_sign,
        r#"{{"outcomes":[{}]}}"#,
        std::iter::repeat_n(r#"{ "scenario": { "Mutant": { "package": "pkg-sign" } }, "summary": "CaughtMutant" }"#, 18)
            .collect::<Vec<_>>()
            .join(",")
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args([
            "verify-all",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--outcomes-dir",
            outcomes_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("pkg-format"), "missing crate must still be reported: {stdout}");
}

#[test]
fn verify_all_malformed_outcomes_file_still_aborts() {
    // A present-but-unparseable file is a hard ParseOutcomes error
    // (exit 3), distinct from the missing-file FAIL above.
    let schedule = write_schedule(&[("pkg-sign", 80)]);
    let outcomes_dir = TempDir::new().unwrap();
    std::fs::write(outcomes_dir.path().join("pkg-sign.json"), b"{ not json").unwrap();

    let out = Command::new(bin_path())
        .args([
            "verify-all",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--outcomes-dir",
            outcomes_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "malformed file must abort");
}

#[test]
fn usage_with_no_args_exits_two() {
    let out = Command::new(bin_path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Usage"), "stderr: {stderr}");
}

#[test]
fn unknown_crate_in_schedule_errors_out() {
    let schedule = write_schedule(&[("pkg-sign", 80)]);
    let outcomes = write_outcomes(&[("pkg-sign", 18, 1, 12, 0)]);

    let out = Command::new(bin_path())
        .args([
            "verify",
            "--schedule",
            schedule.path().to_str().unwrap(),
            "--crate",
            "pkg-bogus",
            "--outcomes",
            outcomes.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "stderr: {stderr}");
    assert!(stderr.contains("not declared in the schedule"), "stderr: {stderr}");
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(bin_path()).args(args).output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn verify_all_with_schedule_text(text: &str) -> (Option<i32>, String, String) {
    let mut schedule = NamedTempFile::new().unwrap();
    schedule.write_all(text.as_bytes()).unwrap();
    let outcomes_dir = TempDir::new().unwrap();
    run(&[
        "verify-all",
        "--schedule",
        schedule.path().to_str().unwrap(),
        "--outcomes-dir",
        outcomes_dir.path().to_str().unwrap(),
    ])
}

#[test]
fn verify_all_empty_schedule_is_an_error() {
    let (code, stdout, stderr) = verify_all_with_schedule_text("# nothing gated\n");
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("no [[crate]] entries"), "stderr: {stderr}");
    assert!(!stdout.contains("PASS"), "stdout: {stdout}");
}

#[test]
fn verify_all_misspelled_crate_table_is_an_error() {
    let (code, stdout, stderr) =
        verify_all_with_schedule_text("[[crates]]\nid = \"pkg-sign\"\nkill_rate_target = 80\n");
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("crates"), "stderr: {stderr}");
}

#[test]
fn verify_all_duplicate_crate_id_is_an_error() {
    let (code, stdout, stderr) = verify_all_with_schedule_text(
        "[[crate]]\nid = \"pkg-sign\"\nkill_rate_target = 80\n\n[[crate]]\nid = \"pkg-sign\"\nkill_rate_target = 0\n",
    );
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("more than once"), "stderr: {stderr}");
}

#[test]
fn committed_schedule_still_loads() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../ci/schedule.toml");
    let s = test_mutation_gate::load_schedule(std::path::Path::new(path)).unwrap();
    assert!(!s.crates.is_empty());
}

fn verify_all_in(dir: &std::path::Path, targets: &[(&str, u32)]) -> (Option<i32>, String, String) {
    let schedule = write_schedule(targets);
    run(&[
        "verify-all",
        "--schedule",
        schedule.path().to_str().unwrap(),
        "--outcomes-dir",
        dir.to_str().unwrap(),
    ])
}

#[test]
fn verify_all_outcomes_path_that_is_a_directory_is_an_io_error() {
    let outcomes_dir = TempDir::new().unwrap();
    std::fs::create_dir(outcomes_dir.path().join("pkg-sign.json")).unwrap();
    let (code, stdout, stderr) = verify_all_in(outcomes_dir.path(), &[("pkg-sign", 80)]);
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("i/o error"), "stderr: {stderr}");
}

#[test]
fn verify_all_unsearchable_outcomes_dir_is_an_io_error_not_a_missing_file() {
    use std::os::unix::fs::PermissionsExt;
    let outer = TempDir::new().unwrap();
    let outcomes_dir = outer.path().join("out");
    std::fs::create_dir(&outcomes_dir).unwrap();
    std::fs::write(outcomes_dir.join("pkg-sign.json"), b"{\"outcomes\":[]}").unwrap();
    std::fs::set_permissions(&outcomes_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::metadata(outcomes_dir.join("pkg-sign.json")).is_ok() {
        std::fs::set_permissions(&outcomes_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        return; // running with CAP_DAC_OVERRIDE; permissions are not enforced
    }
    let (code, stdout, stderr) = verify_all_in(&outcomes_dir, &[("pkg-sign", 80)]);
    std::fs::set_permissions(&outcomes_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("i/o error"), "stderr: {stderr}");
}

#[test]
fn verify_all_file_without_the_crates_package_is_a_hard_error() {
    let outcomes_dir = TempDir::new().unwrap();
    let other = write_outcomes(&[("pkg-other", 5, 0, 0, 0)]);
    std::fs::copy(other.path(), outcomes_dir.path().join("pkg-sign.json")).unwrap();
    let (code, stdout, stderr) = verify_all_in(outcomes_dir.path(), &[("pkg-sign", 80)]);
    assert_eq!(code, Some(3), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("no mutants"), "stderr: {stderr}");
}

fn verify_one(schedule: &str, crate_id: &str, outcomes: &str) -> (Option<i32>, String, String) {
    run(&[
        "verify",
        "--schedule",
        schedule,
        "--crate",
        crate_id,
        "--outcomes",
        outcomes,
    ])
}

#[test]
fn help_exits_zero_on_stdout() {
    for flag in ["--help", "-h", "help"] {
        let (code, stdout, _) = run(&[flag]);
        assert_eq!(code, Some(0), "{flag}");
        assert!(stdout.contains("Usage"), "{flag}: {stdout}");
    }
}

#[test]
fn unknown_subcommand_exits_two() {
    let (code, _, stderr) = run(&["bogus"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unknown subcommand: bogus"), "stderr: {stderr}");
}

#[test]
fn missing_required_flags_exit_two() {
    let (code, _, stderr) = run(&["verify", "--schedule", "s.toml", "--outcomes", "o.json"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("all required"), "stderr: {stderr}");
    let (code, _, stderr) = run(&["verify-all", "--schedule", "s.toml"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("verify-all"), "stderr: {stderr}");
}

#[test]
fn unexpected_flag_exits_two() {
    let (code, _, stderr) = run(&["verify", "--bogus", "x"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unexpected arg '--bogus'"), "stderr: {stderr}");
    let (code, _, stderr) = run(&["verify-all", "--outcomes", "x"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unexpected arg '--outcomes'"), "stderr: {stderr}");
}

#[test]
fn flag_without_value_exits_two() {
    let (code, _, stderr) = run(&["verify-all", "--outcomes-dir", "d", "--schedule"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("--schedule needs a value"), "stderr: {stderr}");
}

#[test]
fn nonexistent_schedule_exits_three() {
    let outcomes = write_outcomes(&[("pkg-sign", 1, 0, 0, 0)]);
    let (code, _, stderr) = verify_one(
        "/nonexistent/schedule.toml",
        "pkg-sign",
        outcomes.path().to_str().unwrap(),
    );
    assert_eq!(code, Some(3));
    assert!(stderr.contains("i/o error"), "stderr: {stderr}");
}

#[test]
fn malformed_schedule_exits_three() {
    let mut schedule = NamedTempFile::new().unwrap();
    schedule.write_all(b"[[crate]\nid = ").unwrap();
    let outcomes = write_outcomes(&[("pkg-sign", 1, 0, 0, 0)]);
    let (code, _, stderr) = verify_one(
        schedule.path().to_str().unwrap(),
        "pkg-sign",
        outcomes.path().to_str().unwrap(),
    );
    assert_eq!(code, Some(3));
    assert!(stderr.contains("failed to parse schedule"), "stderr: {stderr}");
}

#[test]
fn nonexistent_outcomes_exits_three_for_verify() {
    let schedule = write_schedule(&[("pkg-sign", 80)]);
    let (code, _, stderr) = verify_one(
        schedule.path().to_str().unwrap(),
        "pkg-sign",
        "/nonexistent/outcomes.json",
    );
    assert_eq!(code, Some(3));
    assert!(stderr.contains("i/o error"), "stderr: {stderr}");
}

#[test]
fn crate_absent_from_outcomes_exits_three_with_no_mutants() {
    let schedule = write_schedule(&[("pkg-sign", 80), ("pkg-tar", 80)]);
    let outcomes = write_outcomes(&[("pkg-sign", 3, 0, 0, 0)]);
    let (code, _, stderr) = verify_one(
        schedule.path().to_str().unwrap(),
        "pkg-tar",
        outcomes.path().to_str().unwrap(),
    );
    assert_eq!(code, Some(3));
    assert!(stderr.contains("no mutants"), "stderr: {stderr}");
}

#[test]
fn only_unviable_outcomes_fail_with_na_rate() {
    let schedule = write_schedule(&[("pkg-sign", 0)]);
    let outcomes = write_outcomes(&[("pkg-sign", 0, 0, 4, 0)]);
    let (code, stdout, _) = verify_one(
        schedule.path().to_str().unwrap(),
        "pkg-sign",
        outcomes.path().to_str().unwrap(),
    );
    assert_eq!(code, Some(1), "stdout: {stdout}");
    assert!(stdout.contains("kill=n/a"), "stdout: {stdout}");
    assert!(stdout.contains("FAIL"), "stdout: {stdout}");
}

#[test]
fn verify_all_failure_prints_fail_verdict() {
    let outcomes_dir = TempDir::new().unwrap();
    let low = write_outcomes(&[("pkg-sign", 1, 9, 0, 0)]);
    std::fs::copy(low.path(), outcomes_dir.path().join("pkg-sign.json")).unwrap();
    let (code, stdout, _) = verify_all_in(outcomes_dir.path(), &[("pkg-sign", 80)]);
    assert_eq!(code, Some(1), "stdout: {stdout}");
    assert!(stdout.contains("kill=10.0%"), "stdout: {stdout}");
    assert!(stdout.contains("verdict: FAIL (0/1 crates pass)"), "stdout: {stdout}");
}
