//! Per-build-system parsers for a package's own test-suite output.
//!
//! Each build system reports test counts in its own shape; these pure
//! functions turn the captured `make check` / `ctest` / `meson test` /
//! `cargo test` output into one normalized [`CheckResult`]. The result is
//! advisory data recorded per N-V-R, never a build gate -- see
//! docs/design/package-testing.md.
//!
//! A parser that does not recognize its input yields `status =
//! ParseError` with zero counts: a wrong count is worse than no count.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The suite ran and produced a parseable summary.
    Ran,
    /// The probe declares no check command -- nothing to run.
    #[default]
    NoSuite,
    /// The suite ran but its output could not be parsed for counts.
    ParseError,
    /// The suite failed to run (no `check` target, crashed, or timed out
    /// before producing a summary).
    FailedToRun,
}

/// Normalized aggregate result of one package check run.
///
/// `passed`/`failed`/`skipped` are the load-bearing minimum; `errored`
/// and `xfailed` are filled when the format exposes them. `extra` is the
/// forward-compatibility valve for per-probe numbers (xpass, measured,
/// filtered, timeouts, totals) that do not warrant a typed field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CheckResult {
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub errored: u32,
    pub xfailed: u32,
    pub status: CheckStatus,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, i64>,
}

impl CheckResult {
    /// The probe has no check command -- nothing was run.
    pub fn no_suite() -> CheckResult {
        CheckResult {
            status: CheckStatus::NoSuite,
            ..CheckResult::default()
        }
    }
}

/// Turn a finished check run into a [`CheckResult`].
///
/// `success`/`timed_out` come from the sandbox exit; `stdout`/`stderr`
/// are the captured streams (build systems split the summary across them
/// inconsistently, so both are scanned). The status is derived from
/// whether a summary parsed AND how the process exited:
///
/// - parsed a summary -> `Ran` (a suite that ran and reported failures is
///   still `Ran`; the counts carry the verdict, not the status).
/// - no summary + timed out -> `FailedToRun` (hung suite).
/// - no summary + non-zero exit -> `FailedToRun` (e.g. no `check` target).
/// - no summary + clean exit -> `ParseError` (ran but unreadable output).
pub fn classify(
    probe_name: &str,
    stdout: &[u8],
    stderr: &[u8],
    success: bool,
    timed_out: bool,
) -> CheckResult {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(stderr));

    match parse_counts(probe_name, &text) {
        Some(mut r) => {
            r.status = CheckStatus::Ran;
            r
        }
        None => CheckResult {
            status: if timed_out || !success {
                CheckStatus::FailedToRun
            } else {
                CheckStatus::ParseError
            },
            ..CheckResult::default()
        },
    }
}

/// Parse just the counts for a probe, or `None` if no summary is found.
/// Kept separate from [`classify`] so the parsers are trivially unit- and
/// proptest-able over raw text without synthesizing exit codes.
pub fn parse_counts(probe_name: &str, text: &str) -> Option<CheckResult> {
    match probe_name {
        "autotools" | "make" => parse_automake(text),
        "cmake" => parse_ctest(text),
        "meson" => parse_meson(text),
        "cargo" => parse_cargo(text),
        _ => None,
    }
}

/// Trailing non-negative integer on a line: the value after a `label`.
/// `# PASS:  8` -> 8, `Ok:   10` -> 10. Returns None if no digits trail.
fn trailing_u32(line: &str) -> Option<u32> {
    let digits: String = line
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// automake's parallel-harness summary box. Recursive `make check` emits
/// one box per subdirectory with a suite, so counts are summed across all
/// boxes. `XPASS` (unexpected pass) is folded into `failed` (it is a test
/// regression), recorded under `extra["xpass"]`.
fn parse_automake(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut xpass: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let l = line.trim_start();
        let body = match l.strip_prefix("# ") {
            Some(b) => b,
            None => continue,
        };
        let (label, rest) = match body.split_once(':') {
            Some(p) => p,
            None => continue,
        };
        let n = match trailing_u32(rest) {
            Some(n) => n,
            None => continue,
        };
        match label.trim() {
            "PASS" => r.passed += n,
            "FAIL" => r.failed += n,
            "SKIP" => r.skipped += n,
            "XFAIL" => r.xfailed += n,
            "ERROR" => r.errored += n,
            "XPASS" => {
                xpass += n as i64;
                r.failed += n;
            }
            _ => continue,
        }
        seen = true;
    }
    if !seen {
        return None;
    }
    if xpass > 0 {
        r.extra.insert("xpass".into(), xpass);
    }
    Some(r)
}

/// `cargo test` prints one `test result: ...` line per test binary plus
/// the doctest run; counts are summed. `ignored` maps to `skipped`;
/// `measured`/`filtered out` ride `extra`.
fn parse_cargo(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut measured: i64 = 0;
    let mut filtered: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let l = line.trim_start();
        let body = match l.strip_prefix("test result:") {
            Some(b) => b,
            None => continue,
        };
        // "ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; ..."
        for field in body.split(';') {
            let field = field.trim().trim_end_matches('.');
            let n = match first_u32(field) {
                Some(n) => n,
                None => continue,
            };
            if field.ends_with("passed") {
                r.passed += n;
            } else if field.ends_with("failed") {
                r.failed += n;
            } else if field.ends_with("ignored") {
                r.skipped += n;
            } else if field.ends_with("measured") {
                measured += n as i64;
            } else if field.ends_with("filtered out") {
                filtered += n as i64;
            }
        }
        seen = true;
    }
    if !seen {
        return None;
    }
    if measured > 0 {
        r.extra.insert("measured".into(), measured);
    }
    if filtered > 0 {
        r.extra.insert("filtered_out".into(), filtered);
    }
    Some(r)
}

/// First non-negative integer anywhere in `s` (`ok. 5 passed` -> 5,
/// `0 filtered out` -> 0). Cargo prefixes the count with `ok.`/`FAILED.`,
/// so a plain first-token parse is not enough.
fn first_u32(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    let start = bytes.iter().position(|b| b.is_ascii_digit())?;
    let end = bytes[start..]
        .iter()
        .position(|b| !b.is_ascii_digit())
        .map(|p| start + p)
        .unwrap_or(bytes.len());
    s[start..end].parse().ok()
}

/// ctest's tail summary: `100% tests passed, 1 tests failed out of 12`.
/// Skipped tests, when ctest reports them, appear as a separate
/// `Total Test time` block; the failed/out-of pair is the load-bearing
/// signal, so passed = total - failed.
fn parse_ctest(text: &str) -> Option<CheckResult> {
    for line in text.lines() {
        let l = line.trim();
        if !l.contains("tests failed out of") {
            continue;
        }
        // "... NN% tests passed, M tests failed out of Z"
        let (_, after_passed) = l.split_once("tests passed,")?;
        let failed = first_u32(after_passed.trim())?;
        let (_, after_out_of) = l.split_once("out of")?;
        let total = first_u32(after_out_of.trim())?;
        let passed = total.saturating_sub(failed);
        return Some(CheckResult {
            passed,
            failed,
            ..CheckResult::default()
        });
    }
    None
}

/// meson test's label summary block:
/// `Ok / Expected Fail / Fail / Unexpected Pass / Skipped / Timeout`.
/// Fail and Unexpected Pass are both failures; Timeout maps to errored;
/// Expected Fail maps to xfailed.
fn parse_meson(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut upass: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let (label, rest) = match line.split_once(':') {
            Some(p) => p,
            None => continue,
        };
        let n = match trailing_u32(rest) {
            Some(n) => n,
            None => continue,
        };
        match label.trim() {
            "Ok" => r.passed += n,
            "Fail" => r.failed += n,
            "Skipped" => r.skipped += n,
            "Expected Fail" => r.xfailed += n,
            "Timeout" => r.errored += n,
            "Unexpected Pass" => {
                upass += n as i64;
                r.failed += n;
            }
            _ => continue,
        }
        seen = true;
    }
    if !seen {
        return None;
    }
    if upass > 0 {
        r.extra.insert("unexpected_pass".into(), upass);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automake_sums_summary_box() {
        let text = "\
============================================================================
Testsuite summary for foo 1.0
============================================================================
# TOTAL: 10
# PASS:  8
# FAIL:  1
# XFAIL: 0
# XPASS: 0
# SKIP:  1
# ERROR: 0
============================================================================
";
        let r = parse_automake(text).expect("summary parses");
        assert_eq!(r.passed, 8);
        assert_eq!(r.failed, 1);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.errored, 0);
    }

    #[test]
    fn automake_sums_multiple_boxes_and_folds_xpass() {
        let text = "\
# PASS:  3
# FAIL:  1
# XPASS: 2
# SKIP:  0
# PASS:  4
# FAIL:  0
# SKIP:  1
";
        let r = parse_automake(text).unwrap();
        assert_eq!(r.passed, 7);
        // FAIL(1) + XPASS(2) folded into failed.
        assert_eq!(r.failed, 3);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.extra.get("xpass"), Some(&2));
    }

    #[test]
    fn cargo_sums_per_binary_lines() {
        let text = "\
running 5 tests
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

running 3 tests
test result: FAILED. 1 passed; 2 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.02s

   Doc-tests foo
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
        let r = parse_cargo(text).unwrap();
        assert_eq!(r.passed, 6);
        assert_eq!(r.failed, 2);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn ctest_reads_failed_out_of_total() {
        let text = "\
99% tests passed, 1 tests failed out of 12

Total Test time (real) =   3.21 sec
";
        let r = parse_ctest(text).unwrap();
        assert_eq!(r.failed, 1);
        assert_eq!(r.passed, 11);
    }

    #[test]
    fn ctest_all_passed() {
        let r = parse_ctest("100% tests passed, 0 tests failed out of 8\n").unwrap();
        assert_eq!(r.passed, 8);
        assert_eq!(r.failed, 0);
    }

    #[test]
    fn meson_reads_label_block() {
        let text = "\
Ok:                 10
Expected Fail:      0
Fail:               1
Unexpected Pass:    0
Skipped:            2
Timeout:            0
";
        let r = parse_meson(text).unwrap();
        assert_eq!(r.passed, 10);
        assert_eq!(r.failed, 1);
        assert_eq!(r.skipped, 2);
        assert_eq!(r.errored, 0);
    }

    #[test]
    fn unrecognized_output_is_none() {
        assert!(parse_automake("nothing to see here\n").is_none());
        assert!(parse_cargo("no tests ran\n").is_none());
        assert!(parse_ctest("just a log line\n").is_none());
        assert!(parse_meson("Building...\n").is_none());
    }

    #[test]
    fn classify_parsed_summary_is_ran_even_with_failures() {
        let out = b"test result: ok. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let r = classify("cargo", out, b"", false, false);
        assert_eq!(r.status, CheckStatus::Ran);
        assert_eq!(r.failed, 1);
    }

    #[test]
    fn classify_timeout_without_summary_is_failed_to_run() {
        let r = classify("autotools", b"hang...\n", b"", false, true);
        assert_eq!(r.status, CheckStatus::FailedToRun);
    }

    #[test]
    fn classify_no_check_target_nonzero_is_failed_to_run() {
        let err = b"make: *** No rule to make target 'check'.  Stop.\n";
        let r = classify("autotools", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::FailedToRun);
    }

    #[test]
    fn classify_clean_exit_unparseable_is_parse_error() {
        let r = classify("autotools", b"All good, no summary printed\n", b"", true, false);
        assert_eq!(r.status, CheckStatus::ParseError);
    }

    #[test]
    fn no_suite_helper() {
        assert_eq!(CheckResult::no_suite().status, CheckStatus::NoSuite);
    }
}
