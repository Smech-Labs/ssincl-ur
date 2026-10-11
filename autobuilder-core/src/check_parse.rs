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
    /// The suite failed to run (a crash, a broken check rule) before
    /// producing a summary. Distinct from `TimedOut` -- this is a suite
    /// that exited (however badly) within the wall-clock budget.
    FailedToRun,
    /// The suite was still running when the wall-clock cap fired and was
    /// killed. Distinct from `FailedToRun`: a hung suite is a different
    /// resolution (raise/lower the cap, fix a blocking test) than a
    /// suite that exits badly on its own.
    TimedOut,
    /// The suite ran to completion and unambiguously reported that zero
    /// tests exist (recognized build-tool markers -- meson's "No tests
    /// defined.", ctest's "No tests were found!!!", or every recursive
    /// make `check` target answering "Nothing to be done", or make having
    /// no `check` rule at all). Distinct
    /// from `ParseError`: there is no summary to read because there was
    /// nothing to run, not because the parser has a gap.
    NoTests,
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

/// Turn a finished check run into a [`CheckResult`].
///
/// `success`/`timed_out` come from the sandbox exit; `stdout`/`stderr`
/// are the captured streams (build systems split the summary across them
/// inconsistently, so both are scanned). The status is derived from
/// whether a summary parsed AND how the process exited:
///
/// - parsed a summary -> `Ran` (a suite that ran and reported failures is
///   still `Ran`; the counts carry the verdict, not the status).
/// - no summary + timed out -> `TimedOut` (hung suite, killed on overrun).
/// - no summary + non-zero exit, make reporting no `check` rule at all ->
///   `NoTests` (nothing exists to run).
/// - no summary + non-zero exit, not timed out, otherwise -> `FailedToRun`
///   (e.g. a crash, or a check rule that cannot build).
/// - no summary + clean exit + a recognized zero-tests marker -> `NoTests`
///   (ran fine, nothing to run).
/// - no summary + clean exit, otherwise -> `ParseError` (ran but unreadable
///   output).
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
            status: if timed_out {
                CheckStatus::TimedOut
            } else if !success && no_check_target(&text) {
                CheckStatus::NoTests
            } else if !success {
                CheckStatus::FailedToRun
            } else if detect_no_tests(&text) {
                CheckStatus::NoTests
            } else {
                CheckStatus::ParseError
            },
            ..CheckResult::default()
        },
    }
}

/// True when the check step ran to completion and unambiguously reported
/// that zero tests exist. Only fires on markers the build tool itself
/// owns (stable across every project that uses it), never on
/// project-specific wording -- a coincidental false positive here would
/// hide a real gap under a reassuring label.
fn detect_no_tests(text: &str) -> bool {
    const MARKER_LINES: &[&str] = &[
        "No tests defined.",                                        // meson
        "No tests were found!!!",                                   // ctest
        "Tests are not supported with your chosen Configure options", // openssl
    ];
    if text.lines().any(|l| MARKER_LINES.contains(&l.trim())) {
        return true;
    }
    no_check_rules_ran(text)
}

/// make/autotools: recursive `make check` visits every subdirectory and
/// each one answers "Nothing to be done for 'check'" (or the `-am` /
/// `-local` automake variants) when it has no test rules at all. True
/// only when EVERY line is that pattern, the `Making check in <dir>`
/// announcement, `make[N]: Entering/Leaving directory` recursion noise,
/// the sandbox's own `+`-prefixed shell trace (command echo, env dump),
/// or blank -- any other content means real output ran and this is not
/// the zero-tests case.
fn no_check_rules_ran(text: &str) -> bool {
    let mut saw_nothing_to_do = false;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('+') || l.starts_with("Making check in ") {
            continue;
        }
        if l.contains("Nothing to be done for 'check") {
            saw_nothing_to_do = true;
            continue;
        }
        if l.starts_with("make") && (l.contains(": Entering directory") || l.contains(": Leaving directory"))
        {
            continue;
        }
        return false;
    }
    saw_nothing_to_do
}

/// make: the tree has no `check` rule at all (a data package, a bare
/// Makefile). make exits 2, but nothing ran. True only when make's own
/// `No rule to make target 'check'` is the sole substantive output; the
/// parent's `*** [...] Error N` from a sub-make is recursion noise.
fn no_check_target(text: &str) -> bool {
    let mut saw_no_rule = false;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('+') {
            continue;
        }
        if !l.starts_with("make") {
            return false;
        }
        if l.contains("No rule to make target 'check'") {
            saw_no_rule = true;
        } else if !(l.contains(": Entering directory")
            || l.contains(": Leaving directory")
            || (l.contains("*** [") && l.contains("] Error ")))
        {
            return false;
        }
    }
    saw_no_rule
}

/// Parse just the counts for a probe, or `None` if no summary is found.
/// Kept separate from [`classify`] so the parsers are trivially unit- and
/// proptest-able over raw text without synthesizing exit codes.
pub fn parse_counts(probe_name: &str, text: &str) -> Option<CheckResult> {
    match probe_name {
        // make/autotools `check` targets vary: the automake parallel
        // harness emits a `# PASS:` summary box (even under its TAP
        // driver); perl/EU::MM checks run `prove` and emit its
        // Test::Harness summary; a Makefile that runs a TAP test script
        // directly emits bare TAP. Try most-specific first, then fall
        // back -- the first format whose markers appear wins.
        "autotools" | "make" => parse_automake(text)
            .or_else(|| parse_autotest(text))
            .or_else(|| parse_dejagnu(text))
            .or_else(|| parse_util_linux_ts(text))
            .or_else(|| parse_e2fsprogs(text))
            .or_else(|| parse_automake_serial(text))
            .or_else(|| parse_gtest(text))
            .or_else(|| parse_prove(text))
            .or_else(|| parse_tap(text)),
        // ctest's percent summary wins; a project whose check shells out to
        // raw gtest binaries (no ctest wrapper) falls back to the gtest form.
        "cmake" => parse_ctest(text).or_else(|| parse_gtest(text)),
        // meson's own summary wins even when a test declares
        // protocol:'tap' (meson consumes the TAP and reports Ok:/Fail:);
        // bare TAP from a custom test runner is the fallback.
        "meson" => parse_meson(text).or_else(|| parse_tap(text)),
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
            "PASS" => r.passed = r.passed.saturating_add(n),
            "FAIL" => r.failed = r.failed.saturating_add(n),
            "SKIP" => r.skipped = r.skipped.saturating_add(n),
            "XFAIL" => r.xfailed = r.xfailed.saturating_add(n),
            "ERROR" => r.errored = r.errored.saturating_add(n),
            "XPASS" => {
                xpass += n as i64;
                r.failed = r.failed.saturating_add(n);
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
                r.passed = r.passed.saturating_add(n);
            } else if field.ends_with("failed") {
                r.failed = r.failed.saturating_add(n);
            } else if field.ends_with("ignored") {
                r.skipped = r.skipped.saturating_add(n);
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
        // CMake 4 drops the failed clause when nothing failed:
        // "100% tests passed out of Z".
        let failed = if l.contains("tests failed out of") {
            let (_, after_passed) = l.split_once("tests passed,")?;
            first_u32(after_passed.trim())?
        } else if l.contains("% tests passed out of") {
            0
        } else {
            continue;
        };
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
            "Ok" => r.passed = r.passed.saturating_add(n),
            "Fail" => r.failed = r.failed.saturating_add(n),
            "Skipped" => r.skipped = r.skipped.saturating_add(n),
            "Expected Fail" => r.xfailed = r.xfailed.saturating_add(n),
            "Timeout" => r.errored = r.errored.saturating_add(n),
            "Unexpected Pass" => {
                upass += n as i64;
                r.failed = r.failed.saturating_add(n);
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

/// Bare TAP (Test Anything Protocol): `ok`/`not ok` lines with optional
/// `# SKIP` / `# TODO` directives. Emitted by libtap, raw `.t` scripts,
/// `prove -v`, and any Makefile that runs a TAP test directly. A `SKIP`
/// directive maps to skipped; `not ok ... # TODO` is an expected failure
/// (xfailed); `ok ... # TODO` is an unexpected pass (folded into failed,
/// recorded under `extra["tap_todo_pass"]`). The plan line (`1..N`) and
/// `TAP version` are ignored; `Bail out!` counts as an error.
fn parse_tap(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut todo_pass: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let l = line.trim_start();
        if l.starts_with("Bail out!") {
            r.errored = r.errored.saturating_add(1);
            seen = true;
            continue;
        }
        let (is_not_ok, rest) = if let Some(rest) = l.strip_prefix("not ok") {
            (true, rest)
        } else if let Some(rest) = l.strip_prefix("ok") {
            (false, rest)
        } else {
            continue;
        };
        // Guard against words like "okay"/"oklahoma": a real test line
        // continues with end-of-line, a space, or the test number.
        match rest.chars().next() {
            None | Some(' ') => {}
            Some(c) if c.is_ascii_digit() => {}
            _ => continue,
        }
        seen = true;
        // The directive is the last `#`-delimited segment, case-folded.
        let directive = if rest.contains('#') {
            rest.rsplit('#').next().unwrap_or("").trim().to_ascii_lowercase()
        } else {
            String::new()
        };
        if directive.starts_with("skip") {
            r.skipped = r.skipped.saturating_add(1);
        } else if directive.starts_with("todo") {
            if is_not_ok {
                r.xfailed = r.xfailed.saturating_add(1);
            } else {
                todo_pass += 1;
                r.failed = r.failed.saturating_add(1);
            }
        } else if is_not_ok {
            r.failed = r.failed.saturating_add(1);
        } else {
            r.passed = r.passed.saturating_add(1);
        }
    }
    if !seen {
        return None;
    }
    if todo_pass > 0 {
        r.extra.insert("tap_todo_pass".into(), todo_pass);
    }
    Some(r)
}

/// `prove` / Test::Harness summary -- what perl `make test` (EU::MM /
/// Module::Build) emits. The `Files=N, Tests=M,` line is the canonical
/// total; per-file `(Wstat: .. Tests: T Failed: F)` lines carry the
/// failure (and optional `Skip:`) counts. passed = total - failed - skip.
fn parse_prove(text: &str) -> Option<CheckResult> {
    let mut total: Option<u32> = None;
    let mut failed: u32 = 0;
    let mut skipped: u32 = 0;
    for line in text.lines() {
        let l = line.trim();
        if let Some(idx) = l.find("Tests=") {
            if let Some(n) = first_u32(&l[idx + "Tests=".len()..]) {
                total = Some(n);
            }
        }
        if let Some(idx) = l.find("Failed:") {
            if let Some(n) = first_u32(&l[idx + "Failed:".len()..]) {
                failed = failed.saturating_add(n);
            }
        }
        if let Some(idx) = l.find("Skip:") {
            if let Some(n) = first_u32(&l[idx + "Skip:".len()..]) {
                skipped = skipped.saturating_add(n);
            }
        }
    }
    let total = total?;
    let passed = total.saturating_sub(failed).saturating_sub(skipped);
    Some(CheckResult {
        passed,
        failed,
        skipped,
        ..CheckResult::default()
    })
}

/// Last run of digits in `s` (`(4 expected` -> 4). Mirror of `first_u32`
/// from the other end; used to read the parenthesized count that trails a
/// phrase (`17 failed (4 expected failures)`).
fn last_u32(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    let end = bytes.iter().rposition(|b| b.is_ascii_digit())? + 1;
    let start = bytes[..end]
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map(|p| p + 1)
        .unwrap_or(0);
    s[start..end].parse().ok()
}

/// Leading integer of `s` after trimming, or None if it does not start with
/// a digit. Distinguishes a gtest count line (`2 tests, listed below:`) from
/// a per-test line (`FooTest.Bar`) that shares the `[  FAILED  ]` tag.
fn leading_u32(s: &str) -> Option<u32> {
    let t = s.trim_start();
    if t.chars().next()?.is_ascii_digit() {
        first_u32(t)
    } else {
        None
    }
}

/// GNU Autotest (`tests/testsuite`) summary -- what autoconf, automake, m4,
/// bison, libtool, gdbm, kbd run from `make check`. Two shapes: the success
/// path reports `N tests behaved as expected.` (passes incl. nothing-failed)
/// plus `M tests were skipped.`; the failure path reports `ERROR: N tests
/// were run,` then `X failed[ unexpectedly][ (Y expected failures)].` and
/// the skip line. `unsupported` folds into skipped. In the failure path,
/// passed = run - X - skipped and failed = X - Y (Y -> xfailed).
fn parse_autotest(text: &str) -> Option<CheckResult> {
    let mut behaved: Option<u32> = None;
    let mut run_total: Option<u32> = None;
    let mut failed_total: u32 = 0;
    let mut xfailed: u32 = 0;
    let mut skipped: u32 = 0;
    for line in text.lines() {
        let l = line.trim();
        if l.contains("behaved as expected") || (l.starts_with("All ") && l.contains("tests passed")) {
            behaved = first_u32(l);
        } else if l.contains("tests were run") || l.contains("test was run") {
            run_total = first_u32(l);
        } else if l.contains("failed") && l.contains("expected failure") {
            failed_total = first_u32(l).unwrap_or(0);
            xfailed = l.find("expected failure").and_then(|i| last_u32(&l[..i])).unwrap_or(0);
        } else if l.contains("failed unexpectedly") {
            failed_total = first_u32(l).unwrap_or(0);
        } else if l.contains("were skipped")
            || l.contains("was skipped")
            || l.contains("were unsupported")
            || l.contains("was unsupported")
        {
            skipped = skipped.saturating_add(first_u32(l).unwrap_or(0));
        }
    }
    // Require an anchor count (success or failure path) to claim Autotest.
    if run_total.is_none() && behaved.is_none() {
        return None;
    }
    let r = if let Some(total) = run_total {
        let failed = failed_total.saturating_sub(xfailed);
        let passed = total.saturating_sub(failed_total).saturating_sub(skipped);
        CheckResult {
            passed,
            failed,
            skipped,
            xfailed,
            ..CheckResult::default()
        }
    } else {
        CheckResult {
            passed: behaved.unwrap_or(0),
            skipped,
            ..CheckResult::default()
        }
    };
    Some(r)
}

/// automake's serial test driver (and the gnupg/nettle test wrappers that
/// mimic it): one `PASS:`/`FAIL:`/`SKIP:`/`XFAIL:`/`XPASS:`/`ERROR:` line
/// per test, with no `# PASS:` summary box (that is [`parse_automake`],
/// tried first). Counts are the line tallies. Anchored at line start with
/// the trailing space so a test's own `PASS: ...` log line is less likely
/// to be miscounted; still a fallback after the boxed and Autotest forms.
fn parse_automake_serial(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut xpass: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let l = line.trim_start();
        let label = if let Some((label, _)) = l.split_once(": ") {
            label
        } else {
            continue;
        };
        match label {
            "PASS" => r.passed = r.passed.saturating_add(1),
            "FAIL" => r.failed = r.failed.saturating_add(1),
            "SKIP" => r.skipped = r.skipped.saturating_add(1),
            "XFAIL" => r.xfailed = r.xfailed.saturating_add(1),
            "ERROR" => r.errored = r.errored.saturating_add(1),
            "XPASS" => {
                xpass += 1;
                r.failed = r.failed.saturating_add(1);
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

/// GoogleTest console summary. `[  PASSED  ] N tests.` and (on failure)
/// `[  FAILED  ] N tests, listed below:` carry the counts; the per-test
/// `[  FAILED  ] Suite.Case` lines are skipped (no leading digit). Newer
/// gtest adds `[ SKIPPED ] N tests.`. Detection requires the PASSED line or
/// the `[==========] N tests ... ran` total.
fn parse_gtest(text: &str) -> Option<CheckResult> {
    let mut passed: u32 = 0;
    let mut failed: u32 = 0;
    let mut skipped: u32 = 0;
    let mut seen = false;
    // The detector may run several gtest binaries back to back, each with its
    // own summary; sum across all blocks (like automake's per-subdir boxes).
    for line in text.lines() {
        let l = line.trim_start();
        if let Some(rest) = l.strip_prefix("[  PASSED  ]") {
            passed = passed.saturating_add(first_u32(rest).unwrap_or(0));
            seen = true;
        } else if let Some(rest) = l.strip_prefix("[  FAILED  ]") {
            if let Some(n) = leading_u32(rest) {
                failed = failed.saturating_add(n);
            }
        } else if let Some(rest) = l.strip_prefix("[ SKIPPED ]") {
            skipped = skipped.saturating_add(first_u32(rest).unwrap_or(0));
        } else if let Some(rest) = l.strip_prefix("[==========]") {
            if rest.contains("ran") {
                seen = true;
            }
        }
    }
    if !seen {
        return None;
    }
    Some(CheckResult {
        passed,
        failed,
        skipped,
        ..CheckResult::default()
    })
}

/// DejaGnu summary block (`# of expected passes 120`). Used by gcc, gdb,
/// binutils' and libffi's `runtest`-driven suites. `unexpected failures`
/// are real failures; `expected failures` map to xfailed; `unresolved` and
/// `unsupported`/`untested` are recorded as errored / skipped. `unexpected
/// successes` (xpass) fold into failed.
fn parse_dejagnu(text: &str) -> Option<CheckResult> {
    let mut r = CheckResult::default();
    let mut xpass: i64 = 0;
    let mut seen = false;
    for line in text.lines() {
        let rest = match line.trim_start().strip_prefix("# of ") {
            Some(rest) => rest,
            None => continue,
        };
        let n = match trailing_u32(rest) {
            Some(n) => n,
            None => continue,
        };
        if rest.starts_with("expected passes") {
            r.passed = r.passed.saturating_add(n);
        } else if rest.starts_with("unexpected failures") {
            r.failed = r.failed.saturating_add(n);
        } else if rest.starts_with("expected failures") {
            r.xfailed = r.xfailed.saturating_add(n);
        } else if rest.starts_with("unexpected successes") {
            xpass += n as i64;
            r.failed = r.failed.saturating_add(n);
        } else if rest.starts_with("unresolved testcases") {
            r.errored = r.errored.saturating_add(n);
        } else if rest.starts_with("unsupported tests") || rest.starts_with("untested testcases") {
            r.skipped = r.skipped.saturating_add(n);
        } else {
            continue;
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

/// util-linux's `tests/run.sh` tail: `All N tests PASSED` or `F tests of N
/// FAILED`. Skips are not totalled by the harness, so passed = N - F.
fn parse_util_linux_ts(text: &str) -> Option<CheckResult> {
    for line in text.lines() {
        let l = line.trim();
        if let Some(n) = l
            .strip_prefix("All ")
            .and_then(|r| r.strip_suffix(" tests PASSED"))
            .and_then(|n| n.parse().ok())
        {
            return Some(CheckResult {
                passed: n,
                ..CheckResult::default()
            });
        }
        if let Some((f, rest)) = l.strip_suffix(" FAILED").and_then(|r| r.split_once(" tests of ")) {
            if let (Ok(failed), Ok(total)) = (f.parse::<u32>(), rest.parse::<u32>()) {
                return Some(CheckResult {
                    passed: total.saturating_sub(failed),
                    failed,
                    ..CheckResult::default()
                });
            }
        }
    }
    None
}

/// e2fsprogs' `tests/test_post`: `N tests succeeded<TAB>M tests failed`.
/// Skipped tests count in neither; each prints `<name>: <desc>: skipped`.
fn parse_e2fsprogs(text: &str) -> Option<CheckResult> {
    let (passed, failed) = text.lines().find_map(|line| {
        let (ok, bad) = line.trim().split_once(" tests succeeded")?;
        let failed = bad.trim().strip_suffix(" tests failed")?.parse().ok()?;
        Some((ok.parse().ok()?, failed))
    })?;
    let skipped = text
        .lines()
        .filter(|l| {
            let l = l.trim_end();
            l.ends_with(": skipped") || l.contains(": skipped (")
        })
        .count();
    let skipped = u32::try_from(skipped).unwrap_or(u32::MAX);
    Some(CheckResult {
        passed,
        failed,
        skipped,
        ..CheckResult::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const PROBES: &[&str] = &["autotools", "make", "cmake", "meson", "cargo", "other"];

    proptest! {
        #[test]
        fn parsers_never_panic_on_arbitrary_text(out in proptest::collection::vec(any::<u8>(), 0..400), text in ".{0,400}", ok in any::<bool>(), timed_out in any::<bool>()) {
            for probe in PROBES.iter().chain(crate::check_detect::RUNNERS) {
                let _ = parse_counts(probe, &text);
                let _ = classify(probe, &out, text.as_bytes(), ok, timed_out);
            }
        }

        #[test]
        fn summary_lines_with_huge_counts_never_panic(n in any::<u32>(), m in any::<u32>(), label in prop::sample::select(vec![
            "# PASS:", "# FAIL:", "Ok:", "Fail:", "# of expected passes", "[  PASSED  ]", "Tests=", "Failed:",
        ])) {
            let text = format!("{label} {n}\n{label} {m}\ntest result: ok. {n} passed; {m} failed;\n");
            for probe in PROBES {
                let _ = parse_counts(probe, &text);
            }
        }
    }

    #[test]
    fn summed_counts_saturate_instead_of_overflowing() {
        let m = u32::MAX;
        let cases = [
            ("autotools", format!("# PASS: {m}\n# PASS: {m}\n# FAIL: {m}\n# FAIL: 1\n")),
            ("meson", format!("Ok: {m}\nOk: {m}\nFail: {m}\nFail: 2\n")),
            ("autotools", format!("# of expected passes {m}\n# of expected passes {m}\n# of unexpected failures {m}\n# of unexpected failures 3\n")),
            ("cargo", format!("test result: ok. {m} passed; {m} failed;\ntest result: ok. {m} passed; 4 failed;\n")),
            ("cmake", format!("[==========] 1 ran.\n[  PASSED  ] {m} tests.\n[  PASSED  ] {m} tests.\n[  FAILED  ] {m} tests\n[  FAILED  ] 5 tests\n")),
        ];
        for (probe, text) in cases {
            let r = parse_counts(probe, &text).unwrap_or_else(|| panic!("{probe}: {text}"));
            assert_eq!((r.passed, r.failed), (m, m), "{probe}: {text}");
        }
    }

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
    fn util_linux_ts_all_passed() {
        let text = "\
 libsmartcols: filter                                        ... OK (all 65 sub-tests PASSED)
---------------------------------------------------------------------
  All 368 tests PASSED
---------------------------------------------------------------------
make[3]: Leaving directory '/build/build'
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!((r.passed, r.failed), (368, 0));
    }

    #[test]
    fn util_linux_ts_some_failed() {
        let r = parse_counts("autotools", "  3 tests of 368 FAILED\n").unwrap();
        assert_eq!((r.passed, r.failed), (365, 3));
    }

    #[test]
    fn e2fsprogs_summary_counts_skips() {
        let text = "\
u_direct_io: direct I/O in unix_io: skipped (not root)
u_dryrun: e2undo dry run: ok
m_slow: some slow test: skipped
390 tests succeeded\t2 tests failed
Tests failed: f_a f_b
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (390, 2, 2));
    }

    #[test]
    fn ctest4_all_passed_omits_failed_clause() {
        let r = parse_counts("cmake", "100% tests passed out of 3\n").unwrap();
        assert_eq!((r.passed, r.failed), (3, 0));
        let r = classify("cmake", b"100% tests passed out of 3\n", b"", true, false);
        assert_eq!(r.status, CheckStatus::Ran);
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
    fn classify_timeout_without_summary_is_timed_out() {
        let r = classify("autotools", b"hang...\n", b"", false, true);
        assert_eq!(r.status, CheckStatus::TimedOut);
    }

    #[test]
    fn classify_no_check_target_nonzero_is_no_tests() {
        let err = b"make: *** No rule to make target 'check'.  Stop.\n";
        let r = classify("autotools", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_no_check_target_in_sub_make_is_no_tests() {
        // linux-kernel-stable: the top Makefile recurses into the O= tree.
        let err = b"\
make[1]: *** No rule to make target 'check'.  Stop.
make: *** [Makefile:248: __sub-make] Error 2
";
        let r = classify("make", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_other_missing_target_is_failed_to_run() {
        // ffmpeg: check exists but a prerequisite cannot be made.
        let err = b"\
Makefile:2: ffbuild/config.mak: No such file or directory
make: *** No rule to make target 'ffbuild/config.mak'.  Stop.
";
        let r = classify("make", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::FailedToRun);
    }

    #[test]
    fn classify_no_check_rule_after_real_output_is_failed_to_run() {
        let err = b"\
gcc: error: test-foo.c: No such file or directory
make[2]: *** No rule to make target 'check'.  Stop.
make[1]: *** [Makefile:803: check-recursive] Error 1
";
        let r = classify("autotools", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::FailedToRun);
    }

    #[test]
    fn classify_clean_exit_unparseable_is_parse_error() {
        let r = classify("autotools", b"All good, no summary printed\n", b"", true, false);
        assert_eq!(r.status, CheckStatus::ParseError);
    }

    // ---- NoTests: ran cleanly, zero tests exist ----
    //
    // Captured from real `make check` / `meson test` / `ctest` / openssl
    // `make test` runs on this host against packages with no test suite at
    // all -- the dominant class behind the /#/tests parse_error pile-up
    // (libX11-family, XFCE, freetype, xcb-proto, bzip2, openssl, ...).

    #[test]
    fn classify_meson_no_tests_defined_is_no_tests() {
        // Real freetype / xkeyboard-config `meson test` output.
        let out = b"No tests defined.\n";
        let r = classify("meson", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_ctest_no_tests_found_is_no_tests() {
        // Real libxslt `ctest --output-on-failure` output.
        let out = b"Test project /build/build\nNo tests were found!!!\n";
        let r = classify("cmake", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_openssl_tests_not_supported_is_no_tests() {
        // Real openssl `make test` output.
        let out = b"\
\"/usr/bin/make\" depend && \"/usr/bin/make\" _tests
make[1]: Entering directory '/build'
make[1]: Leaving directory '/build'
make[1]: Entering directory '/build'
\"/usr/bin/make\" run_tests
make[2]: Entering directory '/build'
Tests are not supported with your chosen Configure options
make[2]: Leaving directory '/build'
make[1]: Leaving directory '/build'
";
        let r = classify("make", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_make_recursive_nothing_to_do_is_no_tests() {
        // Real libXext `make check` output: recurses into every subdir,
        // every one answers "Nothing to be done", nothing else printed.
        let out = b"\
+ /usr/bin/make check
Making check in man
make[1]: Entering directory '/build/build/man'
make[1]: Nothing to be done for 'check'.
make[1]: Leaving directory '/build/build/man'
Making check in src
make[1]: Entering directory '/build/build/src'
make[1]: Nothing to be done for 'check'.
make[1]: Leaving directory '/build/build/src'
Making check in specs
make[1]: Entering directory '/build/build/specs'
make[1]: Nothing to be done for 'check'.
make[1]: Leaving directory '/build/build/specs'
";
        let r = classify("autotools", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_make_recursive_with_real_output_is_not_no_tests() {
        // A subdir prints a real automake summary box alongside recursion
        // noise -- there IS a suite, and the box would normally parse (this
        // text is deliberately garbled to hit the classify() fallback), so
        // this must NOT be misread as the zero-tests case.
        let out = b"\
Making check in src
make[1]: Entering directory '/build/build/src'
Some unexpected diagnostic line
make[1]: Leaving directory '/build/build/src'
";
        let r = classify("autotools", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::ParseError);
    }

    // ---- TAP + prove ----

    #[test]
    fn tap_counts_ok_notok_skip_and_todo() {
        // Real bare-TAP shape (libtap / a .t script / `prove -v`).
        let text = "\
TAP version 13
1..5
ok 1 - loads
ok 2 - parses
not ok 3 - handles unicode
ok 4 - skips windows # SKIP not on windows
not ok 5 - future feature # TODO not implemented yet
";
        let r = parse_tap(text).unwrap();
        assert_eq!(r.passed, 2);
        assert_eq!(r.failed, 1);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.xfailed, 1); // not ok ... # TODO == expected failure
    }

    #[test]
    fn tap_todo_pass_folds_into_failed() {
        // `ok ... # TODO` is an unexpected pass -- a TODO that started
        // passing. Folded into failed (like automake XPASS), recorded.
        let r = parse_tap("ok 1 - surprise # TODO not done yet\nok 2\n").unwrap();
        assert_eq!(r.passed, 1);
        assert_eq!(r.failed, 1);
        assert_eq!(r.extra.get("tap_todo_pass"), Some(&1));
    }

    #[test]
    fn tap_ignores_words_starting_with_ok() {
        assert!(parse_tap("okay then\nbuilding...\noklahoma\n").is_none());
    }

    #[test]
    fn prove_summary_failed_run() {
        // Real `prove` Test::Harness summary (perl `make test`).
        let text = "\
t/a.t ..
Failed 1/2 subtests

Test Summary Report
-------------------
t/a.t (Wstat: 0 Tests: 2 Failed: 1)
  Failed test:  2
Files=1, Tests=2,  0 wallclock secs ( 0.02 usr +  0.01 sys =  0.03 CPU)
Result: FAIL
";
        let r = parse_prove(text).unwrap();
        assert_eq!(r.passed, 1);
        assert_eq!(r.failed, 1);
    }

    #[test]
    fn prove_summary_all_pass() {
        let text = "\
All tests successful.
Files=3, Tests=42,  1 wallclock secs
Result: PASS
";
        let r = parse_prove(text).unwrap();
        assert_eq!(r.passed, 42);
        assert_eq!(r.failed, 0);
    }

    // ---- dispatch over the make/autotools fallback chain ----

    #[test]
    fn make_probe_falls_back_to_tap_then_prove() {
        let tap = "1..2\nok 1\nnot ok 2\n";
        let r = parse_counts("make", tap).unwrap();
        assert_eq!((r.passed, r.failed), (1, 1));

        let prove = "Files=1, Tests=5,  0s\nt/x (Wstat: 0 Tests: 5 Failed: 2)\nResult: FAIL\n";
        let r = parse_counts("autotools", prove).unwrap();
        assert_eq!((r.passed, r.failed), (3, 2));
    }

    // ---- real captured tool output (conformance corpus) ----
    //
    // These embed the EXACT bytes the real tools printed on this host so
    // a format drift in a future tool version trips a test rather than
    // silently degrading a live build to ParseError.

    #[test]
    fn real_automake_make_check_summary() {
        let text = "\
PASS: pass.test
FAIL: fail.test
SKIP: skip.test
============================================================================
Testsuite summary for t 1
============================================================================
# TOTAL: 3
# PASS:  1
# SKIP:  1
# XFAIL: 0
# FAIL:  1
# XPASS: 0
# ERROR: 0
============================================================================
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (1, 1, 1));
    }

    #[test]
    fn real_ctest_summary() {
        let r = parse_counts("cmake", "50% tests passed, 1 tests failed out of 2\n").unwrap();
        assert_eq!((r.passed, r.failed), (1, 1));
    }

    #[test]
    fn real_meson_summary() {
        // Note the trailing spaces meson prints after the Ok count.
        let text = "Ok:                1   \nFail:              1\n";
        let r = parse_counts("meson", text).unwrap();
        assert_eq!((r.passed, r.failed), (1, 1));
    }

    #[test]
    fn real_cargo_test_result() {
        let text =
            "test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let r = parse_counts("cargo", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (2, 1, 1));
    }

    // --- GNU Autotest (autoconf, libtool, gdbm, kbd) ---

    #[test]
    fn real_autotest_success_summary() {
        // Captured from autoconf 2.72 `make check`.
        let text = "\
## ------------- ##
## Test results. ##
## ------------- ##

557 tests behaved as expected.
52 tests were skipped.
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (557, 0, 52));
    }

    #[test]
    fn classify_autotest_success_is_ran() {
        let text = "557 tests behaved as expected.\n52 tests were skipped.\n";
        let r = classify("autotools", text.as_bytes(), b"", true, false);
        assert_eq!(r.status, CheckStatus::Ran);
        assert_eq!((r.passed, r.skipped), (557, 52));
    }

    #[test]
    fn real_autotest_failure_summary_with_xfail() {
        // Captured from libtool `make check`.
        let text = "\
ERROR: 145 tests were run,
17 failed (4 expected failures).
31 tests were skipped.
";
        let r = parse_counts("autotools", text).unwrap();
        // run=145, 17 failed (4 expected) -> failed=13, xfailed=4, skip=31,
        // passed = 145 - 17 - 31 = 97.
        assert_eq!(r.passed, 97);
        assert_eq!(r.failed, 13);
        assert_eq!(r.xfailed, 4);
        assert_eq!(r.skipped, 31);
    }

    #[test]
    fn autotest_failed_unexpectedly_phrasing() {
        let text = "ERROR: 50 tests were run,\n3 failed unexpectedly.\n";
        let r = parse_autotest(text).unwrap();
        assert_eq!((r.passed, r.failed, r.xfailed), (47, 3, 0));
    }

    // --- automake serial driver / gnupg test wrappers ---

    #[test]
    fn real_automake_serial_pass_lines() {
        // Captured from libgcrypt `make check` (no `# PASS:` box).
        let text = "\
PASS: version
PASS: t-secmem
PASS: mpitests
FAIL: t-sexp
SKIP: t-cipher-gcm
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (3, 1, 1));
    }

    #[test]
    fn automake_box_wins_over_serial_when_both_present() {
        // A real automake run prints `PASS:` lines AND the box; the box is
        // authoritative (serial would double the counts).
        let text = "PASS: a\nPASS: b\n# PASS:  2\n# FAIL:  0\n";
        let r = parse_counts("make", text).unwrap();
        assert_eq!(r.passed, 2);
    }

    // --- GoogleTest ---

    #[test]
    fn gtest_summary_counts_pass_fail_skip() {
        let text = "\
[==========] 12 tests from 3 test suites ran. (5 ms total)
[  PASSED  ] 9 tests.
[ SKIPPED ] 1 test.
[  FAILED  ] 2 tests, listed below:
[  FAILED  ] FooTest.Bar
[  FAILED  ] FooTest.Baz
";
        let r = parse_counts("cmake", text).unwrap();
        assert_eq!((r.passed, r.failed, r.skipped), (9, 2, 1));
    }

    #[test]
    fn gtest_all_pass() {
        let text = "[==========] 5 tests from 1 test suite ran.\n[  PASSED  ] 5 tests.\n";
        let r = parse_gtest(text).unwrap();
        assert_eq!((r.passed, r.failed), (5, 0));
    }

    #[test]
    fn gtest_sums_multiple_binaries() {
        // The detector runs several gtest binaries back to back; counts sum.
        let text = "\
[==========] 3 tests from 1 test suite ran.
[  PASSED  ] 3 tests.
[==========] 4 tests from 2 test suites ran.
[  PASSED  ] 2 tests.
[  FAILED  ] 2 tests, listed below:
[  FAILED  ] B.x
[  FAILED  ] B.y
";
        let r = parse_gtest(text).unwrap();
        assert_eq!((r.passed, r.failed), (5, 2));
    }

    // --- DejaGnu ---

    #[test]
    fn dejagnu_summary_block() {
        let text = "\
		=== gawk Summary ===

# of expected passes		120
# of unexpected failures	2
# of expected failures		3
# of unsupported tests		1
";
        let r = parse_counts("autotools", text).unwrap();
        assert_eq!(r.passed, 120);
        assert_eq!(r.failed, 2);
        assert_eq!(r.xfailed, 3);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn dejagnu_folds_unexpected_success_into_failed() {
        let text = "# of expected passes 10\n# of unexpected successes 2\n";
        let r = parse_dejagnu(text).unwrap();
        assert_eq!((r.passed, r.failed), (10, 2));
        assert_eq!(r.extra.get("xpass"), Some(&2));
    }

    #[test]
    fn unrecognized_autotools_output_is_none() {
        assert!(parse_counts("autotools", "configure: nothing relevant here\n").is_none());
    }

    fn counts(passed: u32, failed: u32, skipped: u32, errored: u32, xfailed: u32, extra: &[(&str, i64)]) -> CheckResult {
        CheckResult {
            passed,
            failed,
            skipped,
            errored,
            xfailed,
            status: CheckStatus::NoSuite,
            extra: extra.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        }
    }

    #[test]
    fn classify_make_warning_beside_nothing_to_do_is_parse_error() {
        let out = b"make[1]: Nothing to be done for 'check'.\nmake[1]: warning: jobserver unavailable\n";
        let r = classify("autotools", out, b"", true, false);
        assert_eq!(r.status, CheckStatus::ParseError);
    }

    #[test]
    fn classify_no_check_target_inside_directory_noise_is_no_tests() {
        let err = b"\
+ make check
make: Entering directory '/build'
make[1]: *** No rule to make target 'check'.  Stop.
make: Leaving directory '/build'
";
        let r = classify("make", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::NoTests);
    }

    #[test]
    fn classify_no_check_target_beside_an_interrupt_is_failed_to_run() {
        let err = b"\
make[1]: *** No rule to make target 'check'.  Stop.
make: *** [Makefile:12: check] Interrupt
";
        let r = classify("make", b"", err, false, false);
        assert_eq!(r.status, CheckStatus::FailedToRun);
    }

    #[test]
    fn automake_box_reads_every_label() {
        let text = "# PASS:  5\n# FAIL:  1\n# SKIP:  2\n# XFAIL: 3\n# ERROR: 4\n# XPASS: 0\n";
        assert_eq!(parse_automake(text), Some(counts(5, 1, 2, 4, 3, &[])));
    }

    #[test]
    fn cargo_extra_sums_measured_and_filtered() {
        let text = "\
test result: ok. 3 passed; 0 failed; 0 ignored; 2 measured; 4 filtered out; finished in 0.01s
test result: ok. 1 passed; 0 failed; 0 ignored; 1 measured; 5 filtered out; finished in 0.01s
";
        assert_eq!(
            parse_cargo(text),
            Some(counts(4, 0, 0, 0, 0, &[("measured", 3), ("filtered_out", 9)]))
        );
        let zero = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        assert_eq!(parse_cargo(zero), Some(counts(2, 0, 0, 0, 0, &[])));
    }

    #[test]
    fn meson_reads_every_label() {
        let text = "\
Ok:                 10
Expected Fail:      2
Fail:               1
Unexpected Pass:    3
Skipped:            4
Timeout:            5
Unexpected Pass:    1
";
        assert_eq!(parse_meson(text), Some(counts(10, 5, 4, 5, 2, &[("unexpected_pass", 4)])));
        let clean = "Ok: 3\nUnexpected Pass: 0\n";
        assert_eq!(parse_meson(clean), Some(counts(3, 0, 0, 0, 0, &[])));
    }

    #[test]
    fn tap_accepts_a_test_number_glued_to_ok() {
        assert_eq!(parse_tap("ok1\nnot ok2\n"), Some(counts(1, 1, 0, 0, 0, &[])));
    }

    #[test]
    fn tap_without_todo_pass_has_no_extra() {
        let r = parse_tap("ok 1\nnot ok 2 # TODO later\n").unwrap();
        assert_eq!(r, counts(1, 0, 0, 0, 1, &[]));
    }

    #[test]
    fn prove_reads_per_file_skip_counts() {
        let text = "\
t/a.t (Wstat: 0 Tests: 10 Failed: 1 Skip: 2)
t/b.t (Wstat: 0 Tests: 6 Failed: 3 Skip: 1)
Files=2, Tests=16,  0 wallclock secs
Result: FAIL
";
        assert_eq!(parse_prove(text), Some(counts(9, 4, 3, 0, 0, &[])));
    }

    #[test]
    fn autotest_all_passed_anchor_needs_both_halves() {
        assert_eq!(parse_autotest("All 12 tests passed.\n"), Some(counts(12, 0, 0, 0, 0, &[])));
        assert_eq!(parse_autotest("All 12 tests passed.\nAll done in 3 seconds\n"), Some(counts(12, 0, 0, 0, 0, &[])));
        assert_eq!(parse_autotest("50% tests passed out of 4\n"), None);
    }

    #[test]
    fn autotest_ignores_a_failed_line_without_a_summary_shape() {
        let text = "\
ERROR: 10 tests were run,
2 failed unexpectedly.
1 test was skipped.
the 7 failed checks are listed in testsuite.log
";
        assert_eq!(parse_autotest(text), Some(counts(7, 2, 1, 0, 0, &[])));
    }

    #[test]
    fn autotest_folds_unsupported_into_skipped() {
        let text = "\
20 tests behaved as expected.
3 tests were unsupported.
1 test was unsupported.
";
        assert_eq!(parse_autotest(text), Some(counts(20, 0, 4, 0, 0, &[])));
    }

    #[test]
    fn automake_serial_reads_every_label() {
        let text = "\
PASS: a
FAIL: b
SKIP: c
XFAIL: d
XFAIL: e
ERROR: f
XPASS: g
XPASS: h
";
        assert_eq!(parse_automake_serial(text), Some(counts(1, 3, 1, 1, 2, &[("xpass", 2)])));
        assert_eq!(parse_automake_serial("PASS: a\n"), Some(counts(1, 0, 0, 0, 0, &[])));
    }

    #[test]
    fn dejagnu_without_unexpected_successes_has_no_extra() {
        let text = "# of expected passes 7\n# of unresolved testcases 1\n# of untested testcases 2\n";
        assert_eq!(parse_dejagnu(text), Some(counts(7, 0, 2, 1, 0, &[])));
    }
}
