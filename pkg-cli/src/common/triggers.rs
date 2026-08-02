//! Reporting for trigger runs. Shared by the post-transaction dispatch
//! (install / upgrade / remove / autoremove) and the explicit
//! `pkg triggers run`.
//!
//! Failures always surface: a transaction has already committed when its
//! triggers run, so an operator who never sees a failed cache regen is worse
//! off than one who sees a warning. `-v` and up add a full per-trigger trace
//! on the stderr trace stream, matching the verbosity contract (VERBOSITY.md).
//!
//! A skipped rule is not a failure and gets no warning. The ruleset is
//! system-wide but no install carries every tool it names, so warning about
//! an absent `dconf` on a minimal image is noise that buries the real
//! failures. Skips are visible from `-v`, and in the summary counts.

use triggers_runner::{ExecStatus, TriggerResult};

use crate::common::verbose;

/// Render a run's outcomes. Quiet by default except failures (warnings on
/// stderr with a short stderr tail); at `-v` a per-trigger line each, `-vv`
/// the command that ran, `-vvv` the captured stdout/stderr.
pub fn report(results: &[TriggerResult]) {
    if results.is_empty() {
        return;
    }
    let failed = count_failed(results);
    let skipped = count_skipped(results);

    if verbose::enabled(1) {
        verbose::log(1, format!("triggers: {}", tally(results.len(), failed, skipped)));
        for r in results {
            verbose::log(
                1,
                format!("  {} {} ({:.3}s)", verdict(&r.status), r.rule_name, r.duration.as_secs_f64()),
            );
            if verbose::enabled(2) {
                if let Some(cmd) = command_line(r) {
                    verbose::log(2, format!("    $ {cmd}"));
                }
            }
            if verbose::enabled(3) {
                emit_stream("out", &r.stdout);
                emit_stream("err", &r.stderr);
            }
        }
        return;
    }

    for r in results {
        if r.status.is_failure() {
            eprintln!("warning: trigger {} failed: {}", r.rule_name, verdict(&r.status));
            for line in tail(&r.stderr, 3) {
                eprintln!("    {line}");
            }
        }
    }
}

pub fn count_failed(results: &[TriggerResult]) -> usize {
    results.iter().filter(|r| r.status.is_failure()).count()
}

pub fn count_skipped(results: &[TriggerResult]) -> usize {
    results
        .iter()
        .filter(|r| matches!(r.status, ExecStatus::Skipped(_)))
        .count()
}

/// `N ran, M failed`, with skips appended only when there are any -- a
/// system carrying every tool in the ruleset should not have to read past
/// a trailing `0 skipped`.
///
/// `fired` is how many rules produced a result; skips are subtracted from
/// it rather than counted in, because a rule that never executed did not
/// run. Reporting the raw total gives "12 ran, 7 skipped", which reads as
/// 19 rules.
pub fn tally(fired: usize, failed: usize, skipped: usize) -> String {
    let mut s = format!("{} ran, {failed} failed", fired.saturating_sub(skipped));
    if skipped > 0 {
        s.push_str(&format!(", {skipped} skipped"));
    }
    s
}

/// A short human verdict for a trigger's exit status. `ok` matches the same
/// `ok`/`FAIL` spelling `verify` uses at `-vvv`.
pub fn verdict(s: &ExecStatus) -> String {
    match s {
        ExecStatus::Success => "ok".to_string(),
        ExecStatus::NonZero(c) => format!("exit {c}"),
        ExecStatus::Signaled(sig) => format!("signal {sig}"),
        ExecStatus::TimedOut => "timed out".to_string(),
        // Just the word: at -vv the very next line prints the command
        // that was looked for, so spelling the reason out here only
        // pushes the rule name off to the right.
        ExecStatus::Skipped(_) => "skipped".to_string(),
        ExecStatus::Error(e) => e.to_string(),
    }
}

/// The program + args a rule runs, looked up from the default ruleset by the
/// result's (possibly path-suffixed) `rule_name`. Used for the `-vv` line;
/// `None` if the name is not a known rule.
/// The command line to show for one outcome. Prefer the argv the runner
/// actually built: for a parameterized rule the derived arguments are the
/// interesting part, and reconstructing from the ruleset drops them --
/// `depmod -a` reads as "the running kernel" whether or not it was handed a
/// version. Falls back to the rule's static command for a result that
/// predates the field or names a rule with no argv recorded.
fn command_line(r: &TriggerResult) -> Option<String> {
    if let Some((program, args)) = r.argv.split_first() {
        return Some(render_command(program, args));
    }
    command_for(&r.rule_name)
}

fn command_for(rule_name: &str) -> Option<String> {
    let base = rule_name.split('(').next().unwrap_or(rule_name);
    triggers_core::default_ruleset()
        .into_iter()
        .find(|r| r.name == base)
        .map(|r| render_command(&r.command.program, &r.command.args))
}

pub(crate) fn render_command(program: &str, args: &[String]) -> String {
    let mut s = program.to_string();
    for a in args {
        s.push(' ');
        s.push_str(a);
    }
    s
}

fn emit_stream(tag: &str, bytes: &[u8]) {
    for line in String::from_utf8_lossy(bytes).lines() {
        verbose::log(3, format!("    {tag}| {line}"));
    }
}

fn tail(bytes: &[u8], n: usize) -> Vec<String> {
    let s = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| l.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use triggers_runner::ExecError;

    #[test]
    fn verdict_spells_each_status() {
        assert_eq!(verdict(&ExecStatus::Success), "ok");
        assert_eq!(verdict(&ExecStatus::NonZero(2)), "exit 2");
        assert_eq!(verdict(&ExecStatus::Signaled(9)), "signal 9");
        assert_eq!(verdict(&ExecStatus::TimedOut), "timed out");
        assert_eq!(
            verdict(&ExecStatus::Skipped("command not installed: /usr/bin/dconf".into())),
            "skipped"
        );
        assert_eq!(
            verdict(&ExecStatus::Error(ExecError::NoExitInfo)),
            "process exited with no code or signal"
        );
    }

    fn result_with(status: ExecStatus) -> TriggerResult {
        TriggerResult {
            rule_name: "r".to_string(),
            argv: Vec::new(),
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration: std::time::Duration::from_millis(1),
        }
    }

    // A skipped rule names a tool this system does not have. Counting it
    // as failed is what turned a clean minimal-image transaction into
    // "12 of 12 trigger(s) failed".
    #[test]
    fn skipped_counts_apart_from_failed() {
        let results = vec![
            result_with(ExecStatus::Success),
            result_with(ExecStatus::Skipped("command not installed: /usr/bin/texhash".into())),
            result_with(ExecStatus::NonZero(1)),
        ];
        assert_eq!(count_failed(&results), 1);
        assert_eq!(count_skipped(&results), 1);
    }

    #[test]
    fn tally_mentions_skips_only_when_there_are_some() {
        assert_eq!(tally(5, 1, 0), "5 ran, 1 failed");
        // 12 rules fired, 7 of them skipped -> 5 actually ran.
        assert_eq!(tally(12, 2, 7), "5 ran, 2 failed, 7 skipped");
    }

    #[test]
    fn command_for_resolves_a_real_rule_and_strips_param_suffix() {
        // A pinned rule from the default ruleset resolves to its argv.
        assert_eq!(command_for("ldconfig").as_deref(), Some("/usr/sbin/ldconfig"));
        // The systemctl-preset rule carries its static prefix; the unit
        // names are appended per fire by the resolver.
        assert_eq!(
            command_for("systemctl-preset").as_deref(),
            Some("/usr/bin/systemctl preset --preset-mode=enable-only")
        );
        // A parameterized result name (with a path suffix) still resolves to
        // the base rule's static command.
        assert_eq!(
            command_for("gtk-update-icon-cache(/usr/share/icons/hicolor)").as_deref(),
            Some("/usr/bin/gtk-update-icon-cache")
        );
        assert_eq!(command_for("not-a-rule"), None);
    }

    #[test]
    fn tail_returns_last_n_lines() {
        let b = b"a\nb\nc\nd\n";
        assert_eq!(tail(b, 2), vec!["c".to_string(), "d".to_string()]);
        assert_eq!(tail(b"only\n", 3), vec!["only".to_string()]);
        assert!(tail(b"", 3).is_empty());
    }
}
