use std::path::{Path, PathBuf};

use triggers_core::{TriggerRule, affected_rules, default_ruleset};
use triggers_runner::{RunMode, TriggerResult, open};

use crate::cli::TriggersRunArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{triggers, verbose};

/// Run trigger rules now against the live system (`root = /`, Online mode).
/// With `--changed` paths, only the rules those paths affect fire -- exactly
/// the selection a package transaction touching them would make. With none,
/// the whole ruleset runs (regenerate every cache, apply presets, ...).
pub fn run(ctx: &Ctx, args: TriggersRunArgs) -> Result<(), Error> {
    let ruleset = default_ruleset();
    let (selected, changed): (Vec<&TriggerRule>, Vec<PathBuf>) = if args.changed.is_empty() {
        // Every rule fires, and the parameterized ones (which need paths
        // to name a theme, a module, a unit) are handed the whole
        // installed file set -- "as if everything had just been
        // installed", which is what a bare run means. Without this they
        // resolve to zero arguments and silently do nothing, which is
        // how `pkg triggers run` came to leave presets unapplied.
        (ruleset.iter().collect(), installed_paths(ctx))
    } else {
        (affected_rules(&ruleset, &args.changed), args.changed.clone())
    };

    let p = verbose::phase(format!("run {} trigger rule(s)", selected.len()));
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&selected, &changed);
    let failed = triggers::count_failed(&results);
    p.done_with(triggers::tally(
        results.len(),
        failed,
        triggers::count_skipped(&results),
    ));

    triggers::report(&results);
    println!("{}", render_summary(&results, ctx.json));

    if failed > 0 {
        return Err(Error::Trigger(format!(
            "{failed} of {} trigger(s) failed",
            results.len()
        )));
    }
    Ok(())
}

/// Every path owned by an installed package, as the changed-path set for
/// a bare run.
///
/// Best-effort by design: a system with no state DB yet (a rescue shell,
/// a half-built image) should still be able to regenerate its caches, so
/// a state error degrades to "no paths" -- the unparameterized rules,
/// which is all such a system has, still run.
fn installed_paths(ctx: &Ctx) -> Vec<PathBuf> {
    let Ok(state) = pkg_state::open_readonly(&ctx.state_root) else {
        verbose::log(1, "no package state; parameterized rules have nothing to name");
        return Vec::new();
    };
    let paths: Vec<PathBuf> = state
        .list()
        .flat_map(|(_, manifest)| manifest.files.iter().map(|f| PathBuf::from(f.path())))
        .collect();
    verbose::log(
        1,
        format!("{} installed path(s) offered to the ruleset", paths.len()),
    );
    paths
}

/// List the ruleset: rule name, its watch globs, and the command it runs.
pub fn list(ctx: &Ctx) -> Result<(), Error> {
    let ruleset = default_ruleset();
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "triggers-list",
            "rules": ruleset.iter().map(|r| serde_json::json!({
                "name": r.name,
                "watch": r.watch.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                "command": triggers::render_command(&r.command.program, &r.command.args),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    for r in &ruleset {
        let watches: Vec<&str> = r.watch.iter().map(|p| p.as_str()).collect();
        println!("{}", r.name);
        println!("  watch: {}", watches.join(", "));
        println!("  run:   {}", triggers::render_command(&r.command.program, &r.command.args));
    }
    Ok(())
}

fn render_summary(results: &[TriggerResult], json: bool) -> String {
    let ran = results.len();
    let failed = triggers::count_failed(results);
    let skipped = triggers::count_skipped(results);
    if json {
        let v = serde_json::json!({
            "ok": failed == 0,
            "kind": "triggers-run",
            "ran": ran,
            "failed": failed,
            "skipped": skipped,
            "results": results.iter().map(|r| serde_json::json!({
                "rule": r.rule_name,
                "status": triggers::verdict(&r.status),
                "ok": !r.status.is_failure(),
                "ms": r.duration.as_millis(),
            })).collect::<Vec<_>>(),
        });
        return serde_json::to_string_pretty(&v).unwrap();
    }
    format!("Triggers: {}", triggers::tally(ran, failed, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use triggers_runner::ExecStatus;

    fn res(name: &str, status: ExecStatus) -> TriggerResult {
        TriggerResult {
            rule_name: name.to_string(),
            argv: Vec::new(),
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration: Duration::from_millis(3),
        }
    }

    #[test]
    fn render_summary_human_counts_ran_and_failed() {
        let r = vec![
            res("ldconfig", ExecStatus::Success),
            res("mandb", ExecStatus::NonZero(1)),
        ];
        assert_eq!(render_summary(&r, false), "Triggers: 2 ran, 1 failed");
    }

    // `pkg triggers run` runs the whole ruleset, so on any image short of
    // a full desktop several rules name tools that are not installed.
    // Those are reported, and must not make the command fail.
    #[test]
    fn render_summary_separates_skips_from_failures() {
        let r = vec![
            res("ldconfig", ExecStatus::Success),
            res("dconf-update", ExecStatus::Skipped("command not installed: /usr/bin/dconf".into())),
            res("texhash", ExecStatus::Skipped("command not installed: /usr/bin/texhash".into())),
        ];
        assert_eq!(render_summary(&r, false), "Triggers: 1 ran, 0 failed, 2 skipped");
        let v: serde_json::Value = serde_json::from_str(&render_summary(&r, true)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["failed"], 0);
        assert_eq!(v["skipped"], 2);
        assert_eq!(v["results"][1]["ok"], true);
        assert_eq!(v["results"][1]["status"], "skipped");
    }

    fn ctx_for(root: &std::path::Path) -> Ctx {
        Ctx {
            state_root: root.to_path_buf(),
            repo_dir: root.to_path_buf(),
            payload_dir: root.to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: crate::common::confirm::Level::default(),
            license: crate::common::config::LicenseConfig::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }

    // A rescue shell or a half-built image has no state DB, and still
    // wants its caches regenerated. The parameterized rules have nothing
    // to name, the rest run.
    #[test]
    fn installed_paths_degrades_to_empty_without_a_state_db() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_for(&tmp.path().join("nonexistent"));
        assert!(installed_paths(&ctx).is_empty());
    }

    #[test]
    fn render_summary_json_carries_per_rule_verdicts() {
        let r = vec![res("systemctl-preset", ExecStatus::Success)];
        let s = render_summary(&r, true);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["kind"], "triggers-run");
        assert_eq!(v["ran"], 1);
        assert_eq!(v["failed"], 0);
        assert_eq!(v["results"][0]["rule"], "systemctl-preset");
        assert_eq!(v["results"][0]["ok"], true);
        assert_eq!(v["results"][0]["status"], "ok");
    }

    #[test]
    fn render_summary_json_ok_false_when_any_failed() {
        let r = vec![
            res("ldconfig", ExecStatus::Success),
            res("mandb", ExecStatus::TimedOut),
        ];
        let v: serde_json::Value = serde_json::from_str(&render_summary(&r, true)).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["failed"], 1);
    }
}
