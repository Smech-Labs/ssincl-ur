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
/// a half-built image) opens as empty and still regenerates its caches. A
/// state that cannot be read degrades the same way, but says so.
fn installed_paths(ctx: &Ctx) -> Vec<PathBuf> {
    let state = match pkg_state::open_readonly(&ctx.state_root) {
        Ok(state) => state,
        Err(e) => {
            eprintln!(
                "warning: cannot read installed state ({e}); parameterized trigger rules \
                 have nothing to act on"
            );
            return Vec::new();
        }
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
            pins_dir: std::path::PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: crate::common::confirm::Level::default(),
            license: crate::common::config::LicenseConfig::default(),
            history: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }

    #[test]
    fn a_missing_state_root_offers_no_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_for(&tmp.path().join("nonexistent"));
        assert!(installed_paths(&ctx).is_empty());
    }

    #[test]
    fn an_unreadable_state_degrades_to_no_paths() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("installed"), b"not a directory").unwrap();
        assert!(pkg_state::open_readonly(tmp.path()).is_err(), "the error branch is not reached");
        assert!(installed_paths(&ctx_for(tmp.path())).is_empty());
    }

    #[test]
    fn installed_paths_offers_every_installed_file() {
        use pkg_format::*;
        let tmp = tempfile::tempdir().unwrap();
        let schema = "/usr/share/glib-2.0/schemas/x.gschema.xml";
        let mut state = pkg_state::open(tmp.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "x".into(),
                subpkg: "data".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "00".repeat(32), size: 0 },
            deps: Default::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: vec![FileEntry::Regular(RegularFile {
                path: schema.into(),
                mode: 0o644,
                sha256: "00".repeat(32),
                size: 0,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        })
        .unwrap();
        tx.commit().unwrap();
        drop(state);
        assert_eq!(installed_paths(&ctx_for(tmp.path())), [PathBuf::from(schema)]);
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
