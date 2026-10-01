//! run_prebake_triggers against a real staged tree.

use std::path::PathBuf;

use compose_core::run_prebake_triggers;
use triggers_runner::ExecStatus;

fn staged(files: &[&str]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for f in files {
        let p = d.path().join(f.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"").unwrap();
    }
    d
}

#[test]
fn a_matching_path_fires_its_rule_in_the_staged_tree() {
    let module = "/usr/lib/modules/6.1.0/kernel/foo.ko";
    let d = staged(&[module]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(module)]);
    assert!(!out.results.is_empty());
    let depmod = out
        .results
        .iter()
        .find(|r| r.rule_name.starts_with("depmod"))
        .unwrap_or_else(|| panic!("no depmod result: {:?}", out.results));
    match &depmod.status {
        ExecStatus::Skipped(why) => assert!(why.contains("not installed"), "{why}"),
        other => panic!("depmod is absent from the stage, got {other:?}"),
    }
}

#[test]
fn online_only_rules_are_skipped_because_the_mode_is_prebake() {
    let manager = "/usr/lib/systemd/systemd";
    let d = staged(&[manager]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(manager)]);
    let reexec = out
        .results
        .iter()
        .find(|r| r.rule_name == "systemctl-daemon-reexec")
        .unwrap_or_else(|| panic!("no reexec result: {:?}", out.results));
    match &reexec.status {
        ExecStatus::Skipped(why) => assert!(why.contains("online-only"), "{why}"),
        other => panic!("got {other:?}"),
    }
}

#[test]
fn a_path_matching_no_rule_yields_no_results() {
    let path = "/usr/share/doc/nothing/README";
    let d = staged(&[path]);
    let out = run_prebake_triggers(d.path(), &[PathBuf::from(path)]);
    assert!(out.results.is_empty(), "{:?}", out.results);
}

fn userns_available() -> bool {
    std::process::Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Copy `bin` and every library `ldd` names into `stage` at the same paths.
fn stage_dynamic(stage: &std::path::Path, bin: &str) -> bool {
    let Ok(out) = std::process::Command::new("ldd").arg(bin).output() else {
        return false;
    };
    let mut files = vec![PathBuf::from(bin)];
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let path = line.split("=>").last().unwrap_or(line).trim();
        let path = path.split(" (").next().unwrap_or(path).trim();
        if path.starts_with('/') {
            files.push(PathBuf::from(path));
        }
    }
    for f in files {
        let real = std::fs::canonicalize(&f).unwrap_or(f.clone());
        if !real.starts_with("/usr") {
            return false;
        }
        for p in [&f, &real] {
            if p.starts_with("/usr") {
                let dst = stage.join(p.strip_prefix("/").unwrap());
                std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                std::fs::copy(&real, &dst).unwrap();
            }
        }
    }
    true
}

/// The real sysusers, staged with an account to create; `None` to skip.
fn sysusers_stage() -> Option<(tempfile::TempDir, PathBuf)> {
    if !userns_available()
        || !stage_dynamic(
            tempfile::tempdir().unwrap().path(),
            "/usr/bin/systemd-sysusers",
        )
    {
        eprintln!("skipping: no userns or no stageable /usr/bin/systemd-sysusers");
        return None;
    }
    let d = tempfile::tempdir().unwrap();
    assert!(stage_dynamic(d.path(), "/usr/bin/systemd-sysusers"));
    let conf = "/usr/lib/sysusers.d/probe.conf";
    let p = d.path().join(conf.trim_start_matches('/'));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, "u probe - \"probe\"\n").unwrap();
    Some((d, PathBuf::from(conf)))
}

fn shadow_lastchg(stage: &std::path::Path, user: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    // sysusers writes it 0000; outside the userns we own it but cannot read it.
    let path = stage.join("etc/shadow");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let shadow = std::fs::read_to_string(&path).unwrap();
    let line = shadow
        .lines()
        .find(|l| l.starts_with(&format!("{user}:")))
        .unwrap_or_else(|| panic!("no {user} in shadow: {shadow}"));
    line.split(':').nth(2).unwrap().to_string()
}

fn assert_sysusers_ran(out: &compose_core::TriggerResults) {
    let r = out
        .results
        .iter()
        .find(|r| r.rule_name == "systemd-sysusers")
        .unwrap_or_else(|| panic!("no sysusers result: {:?}", out.results));
    assert_eq!(
        r.status,
        ExecStatus::Success,
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
}

// The shadow last-change day used to be the compose day, so two composes
// either side of midnight differed on every line.
#[test]
fn prebaked_shadow_lastchg_is_the_default_epoch_day_not_today() {
    let Some((d, conf)) = sysusers_stage() else {
        return;
    };
    let out = run_prebake_triggers(d.path(), &[conf]);
    assert_sysusers_ran(&out);
    let day = compose_core::PREBAKE_SOURCE_DATE_EPOCH / 86_400;
    assert_eq!(shadow_lastchg(d.path(), "probe"), day.to_string());
}

#[test]
fn an_explicit_epoch_reaches_sysusers() {
    let Some((d, conf)) = sysusers_stage() else {
        return;
    };
    let out = compose_core::run_prebake_triggers_at(d.path(), &[conf], 1_700_000_000);
    assert_sysusers_ran(&out);
    assert_eq!(shadow_lastchg(d.path(), "probe"), "19675");
}
