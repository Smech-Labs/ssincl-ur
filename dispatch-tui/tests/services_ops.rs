//! Unit parsing and socket probing; systemctl itself is untestable here, so parsing carries the coverage.

use dispatch_tui::ops::services::{self, Home, State, Verb};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

const SHOW: &str = "\
Id=dispatcher.service
Description=Ur Project dispatcher (build orchestrator, UDS API)
LoadState=loaded
ActiveState=active
SubState=running
ActiveEnterTimestampMonotonic=535061688276
MainPID=297102
Result=success
NRestarts=2
ConditionResult=yes

Id=dispatcher-init.service
Description=Ur Project dispatcher first-run provisioning
LoadState=loaded
ActiveState=failed
SubState=failed
ActiveEnterTimestampMonotonic=0
MainPID=0
Result=exit-code
NRestarts=0
ConditionResult=no
";

#[test]
fn parse_show_reads_every_field_of_every_block() {
    let units = services::parse_show(SHOW);
    assert_eq!(units.len(), 2);

    let d = &units[0];
    assert_eq!(d.id, "dispatcher.service");
    assert_eq!(d.short(), "dispatcher");
    assert_eq!(d.state(), State::Running);
    assert_eq!(d.pid, 297102);
    assert_eq!(d.restarts, 2);
    assert_eq!(d.active_since_us, 535_061_688_276);
    assert!(d.condition_met);

    let i = &units[1];
    assert_eq!(i.state(), State::Failed);
    assert_eq!(i.result, "exit-code");
    assert!(!i.condition_met);
}

/// The unit author's free text is drawn on a root console.
#[test]
fn a_description_carrying_escapes_is_made_inert() {
    let u = services::parse_show("Id=evil.service\nDescription=Ur Project \x1b[2J\x1b]0;x\x07ok\n");
    assert_eq!(u[0].description, "Ur Project ?[2J?]0;x?ok");
}

/// A Description contains `=` all the time.
#[test]
fn a_value_containing_an_equals_sign_survives() {
    let units = services::parse_show(
        "Id=x.service\nDescription=thing (a=b, c=d)\nActiveState=active\nSubState=running\n",
    );
    assert_eq!(units[0].description, "thing (a=b, c=d)");
}

/// systemd emits properties in its own order.
#[test]
fn blocks_are_delimited_by_blank_lines_not_by_field_order() {
    let out = "ActiveState=active\nId=a.service\nSubState=running\n\nId=b.service\nActiveState=failed\nSubState=failed\n";
    let units = services::parse_show(out);
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].id, "a.service");
    assert_eq!(units[0].state(), State::Running);
    assert_eq!(units[1].state(), State::Failed);
}

#[test]
fn missing_or_unparseable_fields_default_rather_than_panic() {
    let units = services::parse_show("Id=x.service\nMainPID=notanumber\nNRestarts=\n");
    assert_eq!(units[0].pid, 0);
    assert_eq!(units[0].restarts, 0);
    assert_eq!(units[0].state(), State::Unknown);
}

/// `active/exited` is a completed oneshot, which is success.
#[test]
fn a_completed_oneshot_is_exited_not_failed() {
    let units = services::parse_show("Id=x.service\nActiveState=active\nSubState=exited\n");
    assert_eq!(units[0].state(), State::Exited);
}

#[test]
fn transitional_states_are_named() {
    for (active, want) in [
        ("activating", State::Starting),
        ("deactivating", State::Stopping),
        ("inactive", State::Inactive),
    ] {
        let units =
            services::parse_show(&format!("Id=x.service\nActiveState={active}\nSubState=z\n"));
        assert_eq!(units[0].state(), want, "{active}");
    }
}

/// A permanent red row for a satisfied first-run oneshot is one everybody learns to ignore.
#[test]
fn a_failure_whose_last_start_was_skipped_is_latched_not_live() {
    let units = services::parse_show(SHOW);
    assert!(!units[0].latched_failure(), "a running unit is not latched");
    assert!(units[1].latched_failure());

    // The same failed state with its condition met is a live failure.
    let live = services::parse_show(
        "Id=x.service\nActiveState=failed\nSubState=failed\nConditionResult=yes\n",
    );
    assert!(!live[0].latched_failure());
    assert_eq!(live[0].state(), State::Failed);
}

#[test]
fn uptime_is_the_hosts_uptime_less_the_units_start() {
    let units = services::parse_show(SHOW);
    // 535061.688s since boot, host up 632116s -> 97054s active.
    let d = units[0].uptime(632_116).expect("an active unit has uptime");
    assert_eq!(d.as_secs(), 97_055);
    // A unit that never became active has none.
    assert!(units[1].uptime(632_116).is_none());
    // A host uptime older than the unit's start cannot underflow.
    assert!(units[0].uptime(1).is_none());
}

#[test]
fn human_uptime_gives_two_units_largest_first() {
    use std::time::Duration;
    assert_eq!(services::human_uptime(Duration::from_secs(97_055)), "1d 2h");
    assert_eq!(services::human_uptime(Duration::from_secs(3_700)), "1h 1m");
    assert_eq!(services::human_uptime(Duration::from_secs(90)), "1m 30s");
    assert_eq!(services::human_uptime(Duration::from_secs(9)), "9s");
}

/// A socket file proves nothing; a listener and an orphan must be told apart.
#[test]
fn probing_separates_a_live_socket_from_an_orphaned_file() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(tmp.path());

    let runtime = layout.socket("designer-api");
    std::fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    // An orphan: a socket file with nothing accepting on it.
    std::fs::write(&runtime, b"").unwrap();

    let client = layout.client_socket("designer-api");
    std::fs::create_dir_all(client.parent().unwrap()).unwrap();
    let _listener = UnixListener::bind(&client).unwrap();

    let socks = services::sockets(&layout, &["designer-api".to_string()]);
    assert_eq!(socks.len(), 1);
    let s = &socks[0];

    // Checking only the runtime directory would have called this daemon refused.
    assert!(s.reachable(), "the client socket answers");
    assert_eq!(s.live().unwrap().home, Home::Client);
    assert_eq!(s.live().unwrap().path, client);

    let stale = s.stale();
    assert_eq!(stale.len(), 1, "the runtime file is an orphan");
    assert_eq!(stale[0].path, runtime);
    assert!(stale[0].error.is_some());
}

#[test]
fn a_daemon_with_nothing_listening_anywhere_is_unreachable() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(tmp.path());
    let runtime = layout.socket("cve-api");
    std::fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    std::fs::write(&runtime, b"").unwrap();

    let socks = services::sockets(&layout, &["cve-api".to_string()]);
    assert!(!socks[0].reachable());
    // Nothing answers, so nothing is an orphan -- it is an outage.
    assert!(socks[0].stale().is_empty());
    assert!(socks[0].live().is_none());
}

/// A listing of the runtime directory alone would not see it.
#[test]
fn a_daemon_present_only_in_its_client_directory_is_still_found() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(tmp.path());
    let client = layout.client_socket("license-api");
    std::fs::create_dir_all(client.parent().unwrap()).unwrap();
    let _listener = UnixListener::bind(&client).unwrap();

    let socks = services::sockets(&layout, &["license-api".to_string()]);
    assert_eq!(socks.len(), 1);
    assert!(socks[0].reachable());
}

#[test]
fn a_unit_with_no_socket_in_either_home_is_not_listed_as_one() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(tmp.path());
    let socks = services::sockets(&layout, &["upstream-watcher".to_string()]);
    assert!(socks.is_empty(), "{socks:?}");
}

/// A oneshot activating for hours is working, not failing to start.
#[test]
fn a_oneshot_doing_its_work_is_working_not_starting() {
    let oneshot = services::parse_show(
        "Id=x.service\nActiveState=activating\nSubState=start\nType=oneshot\n",
    );
    assert_eq!(oneshot[0].state().word(), "working");

    let daemon =
        services::parse_show("Id=y.service\nActiveState=activating\nSubState=start\nType=simple\n");
    assert_eq!(daemon[0].state().word(), "starting");
}

/// An idle oneshot looks the same whether its timer fires every 5 minutes or never.
#[test]
fn a_timer_reads_as_armed_or_disabled() {
    let cases = [
        ("active", "enabled", "waiting"),
        ("inactive", "disabled", "disabled"),
        ("inactive", "enabled", "inactive"),
        ("failed", "enabled", "failed"),
    ];
    for (active, file_state, want) in cases {
        let u = services::parse_show(&format!(
            "Id=t.timer\nActiveState={active}\nSubState=z\nUnitFileState={file_state}\n"
        ));
        assert!(u[0].is_timer());
        assert_eq!(u[0].state().word(), want, "{active}/{file_state}");
        // A timer keeps its suffix, so it never collides with its service.
        assert_eq!(u[0].short(), "t.timer");
    }
}

fn unit(id: &str, description: &str) -> services::Unit {
    services::parse_show(&format!("Id={id}\nDescription={description}\n")).remove(0)
}

#[test]
fn control_queues_the_job_without_blocking_or_prompting() {
    let u = unit("dispatcher.service", "Ur Project dispatcher");
    for (verb, word) in [
        (Verb::Start, "start"),
        (Verb::Stop, "stop"),
        (Verb::Restart, "restart"),
    ] {
        assert_eq!(
            services::control_args(verb, &u).unwrap(),
            ["--no-ask-password", "--no-block", word, "dispatcher.service"]
        );
    }
}

#[test]
fn control_refuses_a_unit_that_is_not_this_projects() {
    let u = unit("sshd.service", "OpenSSH server daemon");
    let e = services::control_args(Verb::Stop, &u).unwrap_err();
    assert!(e.to_string().contains("sshd.service"), "{e}");
}

#[test]
fn a_polkit_refusal_names_the_account_and_the_rules_file() {
    let u = unit("dispatcher.service", "Ur Project dispatcher");
    let msg = services::control_failure(
        Verb::Restart,
        &u,
        "Failed to restart dispatcher.service: Interactive authentication required.",
    );
    assert!(msg.contains("dispatch account"), "{msg}");
    assert!(msg.contains("50-dispatch-tui.rules"), "{msg}");

    let other = services::control_failure(Verb::Start, &u, "Unit dispatcher.service not found.");
    assert!(!other.contains("polkit"), "{other}");
}

/// A daemon missing from the polkit rules would refuse every action taken as dispatch.
#[test]
fn the_polkit_rules_list_exactly_the_projects_system_units() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rules = std::fs::read_to_string(
        crate_dir.join("contrib/polkit-1/rules.d/50-dispatch-tui.rules"),
    )
    .unwrap();
    let granted: Vec<String> = rules
        .split('"')
        .filter(|s| s.ends_with(".service") || s.ends_with(".timer"))
        .map(str::to_string)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut shipped = Vec::new();
    for c in std::fs::read_dir(crate_dir.parent().unwrap()).unwrap().flatten() {
        let Ok(units) = std::fs::read_dir(c.path().join("contrib/systemd/system")) else {
            continue;
        };
        for f in units.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !(name.ends_with(".service") || name.ends_with(".timer")) {
                continue;
            }
            let body = std::fs::read_to_string(f.path()).unwrap();
            if body.lines().any(|l| l.starts_with("Description=Ur Project")) {
                shipped.push(name);
            }
        }
    }
    shipped.sort();
    assert!(!shipped.is_empty(), "no units found beside {}", crate_dir.display());
    assert_eq!(granted, shipped);
}

#[test]
fn exec_start_yields_the_binary_path() {
    let u = &services::parse_show(
        "Id=dispatcher.service\n\
         ExecStart={ path=/usr/bin/dispatch ; argv[]=/usr/bin/dispatch serve ; ignore_errors=no }\n\n\
         Id=x.timer\nExecStart=\n",
    );
    assert_eq!(u[0].exec_path, "/usr/bin/dispatch");
    assert_eq!(u[1].exec_path, "");
}

#[test]
fn only_a_name_and_one_token_is_a_version() {
    let v = |out: &str| services::parse_version(out, "dispatch");
    assert_eq!(v("dispatch 0.0.44-13-ge0850e87\n").as_deref(), Some("0.0.44-13-ge0850e87"));
    assert_eq!(v("dispatch: unknown flag --version\n"), None);
    assert_eq!(v("usage: dispatch serve [--foo]\n"), None);
    assert_eq!(v("dispatch-web 0.0.44\n"), None);
    assert_eq!(v("dispatch \n"), None);
    assert_eq!(v("dispatch 0.0.44\x1b[2J\n"), None);
    assert_eq!(v(""), None);
}

/// Written by a child: a write fd held here leaks into another test's fork, and exec of it is ETXTBSY.
fn script(dir: &Path, name: &str, body: &str) -> String {
    let p = dir.join(name);
    let ok = std::process::Command::new("/bin/sh")
        .args(["-c", "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\" && chmod 755 \"$2\"", "sh"])
        .arg(body)
        .arg(&p)
        .status()
        .unwrap()
        .success();
    assert!(ok, "could not write {}", p.display());
    p.display().to_string()
}

fn with_exec(exec_path: &str, pid: u32) -> services::Unit {
    let mut u = services::parse_show("Id=fake.service\nDescription=Ur Project fake\n").remove(0);
    u.exec_path = exec_path.to_string();
    u.pid = pid;
    u
}

#[test]
fn a_unit_at_rest_shows_the_installed_build() {
    let d = tempfile::tempdir().unwrap();
    let u = with_exec(&script(d.path(), "dispatch", "echo 'dispatch 1.2.3'"), 0);
    let b = services::build_of(&u);
    assert_eq!(b.installed.as_deref(), Some("1.2.3"));
    assert_eq!(b.running, None);
    let u = services::Unit { build: b, ..u };
    assert_eq!(u.version(), ("1.2.3".to_string(), services::Certainty::Installed));
}

/// A binary that ignores the flag and starts serving must not hang the tab.
#[test]
fn a_binary_that_ignores_the_flag_times_out() {
    let d = tempfile::tempdir().unwrap();
    let u = with_exec(&script(d.path(), "dispatch", "exec sleep 30"), 0);
    let t = std::time::Instant::now();
    assert_eq!(services::build_of(&u).installed, None);
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
}

/// Only this workspace's binaries are executed to learn a version.
#[test]
fn a_binary_off_the_allowlist_is_never_executed() {
    let d = tempfile::tempdir().unwrap();
    let marker = d.path().join("ran");
    let u = with_exec(&script(d.path(), "somed", &format!("touch {}; echo 'somed 9'", marker.display())), 0);
    assert_eq!(services::build_of(&u), services::Build::default());
    assert!(!marker.exists(), "a non-allowlisted binary was executed");
}

/// A timeout kills the whole group, not just the direct child.
#[test]
fn a_timed_out_query_takes_its_children_with_it() {
    let d = tempfile::tempdir().unwrap();
    let pidfile = d.path().join("grandchild");
    let body = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
    let u = with_exec(&script(d.path(), "dispatch", &body), 0);
    assert_eq!(services::build_of(&u).installed, None);
    let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_string();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let alive = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map(|s| !s.contains(") Z "))
        .unwrap_or(false);
    assert!(!alive, "grandchild {pid} survived the timeout");
}

fn on_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("no {name} on PATH"))
}

/// Another test thread forking while the copy's write fd is open makes exec ETXTBSY.
fn spawn_retrying(cmd: &mut std::process::Command) -> std::process::Child {
    for _ in 0..50 {
        match cmd.spawn() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            r => return r.unwrap(),
        }
    }
    panic!("exec stayed ETXTBSY")
}

/// The file a process started from is gone and it keeps running the old image.
#[test]
fn a_deleted_image_is_reported_replaced() {
    let d = tempfile::tempdir().unwrap();
    let copy = d.path().join("sleeper");
    std::fs::copy(on_path("sleep"), &copy).unwrap();
    let mut child = spawn_retrying(std::process::Command::new(&copy).arg("30"));
    std::fs::remove_file(&copy).unwrap();
    let b = services::build_of(&with_exec(&copy.display().to_string(), child.id()));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(b.replaced);
    assert_eq!(b.installed, None);
}

#[test]
fn a_different_installed_build_is_a_pending_restart() {
    let mut u = with_exec("/usr/bin/fake", 42);
    u.build = services::Build {
        running: Some("0.0.43".into()),
        installed: Some("0.0.44".into()),
        replaced: true,
    };
    assert_eq!(u.version(), ("0.0.43".to_string(), services::Certainty::Stale));

    u.build.running = None;
    assert_eq!(u.version(), ("0.0.44?".to_string(), services::Certainty::Unconfirmed));

    u.build.installed = None;
    assert_eq!(u.version(), ("?".to_string(), services::Certainty::Unknown));
}

#[test]
fn unit_files_are_listed_without_templates() {
    let out = "dispatcher.service                 enabled  enabled\n\
               getty@.service                     enabled  enabled\n\
               upstream-resolver-api.service      enabled  enabled\n\
               repo-freshness-check.timer         enabled  enabled\n";
    assert_eq!(
        services::parse_unit_files(out),
        [
            "dispatcher.service",
            "upstream-resolver-api.service",
            "repo-freshness-check.timer"
        ]
    );
}

#[test]
fn a_build_running_what_is_installed_is_running_not_stale() {
    let mut u = with_exec("/usr/bin/fake", 42);
    u.build = services::Build {
        running: Some("0.0.44".into()),
        installed: Some("0.0.44".into()),
        replaced: false,
    };
    assert_eq!(u.version(), ("0.0.44".to_string(), services::Certainty::Running));
    u.build.installed = None;
    assert_eq!(u.version(), ("0.0.44".to_string(), services::Certainty::Running));
}

fn endpoint(reachable: bool) -> services::Endpoint {
    services::Endpoint {
        home: Home::Runtime,
        path: PathBuf::from("/run/x.sock"),
        reachable,
        error: None,
    }
}

#[test]
fn the_report_counts_each_kind_of_trouble_apart() {
    let failed = |id: &str, met: &str| {
        services::parse_show(&format!(
            "Id={id}.service\nActiveState=failed\nSubState=failed\nConditionResult={met}\n"
        ))
        .remove(0)
    };
    let mut units: Vec<services::Unit> = ["a", "b", "c"].iter().map(|id| failed(id, "yes")).collect();
    units.extend(["d", "e"].iter().map(|id| failed(id, "no")));
    for u in &mut units[..2] {
        u.build = services::Build {
            running: Some("1".into()),
            installed: Some("2".into()),
            replaced: false,
        };
    }
    let socket = |name: &str, eps: Vec<services::Endpoint>| services::Socket {
        name: name.into(),
        endpoints: eps,
    };
    let r = services::Report {
        units,
        sockets: vec![
            socket("up", vec![endpoint(true), endpoint(false), endpoint(false)]),
            socket("down1", vec![endpoint(false)]),
            socket("down2", vec![endpoint(false)]),
        ],
        ..Default::default()
    };
    assert_eq!(r.failed(), 3);
    assert_eq!(r.latched(), 2);
    assert_eq!(r.unreachable(), 2);
    assert_eq!(r.stale(), 2);
    assert_eq!(r.restart_pending(), 2);
    assert_eq!(services::Report::default().restart_pending(), 0);
}

#[test]
fn a_socket_file_with_no_unit_behind_it_is_still_probed() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(tmp.path());
    let runtime = layout.socket("orphan");
    std::fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    std::fs::write(&runtime, b"").unwrap();
    std::fs::write(runtime.with_file_name("stray.pid"), b"1\n").unwrap();

    let socks = services::sockets(&layout, &[]);
    let names: Vec<&str> = socks.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["orphan"]);
}
