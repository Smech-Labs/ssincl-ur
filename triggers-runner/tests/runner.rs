//! Real-kernel runner tests. Rules dispatched in a confined mode go
//! through pkg-sandbox and actually clone, unshare, apply landlock and
//! exec; those tests skip cleanly when unprivileged userns is not
//! available on the host (CI pipeline rather than developer laptop),
//! matching the pkg-sandbox launcher test convention.
//!
//! The Online tests carry no such guard on purpose. A live-system run
//! must not depend on the sandbox being constructible -- a VM kernel
//! built without CONFIG_USER_NS would otherwise fail every trigger on
//! every transaction.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use triggers_core::{Command, PathPattern, SandboxSpec, TriggerRule};
use triggers_runner::{ExecError, ExecStatus, RunMode, TriggerResult, open};

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

fn rule_for(program: &str, args: &[&str], timeout: Duration) -> TriggerRule {
    TriggerRule {
        name: format!("test:{program}"),
        watch: vec![PathPattern::new("/never/matches/**")],
        command: Command::new(program, args.iter().map(|s| s.to_string()).collect()),
        timeout,
        sandbox: SandboxSpec {
            read_paths: vec![],
            write_paths: vec![],
        },
        priority: Default::default(),
    }
}

#[test]
fn online_true_succeeds() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/bin/true", &[], Duration::from_secs(10));
    let results = runner.run(&[&r]);
    assert_eq!(results.len(), 1);
    let TriggerResult { rule_name, argv, status, stdout, stderr, duration } = &results[0];
    assert_eq!(rule_name, "test:/bin/true");
    assert_eq!(argv, &vec!["/bin/true".to_string()]);
    assert_eq!(*status, ExecStatus::Success);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty());
    assert!(*duration < Duration::from_secs(10));
}

#[test]
fn online_captures_stdout_and_stderr_into_trigger_result() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for(
        "/bin/sh",
        &["-c", "printf 'O\\n'; printf 'E\\n' 1>&2"],
        Duration::from_secs(10),
    );
    let results = runner.run(&[&r]);
    assert_eq!(results[0].status, ExecStatus::Success);
    assert_eq!(results[0].stdout, b"O\n");
    assert_eq!(results[0].stderr, b"E\n");
}

#[test]
fn online_false_reports_nonzero() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/bin/false", &[], Duration::from_secs(10));
    let results = runner.run(&[&r]);
    assert_eq!(results[0].status, ExecStatus::NonZero(1));
}

#[test]
fn online_explicit_exit_code_passes_through() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/bin/sh", &["-c", "exit 42"], Duration::from_secs(10));
    let results = runner.run(&[&r]);
    assert_eq!(results[0].status, ExecStatus::NonZero(42));
}

#[test]
fn online_timeout_reports_timed_out() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/bin/sh", &["-c", "sleep 5"], Duration::from_millis(200));
    let started = std::time::Instant::now();
    let results = runner.run(&[&r]);
    let elapsed = started.elapsed();
    assert_eq!(results[0].status, ExecStatus::TimedOut);
    assert!(
        elapsed < Duration::from_secs(2),
        "child not killed promptly: elapsed = {elapsed:?}"
    );
}

// A ruleset entry naming a tool this system does not carry is not a
// fault: it does not apply here. Reporting it as a failure is what made
// `pkg triggers run` announce "12 of 12 failed" on an image that simply
// has no dconf, texhash or fc-cache.
#[test]
fn a_missing_binary_is_skipped_not_failed() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/no/such/binary/here", &[], Duration::from_secs(5));
    let result = results_first(&mut runner, &r);
    match &result.status {
        ExecStatus::Skipped(reason) => assert!(
            reason.contains("/no/such/binary/here"),
            "reason should name the tool: {reason}"
        ),
        other => panic!("expected Skipped, got {other:?}"),
    }
    assert!(!result.status.is_failure());
    assert_ne!(result.status, ExecStatus::Success);
}

#[test]
fn a_missing_binary_is_skipped_in_prebake_too() {
    let stage = tempdir_unique();
    let r = rule_for("/usr/bin/echo", &[], Duration::from_secs(5));
    let mut runner = open(RunMode::Prebake, &stage);
    let status = runner.run(&[&r]).remove(0).status;
    let _ = std::fs::remove_dir_all(&stage);
    assert!(
        matches!(status, ExecStatus::Skipped(_)),
        "a staged tree without the tool skips: {status:?}"
    );
}

// The real ldconfig rule writes a real /etc/ld.so.cache into the stage:
// ldconfig computes its own output path, so only the bind can redirect it.
// The host's ldconfig is static-pie, so the stage needs no libraries.
#[test]
fn prebake_ldconfig_writes_a_real_cache_into_the_staged_tree() {
    skip_unless_userns!();
    let host_ldconfig = Path::new("/usr/sbin/ldconfig");
    if !host_ldconfig.exists() {
        eprintln!("skipping: no /usr/sbin/ldconfig on this host");
        return;
    }

    let stage = tempdir_unique();
    std::fs::create_dir_all(stage.join("usr/sbin")).unwrap();
    std::fs::create_dir_all(stage.join("usr/lib")).unwrap();
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    std::fs::copy(host_ldconfig, stage.join("usr/sbin/ldconfig")).unwrap();
    // A library for it to find, so the cache has an entry rather than
    // being trivially empty.
    std::fs::copy("/usr/lib64/libz.so.1", stage.join("usr/lib/libz.so.1"))
        .or_else(|_| std::fs::copy("/usr/lib/libz.so.1", stage.join("usr/lib/libz.so.1")))
        .expect("a libz to stage");
    std::fs::write(stage.join("etc/ld.so.conf"), b"/usr/lib\n").unwrap();

    let rule = triggers_core::default_ruleset()
        .into_iter()
        .find(|r| r.name == "ldconfig")
        .expect("ldconfig in the default ruleset");

    let mut runner = open(RunMode::Prebake, &stage);
    let results = runner.run(&[&rule]);
    let r = &results[0];
    assert_eq!(
        r.status,
        ExecStatus::Success,
        "stderr: {}",
        String::from_utf8_lossy(&r.stderr)
    );

    let cache = stage.join("etc/ld.so.cache");
    assert!(cache.is_file(), "no cache generated in the staged tree");
    let bytes = std::fs::read(&cache).unwrap();
    assert!(
        bytes.starts_with(b"glibc-ld.so.cache"),
        "not a glibc cache: {:?}",
        &bytes[..bytes.len().min(24)]
    );
    // The staged library made it in, so ldconfig really scanned the
    // staged /usr/lib and not the host's.
    assert!(
        String::from_utf8_lossy(&bytes).contains("libz.so.1"),
        "staged library missing from the cache"
    );

    let _ = std::fs::remove_dir_all(&stage);
}

// The host's own /etc must be untouched by the above: the bind is what
// keeps a prebake trigger off the machine composing the image.
#[test]
fn prebake_does_not_touch_the_host_cache() {
    skip_unless_userns!();
    if !Path::new("/usr/sbin/ldconfig").exists() {
        eprintln!("skipping: no /usr/sbin/ldconfig on this host");
        return;
    }
    let host_cache = Path::new("/etc/ld.so.cache");
    let before = std::fs::metadata(host_cache).and_then(|m| m.modified()).ok();

    let stage = tempdir_unique();
    std::fs::create_dir_all(stage.join("usr/sbin")).unwrap();
    std::fs::create_dir_all(stage.join("usr/lib")).unwrap();
    std::fs::create_dir_all(stage.join("etc")).unwrap();
    std::fs::copy("/usr/sbin/ldconfig", stage.join("usr/sbin/ldconfig")).unwrap();
    std::fs::write(stage.join("etc/ld.so.conf"), b"/usr/lib\n").unwrap();
    let rule = triggers_core::default_ruleset()
        .into_iter()
        .find(|r| r.name == "ldconfig")
        .unwrap();
    let mut runner = open(RunMode::Prebake, &stage);
    let status = runner.run(&[&rule]).remove(0).status;
    let staged_cache = stage.join("etc/ld.so.cache").is_file();
    let _ = std::fs::remove_dir_all(&stage);

    // Otherwise an ldconfig that never ran would pass trivially.
    assert_eq!(status, ExecStatus::Success);
    assert!(staged_cache, "ldconfig wrote no cache into the stage");
    let after = std::fs::metadata(host_cache).and_then(|m| m.modified()).ok();
    assert_eq!(before, after, "the host's ld.so.cache was rewritten");
}

// A stage with no usr/ cannot be bound, so the child would see the host
// tree and regenerate the host's caches. Refuse instead.
#[test]
fn prebake_refuses_a_stage_it_cannot_present_as_root() {
    // The program is installed, so the run gets past "command not
    // installed" and it is the sysroot check that has to refuse it.
    let stage = tempdir_unique();
    std::fs::create_dir_all(stage.join("var/bin")).unwrap();
    std::fs::write(stage.join("var/bin/tool"), b"").unwrap();
    let rule = rule_for("/var/bin/tool", &[], Duration::from_secs(5));
    let mut runner = open(RunMode::Prebake, &stage);
    let status = runner.run(&[&rule]).remove(0).status;
    let _ = std::fs::remove_dir_all(&stage);
    assert_eq!(
        status,
        ExecStatus::Error(ExecError::SysrootIncomplete(
            stage.join("usr").display().to_string()
        ))
    );
}

// Online is the live system: no userns, no landlock, no seccomp. Proven
// with a real trigger binary from the default ruleset, in a read-only
// mode so the host's cache is untouched.
#[test]
fn online_runs_a_real_trigger_binary_directly() {
    if !Path::new("/usr/sbin/ldconfig").exists() {
        eprintln!("skipping: no /usr/sbin/ldconfig on this host");
        return;
    }
    let r = rule_for("/usr/sbin/ldconfig", &["-p"], Duration::from_secs(20));
    let mut runner = open(RunMode::Online, Path::new("/"));
    let result = results_first(&mut runner, &r);
    assert_eq!(
        result.status,
        ExecStatus::Success,
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("libc.so"),
        "expected the cache listing on stdout"
    );
}

// Nothing about Online should require an unprivileged userns: that
// requirement is what a sandboxed live-system run would impose, and a
// VM kernel without CONFIG_USER_NS would fail every trigger.
#[test]
fn online_does_not_depend_on_the_sandbox_being_available() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let r = rule_for("/bin/sh", &["-c", "exit 0"], Duration::from_secs(10));
    assert_eq!(results_first(&mut runner, &r).status, ExecStatus::Success);
}

#[test]
fn empty_affected_list_yields_no_results() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run(&[]);
    assert!(results.is_empty());
}

#[test]
fn multiple_rules_preserve_input_order() {
    let mut runner = open(RunMode::Online, Path::new("/"));
    let a = rule_with_name("a", "/bin/true", Duration::from_secs(5));
    let b = rule_with_name("b", "/bin/false", Duration::from_secs(5));
    let c = rule_with_name("c", "/bin/true", Duration::from_secs(5));
    let results = runner.run(&[&a, &b, &c]);
    let names: Vec<&str> = results.iter().map(|r| r.rule_name.as_str()).collect();
    assert_eq!(names, vec!["a", "b", "c"]);
    assert_eq!(results[0].status, ExecStatus::Success);
    assert_eq!(results[1].status, ExecStatus::NonZero(1));
    assert_eq!(results[2].status, ExecStatus::Success);
}

// Only usr, etc, var and run come from the stage; /bin is the host's, so
// a confined rule naming it is refused before anything is spawned.
#[test]
fn a_confined_rule_outside_the_bound_view_is_refused() {
    let stage = tempdir_unique();
    let r = rule_for("/bin/true", &[], Duration::from_secs(5));
    let mut runner = open(RunMode::Prebake, &stage);
    let status = runner.run(&[&r]).remove(0).status;
    let _ = std::fs::remove_dir_all(&stage);
    assert!(
        matches!(status, ExecStatus::Error(ExecError::PathEscape(_))),
        "{status:?}"
    );
}

fn echo_rule(name: &str, watches: &[&str], static_args: &[&str]) -> TriggerRule {
    TriggerRule {
        name: name.to_string(),
        watch: watches.iter().map(|p| PathPattern::new(*p)).collect(),
        command: Command::new(
            // /usr/bin, not /bin: a confined rule must name a SYSROOT_BINDS path.
            "/usr/bin/echo",
            static_args.iter().map(|s| s.to_string()).collect(),
        ),
        timeout: Duration::from_secs(5),
        sandbox: SandboxSpec::default(),
        priority: Default::default(),
    }
}

fn trimmed_stdout(r: &TriggerResult) -> String {
    String::from_utf8(r.stdout.clone())
        .unwrap()
        .trim_end()
        .to_string()
}

#[test]
fn gtk_update_icon_cache_fires_once_per_theme() {
    // Staged rather than run against the live "/": gtk is the one rule whose
    // derivation consults the tree, so on a host with no
    // /usr/share/icons/<theme>/index.theme it derives nothing and the runner
    // reports a single "nothing to do" outcome. That was the runner behaving
    // correctly and the fixture lying about the host.
    //
    // A non-"/" root confines the run, and fs_allow grants only /usr and
    // /etc/ld.so.cache -- so a dynamically-linked tool cannot exec here, its
    // interpreter being at /lib64. What this test pins is the fan-out: one
    // invocation per unique theme carrying an index.theme, each named for the
    // directory it resolved to. That the derived path reaches the program's
    // argv is covered unconfined by
    // semodule_fires_once_per_matched_module_with_prefix_args.
    skip_unless_userns!();
    let stage = tempdir_unique();
    for theme in ["hicolor", "Adwaita"] {
        let d = stage.join("usr/share/icons").join(theme);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("index.theme"), "[Icon Theme]\nName=t\n").unwrap();
    }
    // locolor is the shape vim ships: icons, no index. It must not fire.
    std::fs::create_dir_all(stage.join("usr/share/icons/locolor/16x16")).unwrap();

    let rule = echo_rule("gtk-update-icon-cache", &["/usr/share/icons/**"], &[]);
    let changed = vec![
        PathBuf::from("/usr/share/icons/hicolor/scalable/foo.svg"),
        PathBuf::from("/usr/share/icons/Adwaita/16x16/bar.png"),
        PathBuf::from("/usr/share/icons/hicolor/22x22/baz.png"),
        PathBuf::from("/usr/share/icons/locolor/16x16/gvim.png"),
    ];
    for c in &changed {
        let f = stage.join(c.strip_prefix("/").unwrap());
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, b"").unwrap();
    }
    let mut runner = open(RunMode::Prebake, &stage);
    let results = runner.run_with_changes(&[&rule], &changed);
    let _ = std::fs::remove_dir_all(&stage);

    assert_eq!(results.len(), 2, "expected one fire per unique theme: {results:?}");

    let mut names: Vec<String> = results.iter().map(|r| r.rule_name.clone()).collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "gtk-update-icon-cache(/usr/share/icons/Adwaita)".to_string(),
            "gtk-update-icon-cache(/usr/share/icons/hicolor)".to_string(),
        ],
        "each fire names the theme it resolved to, and locolor is not a theme",
    );

    // The stage carries no echo, so each fire stops at the same door. What
    // matters is that there are two of them, one per theme.
    for r in &results {
        match &r.status {
            ExecStatus::Skipped(reason) => assert!(
                reason.contains("/usr/bin/echo"),
                "reason should name the tool: {reason}"
            ),
            other => panic!("expected Skipped, got {other:?}"),
        }
    }
}

// Online runs against the live `/`, where only paths that exist are
// derived from, so these fixtures name host files rather than modules.
#[test]
fn semodule_fires_once_per_matched_module_with_prefix_args() {
    let rule = echo_rule("semodule", &["/usr/bin/*"], &["-i"]);
    let changed = vec![PathBuf::from("/usr/bin/true"), PathBuf::from("/usr/bin/false")];
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&[&rule], &changed);
    assert_eq!(results.len(), 2);
    let mut outs: Vec<String> = results.iter().map(trimmed_stdout).collect();
    outs.sort();
    assert_eq!(
        outs,
        vec![
            "-i /usr/bin/false".to_string(),
            "-i /usr/bin/true".to_string(),
        ]
    );
}

#[test]
fn install_info_appends_canonical_dir_argument() {
    let rule = echo_rule("install-info", &["/usr/bin/*"], &[]);
    let changed = vec![PathBuf::from("/usr/bin/true")];
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&[&rule], &changed);
    assert_eq!(results.len(), 1);
    assert_eq!(trimmed_stdout(&results[0]), "/usr/bin/true /usr/share/info/dir");
    assert_eq!(results[0].rule_name, "install-info(/usr/bin/true)");
}

// Nothing executes, but the rule still reports. Returning no result at all
// made the run unreconcilable: a caller that selected N rules and got back
// fewer results had no way to say which were dropped, or that any were.
#[test]
fn parameterized_rule_with_no_matches_reports_a_skip_without_executing() {
    let rule = echo_rule("gtk-update-icon-cache", &["/usr/share/icons/**"], &[]);
    let changed = vec![PathBuf::from("/etc/elsewhere/file")];
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&[&rule], &changed);
    assert_eq!(results.len(), 1);
    assert!(matches!(results[0].status, ExecStatus::Skipped(_)));
    assert!(results[0].stdout.is_empty(), "the command must not have run");
}

#[test]
fn run_shorthand_skips_parameterized_rules() {
    // run() == run_with_changes(_, &[]). gtk-update-icon-cache is
    // parameterized; with no changed paths the resolver returns zero
    // invocations, so the rule reports a skip and never executes.
    let rule = echo_rule("gtk-update-icon-cache", &["/usr/share/icons/**"], &[]);
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run(&[&rule]);
    assert_eq!(results.len(), 1);
    assert!(matches!(results[0].status, ExecStatus::Skipped(_)));
    assert!(results[0].stdout.is_empty(), "the command must not have run");
}

// The report has to close: every rule handed in accounts for at least one
// outcome, so `selected.len()` and the outcome tally can be reconciled.
#[test]
fn every_selected_rule_yields_at_least_one_outcome() {
    let fires = echo_rule("ldconfig", &["/usr/lib*/lib*.so*"], &["hello"]);
    let no_match = echo_rule("gtk-update-icon-cache", &["/usr/share/icons/**"], &[]);
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&[&fires, &no_match], &[]);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].rule_name, "ldconfig");
    assert_eq!(results[1].rule_name, "gtk-update-icon-cache");
}

// The argv is what actually ran, derived arguments included -- a reader of
// `depmod -a` cannot otherwise tell whether a kernel version was appended.
#[test]
fn result_argv_carries_the_derived_arguments() {
    let rule = echo_rule("semodule", &["/usr/bin/*"], &["-i"]);
    let changed = vec![PathBuf::from("/usr/bin/true")];
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run_with_changes(&[&rule], &changed);
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].argv,
        vec!["/usr/bin/echo".to_string(), "-i".to_string(), "/usr/bin/true".to_string()]
    );
}

// pkg-install hands over removed paths too, after unlinking them. Naming
// one fails the tool (`systemctl preset gone.service`, rc=1), and a
// removed-only kernel must not fall back to a bare `depmod -a`.
#[test]
fn removed_paths_are_not_derived_from() {
    let mut runner = open(RunMode::Online, Path::new("/"));

    let preset = echo_rule("systemctl-preset", &["/usr/lib/systemd/system/**"], &["preset"]);
    let gone = vec![PathBuf::from("/usr/lib/systemd/system/no-such-unit-xyz.service")];
    let r = runner.run_with_changes(&[&preset], &gone);
    assert_eq!(r.len(), 1);
    assert!(matches!(r[0].status, ExecStatus::Skipped(_)), "{:?}", r[0].status);
    assert!(r[0].stdout.is_empty());

    let depmod = echo_rule("depmod", &["/usr/lib/modules/**"], &["-a"]);
    let gone = vec![PathBuf::from("/usr/lib/modules/0.0.0-removed/kernel/x.ko")];
    let r = runner.run_with_changes(&[&depmod], &gone);
    assert_eq!(r.len(), 1);
    assert!(matches!(r[0].status, ExecStatus::Skipped(_)), "{:?}", r[0].status);
    assert!(r[0].stdout.is_empty(), "bare depmod ran");

    // Uninstalling the server must not restart sshd into a missing binary.
    let sshd = echo_rule("sshd-try-restart", &["/usr/bin/no-such-sshd-xyz"], &["try-restart"]);
    let gone = vec![PathBuf::from("/usr/bin/no-such-sshd-xyz")];
    let r = runner.run_with_changes(&[&sshd], &gone);
    assert_eq!(r.len(), 1);
    assert!(matches!(r[0].status, ExecStatus::Skipped(_)), "{:?}", r[0].status);
    assert!(r[0].stdout.is_empty(), "sshd restarted on removal");
    let present = vec![PathBuf::from("/usr/bin/true")];
    let sshd = echo_rule("sshd-try-restart", &["/usr/bin/true"], &["try-restart"]);
    let r = runner.run_with_changes(&[&sshd], &present);
    assert_eq!(trimmed_stdout(&r[0]), "try-restart");

    // A mixed batch keeps what survived.
    let semodule = echo_rule("semodule", &["/usr/bin/*"], &["-i"]);
    let mixed = vec![PathBuf::from("/usr/bin/true"), PathBuf::from("/usr/bin/no-such-xyz")];
    let r = runner.run_with_changes(&[&semodule], &mixed);
    assert_eq!(r.len(), 1);
    assert_eq!(trimmed_stdout(&r[0]), "-i /usr/bin/true");
}

#[test]
fn run_shorthand_still_fires_unparameterized_rules() {
    let rule = echo_rule("ldconfig", &["/usr/lib*/lib*.so*"], &["hello"]);
    let mut runner = open(RunMode::Online, Path::new("/"));
    let results = runner.run(&[&rule]);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].rule_name, "ldconfig");
    assert_eq!(trimmed_stdout(&results[0]), "hello");
}

#[test]
fn prebake_leaves_parameterized_args_canonical() {
    skip_unless_userns!();
    let rule = echo_rule("semodule", &["/usr/share/selinux/packages/*.pp"], &["-i"]);
    let stage = tempdir_unique();
    std::fs::create_dir_all(stage.join("usr/share/selinux/packages")).unwrap();
    std::fs::write(stage.join("usr/share/selinux/packages/foo.pp"), b"").unwrap();
    let changed = vec![PathBuf::from("/usr/share/selinux/packages/foo.pp")];
    let mut runner = open(RunMode::Prebake, &stage);
    let results = runner.run_with_changes(&[&rule], &changed);
    let _ = std::fs::remove_dir_all(&stage);

    // The stage has no /usr/bin/echo, so the rule skips -- and the skip
    // reason names the canonical program, since that is what the child
    // would have exec'd inside the bound view.
    assert_eq!(results.len(), 1);
    match &results[0].status {
        ExecStatus::Skipped(reason) => assert!(
            reason.ends_with("/usr/bin/echo"),
            "skip reason should name the canonical program: {reason}"
        ),
        other => panic!("expected Skipped in prebake with bare stage dir, got {other:?}"),
    }
    // rule_name identifies the logical fire by its canonical matched path.
    assert_eq!(
        results[0].rule_name,
        "semodule(/usr/share/selinux/packages/foo.pp)"
    );
}

fn rule_with_name(name: &str, program: &str, timeout: Duration) -> TriggerRule {
    let mut r = rule_for(program, &[], timeout);
    r.name = name.to_string();
    r
}

fn results_first(
    runner: &mut triggers_runner::Runner,
    rule: &TriggerRule,
) -> TriggerResult {
    runner.run(&[rule]).into_iter().next().unwrap()
}

fn tempdir_unique() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let p = std::env::temp_dir().join(format!("triggers-runner-test-{pid}-{nanos}"));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Copy `bin` and every library `ldd` names into `stage` at the same paths,
/// so a dynamic host tool runs inside the bound view.
fn stage_dynamic(stage: &Path, bin: &str) -> bool {
    let Ok(out) = StdCommand::new("ldd").arg(bin).output() else {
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
            if !p.starts_with("/usr") {
                continue;
            }
            let dst = stage.join(p.strip_prefix("/").unwrap());
            std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
            std::fs::copy(&real, &dst).unwrap();
        }
    }
    true
}

fn env_lines(r: &TriggerResult) -> Vec<String> {
    String::from_utf8_lossy(&r.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn prebake_triggers_see_the_given_source_date_epoch() {
    skip_unless_userns!();
    let stage = tempdir_unique();
    if !stage_dynamic(&stage, "/usr/bin/env") {
        eprintln!("skipping: cannot stage /usr/bin/env");
        return;
    }
    let rule = rule_for("/usr/bin/env", &[], Duration::from_secs(10));

    let mut dated = open(RunMode::Prebake, &stage).with_source_date_epoch(1_767_225_600);
    let r = results_first(&mut dated, &rule);
    assert_eq!(
        r.status,
        ExecStatus::Success,
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(
        env_lines(&r),
        vec!["SOURCE_DATE_EPOCH=1767225600".to_string()]
    );

    let mut bare = open(RunMode::Prebake, &stage);
    let r = results_first(&mut bare, &rule);
    assert_eq!(
        r.status,
        ExecStatus::Success,
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(env_lines(&r).is_empty(), "{:?}", env_lines(&r));

    let _ = std::fs::remove_dir_all(&stage);
}

#[test]
fn prebake_output_is_capped_to_its_tail() {
    skip_unless_userns!();
    let stage = tempdir_unique();
    if !stage_dynamic(&stage, "/usr/bin/yes") {
        eprintln!("skipping: cannot stage /usr/bin/yes");
        return;
    }
    let rule = rule_for("/usr/bin/yes", &[], Duration::from_millis(500));
    let r = results_first(&mut open(RunMode::Prebake, &stage), &rule);
    assert_eq!(r.status, ExecStatus::TimedOut, "{}", String::from_utf8_lossy(&r.stderr));
    assert!(r.stdout.len() <= 1 << 20, "{}", r.stdout.len());
    assert!(r.stdout.ends_with(b"y\n"));
    let _ = std::fs::remove_dir_all(&stage);
}

#[test]
fn online_triggers_keep_the_clock_even_when_given_an_epoch() {
    let mut runner = open(RunMode::Online, Path::new("/")).with_source_date_epoch(1_767_225_600);
    let r = results_first(
        &mut runner,
        &rule_for("/usr/bin/env", &[], Duration::from_secs(10)),
    );
    assert_eq!(r.status, ExecStatus::Success);
    let lines = env_lines(&r);
    assert!(lines.iter().any(|l| l == "LC_ALL=C"), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l.starts_with("SOURCE_DATE_EPOCH=")),
        "{lines:?}"
    );
}
