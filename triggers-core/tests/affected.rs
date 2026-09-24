//! affected_rules: changed-path -> rule selection. Order matches the input
//! ruleset; each rule appears at most once even when multiple changed paths
//! match it (de-dup of work is the runner's concern, not the data layer's).

use std::path::PathBuf;
use std::time::Duration;

use triggers_core::{Command, PathPattern, Priority, SandboxSpec, TriggerRule, affected_rules, default_ruleset};

fn rule(name: &str, pat: &str) -> TriggerRule {
    TriggerRule {
        name: name.to_string(),
        watch: vec![PathPattern::new(pat)],
        command: Command::new("/bin/true", vec![]),
        timeout: Duration::from_secs(5),
        sandbox: SandboxSpec::default(),
        priority: Default::default(),
    }
}

#[test]
fn empty_changed_set_selects_no_rules() {
    let rules = default_ruleset();
    let v = affected_rules(&rules, &[]);
    assert!(v.is_empty());
}

#[test]
fn single_library_change_selects_only_ldconfig() {
    let rules = default_ruleset();
    let changed = vec![PathBuf::from("/usr/lib/libfoo.so.1")];
    let v = affected_rules(&rules, &changed);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].name, "ldconfig");
}

#[test]
fn unrelated_path_selects_nothing() {
    let rules = default_ruleset();
    let changed = vec![PathBuf::from("/var/tmp/scratch")];
    let v = affected_rules(&rules, &changed);
    assert!(v.is_empty());
}

#[test]
fn multiple_changed_paths_select_multiple_rules() {
    let rules = default_ruleset();
    let changed = vec![
        PathBuf::from("/usr/share/applications/foo.desktop"),
        PathBuf::from("/usr/share/man/man1/foo.1.gz"),
        PathBuf::from("/usr/lib/systemd/system/foo.service"),
    ];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert!(names.contains(&"update-desktop-database"));
    assert!(names.contains(&"mandb"));
    // A unit path fires both daemon-reload and preset (a new unit must have
    // its preset applied), so systemd contributes two rules here.
    assert!(names.contains(&"systemctl-daemon-reload"));
    assert!(names.contains(&"systemctl-preset"));
    assert_eq!(names.len(), 4);
}

#[test]
fn rule_appears_once_even_when_many_paths_match_it() {
    let rules = default_ruleset();
    let changed = vec![
        PathBuf::from("/usr/share/icons/hicolor/16x16/apps/a.png"),
        PathBuf::from("/usr/share/icons/hicolor/32x32/apps/b.png"),
        PathBuf::from("/usr/share/icons/Adwaita/cursors/c"),
    ];
    let v = affected_rules(&rules, &changed);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].name, "gtk-update-icon-cache");
}

#[test]
fn output_order_matches_input_ruleset_order() {
    let rules = vec![
        rule("a", "/x/**"),
        rule("b", "/y/**"),
        rule("c", "/z/**"),
    ];
    let changed = vec![
        PathBuf::from("/z/foo"),
        PathBuf::from("/x/bar"),
        PathBuf::from("/y/baz"),
    ];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["a", "b", "c"]);
}

#[test]
fn a_first_rule_runs_ahead_of_normal_ones_declared_before_it() {
    let mut late = rule("late-first", "/w/**");
    late.priority = Priority::First;
    let rules = vec![rule("a", "/x/**"), rule("b", "/y/**"), late, rule("c", "/z/**")];
    let changed = vec![
        PathBuf::from("/z/1"),
        PathBuf::from("/y/1"),
        PathBuf::from("/w/1"),
        PathBuf::from("/x/1"),
    ];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    // Within a priority the ruleset order holds.
    assert_eq!(names, vec!["late-first", "a", "b", "c"]);
}

#[test]
fn several_first_rules_keep_their_ruleset_order() {
    let mut p = rule("p", "/p/**");
    p.priority = Priority::First;
    let mut q = rule("q", "/q/**");
    q.priority = Priority::First;
    let rules = vec![rule("n", "/n/**"), q, p];
    let changed = vec![PathBuf::from("/p/1"), PathBuf::from("/q/1"), PathBuf::from("/n/1")];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["q", "p", "n"]);
}

/// The ur-thinkpad / ur-build shape: one transaction upgrades systemd, a
/// kernel and a library. Ahead of the re-exec, `systemctl start
/// boot-manager-update.service` has the stale PID 1 exec the new executor and
/// the unit dies with a bare 127.
#[test]
fn a_systemd_upgrade_re_execs_pid_one_before_any_other_trigger() {
    let rules = default_ruleset();
    let changed = vec![
        PathBuf::from("/usr/lib/libfoo.so.1"),
        PathBuf::from("/usr/lib/kernels/7.2.7-3-stable.slice"),
        PathBuf::from("/usr/lib/sysusers.d/systemd.conf"),
        PathBuf::from("/usr/lib/systemd/system/systemd-journald.service"),
        PathBuf::from("/usr/lib/systemd/systemd-executor"),
        PathBuf::from("/usr/lib/systemd/systemd"),
    ];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names[0], "systemctl-daemon-reexec", "{names:?}");
    assert_eq!(names.iter().filter(|n| **n == "systemctl-daemon-reexec").count(), 1);
    assert!(names.contains(&"boot-manager-update"));
    assert!(names.contains(&"systemctl-daemon-reload"));
}

#[test]
fn rule_with_multiple_watches_fires_if_any_matches() {
    let mut r = rule("multi", "/a/**");
    r.watch.push(PathPattern::new("/b/**"));
    let rules = vec![r];
    let v = affected_rules(&rules, &[PathBuf::from("/b/zzz")]);
    assert_eq!(v.len(), 1);
}

#[test]
fn kernel_module_install_selects_depmod() {
    // Regression: pre-fix the depmod rule's watch was
    // `/usr/lib/modules/*`. Single `*` doesn't cross `/` (see
    // glob.rs), so the rule only matched paths exactly one segment
    // deep -- the version-dir layer -- and never the actual module
    // files at `/usr/lib/modules/<kver>/kernel/<subsys>/<name>.ko`.
    // depmod was silently never fired on any real module update.
    // Post-fix the pattern is `/usr/lib/modules/**` so the depth-2+
    // payload that an actual module install ships matches.
    let rules = default_ruleset();
    let changed = vec![
        PathBuf::from("/usr/lib/modules/6.10.5-300.x86_64/kernel/net/ipv4/foo.ko"),
        PathBuf::from("/usr/lib/modules/6.10.5-300.x86_64/kernel/drivers/usb/bar.ko.zst"),
    ];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert!(
        names.contains(&"depmod"),
        "depmod rule must fire on real module-tree paths, got {names:?}"
    );
}

#[test]
fn selinux_module_change_selects_semodule_with_extension_match() {
    let rules = default_ruleset();
    let changed = vec![PathBuf::from("/usr/share/selinux/packages/foo.pp")];
    let v = affected_rules(&rules, &changed);
    let names: Vec<&str> = v.iter().map(|r| r.name.as_str()).collect();
    assert!(names.contains(&"semodule"));
    // Non-.pp file in same dir must not fire semodule.
    let changed2 = vec![PathBuf::from("/usr/share/selinux/packages/README")];
    let v2 = affected_rules(&rules, &changed2);
    let names2: Vec<&str> = v2.iter().map(|r| r.name.as_str()).collect();
    assert!(!names2.contains(&"semodule"));
}
