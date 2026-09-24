//! Default ruleset structural checks. The acceptance criterion is "matches
//! the documented table"; these tests pin the rule names, watch patterns,
//! and command programs so accidental drift fails CI rather than silently
//! changing what runs after every transaction.

use std::path::Path;

use triggers_core::{Priority, default_ruleset};

#[test]
fn ruleset_has_expected_count() {
    let r = default_ruleset();
    // 20 rules per docs/design/triggers.md.
    assert_eq!(r.len(), 20);
}

/// A systemd upgrade replaces PID 1's binary, and since systemd 254 the
/// manager execs a version-locked `systemd-executor` to build every service
/// sandbox. Without a re-exec the old manager execs the new executor and
/// every sandboxed unit dies with a bare 127. `daemon-reload` does not cover
/// it -- rereading unit files does not replace the running manager -- so this
/// pins that the rule exists, watches the BINARY rather than the unit
/// directory, and re-execs rather than reloads.
#[test]
fn a_systemd_upgrade_re_execs_pid_one() {
    let r = default_ruleset();
    let reexec = r
        .iter()
        .find(|x| x.name == "systemctl-daemon-reexec")
        .expect("systemctl-daemon-reexec rule");
    assert_eq!(reexec.command.program, "/usr/bin/systemctl");
    assert_eq!(reexec.command.args, vec!["daemon-reexec".to_string()]);
    assert!(
        reexec.watch.iter().any(|p| p.as_str() == "/usr/lib/systemd/systemd"),
        "must watch PID 1's binary, not its units: {:?}",
        reexec.watch
    );
    // The unit-file rule stays keyed on the unit directory; the two are
    // different triggers on different paths and neither subsumes the other.
    let reload = r
        .iter()
        .find(|x| x.name == "systemctl-daemon-reload")
        .expect("systemctl-daemon-reload rule");
    assert!(
        reload.watch.iter().all(|p| p.as_str() != "/usr/lib/systemd/systemd"),
        "daemon-reload must not claim the binary"
    );
}

/// The re-exec is a dedicated class, not the head of a list: `First` is what
/// orders it, and a second `First` rule would have to argue why it too must
/// run before the manager is replaced.
#[test]
fn only_the_re_exec_runs_first() {
    let r = default_ruleset();
    let first: Vec<&str> = r
        .iter()
        .filter(|x| x.priority == Priority::First)
        .map(|x| x.name.as_str())
        .collect();
    assert_eq!(first, vec!["systemctl-daemon-reexec"]);
    // Listed first too, so the table reads in the order it runs.
    assert_eq!(r[0].name, "systemctl-daemon-reexec");
}

// The two that realize what a package declared, rather than regenerating a
// cache. Without them an account or runtime directory a package shipped
// appeared only at the next boot, via systemd's ConditionNeedsUpdate units.
#[test]
fn declared_users_and_files_are_realized_by_a_rule() {
    let r = default_ruleset();
    let by_name = |n: &str| r.iter().find(|x| x.name == n).unwrap_or_else(|| panic!("no {n} rule"));

    let sysusers = by_name("systemd-sysusers");
    assert!(sysusers.matches_path(Path::new("/usr/lib/sysusers.d/openssh.conf")));
    assert!(sysusers.sandbox.write_paths.iter().any(|p| p == "/etc"));

    let tmpfiles = by_name("systemd-tmpfiles");
    assert!(tmpfiles.matches_path(Path::new("/usr/lib/tmpfiles.d/openssh.conf")));
    assert_eq!(tmpfiles.command.args, vec!["--create".to_string()]);
}

#[test]
fn rule_names_are_unique() {
    let r = default_ruleset();
    let mut names: Vec<&str> = r.iter().map(|x| x.name.as_str()).collect();
    names.sort();
    let len = names.len();
    names.dedup();
    assert_eq!(names.len(), len, "duplicate rule names found");
}

#[test]
fn each_rule_has_at_least_one_watch_and_a_program() {
    for r in default_ruleset() {
        assert!(!r.watch.is_empty(), "rule {} has no watch patterns", r.name);
        assert!(!r.command.program.is_empty(), "rule {} has empty program", r.name);
    }
}

#[test]
fn programs_are_absolute_paths() {
    // Triggers run in a sandbox without inheriting $PATH; the binary must
    // be specified absolutely.
    for r in default_ruleset() {
        assert!(
            r.command.program.starts_with('/'),
            "rule {}: program {} is not absolute",
            r.name,
            r.command.program
        );
    }
}

#[test]
fn timeouts_are_nonzero() {
    for r in default_ruleset() {
        assert!(
            !r.timeout.is_zero(),
            "rule {} has zero timeout",
            r.name
        );
    }
}

#[test]
fn pinned_rules_present() {
    let r = default_ruleset();
    let names: Vec<&str> = r.iter().map(|x| x.name.as_str()).collect();
    for required in [
        "ldconfig",
        "depmod",
        "gdk-pixbuf-query-loaders",
        "gtk-update-icon-cache",
        "update-desktop-database",
        "update-mime-database",
        "glib-compile-schemas",
        "mandb",
        "fc-cache",
        "ca-trust-generate",
        "dconf-update",
        "semodule",
        "boot-manager-update",
        "systemctl-daemon-reload",
        "systemctl-preset",
        "install-info",
        "texhash",
    ] {
        assert!(
            names.contains(&required),
            "missing required rule: {required}"
        );
    }
}

#[test]
fn ldconfig_pattern_matches_a_real_library_path() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let ldc = r.iter().find(|x| x.name == "ldconfig").unwrap();
    assert!(ldc.matches_path(&PathBuf::from("/usr/lib/libc.so.6")));
    assert!(ldc.matches_path(&PathBuf::from("/usr/lib64/libpthread.so.0")));
    assert!(!ldc.matches_path(&PathBuf::from("/usr/share/foo")));
}

// The rule shipped as a Fedora placeholder: /usr/bin/update-ca-trust is a
// binary the Ur Project does not have, watching /etc/pki/ca-trust/source, which no
// package writes. It was permanently skipped. ca-trust.md specifies the
// replacement; these assertions are that spec.
#[test]
fn ca_trust_rule_names_the_binary_the_project_actually_ships() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let ct = r.iter().find(|x| x.name == "ca-trust-generate").unwrap();

    assert_eq!(ct.command.program, "/usr/bin/ca-trust");
    assert_eq!(ct.command.args, vec!["generate".to_string()]);
    assert!(ct.matches_path(&PathBuf::from("/usr/share/ca-certs/trusted/abc.crt")));
    assert!(ct.matches_path(&PathBuf::from("/usr/share/ca-certs/distrusted/def.crt")));

    // Certificate bytes never land in /etc, and the generated store is the
    // only thing the tool may write (ca-trust.md).
    assert_eq!(ct.sandbox.write_paths, vec!["/var/lib/ca-trust".to_string()]);
    assert!(ct.sandbox.read_paths.iter().any(|p| p == "/etc/ca-certs"));

    // The Fedora paths are gone, not merely supplemented.
    assert!(!ct.matches_path(&PathBuf::from("/etc/pki/ca-trust/source/anchors/x.crt")));
    assert!(!r.iter().any(|x| x.name == "update-ca-trust"));
}

// gdk-pixbuf reaches its loader modules only through loaders.cache, which
// nothing else writes. The watch must cover the module directory without
// covering the cache file itself: the rule's own output sits one level up,
// and watching it would make every fire re-trigger the next one.
#[test]
fn gdk_pixbuf_query_loaders_watches_modules_not_its_own_output() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let q = r
        .iter()
        .find(|x| x.name == "gdk-pixbuf-query-loaders")
        .unwrap();

    assert!(q.matches_path(&PathBuf::from(
        "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-svg.so"
    )));
    assert!(
        !q.matches_path(&PathBuf::from(
            "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache"
        )),
        "watching the generated cache would re-trigger the rule on its own output"
    );

    // --update-cache rescans the whole module directory, so the rule carries
    // no per-match argument and resolver::derive must leave it alone.
    assert_eq!(q.command.args, vec!["--update-cache".to_string()]);

    // The cache is a single generated file: no package may ship it.
    assert!(triggers_core::ghost_paths().contains(&"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache"));
}

// The command stays the bare `update` prefix: the database directory is a
// per-match argument the runner appends, which is also what makes the rule
// fire zero times when nothing under the directory changed. Baking the
// directory in here would fire it on every transaction instead.
#[test]
fn dconf_carries_the_bare_update_prefix_and_watches_the_dir_it_writes() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let d = r.iter().find(|x| x.name == "dconf-update").unwrap();

    assert_eq!(d.command.program, "/usr/bin/dconf");
    assert_eq!(d.command.args, vec!["update".to_string()]);
    assert!(d.matches_path(&PathBuf::from("/usr/lib/dconf/db/site.d/00-defaults")));

    // dconf writes the compiled database back into the directory it reads
    // the fragments from. /etc/dconf/db, the tool's own default, is not
    // ours to touch: no package writes there.
    assert_eq!(d.sandbox.read_paths, vec!["/usr/lib/dconf/db".to_string()]);
    assert_eq!(d.sandbox.write_paths, vec!["/usr/lib/dconf/db".to_string()]);
    assert!(!d.matches_path(&PathBuf::from("/etc/dconf/db/site.d/00-defaults")));
}

// A kernel package ships /usr/lib/kernels/<kver>.erofs -- one level below the
// watched directory, which is where a `*` pattern would have failed the same
// way it failed depmod. The rule starts the unit rather than the binary
// because only a unit can require the ESP and the cache to be mounted first,
// and it takes no per-match argument: `systemctl start <unit> <path>` would
// be a second unit name.
#[test]
fn boot_manager_update_starts_the_unit_for_a_kernel_image() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let bm = r.iter().find(|x| x.name == "boot-manager-update").unwrap();

    assert!(bm.matches_path(&PathBuf::from("/usr/lib/kernels/7.1.10-stable.erofs")));
    assert!(bm.matches_path(&PathBuf::from("/usr/lib/kernels/7.1.10-stable.meta")));
    assert!(!bm.matches_path(&PathBuf::from("/usr/lib/modules/7.1.10-stable/modules.dep")));

    assert_eq!(bm.command.program, "/usr/bin/systemctl");
    assert_eq!(
        bm.command.args,
        vec![
            "start".to_string(),
            "boot-manager-update.service".to_string()
        ],
    );

    // The spec describes the systemctl client, which only makes a bus call.
    // The ESP and the cache are written by the unit under PID 1, outside any
    // sandbox of ours -- and /boot is not in triggers-runner's bound view, so
    // declaring it would make the rule refuse to build rather than confine
    // anything.
    assert!(
        bm.sandbox.write_paths.is_empty(),
        "{:?}",
        bm.sandbox.write_paths
    );
}

// A loader module is a dlopened plugin, not a library on the link path.
// ldconfig has nothing to say about it, and firing there would be noise.
#[test]
fn loader_modules_do_not_fire_ldconfig() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let ldc = r.iter().find(|x| x.name == "ldconfig").unwrap();
    assert!(!ldc.matches_path(&PathBuf::from(
        "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-svg.so"
    )));
}

// preset-all cannot run on a live system: it walks the whole unit search
// path, /run/systemd/transient included, and dies on the first transient
// unit -- and an interactive `sudo pkg install` always has a logind
// session scope there. The rule presets the transaction's own units
// instead, which is also what the unit owner means.
#[test]
fn systemctl_preset_names_units_rather_than_presetting_everything() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let preset = r.iter().find(|x| x.name == "systemctl-preset").unwrap();
    assert_eq!(
        preset.command.args,
        vec!["preset".to_string(), "--preset-mode=enable-only".to_string()],
    );
    assert!(
        !preset.command.args.iter().any(|a| a == "preset-all"),
        "preset-all fails on any system with a transient unit"
    );
    // Watches installed unit files; the per-unit argument comes from the
    // matched paths, so a preset-policy-only change has nothing to name
    // and is left to the first-boot regeneration path.
    assert!(preset.matches_path(&PathBuf::from("/usr/lib/systemd/system/nfs-server.service")));
    assert!(!preset.matches_path(&PathBuf::from("/usr/lib/systemd/system-preset/50-default.preset")));
}
