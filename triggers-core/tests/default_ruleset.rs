//! Default ruleset checks: every rule's name, watch, program and static args are
//! pinned here, so drift from the triggers.md table fails CI.

use std::path::Path;

use triggers_core::{Priority, TriggerRule, default_ruleset};

fn by_name<'a>(r: &'a [TriggerRule], n: &str) -> &'a TriggerRule {
    r.iter().find(|x| x.name == n).unwrap_or_else(|| panic!("no {n} rule"))
}

#[test]
fn ruleset_has_expected_count() {
    let r = default_ruleset();
    // 23 rules per docs/design/triggers.md.
    assert_eq!(r.len(), 23);
}

// Args are the static prefix only; triggers-runner appends per-match operands.
const TABLE: &[(&str, &[&str], &str, &[&str])] = &[
    ("systemctl-daemon-reexec", &["/usr/lib/systemd/systemd"], "/usr/bin/systemctl", &["daemon-reexec"]),
    ("ldconfig", &["/usr/lib*/lib*.so*"], "/usr/sbin/ldconfig", &[]),
    ("depmod", &["/usr/lib/modules/**"], "/usr/sbin/depmod", &["-a"]),
    ("boot-manager-update", &["/usr/lib/kernels/**", "/usr/lib/firmware/intel-ucode/**", "/usr/lib/firmware/amd-ucode/**"], "/usr/bin/systemctl", &["start", "boot-manager-update.service"]),
    ("systemd-sysusers", &["/usr/lib/sysusers.d/**"], "/usr/bin/systemd-sysusers", &[]),
    ("systemd-tmpfiles", &["/usr/lib/tmpfiles.d/**"], "/usr/bin/systemd-tmpfiles", &["--create"]),
    ("systemd-hwdb-update", &["/usr/lib/udev/hwdb.d/**"], "/usr/bin/systemd-hwdb", &["update"]),
    ("gdk-pixbuf-query-loaders", &["/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/**"], "/usr/bin/gdk-pixbuf-query-loaders", &["--update-cache"]),
    ("gtk-update-icon-cache", &["/usr/share/icons/**"], "/usr/bin/gtk-update-icon-cache", &[]),
    ("update-desktop-database", &["/usr/share/applications/**"], "/usr/bin/update-desktop-database", &[]),
    ("update-mime-database", &["/usr/share/mime/**"], "/usr/bin/update-mime-database", &["/usr/share/mime"]),
    ("glib-compile-schemas", &["/usr/share/glib-2.0/schemas/**"], "/usr/bin/glib-compile-schemas", &["/usr/share/glib-2.0/schemas"]),
    ("mandb", &["/usr/share/man/**"], "/usr/bin/mandb", &["-q"]),
    ("fc-cache", &["/usr/share/fonts/**"], "/usr/bin/fc-cache", &["-f"]),
    ("mkfontdir", &["/usr/share/fonts/X11/**"], "/usr/bin/mkfontdir", &[]),
    ("ca-trust-generate", &["/usr/share/ca-certs/**"], "/usr/bin/ca-trust", &["generate"]),
    ("dconf-update", &["/usr/lib/dconf/db/**"], "/usr/bin/dconf", &["update"]),
    ("semodule", &["/usr/share/selinux/packages/*.pp"], "/usr/sbin/semodule", &["-i"]),
    ("systemctl-daemon-reload", &["/usr/lib/systemd/system/**"], "/usr/bin/systemctl", &["daemon-reload"]),
    ("systemctl-preset", &["/usr/lib/systemd/system/**"], "/usr/bin/systemctl", &["preset", "--preset-mode=enable-only"]),
    ("sshd-try-restart", &["/usr/lib/ssh/sshd-session", "/usr/lib/ssh/sshd-auth", "/usr/bin/sshd"], "/usr/bin/systemctl", &["try-restart", "sshd.service"]),
    ("install-info", &["/usr/share/info/**"], "/usr/bin/install-info", &[]),
    ("texhash", &["/var/lib/texmf/**"], "/usr/bin/texhash", &[]),
];

#[test]
fn every_rule_matches_the_table() {
    let r = default_ruleset();
    assert_eq!(r.len(), TABLE.len());
    for (rule, (name, watch, program, args)) in r.iter().zip(TABLE) {
        assert_eq!(rule.name, *name);
        let got: Vec<&str> = rule.watch.iter().map(|p| p.as_str()).collect();
        assert_eq!(got, *watch, "{name} watch");
        assert_eq!(rule.command.program, *program, "{name} program");
        assert_eq!(rule.command.args, *args, "{name} args");
    }
}

// Rules whose trailing operands the runner derives; the doc shows those, the rule does not.
const RESOLVED: &[&str] = &[
    "gtk-update-icon-cache",
    "mkfontdir",
    "semodule",
    "install-info",
    "dconf-update",
    "systemd-sysusers",
    "systemd-tmpfiles",
    "systemctl-preset",
];

#[test]
fn every_rule_matches_the_design_doc_table() {
    let doc = include_str!("../../docs/design/triggers.md");
    let block = doc
        .split("## Default ruleset")
        .nth(1)
        .and_then(|s| s.split("```").nth(1))
        .expect("fenced table after ## Default ruleset");
    let lines: Vec<&str> = block.lines().filter(|l| l.contains("->")).collect();
    let r = default_ruleset();
    assert_eq!(lines.len(), r.len(), "doc table and ruleset differ in length");
    for (rule, line) in r.iter().zip(lines) {
        let (watch, cmd) = line.split_once("->").unwrap();
        assert_eq!(rule.watch[0].as_str(), watch.trim(), "{}: {line}", rule.name);
        let mut toks = cmd.split_whitespace();
        let program = Path::new(&rule.command.program).file_name().unwrap();
        assert_eq!(program.to_str(), toks.next(), "{}: {line}", rule.name);
        if !RESOLVED.contains(&rule.name.as_str()) {
            let doc_args: Vec<&str> = toks.collect();
            assert_eq!(rule.command.args, doc_args, "{}: {line}", rule.name);
        }
    }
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
    let reexec = by_name(&r, "systemctl-daemon-reexec");
    assert_eq!(reexec.command.program, "/usr/bin/systemctl");
    assert_eq!(reexec.command.args, vec!["daemon-reexec".to_string()]);
    assert!(
        reexec.watch.iter().any(|p| p.as_str() == "/usr/lib/systemd/systemd"),
        "must watch PID 1's binary, not its units: {:?}",
        reexec.watch
    );
    // The unit-file rule stays keyed on the unit directory; the two are
    // different triggers on different paths and neither subsumes the other.
    let reload = by_name(&r, "systemctl-daemon-reload");
    assert!(
        reload.watch.iter().all(|p| p.as_str() != "/usr/lib/systemd/systemd"),
        "daemon-reload must not claim the binary"
    );
}

/// sshd 9.8+ execs its per-connection helpers from disk and hands them host
/// keys in a version-locked format, so a listener left running across an
/// upgrade drops every new connection. All three binaries are watched, and the
/// restart orders after daemon-reload so a changed sshd.service is in effect.
#[test]
fn an_openssh_upgrade_restarts_the_sshd_listener() {
    let r = default_ruleset();
    let restart = by_name(&r, "sshd-try-restart");
    for bin in ["/usr/lib/ssh/sshd-session", "/usr/lib/ssh/sshd-auth", "/usr/bin/sshd"] {
        assert!(restart.matches_path(Path::new(bin)), "{bin}");
    }
    assert!(!restart.matches_path(Path::new("/usr/bin/ssh")));
    assert!(!restart.matches_path(Path::new("/usr/lib/ssh/sftp-server")));
    let pos = |n: &str| r.iter().position(|x| x.name == n).unwrap();
    assert!(pos("systemctl-daemon-reload") < pos("sshd-try-restart"));
    assert_eq!(restart.priority, Priority::Normal);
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
    let sysusers = by_name(&r, "systemd-sysusers");
    assert!(sysusers.matches_path(Path::new("/usr/lib/sysusers.d/openssh.conf")));
    assert!(sysusers.sandbox.write_paths.iter().any(|p| p == "/etc"));

    let tmpfiles = by_name(&r, "systemd-tmpfiles");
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
fn ldconfig_pattern_matches_a_real_library_path() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let ldc = by_name(&r, "ldconfig");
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
    let ct = by_name(&r, "ca-trust-generate");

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
// nothing else writes. The watch covers the module directory, not the cache
// one level up: a package shipping the cache is a ghost-path error, not a fire.
#[test]
fn gdk_pixbuf_query_loaders_watches_modules_not_its_own_output() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let q = by_name(&r, "gdk-pixbuf-query-loaders");

    assert!(q.matches_path(&PathBuf::from(
        "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-svg.so"
    )));
    assert!(
        !q.matches_path(&PathBuf::from(
            "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache"
        )),
        "the generated cache is not a loader module"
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
    let d = by_name(&r, "dconf-update");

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
    let bm = by_name(&r, "boot-manager-update");

    assert!(bm.matches_path(&PathBuf::from("/usr/lib/kernels/7.1.10-stable.erofs")));
    assert!(bm.matches_path(&PathBuf::from("/usr/lib/kernels/7.1.10-stable.meta")));
    assert!(!bm.matches_path(&PathBuf::from("/usr/lib/modules/7.1.10-stable/modules.dep")));
    // boot-manager prepends microcode to every entry's initrd, so an update
    // to it is a new initrd for every kept kernel.
    assert!(bm.matches_path(&PathBuf::from("/usr/lib/firmware/intel-ucode/06-8e-09")));
    assert!(bm.matches_path(&PathBuf::from("/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin")));
    assert!(!bm.matches_path(&PathBuf::from("/usr/lib/firmware/i915/kbl_dmc_ver1_04.bin")));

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
    let ldc = by_name(&r, "ldconfig");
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
    let preset = by_name(&r, "systemctl-preset");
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

// Each font package shipped a fonts.dir listing only its own fonts, so two
// packages sharing /usr/share/fonts/X11/misc hid each other's fonts from the
// X server. The index belongs to the directory, and the trigger writes it.
#[test]
fn mkfontdir_indexes_x11_font_directories_it_may_write() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let m = by_name(&r, "mkfontdir");

    assert!(m.matches_path(&PathBuf::from("/usr/share/fonts/X11/misc/cursor.pcf.gz")));
    assert!(!m.matches_path(&PathBuf::from("/usr/share/fonts/dejavu/DejaVuSans.ttf")));
    assert_eq!(m.sandbox.write_paths, vec!["/usr/share/fonts/X11".to_string()]);
}

// udevd is ordered after systemd's boot-time rebuild, which our systemd
// patches to run only while /var/cache/udev/hwdb.bin is missing. The watch
// covers the sources, and the compiled cache is the only write: generated,
// so outside /usr, where every file has an owning package.
#[test]
fn the_hwdb_is_compiled_into_var_cache_where_the_boot_rebuild_looks() {
    use std::path::PathBuf;
    let r = default_ruleset();
    let h = by_name(&r, "systemd-hwdb-update");

    assert!(h.matches_path(&PathBuf::from("/usr/lib/udev/hwdb.d/60-keyboard.hwdb")));
    assert!(h.matches_path(&PathBuf::from("/usr/lib/udev/hwdb.d/65-libwacom.hwdb")));
    assert!(!h.matches_path(&PathBuf::from("/usr/lib/udev/rules.d/60-evdev.rules")));

    // The patched tool's default output; --usr would put it back in /usr.
    assert_eq!(h.command.args, vec!["update".to_string()]);
    assert_eq!(h.sandbox.write_paths, vec!["/var/cache/udev/hwdb.bin".to_string()]);
    // The tool also compiles an administrator's sources from /etc.
    assert!(h.sandbox.read_paths.iter().any(|p| p == "/etc/udev/hwdb.d"));
    assert!(triggers_core::ghost_paths().contains(&"/var/cache/udev/hwdb.bin"));
}
