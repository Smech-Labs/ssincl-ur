//! The table in `docs/design/triggers.md`; new entries need an RFC. A parameterized
//! rule carries its static prefix only; triggers-runner `resolver::derive` appends the rest.

use std::time::Duration;

use crate::rule::{Command, PathPattern, Priority, SandboxSpec, TriggerRule};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

pub fn default_ruleset() -> Vec<TriggerRule> {
    vec![
        // First, online-only: docs/design/triggers.md, the daemon-reexec entry.
        first(rule(
            "systemctl-daemon-reexec",
            &["/usr/lib/systemd/systemd"],
            "/usr/bin/systemctl",
            &["daemon-reexec"],
            &["/usr/lib/systemd"],
            &[],
        )),
        rule(
            "ldconfig",
            &["/usr/lib*/lib*.so*"],
            "/usr/sbin/ldconfig",
            &[],
            &["/usr"],
            &["/etc/ld.so.cache", "/etc/ld.so.cache~"],
        ),
        rule(
            "depmod",
            // `**`: modules sit at <kver>/kernel/..., and `*` does not cross `/`.
            &["/usr/lib/modules/**"],
            "/usr/sbin/depmod",
            &["-a"],
            &["/usr/lib/modules"],
            &["/usr/lib/modules"],
        ),
        // A unit, not the binary, and the sandbox describes the client:
        // triggers.md, "Kernel images go to boot-manager". Microcode too: every
        // entry's initrd starts with it.
        rule(
            "boot-manager-update",
            &[
                "/usr/lib/kernels/**",
                "/usr/lib/firmware/intel-ucode/**",
                "/usr/lib/firmware/amd-ucode/**",
            ],
            "/usr/bin/systemctl",
            &["start", "boot-manager-update.service"],
            &["/usr/lib/kernels"],
            &[],
        ),
        // triggers.md, "Realizing declared users and files".
        rule(
            "systemd-sysusers",
            &["/usr/lib/sysusers.d/**"],
            "/usr/bin/systemd-sysusers",
            &[],
            &["/usr/lib/sysusers.d"],
            &["/etc"],
        ),
        // Online only: these lines reference /dev and /run (triggers.md).
        rule(
            "systemd-tmpfiles",
            &["/usr/lib/tmpfiles.d/**"],
            "/usr/bin/systemd-tmpfiles",
            &["--create"],
            &["/usr/lib/tmpfiles.d"],
            &["/etc", "/var"],
        ),
        // triggers.md, "The hardware database".
        rule(
            "systemd-hwdb-update",
            &["/usr/lib/udev/hwdb.d/**"],
            "/usr/bin/systemd-hwdb",
            &["update"],
            &["/usr/lib/udev/hwdb.d", "/etc/udev/hwdb.d"],
            &["/var/cache/udev/hwdb.bin"],
        ),
        // 2.10.0 is the loader module ABI, not the package version.
        rule(
            "gdk-pixbuf-query-loaders",
            &["/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/**"],
            "/usr/bin/gdk-pixbuf-query-loaders",
            &["--update-cache"],
            &["/usr/lib/gdk-pixbuf-2.0"],
            &["/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache"],
        ),
        rule(
            "gtk-update-icon-cache",
            &["/usr/share/icons/**"],
            "/usr/bin/gtk-update-icon-cache",
            &[],
            &["/usr/share/icons"],
            &["/usr/share/icons"],
        ),
        rule(
            "update-desktop-database",
            &["/usr/share/applications/**"],
            "/usr/bin/update-desktop-database",
            &[],
            &["/usr/share/applications"],
            &["/usr/share/applications"],
        ),
        rule(
            "update-mime-database",
            &["/usr/share/mime/**"],
            "/usr/bin/update-mime-database",
            &["/usr/share/mime"],
            &["/usr/share/mime"],
            &["/usr/share/mime"],
        ),
        rule(
            "glib-compile-schemas",
            &["/usr/share/glib-2.0/schemas/**"],
            "/usr/bin/glib-compile-schemas",
            &["/usr/share/glib-2.0/schemas"],
            &["/usr/share/glib-2.0/schemas"],
            &["/usr/share/glib-2.0/schemas"],
        ),
        rule(
            "mandb",
            &["/usr/share/man/**"],
            "/usr/bin/mandb",
            &["-q"],
            &["/usr/share/man"],
            &["/var/cache/man"],
        ),
        rule(
            "fc-cache",
            &["/usr/share/fonts/**"],
            "/usr/bin/fc-cache",
            &["-f"],
            &["/usr/share/fonts"],
            &["/usr/lib/fontconfig/cache", "/var/cache/fontconfig"],
        ),
        // One fire per font directory; triggers.md, "X core font indexes".
        rule(
            "mkfontdir",
            &["/usr/share/fonts/X11/**"],
            "/usr/bin/mkfontdir",
            &[],
            &["/usr/share/fonts"],
            &["/usr/share/fonts/X11"],
        ),
        // Shape specified in docs/design/ca-trust.md.
        rule(
            "ca-trust-generate",
            &["/usr/share/ca-certs/**"],
            "/usr/bin/ca-trust",
            &["generate"],
            &["/usr/share/ca-certs", "/etc/ca-certs"],
            &["/var/lib/ca-trust"],
        ),
        // The runner appends the watched dbdir; bare `dconf update` compiles /etc/dconf/db instead.
        rule(
            "dconf-update",
            &["/usr/lib/dconf/db/**"],
            "/usr/bin/dconf",
            &["update"],
            &["/usr/lib/dconf/db"],
            &["/usr/lib/dconf/db"],
        ),
        rule(
            "semodule",
            &["/usr/share/selinux/packages/*.pp"],
            "/usr/sbin/semodule",
            &["-i"],
            &["/usr/share/selinux"],
            &["/etc/selinux"],
        ),
        rule(
            "systemctl-daemon-reload",
            &["/usr/lib/systemd/system/**"],
            "/usr/bin/systemctl",
            &["daemon-reload"],
            &["/usr/lib/systemd"],
            &[],
        ),
        // Named units, never preset-all: triggers.md, "Why not `preset-all`".
        rule(
            "systemctl-preset",
            &["/usr/lib/systemd/system/**"],
            "/usr/bin/systemctl",
            &["preset", "--preset-mode=enable-only"],
            &["/usr/lib/systemd"],
            &["/etc/systemd/system"],
        ),
        // Online-only, after daemon-reload: triggers.md, "sshd's per-connection helpers".
        rule(
            "sshd-try-restart",
            &["/usr/lib/ssh/sshd-session", "/usr/lib/ssh/sshd-auth", "/usr/bin/sshd"],
            "/usr/bin/systemctl",
            &["try-restart", "sshd.service"],
            &["/usr/lib/ssh"],
            &[],
        ),
        rule(
            "install-info",
            &["/usr/share/info/**"],
            "/usr/bin/install-info",
            &[],
            &["/usr/share/info"],
            &["/usr/share/info/dir"],
        ),
        rule(
            "texhash",
            &["/var/lib/texmf/**"],
            "/usr/bin/texhash",
            &[],
            &["/var/lib/texmf"],
            &["/var/lib/texmf"],
        ),
    ]
}

fn rule(
    name: &str,
    watches: &[&str],
    program: &str,
    args: &[&str],
    read_paths: &[&str],
    write_paths: &[&str],
) -> TriggerRule {
    TriggerRule {
        name: name.to_string(),
        watch: watches.iter().map(|p| PathPattern::new(*p)).collect(),
        command: Command::new(program, args.iter().map(|a| a.to_string()).collect()),
        timeout: DEFAULT_TIMEOUT,
        sandbox: SandboxSpec {
            read_paths: read_paths.iter().map(|p| p.to_string()).collect(),
            write_paths: write_paths.iter().map(|p| p.to_string()).collect(),
        },
        priority: Priority::Normal,
    }
}

fn first(rule: TriggerRule) -> TriggerRule {
    TriggerRule {
        priority: Priority::First,
        ..rule
    }
}
