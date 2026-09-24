//! Default trigger ruleset.
//!
//! Mirrors the table in `docs/design/triggers.md` verbatim. New entries here
//! require an RFC -- this is data, not a place to add behavior.
//!
//! Several rules in the design table take a parameter that the runner
//! resolves at execution time (`gtk-update-icon-cache <theme>`,
//! `semodule -i <file>`, `install-info <file> dir`, `dconf update
//! <dbdir>`). Their `command` here is the static prefix; the runner
//! appends the per-match argument when it dispatches. Runner-side
//! parameter handling is tracked in the triggers-runner spec.

use std::time::Duration;

use crate::rule::{Command, PathPattern, Priority, SandboxSpec, TriggerRule};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

pub fn default_ruleset() -> Vec<TriggerRule> {
    vec![
        // PID 1's own binary, not its unit files. Since systemd 254 the
        // manager does not build a service sandbox itself -- it execs
        // systemd-executor, which is version-locked to the running manager.
        // An upgrade replaces the executor on disk while PID 1 keeps running
        // the old, deleted image, and from then on every unit with any
        // sandboxing directive fails to start.
        //
        // It fails in the least diagnosable way there is: exit 127, no
        // stderr, under a millisecond of CPU -- which reads as a missing
        // binary while the binary is present, executable and runs fine by
        // hand. Seen 2026-09-22 on ur-build across ten units including the
        // build orchestrator, one of them restarted into it 245 times.
        //
        // daemon-reload does not cover this: rereading unit files does not
        // replace the running manager. A systemd upgrade fires both rules,
        // which is harmless -- a re-exec rereads the units anyway.
        //
        // Priority::First, the only rule that has it: every rule that starts
        // a unit (boot-manager-update) or has PID 1 run anything goes through
        // the executor, so ahead of the re-exec they hit the same 127. List
        // order alone did not hold it -- it sat after boot-manager-update.
        //
        // Same sandbox shape as daemon-reload: a bus call to PID 1, which is
        // also why it is online-only (triggers-runner ONLINE_ONLY).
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
            // `**` -- a depmod-triggering install lands files at
            // /usr/lib/modules/<kver>/kernel/<subsystem>/<name>.ko
            // (depth >= 2). Single `*` (which does not cross `/`)
            // matches only the version-dir layer and missed every
            // real module install -- depmod silently never ran on
            // module updates.
            &["/usr/lib/modules/**"],
            "/usr/sbin/depmod",
            &["-a"],
            &["/usr/lib/modules"],
            &["/usr/lib/modules"],
        ),
        // A kernel package delivers signed per-kernel images to
        // /usr/lib/kernels and nothing else; getting one into the boot
        // menu is boot-manager's job, invoked once per transaction.
        //
        // Through the unit, not the binary. `boot-manager update` writes
        // the keep-set to the ESP and its cache to /var, and a rule
        // cannot say a mount has to be there first -- it fires when the
        // transaction commits, mounted or not. The unit says it with
        // RequiresMountsFor. Its Type=oneshot also has no start timeout
        // (systemd.service(5)), so importing a ~90 MiB image is bounded
        // by the disk rather than by DEFAULT_TIMEOUT below; that bounds
        // only how long pkg waits for the systemctl client, and direct.rs
        // kills the client alone, never the process group, so the job
        // finishes under PID 1 either way.
        //
        // The sandbox spec describes the client, which only makes a bus
        // call -- same shape as systemctl-daemon-reload. The ESP and the
        // cache are written by the unit, under PID 1, where no sandbox of
        // ours reaches; naming them here would claim a confinement that
        // does not exist, and /boot is not even in the runner's bound
        // view. Online-only for the same reason daemon-reload is.
        rule(
            "boot-manager-update",
            &["/usr/lib/kernels/**"],
            "/usr/bin/systemctl",
            &["start", "boot-manager-update.service"],
            &["/usr/lib/kernels"],
            &[],
        ),
        // Realize the system accounts a package declared. Not a cache, but the
        // same shape: the package drops a declaration, a system-owned tool
        // realizes it. Without this the only thing that ever ran was
        // systemd-sysusers.service at boot, gated on ConditionNeedsUpdate=/etc
        // -- so a package's account appeared at the *next boot* rather than at
        // install, and a service whose privsep user does not exist yet simply
        // does not start. Parameterized on the configs the transaction
        // installed, like systemctl-preset and like systemd's own rpm macros.
        // Writes /etc/passwd, /etc/group, /etc/shadow.
        rule(
            "systemd-sysusers",
            &["/usr/lib/sysusers.d/**"],
            "/usr/bin/systemd-sysusers",
            &[],
            &["/usr/lib/sysusers.d"],
            &["/etc"],
        ),
        // The same gap for runtime directories -- sshd's /var/empty is a
        // tmpfiles drop. Online only (see triggers.md): these lines reference
        // /dev, /run and device nodes, which do not mean the same thing in a
        // tree that has never booted.
        rule(
            "systemd-tmpfiles",
            &["/usr/lib/tmpfiles.d/**"],
            "/usr/bin/systemd-tmpfiles",
            &["--create"],
            &["/usr/lib/tmpfiles.d"],
            &["/etc", "/var"],
        ),
        // gdk-pixbuf finds its loader modules only through this index, and
        // nothing else writes it -- without the rule a shipped loader is dead
        // and every format not compiled into the library fails to decode.
        // Cannot be baked when gdk-pixbuf builds: a loader arrives later, in
        // another package, and that cache would not mention it. `2.10.0` is
        // the module ABI version (frozen upstream in meson.build), not the
        // package version. --update-cache rescans the directory itself, so
        // no per-match argument and no resolver entry.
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
        // Was `/etc/pki/ca-trust/source/** -> /usr/bin/update-ca-trust`, a
        // Fedora placeholder for a binary the Ur Project does not ship, watching a
        // path no package writes -- so it never fired, and the first bootable
        // VM needed `ca-trust generate` by hand to get a trust store.
        // ca-trust.md specifies this shape: anchors at /usr/share/ca-certs,
        // orchestrator /usr/bin/ca-trust, reads the vendor anchors plus the
        // operator's /etc/ca-certs deltas, writes only /var/lib/ca-trust
        // (stage a new store, then atomically repoint the `live` symlink).
        rule(
            "ca-trust-generate",
            &["/usr/share/ca-certs/**"],
            "/usr/bin/ca-trust",
            &["generate"],
            &["/usr/share/ca-certs", "/etc/ca-certs"],
            &["/var/lib/ca-trust"],
        ),
        // Parameterized: the runner appends the database directory this
        // rule watches. `dconf update` defaults to /etc/dconf/db, so with
        // no argument the rule recompiled a directory it does not watch --
        // and on an image with no /etc/dconf/db, which is all of ours,
        // exited 1 instead of doing nothing.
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
        // Realizes the vendor preset policy (e.g. enable systemd-timesyncd)
        // that daemon-reload does not. enable-only never disables an
        // operator's deliberate enable. Parameterized: one fire naming the
        // units this transaction installed, resolved by triggers-runner.
        //
        // Not `preset-all`, which cannot work on a live system: it walks
        // every unit file in the search path, /run/systemd/transient
        // included, and fails on the first transient unit it meets. An
        // interactive `sudo pkg install` always has a logind session scope
        // sitting there, so preset-all failed on essentially every install,
        // partway through -- applying some enablements and not others.
        // Presetting only the transaction's own units is also what the unit
        // owner means, and is what rpm's %systemd_post does.
        //
        // Offline this relies on systemctl's file-only mode on the staged
        // root as `/`; the runner errors loudly if that does not hold.
        // Enablement lands in /etc/systemd/system.
        rule(
            "systemctl-preset",
            &["/usr/lib/systemd/system/**"],
            "/usr/bin/systemctl",
            &["preset", "--preset-mode=enable-only"],
            &["/usr/lib/systemd"],
            &["/etc/systemd/system"],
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
