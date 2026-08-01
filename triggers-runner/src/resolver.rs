//! Per-matched-path parameter substitution for the parameterized rules
//! in the default ruleset.
//!
//! The static commands in `triggers_core::default_ruleset` for
//! `gtk-update-icon-cache`, `semodule`, `install-info` and
//! `systemctl-preset` carry only the invariant prefix; the per-match
//! argument is filled in here at dispatch time. `derive` returns one
//! `ParamInvocation` per logical fire:
//!
//! - `gtk-update-icon-cache`: one fire per unique theme directory
//!   beneath `/usr/share/icons`. Many icon files can change in a single
//!   theme; the cache is regenerated once for that theme, not once per
//!   file.
//! - `semodule`: one fire per matched `.pp` module file. `semodule -i`
//!   installs a single module at a time.
//! - `install-info`: one fire per matched `.info` file, appending the
//!   canonical `/usr/share/info/dir` as the second positional argument.
//! - `systemctl-preset`: one fire naming every unit file the transaction
//!   installed. `systemctl preset` takes a list, so this is one call, not
//!   one per unit.
//!
//! `derive` returns `None` for rules that take no per-match argument --
//! the runner dispatches those with the static command alone. It returns
//! `Some(empty)` for parameterized rules that received no matched paths;
//! the runner skips dispatch entirely in that case (no point firing
//! gtk-update-icon-cache with no theme).
//!
//! Paths returned here are *canonical* (FHS absolute, not re-rooted).
//! The runner translates `ExtraArg::Path` entries under its `root`
//! before constructing the sandboxed command -- so a prebake invocation
//! sees `<root>/usr/share/icons/hicolor`, an online one sees the bare
//! `/usr/share/icons/hicolor`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamInvocation {
    pub extra_args: Vec<ExtraArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExtraArg {
    /// Canonical absolute path; the runner translates it under `root`
    /// before passing it to the program.
    Path(PathBuf),
    /// Literal string passed through unchanged. Used where the argument
    /// is a name rather than a location -- a systemd unit name must not
    /// be re-rooted under a staging tree.
    Literal(String),
}

pub(crate) fn derive(rule_name: &str, matched: &[&Path]) -> Option<Vec<ParamInvocation>> {
    match rule_name {
        "depmod" => depmod_kernels(matched),
        "systemd-sysusers" => Some(config_names(matched, "/usr/lib/sysusers.d")),
        "systemd-tmpfiles" => Some(config_names(matched, "/usr/lib/tmpfiles.d")),
        "gtk-update-icon-cache" => Some(gtk_themes(matched)),
        "semodule" => Some(one_per_file(matched, &[])),
        "install-info" => Some(one_per_file(
            matched,
            &[ExtraArg::Path(PathBuf::from("/usr/share/info/dir"))],
        )),
        "systemctl-preset" => Some(systemd_units(matched)),
        _ => None,
    }
}

/// One fire naming every config file the transaction installed into `dir`:
/// `systemd-sysusers a.conf b.conf`, `systemd-tmpfiles --create a.conf`.
///
/// Names, not paths, so `ExtraArg::Literal`: both tools take a config *name*
/// and look it up along their own search path, and a re-rooted path would name
/// a file outside the tree they are operating on. Only `.conf` files sitting
/// directly in the directory count -- systemd loads nothing else from there.
///
/// Sorted (a `BTreeSet`), which is load-bearing for prebake: uids for fileless
/// accounts are allocated dynamically, so a stable processing order is what
/// makes a composed image's `/etc/passwd` byte-reproducible.
fn config_names(matched: &[&Path], dir: &str) -> Vec<ParamInvocation> {
    let dir = Path::new(dir);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for p in matched {
        if p.parent() != Some(dir) {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".conf") {
            continue;
        }
        names.insert(name.to_string());
    }
    if names.is_empty() {
        return Vec::new();
    }
    vec![ParamInvocation {
        extra_args: names.into_iter().map(ExtraArg::Literal).collect(),
    }]
}

const MODULE_DIR: &str = "/usr/lib/modules";

/// One fire per kernel version whose module tree changed, naming that
/// version: `depmod -a <kver>`.
///
/// Unlike the other parameterized rules this falls back to the static
/// command (returns `None`) when nothing can be derived, because bare
/// `depmod -a` is meaningful online -- it means "the running kernel".
/// Offline it is not: `uname -r` there is the *build host's* kernel,
/// which has no module tree in the staged root, so prebake's depmod
/// always failed with "could not open directory /lib/modules/<host
/// kver>" and no composed image ever had depmod run.
fn depmod_kernels(matched: &[&Path]) -> Option<Vec<ParamInvocation>> {
    let dir = Path::new(MODULE_DIR);
    let mut kvers: BTreeSet<String> = BTreeSet::new();
    for p in matched {
        let Ok(rest) = p.strip_prefix(dir) else { continue };
        // The first component under /usr/lib/modules is the version dir;
        // a bare file directly in it (modules.dep and friends) is not.
        let Some(kver) = rest.components().next() else { continue };
        if rest.components().count() < 2 {
            continue;
        }
        kvers.insert(kver.as_os_str().to_string_lossy().to_string());
    }
    if kvers.is_empty() {
        return None;
    }
    Some(
        kvers
            .into_iter()
            .map(|k| ParamInvocation {
                extra_args: vec![ExtraArg::Literal(k)],
            })
            .collect(),
    )
}

const UNIT_DIR: &str = "/usr/lib/systemd/system";

/// Unit types a vendor preset can act on. `.device` and `.scope` are
/// excluded because they are never installable: the kernel and the
/// manager own them.
const UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".path",
    ".mount",
    ".automount",
    ".swap",
    ".target",
    ".slice",
];

/// One fire naming every unit the transaction installed.
///
/// A single invocation rather than one per unit: `systemctl preset`
/// takes a list, and one call means one round trip to the manager and
/// one enablement pass instead of N.
///
/// Only files sitting *directly* in the unit directory count. Everything
/// beneath it is something else -- `foo.target.wants/bar.service` is an
/// enablement symlink (presetting it would name a unit the package does
/// not own), and `foo.service.d/override.conf` is a drop-in, not a unit.
/// Names, not paths, so `ExtraArg::Literal`: `systemctl` wants a unit
/// name and would read a re-rooted path as a file to load.
fn systemd_units(matched: &[&Path]) -> Vec<ParamInvocation> {
    let dir = Path::new(UNIT_DIR);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for p in matched {
        if p.parent() != Some(dir) {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !UNIT_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            continue;
        }
        names.insert(name.to_string());
    }
    if names.is_empty() {
        return Vec::new();
    }
    vec![ParamInvocation {
        extra_args: names.into_iter().map(ExtraArg::Literal).collect(),
    }]
}

fn gtk_themes(matched: &[&Path]) -> Vec<ParamInvocation> {
    let icons_root = Path::new("/usr/share/icons");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for p in matched {
        let suffix = match p.strip_prefix(icons_root) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let theme = match suffix.iter().next() {
            Some(t) => match t.to_str() {
                Some(s) => s.to_string(),
                None => continue,
            },
            None => continue,
        };
        if seen.insert(theme.clone()) {
            let theme_dir = icons_root.join(&theme);
            out.push(ParamInvocation {
                extra_args: vec![ExtraArg::Path(theme_dir)],
            });
        }
    }
    out
}

fn one_per_file(matched: &[&Path], trailing: &[ExtraArg]) -> Vec<ParamInvocation> {
    matched
        .iter()
        .map(|p| {
            let mut extra = Vec::with_capacity(1 + trailing.len());
            extra.push(ExtraArg::Path(p.to_path_buf()));
            extra.extend(trailing.iter().cloned());
            ParamInvocation { extra_args: extra }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn derive_returns_none_for_unparameterized_rules() {
        let paths: Vec<&Path> = vec![];
        assert!(derive("ldconfig", &paths).is_none());
        assert!(derive("depmod", &paths).is_none());
        assert!(derive("fc-cache", &paths).is_none());
    }

    // Both tools take config *names* and look them up along their own search
    // path; a re-rooted path would name a file outside the tree they act on.
    #[test]
    fn sysusers_and_tmpfiles_name_the_transaction_configs_in_one_fire() {
        let a = p("/usr/lib/sysusers.d/openssh.conf");
        let b = p("/usr/lib/sysusers.d/dbus.conf");
        let out = derive("systemd-sysusers", &[&a, &b]).unwrap();
        assert_eq!(
            out,
            vec![ParamInvocation {
                extra_args: vec![
                    ExtraArg::Literal("dbus.conf".into()),
                    ExtraArg::Literal("openssh.conf".into()),
                ]
            }]
        );

        let t = p("/usr/lib/tmpfiles.d/openssh.conf");
        let out = derive("systemd-tmpfiles", &[&t]).unwrap();
        assert_eq!(out[0].extra_args, vec![ExtraArg::Literal("openssh.conf".into())]);
    }

    // Sorted output is load-bearing for prebake: uids for fileless accounts
    // are allocated dynamically, so a stable processing order is what makes a
    // composed image's /etc/passwd byte-reproducible.
    #[test]
    fn sysusers_config_order_is_stable_regardless_of_input_order() {
        let a = p("/usr/lib/sysusers.d/zzz.conf");
        let b = p("/usr/lib/sysusers.d/aaa.conf");
        assert_eq!(
            derive("systemd-sysusers", &[&a, &b]),
            derive("systemd-sysusers", &[&b, &a])
        );
    }

    // systemd loads nothing but *.conf directly in the directory: a README or
    // a subdirectory entry would be named at a tool that then aborts the batch.
    #[test]
    fn sysusers_ignores_non_conf_and_nested_paths() {
        let readme = p("/usr/lib/sysusers.d/README");
        let nested = p("/usr/lib/sysusers.d/extra/foo.conf");
        assert!(derive("systemd-sysusers", &[&readme, &nested])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn depmod_derives_one_fire_per_kernel_version() {
        let a = p("/usr/lib/modules/7.1.5-stable/kernel/fs/xfs/xfs.ko.zst");
        let b = p("/usr/lib/modules/7.1.5-stable/kernel/net/tls/tls.ko.zst");
        let c = p("/usr/lib/modules/7.1.3-stable/kernel/fs/xfs/xfs.ko.zst");
        let paths: Vec<&Path> = vec![&a, &b, &c];
        let out = derive("depmod", &paths).unwrap();
        assert_eq!(
            out,
            vec![
                ParamInvocation {
                    extra_args: vec![ExtraArg::Literal("7.1.3-stable".into())]
                },
                ParamInvocation {
                    extra_args: vec![ExtraArg::Literal("7.1.5-stable".into())]
                },
            ]
        );
    }

    // The kver is a name, not a location: `depmod -a <kver>` must not be
    // re-rooted under the staging dir the way a Path argument would be.
    #[test]
    fn depmod_version_is_literal_not_path() {
        let a = p("/usr/lib/modules/7.1.5-stable/kernel/fs/xfs/xfs.ko.zst");
        let out = derive("depmod", &[&a]).unwrap();
        assert!(matches!(out[0].extra_args[0], ExtraArg::Literal(_)));
    }

    // modules.dep and friends sit directly in the version dir. They are
    // depmod's own output, and carry no version component of their own.
    #[test]
    fn depmod_ignores_paths_with_no_version_component() {
        let bare = p("/usr/lib/modules/modules.builtin");
        assert!(derive("depmod", &[&bare]).is_none());
    }

    // Falling back to the static `depmod -a` keeps the online meaning
    // ("the running kernel") for callers that dispatch without changed
    // paths.
    #[test]
    fn depmod_falls_back_to_the_static_command_off_the_module_tree() {
        let unrelated = p("/usr/lib/libc.so.6");
        assert!(derive("depmod", &[&unrelated]).is_none());
    }

    #[test]
    fn gtk_themes_dedupes_per_theme() {
        let a = p("/usr/share/icons/hicolor/scalable/foo.png");
        let b = p("/usr/share/icons/hicolor/16x16/bar.png");
        let c = p("/usr/share/icons/Adwaita/scalable/baz.svg");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let inv = derive("gtk-update-icon-cache", &matched).unwrap();
        assert_eq!(inv.len(), 2);
        let dirs: Vec<&ExtraArg> = inv.iter().flat_map(|i| i.extra_args.iter()).collect();
        assert!(dirs.contains(&&ExtraArg::Path(p("/usr/share/icons/hicolor"))));
        assert!(dirs.contains(&&ExtraArg::Path(p("/usr/share/icons/Adwaita"))));
    }

    #[test]
    fn gtk_themes_preserves_first_seen_order() {
        let a = p("/usr/share/icons/Adwaita/scalable/a.svg");
        let b = p("/usr/share/icons/hicolor/16x16/b.png");
        let c = p("/usr/share/icons/Adwaita/22x22/c.png");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let inv = derive("gtk-update-icon-cache", &matched).unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(
            inv[0].extra_args,
            vec![ExtraArg::Path(p("/usr/share/icons/Adwaita"))]
        );
        assert_eq!(
            inv[1].extra_args,
            vec![ExtraArg::Path(p("/usr/share/icons/hicolor"))]
        );
    }

    #[test]
    fn gtk_themes_ignores_paths_outside_icons_root() {
        let a = p("/usr/share/applications/foo.desktop");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("gtk-update-icon-cache", &matched).unwrap();
        assert!(inv.is_empty());
    }

    #[test]
    fn gtk_themes_ignores_bare_icons_root() {
        // Strip-prefix succeeds, but iter().next() on empty path yields
        // None; nothing to dedupe.
        let a = p("/usr/share/icons");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("gtk-update-icon-cache", &matched).unwrap();
        assert!(inv.is_empty());
    }

    #[test]
    fn semodule_one_invocation_per_file() {
        let a = p("/usr/share/selinux/packages/foo.pp");
        let b = p("/usr/share/selinux/packages/bar.pp");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("semodule", &matched).unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(inv[0].extra_args, vec![ExtraArg::Path(a)]);
        assert_eq!(inv[1].extra_args, vec![ExtraArg::Path(b)]);
    }

    #[test]
    fn install_info_appends_dir_file() {
        let a = p("/usr/share/info/foo.info");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("install-info", &matched).unwrap();
        assert_eq!(inv.len(), 1);
        assert_eq!(
            inv[0].extra_args,
            vec![
                ExtraArg::Path(p("/usr/share/info/foo.info")),
                ExtraArg::Path(p("/usr/share/info/dir")),
            ]
        );
    }

    #[test]
    fn parameterized_rule_with_no_matches_returns_some_empty() {
        // Distinguishes "parameterized, fire zero times" from "not
        // parameterized, fire once with static command".
        let matched: Vec<&Path> = vec![];
        assert!(derive("gtk-update-icon-cache", &matched).unwrap().is_empty());
        assert!(derive("semodule", &matched).unwrap().is_empty());
        assert!(derive("install-info", &matched).unwrap().is_empty());
        assert!(derive("systemctl-preset", &matched).unwrap().is_empty());
    }

    #[test]
    fn systemd_units_batches_every_installed_unit_into_one_fire() {
        let a = p("/usr/lib/systemd/system/nfs-server.service");
        let b = p("/usr/lib/systemd/system/nfs-mountd.service");
        let c = p("/usr/lib/systemd/system/rpc-statd.socket");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let inv = derive("systemctl-preset", &matched).unwrap();
        assert_eq!(inv.len(), 1, "one systemctl call, not one per unit");
        assert_eq!(
            inv[0].extra_args,
            vec![
                ExtraArg::Literal("nfs-mountd.service".into()),
                ExtraArg::Literal("nfs-server.service".into()),
                ExtraArg::Literal("rpc-statd.socket".into()),
            ],
            "names, sorted and deduped -- not paths"
        );
    }

    #[test]
    fn systemd_units_ignores_wants_links_and_drop_ins() {
        // A .wants symlink names a unit the installing package may not
        // own, and a drop-in is not a unit at all.
        let a = p("/usr/lib/systemd/system/multi-user.target.wants/nfs-server.service");
        let b = p("/usr/lib/systemd/system/sshd.service.d/override.conf");
        let c = p("/usr/lib/systemd/system/README");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        assert!(derive("systemctl-preset", &matched).unwrap().is_empty());
    }

    #[test]
    fn systemd_units_accepts_every_installable_unit_type_and_templates() {
        let paths: Vec<PathBuf> = [
            "a.service", "b.socket", "c.timer", "d.path", "e.mount",
            "f.automount", "g.swap", "h.target", "i.slice", "j@.service",
        ]
        .iter()
        .map(|n| p(&format!("/usr/lib/systemd/system/{n}")))
        .collect();
        let matched: Vec<&Path> = paths.iter().map(|x| x.as_path()).collect();
        let inv = derive("systemctl-preset", &matched).unwrap();
        assert_eq!(inv[0].extra_args.len(), 10, "template units included");

        // Not installable: the manager and the kernel own these.
        let d = p("/usr/lib/systemd/system/x.device");
        let s = p("/usr/lib/systemd/system/y.scope");
        let matched: Vec<&Path> = vec![&d, &s];
        assert!(derive("systemctl-preset", &matched).unwrap().is_empty());
    }

    #[test]
    fn systemd_units_dedupes_a_unit_named_twice() {
        let a = p("/usr/lib/systemd/system/nfs-server.service");
        let b = p("/usr/lib/systemd/system/nfs-server.service");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("systemctl-preset", &matched).unwrap();
        assert_eq!(inv[0].extra_args.len(), 1);
    }
}
