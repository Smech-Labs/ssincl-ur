//! Per-match arguments for the parameterized rules. `derive` returns `None`
//! for a rule that takes none, `Some(empty)` when it has nothing to act on,
//! else one `ParamInvocation` per fire. `Path` arguments are canonical and
//! pass through unchanged under the bind; only `gtk-update-icon-cache` and
//! `mkfontdir` consult `root`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamInvocation {
    pub extra_args: Vec<ExtraArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExtraArg {
    /// Canonical absolute path; the runner checks it lies in the bound
    /// view and passes it through unchanged.
    Path(PathBuf),
    /// A name, not a location; not checked against the bound view.
    Literal(String),
}

pub(crate) fn derive(
    rule_name: &str,
    matched: &[&Path],
    root: &Path,
) -> Option<Vec<ParamInvocation>> {
    match rule_name {
        "depmod" => depmod_kernels(matched),
        "systemd-sysusers" => Some(names_in(matched, "/usr/lib/sysusers.d", &[".conf"])),
        "systemd-tmpfiles" => Some(names_in(matched, "/usr/lib/tmpfiles.d", &[".conf"])),
        "gtk-update-icon-cache" => Some(gtk_themes(matched, root)),
        "mkfontdir" => Some(x11_font_dirs(matched, root)),
        "semodule" => Some(one_per_file(matched, &[])),
        "install-info" => Some(one_per_file(
            matched,
            &[ExtraArg::Path(PathBuf::from("/usr/share/info/dir"))],
        )),
        "systemctl-preset" => Some(names_in(matched, UNIT_DIR, UNIT_SUFFIXES)),
        "dconf-update" => Some(dconf_dbdir(matched)),
        // Removal-only fires nothing: a restart with the binary gone kills the listener.
        "sshd-try-restart" => Some(once_if_any(matched)),
        _ => None,
    }
}

/// One fire naming every file installed directly in `dir` with one of
/// `suffixes`; `.wants/` links and `.d/` drop-ins are not units. Sorted, since
/// sysusers allocates uids in order and `/etc/passwd` must reproduce. A name
/// starting with `-` would parse as an option, so it is dropped.
fn names_in(matched: &[&Path], dir: &str, suffixes: &[&str]) -> Vec<ParamInvocation> {
    let dir = Path::new(dir);
    let names: BTreeSet<String> = matched
        .iter()
        .filter(|p| p.parent() == Some(dir))
        .filter_map(|p| p.file_name()?.to_str())
        .filter(|n| !n.starts_with('-') && suffixes.iter().any(|s| n.ends_with(s)))
        .map(str::to_owned)
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    vec![ParamInvocation {
        extra_args: names.into_iter().map(ExtraArg::Literal).collect(),
    }]
}

const MODULE_DIR: &str = "/usr/lib/modules";

/// One `depmod -a <kver>` per changed module tree. `None` when there is none,
/// falling back to bare `depmod -a`, the running kernel, which only means
/// something online.
fn depmod_kernels(matched: &[&Path]) -> Option<Vec<ParamInvocation>> {
    let dir = Path::new(MODULE_DIR);
    let mut kvers: BTreeSet<String> = BTreeSet::new();
    for p in matched {
        let Ok(rest) = p.strip_prefix(dir) else { continue };
        // The first component under /usr/lib/modules is the version dir;
        // a bare file directly in it (modules.dep and friends) is not.
        let Some(kver) = rest.components().next() else { continue };
        let kver = kver.as_os_str().to_string_lossy();
        if rest.components().count() < 2 || kver.starts_with('-') {
            continue;
        }
        kvers.insert(kver.into_owned());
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

pub(crate) const UNIT_DIR: &str = "/usr/lib/systemd/system";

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

/// The names a unit file's `[Install] Alias=` claims, in order. An empty
/// assignment resets the list, as in systemd. A name with a specifier, a
/// `/` or a leading `.` or `-` is dropped: it is not a slot to look up.
pub(crate) fn install_aliases(unit_file: &str) -> Vec<String> {
    let mut in_install = false;
    let mut out: Vec<String> = Vec::new();
    for line in unit_file.lines().map(str::trim) {
        if line.starts_with('[') {
            in_install = line == "[Install]";
            continue;
        }
        let Some(value) = line.strip_prefix("Alias=").filter(|_| in_install) else {
            continue;
        };
        if value.trim().is_empty() {
            out.clear();
        }
        out.extend(
            value
                .split_whitespace()
                .filter(|a| !a.contains(['%', '/']) && !a.starts_with(['.', '-']))
                .map(str::to_owned),
        );
    }
    out
}

/// A template (`getty@.service`) enables per instance, so its alias is not
/// one slot.
pub(crate) fn is_template(unit: &str) -> bool {
    unit.rsplit_once('.').is_some_and(|(stem, _)| stem.ends_with('@'))
}

/// One fire per changed directory under `/usr/share/icons` that carries an
/// `index.theme`: the tool exits 1 on one without (vim's `locolor`), and
/// `--ignore-theme-index` would ship a cache for every stray icon drop.
fn gtk_themes(matched: &[&Path], root: &Path) -> Vec<ParamInvocation> {
    let icons_root = Path::new("/usr/share/icons");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for p in matched {
        let Some(theme) = p
            .strip_prefix(icons_root)
            .ok()
            .and_then(|s| s.iter().next())
            .and_then(|t| t.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        if !seen.insert(theme.clone()) {
            continue;
        }
        let theme_dir = icons_root.join(&theme);
        if !has_theme_index(root, &theme_dir) {
            continue;
        }
        out.push(ParamInvocation {
            extra_args: vec![ExtraArg::Path(theme_dir)],
        });
    }
    out
}

fn has_theme_index(root: &Path, theme_dir: &Path) -> bool {
    crate::runner::staged(root, theme_dir).join("index.theme").exists()
}

const X11_FONT_DIR: &str = "/usr/share/fonts/X11";

/// One fire per directory directly under `/usr/share/fonts/X11` the
/// transaction touched. `encodings` ships its own index, and a directory no
/// longer in the tree was emptied by a removal and has nothing to index.
fn x11_font_dirs(matched: &[&Path], root: &Path) -> Vec<ParamInvocation> {
    let fonts = Path::new(X11_FONT_DIR);
    let dirs: BTreeSet<PathBuf> = matched
        .iter()
        .filter_map(|p| p.strip_prefix(fonts).ok()?.iter().next())
        .filter(|d| *d != "encodings")
        .map(|d| fonts.join(d))
        .filter(|d| crate::runner::staged(root, d).is_dir())
        .collect();
    dirs.into_iter()
        .map(|d| ParamInvocation {
            extra_args: vec![ExtraArg::Path(d)],
        })
        .collect()
}

const DCONF_DB_DIR: &str = "/usr/lib/dconf/db";

/// One `dconf update /usr/lib/dconf/db` when anything below it changed: bare
/// `dconf update` compiles `/etc/dconf/db` instead, and one pass covers every
/// fragment. The directory entry itself rides along in every manifest.
fn dconf_dbdir(matched: &[&Path]) -> Vec<ParamInvocation> {
    let dir = Path::new(DCONF_DB_DIR);
    let touched = matched
        .iter()
        .any(|p| p.strip_prefix(dir).is_ok_and(|rest| !rest.as_os_str().is_empty()));
    if !touched {
        return Vec::new();
    }
    vec![ParamInvocation {
        extra_args: vec![ExtraArg::Path(dir.to_path_buf())],
    }]
}

fn once_if_any(matched: &[&Path]) -> Vec<ParamInvocation> {
    if matched.is_empty() {
        return Vec::new();
    }
    vec![ParamInvocation { extra_args: vec![] }]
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

    /// Root for the derivations that are pure path arithmetic. Deliberately
    /// a path that cannot exist: if one of them ever starts consulting the
    /// tree, these tests should notice rather than silently pass.
    fn no_root() -> &'static Path {
        Path::new("/nonexistent-resolver-root")
    }

    /// A staged tree where each named theme carries an `index.theme` --
    /// which is what makes it a theme as far as gtk-update-icon-cache is
    /// concerned. Directories in `bare` get icons but no index, the shape
    /// vim's `locolor` ships.
    fn icons_stage(tag: &str, themes: &[&str], bare: &[&str]) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "triggers-resolver-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for t in themes {
            let d = root.join("usr/share/icons").join(t);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("index.theme"), "[Icon Theme]\nName=t\n").unwrap();
        }
        for b in bare {
            std::fs::create_dir_all(root.join("usr/share/icons").join(b)).unwrap();
        }
        root
    }

    #[test]
    fn derive_returns_none_for_unparameterized_rules() {
        let paths: Vec<&Path> = vec![];
        assert!(derive("ldconfig", &paths, no_root()).is_none());
        assert!(derive("depmod", &paths, no_root()).is_none());
        assert!(derive("fc-cache", &paths, no_root()).is_none());
    }

    // Both tools take config names and look them up along their own path.
    #[test]
    fn sysusers_and_tmpfiles_name_the_transaction_configs_in_one_fire() {
        let a = p("/usr/lib/sysusers.d/openssh.conf");
        let b = p("/usr/lib/sysusers.d/dbus.conf");
        let out = derive("systemd-sysusers", &[&a, &b], no_root()).unwrap();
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
        let out = derive("systemd-tmpfiles", &[&t], no_root()).unwrap();
        assert_eq!(
            out[0].extra_args,
            vec![ExtraArg::Literal("openssh.conf".into())]
        );
    }

    // Sorted output is load-bearing for prebake: uids for fileless accounts
    // are allocated dynamically, so a stable processing order is what makes a
    // composed image's /etc/passwd byte-reproducible.
    #[test]
    fn sysusers_config_order_is_stable_regardless_of_input_order() {
        let a = p("/usr/lib/sysusers.d/zzz.conf");
        let b = p("/usr/lib/sysusers.d/aaa.conf");
        assert_eq!(
            derive("systemd-sysusers", &[&a, &b], no_root()),
            derive("systemd-sysusers", &[&b, &a], no_root())
        );
    }

    // systemd loads nothing but *.conf directly in the directory: a README or
    // a subdirectory entry would be named at a tool that then aborts the batch.
    #[test]
    fn sysusers_ignores_non_conf_and_nested_paths() {
        let readme = p("/usr/lib/sysusers.d/README");
        let nested = p("/usr/lib/sysusers.d/extra/foo.conf");
        assert!(
            derive("systemd-sysusers", &[&readme, &nested], no_root())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn depmod_derives_one_fire_per_kernel_version() {
        let a = p("/usr/lib/modules/7.1.5-stable/kernel/fs/xfs/xfs.ko.zst");
        let b = p("/usr/lib/modules/7.1.5-stable/kernel/net/tls/tls.ko.zst");
        let c = p("/usr/lib/modules/7.1.3-stable/kernel/fs/xfs/xfs.ko.zst");
        let paths: Vec<&Path> = vec![&a, &b, &c];
        let out = derive("depmod", &paths, no_root()).unwrap();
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

    // The kver is a name, not a location.
    #[test]
    fn depmod_version_is_literal_not_path() {
        let a = p("/usr/lib/modules/7.1.5-stable/kernel/fs/xfs/xfs.ko.zst");
        let out = derive("depmod", &[&a], no_root()).unwrap();
        assert!(matches!(out[0].extra_args[0], ExtraArg::Literal(_)));
    }

    // modules.dep and friends sit directly in the version dir. They are
    // depmod's own output, and carry no version component of their own.
    #[test]
    fn depmod_counts_a_file_directly_in_the_version_dir() {
        let a = p("/usr/lib/modules/7.1.5-stable/modules.order");
        let out = derive("depmod", &[&a], no_root()).unwrap();
        assert_eq!(out[0].extra_args, vec![ExtraArg::Literal("7.1.5-stable".into())]);
    }

    #[test]
    fn depmod_ignores_paths_with_no_version_component() {
        let bare = p("/usr/lib/modules/modules.builtin");
        assert!(derive("depmod", &[&bare], no_root()).is_none());
    }

    // Falling back to the static `depmod -a` keeps the online meaning
    // ("the running kernel") for callers that dispatch without changed
    // paths.
    #[test]
    fn depmod_falls_back_to_the_static_command_off_the_module_tree() {
        let unrelated = p("/usr/lib/libc.so.6");
        assert!(derive("depmod", &[&unrelated], no_root()).is_none());
    }

    #[test]
    fn gtk_themes_dedupes_per_theme() {
        let a = p("/usr/share/icons/hicolor/scalable/foo.png");
        let b = p("/usr/share/icons/hicolor/16x16/bar.png");
        let c = p("/usr/share/icons/Adwaita/scalable/baz.svg");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let root = icons_stage("dedupe", &["hicolor", "Adwaita"], &[]);
        let inv = derive("gtk-update-icon-cache", &matched, &root).unwrap();
        assert_eq!(inv.len(), 2);
        let dirs: Vec<&ExtraArg> = inv.iter().flat_map(|i| i.extra_args.iter()).collect();
        assert!(dirs.contains(&&ExtraArg::Path(p("/usr/share/icons/hicolor"))));
        assert!(dirs.contains(&&ExtraArg::Path(p("/usr/share/icons/Adwaita"))));
        let _ = std::fs::remove_dir_all(&root);
    }

    // vim ships /usr/share/icons/locolor/{16x16,32x32}/apps/gvim.png and no
    // index.theme. gtk-update-icon-cache exits 1 on it ("No theme index
    // file."), which failed the trigger run of every transaction that
    // touched any icon. A directory without an index is not a theme.
    #[test]
    fn gtk_themes_skips_a_directory_with_no_index_theme() {
        let real = p("/usr/share/icons/hicolor/16x16/apps/a.png");
        let bare = p("/usr/share/icons/locolor/16x16/apps/gvim.png");
        let matched: Vec<&Path> = vec![&real, &bare];
        let root = icons_stage("noindex", &["hicolor"], &["locolor"]);
        let inv = derive("gtk-update-icon-cache", &matched, &root).unwrap();
        assert_eq!(
            inv,
            vec![ParamInvocation {
                extra_args: vec![ExtraArg::Path(p("/usr/share/icons/hicolor"))]
            }],
            "only the directory carrying an index.theme is a theme"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // The check has to run against the tree being composed, not the build
    // host's /usr/share/icons -- otherwise prebake derives the host's themes.
    #[test]
    fn gtk_themes_consults_the_staged_root_not_the_host() {
        let a = p("/usr/share/icons/hicolor/16x16/apps/a.png");
        let matched: Vec<&Path> = vec![&a];
        let empty = icons_stage("emptyroot", &[], &[]);
        assert!(
            derive("gtk-update-icon-cache", &matched, &empty)
                .unwrap()
                .is_empty(),
            "hicolor exists on the host but not in this root"
        );
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn gtk_themes_preserves_first_seen_order() {
        let a = p("/usr/share/icons/Adwaita/scalable/a.svg");
        let b = p("/usr/share/icons/hicolor/16x16/b.png");
        let c = p("/usr/share/icons/Adwaita/22x22/c.png");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let root = icons_stage("order", &["hicolor", "Adwaita"], &[]);
        let inv = derive("gtk-update-icon-cache", &matched, &root).unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(
            inv[0].extra_args,
            vec![ExtraArg::Path(p("/usr/share/icons/Adwaita"))]
        );
        assert_eq!(
            inv[1].extra_args,
            vec![ExtraArg::Path(p("/usr/share/icons/hicolor"))]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn gtk_themes_ignores_paths_outside_icons_root() {
        let a = p("/usr/share/applications/foo.desktop");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("gtk-update-icon-cache", &matched, no_root()).unwrap();
        assert!(inv.is_empty());
    }

    #[test]
    fn gtk_themes_ignores_bare_icons_root() {
        // Strip-prefix succeeds, but iter().next() on empty path yields
        // None; nothing to dedupe.
        let a = p("/usr/share/icons");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("gtk-update-icon-cache", &matched, no_root()).unwrap();
        assert!(inv.is_empty());
    }

    #[test]
    fn semodule_one_invocation_per_file() {
        let a = p("/usr/share/selinux/packages/foo.pp");
        let b = p("/usr/share/selinux/packages/bar.pp");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("semodule", &matched, no_root()).unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(inv[0].extra_args, vec![ExtraArg::Path(a)]);
        assert_eq!(inv[1].extra_args, vec![ExtraArg::Path(b)]);
    }

    #[test]
    fn install_info_appends_dir_file() {
        let a = p("/usr/share/info/foo.info");
        let matched: Vec<&Path> = vec![&a];
        let inv = derive("install-info", &matched, no_root()).unwrap();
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
        assert!(
            derive("gtk-update-icon-cache", &matched, no_root())
                .unwrap()
                .is_empty()
        );
        assert!(derive("semodule", &matched, no_root()).unwrap().is_empty());
        assert!(
            derive("install-info", &matched, no_root())
                .unwrap()
                .is_empty()
        );
        assert!(
            derive("systemctl-preset", &matched, no_root())
                .unwrap()
                .is_empty()
        );
        assert!(
            derive("dconf-update", &matched, no_root())
                .unwrap()
                .is_empty()
        );
    }

    // The bug this rule shipped with: no argument means `dconf update`
    // defaults to /etc/dconf/db, so a fragment installed under /usr
    // recompiled a directory the rule does not watch -- and on an image
    // with no /etc/dconf/db, exited 1 instead.
    #[test]
    fn dconf_names_the_directory_the_rule_watches() {
        let a = p("/usr/lib/dconf/db/site.d/00-defaults");
        let b = p("/usr/lib/dconf/db/site.d/10-branding");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("dconf-update", &matched, no_root()).unwrap();
        assert_eq!(inv.len(), 1, "one pass over the directory, not one per fragment");
        assert_eq!(
            inv[0].extra_args,
            vec![ExtraArg::Path(p("/usr/lib/dconf/db"))]
        );
    }

    #[test]
    fn sshd_restart_fires_once_without_operands_and_not_on_nothing() {
        let a = p("/usr/lib/ssh/sshd-session");
        let b = p("/usr/bin/sshd");
        assert_eq!(
            derive("sshd-try-restart", &[&a, &b], no_root()).unwrap(),
            vec![ParamInvocation { extra_args: vec![] }]
        );
        assert!(derive("sshd-try-restart", &[], no_root()).unwrap().is_empty());
    }

    // Manifests list every parent directory, so the bare db directory
    // rides along with any package that ships a fragment. On its own it
    // means an empty directory: nothing to compile.
    #[test]
    fn dconf_ignores_the_bare_directory_and_unrelated_paths() {
        let bare = p("/usr/lib/dconf/db");
        let elsewhere = p("/usr/lib/dconf/profile/user");
        let matched: Vec<&Path> = vec![&bare, &elsewhere];
        assert!(derive("dconf-update", &matched, no_root()).unwrap().is_empty());
    }

    #[test]
    fn systemd_units_batches_every_installed_unit_into_one_fire() {
        let a = p("/usr/lib/systemd/system/nfs-server.service");
        let b = p("/usr/lib/systemd/system/nfs-mountd.service");
        let c = p("/usr/lib/systemd/system/rpc-statd.socket");
        let matched: Vec<&Path> = vec![&a, &b, &c];
        let inv = derive("systemctl-preset", &matched, no_root()).unwrap();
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
        assert!(
            derive("systemctl-preset", &matched, no_root())
                .unwrap()
                .is_empty()
        );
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
        let inv = derive("systemctl-preset", &matched, no_root()).unwrap();
        assert_eq!(inv[0].extra_args.len(), 10, "template units included");

        // Not installable: the manager and the kernel own these.
        let d = p("/usr/lib/systemd/system/x.device");
        let s = p("/usr/lib/systemd/system/y.scope");
        let matched: Vec<&Path> = vec![&d, &s];
        assert!(
            derive("systemctl-preset", &matched, no_root())
                .unwrap()
                .is_empty()
        );
    }

    // Appended with no `--`, a leading dash is parsed as an option.
    #[test]
    fn a_name_starting_with_a_dash_is_never_derived() {
        let unit = p("/usr/lib/systemd/system/-Hroot@somehost.service");
        assert!(derive("systemctl-preset", &[&unit], no_root()).unwrap().is_empty());
        let conf = p("/usr/lib/sysusers.d/-x.conf");
        assert!(derive("systemd-sysusers", &[&conf], no_root()).unwrap().is_empty());
        let conf = p("/usr/lib/tmpfiles.d/--remove.conf");
        assert!(derive("systemd-tmpfiles", &[&conf], no_root()).unwrap().is_empty());
        let module = p("/usr/lib/modules/-C/kernel/x.ko");
        assert!(derive("depmod", &[&module], no_root()).is_none());
    }

    #[test]
    fn systemd_units_dedupes_a_unit_named_twice() {
        let a = p("/usr/lib/systemd/system/nfs-server.service");
        let b = p("/usr/lib/systemd/system/nfs-server.service");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("systemctl-preset", &matched, no_root()).unwrap();
        assert_eq!(inv[0].extra_args.len(), 1);
    }

    #[test]
    fn install_aliases_reads_only_the_install_section() {
        let unit = "[Unit]\nAlias=not-here.service\n\n[Install]\n\
                    Alias=display-manager.service  dm.service\n# Alias=commented.service\n\
                    WantedBy=graphical.target\n[Service]\nAlias=nor-here.service\n";
        assert_eq!(install_aliases(unit), vec!["display-manager.service", "dm.service"]);
    }

    #[test]
    fn an_empty_alias_resets_and_unsafe_names_are_dropped() {
        let unit = "[Install]\nAlias=a.service\nAlias=\nAlias=b.service %i.service ../x.service .h.service -o.service\n";
        assert_eq!(install_aliases(unit), vec!["b.service"]);
        assert!(install_aliases("[Install]\nWantedBy=multi-user.target\n").is_empty());
    }

    #[test]
    fn templates_are_named_by_a_trailing_at() {
        assert!(is_template("getty@.service"));
        assert!(!is_template("getty@tty1.service"));
        assert!(!is_template("gdm.service"));
    }

    fn fonts_stage(tag: &str, dirs: &[&str]) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "triggers-resolver-fonts-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in dirs {
            std::fs::create_dir_all(root.join("usr/share/fonts/X11").join(d)).unwrap();
        }
        root
    }

    // Two packages installing into misc/ is one index, not two.
    #[test]
    fn mkfontdir_fires_once_per_touched_font_directory() {
        let root = fonts_stage("per-dir", &["misc", "75dpi"]);
        let a = p("/usr/share/fonts/X11/misc/cursor.pcf.gz");
        let b = p("/usr/share/fonts/X11/misc/6x13.pcf.gz");
        let c = p("/usr/share/fonts/X11/75dpi/courR12.pcf.gz");
        let inv = derive("mkfontdir", &[&a, &b, &c], &root).unwrap();
        assert_eq!(
            inv,
            vec![
                ParamInvocation {
                    extra_args: vec![ExtraArg::Path(p("/usr/share/fonts/X11/75dpi"))]
                },
                ParamInvocation {
                    extra_args: vec![ExtraArg::Path(p("/usr/share/fonts/X11/misc"))]
                },
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // encodings.dir is shipped by its package, built with other flags; a
    // directory a removal emptied away is not there to index.
    #[test]
    fn mkfontdir_skips_encodings_and_directories_gone_from_the_tree() {
        let root = fonts_stage("skips", &["encodings"]);
        let enc = p("/usr/share/fonts/X11/encodings/iso8859-1.enc.gz");
        let gone = p("/usr/share/fonts/X11/misc/cursor.pcf.gz");
        let top = p("/usr/share/fonts/X11");
        assert!(derive("mkfontdir", &[&enc, &gone, &top], &root).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
