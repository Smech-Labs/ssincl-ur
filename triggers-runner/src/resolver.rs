//! Per-matched-path parameter substitution for the parameterized rules
//! in the default ruleset.
//!
//! The static commands in `triggers_core::default_ruleset` for
//! `gtk-update-icon-cache`, `semodule`, `install-info`,
//! `systemctl-preset` and `dconf-update` carry only the invariant
//! prefix; the per-match argument is filled in here at dispatch time.
//! `derive` returns one `ParamInvocation` per logical fire:
//!
//! - `gtk-update-icon-cache`: one fire per unique theme directory
//!   beneath `/usr/share/icons` that carries an `index.theme`. Many icon
//!   files can change in a single theme; the cache is regenerated once
//!   for that theme, not once per file.
//! - `semodule`: one fire per matched `.pp` module file. `semodule -i`
//!   installs a single module at a time.
//! - `install-info`: one fire per matched `.info` file, appending the
//!   canonical `/usr/share/info/dir` as the second positional argument.
//! - `systemctl-preset`: one fire naming every unit file the transaction
//!   installed. `systemctl preset` takes a list, so this is one call, not
//!   one per unit.
//! - `dconf-update`: one fire naming the database directory the rule
//!   watches. `dconf update` recompiles every `<name>.d` under it in a
//!   single pass, so one call covers any number of changed fragments.
//!
//! `derive` returns `None` for rules that take no per-match argument --
//! the runner dispatches those with the static command alone. It returns
//! `Some(empty)` for parameterized rules that received no matched paths;
//! the runner skips dispatch entirely in that case (no point firing
//! gtk-update-icon-cache with no theme).
//!
//! Paths returned here are *canonical* (FHS absolute) and are passed to
//! the program unchanged in both modes: a confined run binds the staged
//! tree over `/usr`, `/etc` and `/var`, so `/usr/share/icons/hicolor`
//! already names the staged one. The runner only checks that an
//! `ExtraArg::Path` lands inside that bound view.
//!
//! Derivation is otherwise pure path arithmetic, with one exception:
//! `gtk-update-icon-cache` has to know whether a candidate directory is
//! really a theme, which only the tree can answer. `derive` therefore
//! takes the runner's `root` and consults it for that one rule -- the
//! staged tree in prebake, `/` online.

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
    /// Literal string passed through unchanged. Used where the argument
    /// is a name rather than a location -- a systemd unit name must not
    /// be re-rooted under a staging tree.
    Literal(String),
}

pub(crate) fn derive(
    rule_name: &str,
    matched: &[&Path],
    root: &Path,
) -> Option<Vec<ParamInvocation>> {
    match rule_name {
        "depmod" => depmod_kernels(matched),
        "systemd-sysusers" => Some(config_names(matched, "/usr/lib/sysusers.d")),
        "systemd-tmpfiles" => Some(config_names(matched, "/usr/lib/tmpfiles.d")),
        "gtk-update-icon-cache" => Some(gtk_themes(matched, root)),
        "semodule" => Some(one_per_file(matched, &[])),
        "install-info" => Some(one_per_file(
            matched,
            &[ExtraArg::Path(PathBuf::from("/usr/share/info/dir"))],
        )),
        "systemctl-preset" => Some(systemd_units(matched)),
        "dconf-update" => Some(dconf_dbdir(matched)),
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

/// One fire per unique directory beneath `/usr/share/icons` that carries
/// an `index.theme`.
///
/// The index is what makes a directory a theme, and gtk-update-icon-cache
/// refuses one without it: `No theme index file.`, exit 1. vim drops two
/// PNGs into `/usr/share/icons/locolor` and ships no index, so every
/// transaction touching any icon reported a failed trigger run for a
/// directory that was never a theme.
///
/// No reference distro meets this because none of them *discover* themes:
/// all ~47 gtk-update-icon-cache calls across Fedora's spec corpus name
/// `hicolor` or `Adwaita` literally and swallow the exit code with `|| :`.
/// Discovery is better -- it covers themes we have not enumerated -- but
/// only once it agrees with them about what a theme is.
///
/// Filtering here rather than passing `--ignore-theme-index` is deliberate:
/// the flag would make the tool succeed on `locolor` by *generating* a
/// cache for it, spending the work and shipping a cache file for every
/// stray icon drop.
fn gtk_themes(matched: &[&Path], root: &Path) -> Vec<ParamInvocation> {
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

/// Does `theme_dir` carry an `index.theme`, as seen from `root`?
///
/// `theme_dir` is canonical and this check runs in the parent, outside the
/// child's bound view, so it is joined under `root` -- otherwise a prebake
/// run would test the build host's `/usr/share/icons` instead of the tree
/// it is composing.
fn has_theme_index(root: &Path, theme_dir: &Path) -> bool {
    let rooted = match theme_dir.strip_prefix("/") {
        Ok(rel) if !rel.as_os_str().is_empty() => root.join(rel),
        _ => root.to_path_buf(),
    };
    rooted.join("index.theme").exists()
}

const DCONF_DB_DIR: &str = "/usr/lib/dconf/db";

/// One fire naming `/usr/lib/dconf/db`, the directory the rule watches --
/// or none, when nothing in it changed.
///
/// `dconf update` takes the database directory as its one optional
/// argument and defaults to `/etc/dconf/db`. The rule watches
/// `/usr/lib/dconf/db/**` and passed no argument, so a package dropping a
/// keyfile fragment under `/usr` recompiled `/etc` instead -- and on a
/// system with no `/etc/dconf/db` at all, which is every image we ship,
/// the tool exited 1 with `Error opening directory`. Naming the watched
/// directory is what makes the rule act on what it watched.
///
/// One fire, not one per fragment: `dconf update` walks the whole
/// directory and recompiles every `<name>.d` it finds, so a second call
/// would redo the first one's work.
///
/// A path equal to the directory itself does not count. Manifests list
/// every parent directory, so the bare `/usr/lib/dconf/db` entry rides
/// along with any package that ships a fragment -- and on its own it
/// means an empty directory, which has nothing to compile.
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

    // Both tools take config *names* and look them up along their own search
    // path; a re-rooted path would name a file outside the tree they act on.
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

    // The kver is a name, not a location: `depmod -a <kver>` must not be
    // re-rooted under the staging dir the way a Path argument would be.
    #[test]
    fn depmod_version_is_literal_not_path() {
        let a = p("/usr/lib/modules/7.1.5-stable/kernel/fs/xfs/xfs.ko.zst");
        let out = derive("depmod", &[&a], no_root()).unwrap();
        assert!(matches!(out[0].extra_args[0], ExtraArg::Literal(_)));
    }

    // modules.dep and friends sit directly in the version dir. They are
    // depmod's own output, and carry no version component of their own.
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

    #[test]
    fn systemd_units_dedupes_a_unit_named_twice() {
        let a = p("/usr/lib/systemd/system/nfs-server.service");
        let b = p("/usr/lib/systemd/system/nfs-server.service");
        let matched: Vec<&Path> = vec![&a, &b];
        let inv = derive("systemctl-preset", &matched, no_root()).unwrap();
        assert_eq!(inv[0].extra_args.len(), 1);
    }
}
