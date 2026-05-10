//! Per-matched-path parameter substitution for the three parameterized
//! rules in the default ruleset.
//!
//! The static commands in `triggers_core::default_ruleset` for
//! `gtk-update-icon-cache`, `semodule`, and `install-info` carry only the
//! invariant prefix; the per-match argument is filled in here at dispatch
//! time. `derive` returns one `ParamInvocation` per logical fire:
//!
//! - `gtk-update-icon-cache`: one fire per unique theme directory
//!   beneath `/usr/share/icons`. Many icon files can change in a single
//!   theme; the cache is regenerated once for that theme, not once per
//!   file.
//! - `semodule`: one fire per matched `.pp` module file. `semodule -i`
//!   installs a single module at a time.
//! - `install-info`: one fire per matched `.info` file, appending the
//!   canonical `/usr/share/info/dir` as the second positional argument.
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
    /// Literal string passed through unchanged.
    #[allow(dead_code)]
    Literal(String),
}

pub(crate) fn derive(rule_name: &str, matched: &[&Path]) -> Option<Vec<ParamInvocation>> {
    match rule_name {
        "gtk-update-icon-cache" => Some(gtk_themes(matched)),
        "semodule" => Some(one_per_file(matched, &[])),
        "install-info" => Some(one_per_file(
            matched,
            &[ExtraArg::Path(PathBuf::from("/usr/share/info/dir"))],
        )),
        _ => None,
    }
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
    }
}
