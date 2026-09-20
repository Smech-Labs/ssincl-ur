//! Runtime-subpackage collapse.
//!
//! autobuilder-classify splits a package into subpackages; an operator names
//! packages. Every human listing pkg prints therefore has the same choice to
//! make, and `--collapse` is the one dial that makes it -- so the rule lives
//! here rather than once per command, and `pkg list`, the transaction plan,
//! the compose closure and `pkg search` all fold rows the same way.

use std::collections::BTreeMap;

use crate::cli::Collapse;
use crate::cmd::Error;
use crate::common::subpkg::is_runtime;

/// One row after collapse. `subpkg` is `None` when a name's runtime
/// subpackages folded into this row, and `bracket` then says which ones.
/// `items` are the inputs the row stands for, in input order -- exactly one
/// when `bracket` is `None`.
pub struct Row<T, K> {
    pub name: String,
    pub subpkg: Option<String>,
    pub key: K,
    pub bracket: Option<String>,
    pub items: Vec<T>,
}

impl<T, K> Row<T, K> {
    /// What names the row: the bare package name, or `name/subpkg`.
    pub fn token(&self) -> String {
        match &self.subpkg {
            Some(s) => format!("{}/{s}", self.name),
            None => self.name.clone(),
        }
    }

    /// The first input the row stands for. Never panics: a row exists only
    /// because something folded into it.
    pub fn first(&self) -> &T {
        &self.items[0]
    }
}

/// Collapse `items` by package name. `id` gives each item's `(name, subpkg)`
/// and `key` whatever else must match before two items may share a row: an
/// N-V-R for a listing (a half-upgraded name holds two), an upgrade's
/// `from -> to` pair for a plan.
///
/// Non-runtime subpackages -- dev, man, doc, lang, server, debug, debugsrc,
/// source -- never fold in. They are content someone asked for by name, so
/// hiding them inside a bare name would hide the fact that they are there.
///
/// Rows come back in listing order: by name, the collapsed row of a name
/// before its non-runtime siblings, then by subpackage and key.
pub fn rows<T, K: Ord + Clone>(
    items: impl IntoIterator<Item = T>,
    id: impl Fn(&T) -> (&str, &str),
    key: impl Fn(&T) -> K,
) -> Vec<Row<T, K>> {
    let mut runtime: BTreeMap<(String, K), Vec<(String, T)>> = BTreeMap::new();
    let mut out: Vec<Row<T, K>> = Vec::new();
    for item in items {
        let (name, subpkg) = id(&item);
        let (name, subpkg) = (name.to_string(), subpkg.to_string());
        let k = key(&item);
        if is_runtime(&subpkg) {
            runtime.entry((name, k)).or_default().push((subpkg, item));
        } else {
            out.push(Row {
                name,
                subpkg: Some(subpkg),
                key: k,
                bracket: None,
                items: vec![item],
            });
        }
    }
    for ((name, key), members) in runtime {
        let mut subs: Vec<&str> = members.iter().map(|(s, _)| s.as_str()).collect();
        subs.sort_unstable();
        subs.dedup();
        out.push(Row {
            name,
            subpkg: None,
            key,
            bracket: Some(format!(
                "[{}]",
                subs.iter().map(|s| format!("/{s}")).collect::<Vec<_>>().join(", ")
            )),
            items: members.into_iter().map(|(_, i)| i).collect(),
        });
    }
    // `None` sorts before `Some`, which is what puts a name's collapsed row
    // above the dev and man rows it left behind.
    out.sort_by(|a, b| (&a.name, &a.subpkg, &a.key).cmp(&(&b.name, &b.subpkg, &b.key)));
    out
}

/// The collapse level for a listing of packages -- a plan, a compose closure,
/// a search result -- defaulting to `main`.
///
/// `sets` and `roots` are refused rather than quietly treated as `main`:
/// they explain an *installed* set from the selection roots that produced it,
/// which is a question only `pkg list` is holding the answer to. Degrading
/// them would report a collapse the operator did not get.
pub fn package_level(level: Option<Collapse>) -> Result<Collapse, Error> {
    match level.unwrap_or(Collapse::Main) {
        l @ (Collapse::None | Collapse::Main) => Ok(l),
        other => Err(Error::InvalidArg(format!(
            "--collapse={} explains an installed set from this machine's selection roots, \
             which only `pkg list` can do. Use --collapse=main or --collapse=none.",
            match other {
                Collapse::Sets => "sets",
                _ => "roots",
            }
        ))),
    }
}

/// Render collapsed rows as a padded table: token, whatever `detail` says
/// about it, the subpackage bracket, then `suffix`.
///
/// Only `detail` is padded into a column, so it must be the short, uniform
/// part -- an N-V-R, a version transition. Anything long and occasional (a
/// pair of rebuild digests, the capabilities a search matched) goes in
/// `suffix`, past the bracket, where it costs the other rows nothing. An
/// empty `suffix` adds nothing.
///
/// Shared so a plan, a closure and a search result line up the same way; the
/// caller prefixes each line with its own sigil.
pub fn table<T, K>(
    rows: &[Row<T, K>],
    detail: impl Fn(&Row<T, K>) -> String,
    suffix: impl Fn(&Row<T, K>) -> String,
) -> Vec<String> {
    let tokens: Vec<String> = rows.iter().map(Row::token).collect();
    let details: Vec<String> = rows.iter().map(&detail).collect();
    let tw = tokens.iter().map(String::len).max().unwrap_or(0);
    let dw = details.iter().map(String::len).max().unwrap_or(0);
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let mut line = match &r.bracket {
                Some(b) => format!("{:<tw$}  {:<dw$}  {b}", tokens[i], details[i]),
                None => format!("{:<tw$}  {}", tokens[i], details[i]),
            };
            let s = suffix(r);
            if !s.is_empty() {
                line = format!("{}  {s}", line.trim_end());
            }
            line.trim_end().to_string()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id<'a>(s: &'a &'static str) -> (&'a str, &'a str) {
        s.split_once('/').unwrap()
    }

    fn tokens<K: Ord + Clone>(rows: &[Row<&'static str, K>]) -> Vec<String> {
        rows.iter()
            .map(|r| match &r.bracket {
                Some(b) => format!("{} {b}", r.token()),
                None => r.token(),
            })
            .collect()
    }

    #[test]
    fn runtime_subpkgs_fold_and_the_rest_keep_their_rows() {
        let r = rows(["openssl/bin", "openssl/lib", "openssl/dev", "openssl/man"], id, |_| 0);
        assert_eq!(tokens(&r), ["openssl [/bin, /lib]", "openssl/dev", "openssl/man"]);
    }

    #[test]
    fn a_lone_runtime_subpkg_still_collapses() {
        // Same shape as `pkg list`: the bracket is what says which class it
        // was, so a one-subpkg package reads as `zlib [/lib]`, not `zlib`.
        let r = rows(["zlib/lib"], id, |_| 0);
        assert_eq!(tokens(&r), ["zlib [/lib]"]);
    }

    #[test]
    fn a_differing_key_keeps_two_rows_for_one_name() {
        // A half-upgraded name holds two N-V-Rs at once; folding them would
        // claim one version for subpackages that are not at it.
        let r = rows(["a/bin", "a/lib"], id, |s| if *s == "a/bin" { 1 } else { 2 });
        assert_eq!(tokens(&r), ["a [/bin]", "a [/lib]"]);
        assert_eq!(r[0].key, 1);
    }

    #[test]
    fn a_locale_variant_is_not_runtime_content() {
        let r = rows(["coreutils/bin", "coreutils/lang/de"], id, |_| 0);
        assert_eq!(tokens(&r), ["coreutils [/bin]", "coreutils/lang/de"]);
    }

    #[test]
    fn rows_sort_by_name_with_the_collapsed_row_first() {
        let r = rows(["b/bin", "a/dev", "a/bin", "a-tools/bin"], id, |_| 0);
        assert_eq!(tokens(&r), ["a [/bin]", "a/dev", "a-tools [/bin]", "b [/bin]"]);
    }

    #[test]
    fn items_stay_in_input_order_within_a_row() {
        let r = rows(["x/lib", "x/bin"], id, |_| 0);
        assert_eq!(r[0].items, ["x/lib", "x/bin"]);
        assert_eq!(*r[0].first(), "x/lib");
        // The bracket is sorted even though the items are not.
        assert_eq!(r[0].bracket.as_deref(), Some("[/bin, /lib]"));
    }

    #[test]
    fn package_level_defaults_to_main_and_passes_none_through() {
        assert_eq!(package_level(None).unwrap(), Collapse::Main);
        assert_eq!(package_level(Some(Collapse::None)).unwrap(), Collapse::None);
        assert_eq!(package_level(Some(Collapse::Main)).unwrap(), Collapse::Main);
    }

    #[test]
    fn package_level_refuses_the_installed_set_levels_by_name() {
        for (level, word) in [(Collapse::Sets, "sets"), (Collapse::Roots, "roots")] {
            let e = package_level(Some(level)).unwrap_err().to_string();
            assert!(e.contains(&format!("--collapse={word}")), "{e}");
            assert!(e.contains("pkg list"), "{e}");
        }
    }

    #[test]
    fn table_pads_the_token_and_detail_columns() {
        let r = rows(["openssl/bin", "openssl/dev"], id, |_| 0);
        assert_eq!(
            table(&r, |_| "3.5.7-1".to_string(), |_| String::new()),
            ["openssl      3.5.7-1  [/bin]", "openssl/dev  3.5.7-1"]
        );
    }

    // A long suffix on one row must not push every other row's bracket out
    // to its width -- that is the whole reason it is not a padded column.
    #[test]
    fn a_suffix_lands_past_the_bracket_and_pads_nothing() {
        let r = rows(["a/bin", "b/bin"], id, |_| 0);
        assert_eq!(
            table(
                &r,
                |_| "1.0-1".to_string(),
                |x| if x.name == "a" { "(a long trailing note)".to_string() } else { String::new() }
            ),
            ["a  1.0-1  [/bin]  (a long trailing note)", "b  1.0-1  [/bin]"]
        );
    }
}
