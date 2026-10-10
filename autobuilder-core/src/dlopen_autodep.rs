//! FDO `.note.dlopen` autodep (`docs/design/autobuilder.md`, generator 4).
//! Until a weak-dependency tier exists, `required` and `recommended` entries
//! become hard `soname:` requires and `suggested` ones are not emitted; the
//! flat requires table cannot say "any of", so each entry requires its first
//! candidate the build closure or a sibling subpackage provides.

use std::collections::BTreeSet;

use serde::Deserialize;

#[derive(Deserialize)]
struct Entry {
    soname: Vec<String>,
    #[serde(default)]
    priority: Option<String>,
}

/// The soname candidate lists of one note payload's `required` and
/// `recommended` entries. An entry without a priority is `recommended`, per
/// the spec. A candidate that is not a plain file name is dropped, and an
/// entry left with none is skipped.
pub(crate) fn hard_groups(json: &str) -> Result<Vec<Vec<String>>, serde_json::Error> {
    let entries: Vec<Entry> = serde_json::from_str(json)?;
    Ok(entries
        .into_iter()
        .filter(|e| matches!(e.priority.as_deref(), None | Some("required" | "recommended")))
        .map(|e| e.soname.into_iter().filter(|s| is_file_name(s)).collect::<Vec<_>>())
        .filter(|g| !g.is_empty())
        .collect())
}

fn is_file_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Choice<'a> {
    SelfProvided,
    Require(&'a str),
    Unresolved,
}

pub(crate) fn choose<'a>(
    group: &'a [String],
    provided: &BTreeSet<String>,
    in_closure: impl Fn(&str) -> bool,
) -> Choice<'a> {
    if group.iter().any(|s| provided.contains(s)) {
        return Choice::SelfProvided;
    }
    group
        .iter()
        .find(|s| in_closure(s))
        .map_or(Choice::Unresolved, |s| Choice::Require(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn keeps_required_recommended_and_unmarked_drops_suggested() {
        let json = r#"[
            {"feature":"seccomp","priority":"recommended","soname":["libseccomp.so.2"]},
            {"feature":"mount","priority":"required","soname":["libmount.so.1"]},
            {"feature":"gnutls","priority":"suggested","soname":["libgnutls.so.30"]},
            {"feature":"zstd","soname":["libzstd.so.1"]},
            {"feature":"odd","priority":"mandatory","soname":["libodd.so.1"]},
            {"feature":"empty","priority":"required","soname":[]}
        ]"#;
        assert_eq!(
            hard_groups(json).unwrap(),
            vec![
                vec!["libseccomp.so.2".to_string()],
                vec!["libmount.so.1".to_string()],
                vec!["libzstd.so.1".to_string()],
            ]
        );
    }

    #[test]
    fn malformed_payload_is_an_error() {
        assert!(hard_groups("not json").is_err());
        assert!(hard_groups(r#"[{"priority":"required"}]"#).is_err());
        assert!(hard_groups(r#"{"soname":["a"]}"#).is_err());
    }

    #[test]
    fn choice_prefers_self_then_first_candidate_in_closure() {
        let group = vec!["libcrypto.so.4".to_string(), "libcrypto.so.3".to_string()];
        let closure = |s: &str| s == "libcrypto.so.3";
        assert_eq!(
            choose(&group, &set(&[]), closure),
            Choice::Require("libcrypto.so.3")
        );
        assert_eq!(
            choose(&group, &set(&["libcrypto.so.4"]), closure),
            Choice::SelfProvided
        );
        assert_eq!(choose(&group, &set(&[]), |_| false), Choice::Unresolved);
        assert_eq!(
            choose(&group, &set(&[]), |_| true),
            Choice::Require("libcrypto.so.4")
        );
        assert_eq!(
            choose(&group, &set(&["libcrypto.so.3"]), |_| true),
            Choice::SelfProvided
        );
    }

    #[test]
    fn candidates_that_are_not_file_names_are_dropped() {
        assert_eq!(
            hard_groups(r#"[{"soname":["","libz.so.1"]}]"#).unwrap(),
            vec![vec!["libz.so.1".to_string()]]
        );
        assert_eq!(
            hard_groups(r#"[{"soname":["", ".", "..", "a/libz.so.1", "/usr/lib64/libz.so.1"]}]"#)
                .unwrap(),
            Vec::<Vec<String>>::new()
        );
    }

    #[test]
    fn a_wrong_typed_priority_rejects_the_whole_note() {
        assert!(hard_groups(r#"[{"priority":1,"soname":["libz.so.1"]},{"soname":["libm.so.6"]}]"#).is_err());
    }
}
