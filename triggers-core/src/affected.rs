//! Map a set of changed paths to the trigger rules they affect.
//!
//! Returns rules by `priority`, and in the order they appear in `rules`
//! within a priority. A rule is included
//! once if any of its watch patterns matches any of the changed paths --
//! deduplication of work is the runner's job (a single rule firing once per
//! transaction, not once per matched file).

use std::path::PathBuf;

use crate::rule::TriggerRule;

pub fn affected_rules<'a>(
    rules: &'a [TriggerRule],
    changed_paths: &[PathBuf],
) -> Vec<&'a TriggerRule> {
    let mut v: Vec<&TriggerRule> = rules
        .iter()
        .filter(|rule| changed_paths.iter().any(|p| rule.matches_path(p)))
        .collect();
    v.sort_by_key(|rule| rule.priority);
    v
}
