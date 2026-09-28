//! Rules any changed path matches, each once, ordered by priority then ruleset order.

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
